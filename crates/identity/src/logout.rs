//! Signing out, started by a client (`OpenID` Connect RP-Initiated Logout 1.0).
//!
//! A client sends the browser to `GET` or `POST /oauth/logout` when the person signs out
//! of it. What happens depends on what the request proves:
//!
//! - With the ID token of the login in this browser (`id_token_hint`), the request proves
//!   that the client of that login asks. The session ends at once.
//! - Without it, or with the token of another login, any page could have sent the
//!   browser here. So the person is asked first, on a page with the CSRF protection of
//!   the login form.
//! - Nobody signed in: there is nothing to end, and nothing to ask.
//!
//! Ending the session ends the refresh tokens of every login made in it, and what
//! `UserInfo` and introspection say about its access tokens.
//!
//! Afterwards the browser goes to `post_logout_redirect_uri`, with `state`, only when
//! that is an address the client registered for it. The client is the one the hint was
//! issued to, or the one `client_id` names. In every other case the person sees a page
//! that says they are signed out.
//!
//! The other clients of the session hear of it from us, however it ended (`OpenID` Connect
//! Back-Channel Logout 1.0). A trigger in the store puts a call for each of them in the queue
//! of [`deliver`], and [`notice`] makes its request.

use axum::extract;
use axum::http;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing;

use crate::client;
use crate::deliver;
use crate::event;
use crate::limiter;
use crate::oauth;
use crate::outbound;
use crate::page;
use crate::server;
use crate::session;
use crate::store;
use crate::token;
use crate::user;

/// The page that asks whether to sign out.
#[derive(serde::Serialize)]
struct SignOutPage<'a> {
    /// The name of the person, or nothing.
    name: &'a str,

    /// The address of the person who is signed in.
    email: &'a str,

    /// The value of the hidden CSRF field.
    csrf: &'a str,

    /// The client that asked, or nothing.
    client_id: &'a str,

    /// Where the client wants the browser to go afterwards, or nothing.
    post_logout_redirect_uri: &'a str,

    /// The value the client wants back, or nothing.
    state: &'a str,
}

/// Returns the route of the logout endpoint, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::logout::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new().route(oauth::LOGOUT_PATH, routing::get(logout).post(logout))
}

/// What a logout request says, with what it proves.
struct Request<'a> {
    /// The claims of `id_token_hint`, when it is an ID token we signed.
    hint: Option<token::IdClaims>,

    /// The client the request is from: the one of the hint, or the one it names.
    client: Option<client::Client>,

    /// The `post_logout_redirect_uri` parameter.
    redirect_uri: &'a str,

    /// The `state` parameter.
    state: &'a str,
}

/// Provides reading a request and the questions the handler asks of it.
impl<'a> Request<'a> {
    /// Reads the parameters, verifies the hint and finds the client.
    ///
    /// Returns `None` when the hint and `client_id` name two different clients: the
    /// request contradicts itself, and nothing is done with it.
    async fn read(
        state: &server::State,
        parameters: &'a oauth::Parameters,
    ) -> Result<Option<Self>, page::Error> {
        let issuer = state.settings().issuer.as_str();
        let keys = state.keys().snapshot();
        let presented = parameters.get("id_token_hint").unwrap_or_default();
        let hint = token::verify_id_hint(&keys, issuer, presented).ok();
        let client_id = parameters.get("client_id").unwrap_or_default();
        let audience = hint.as_ref().map(|claims| claims.aud.as_str());

        if audience.is_some_and(|audience| !client_id.is_empty() && audience != client_id) {
            return Ok(None);
        }

        let named = audience.unwrap_or(client_id);

        Ok(Some(Self {
            client: client::find(state.store(), named).await?,
            hint,
            redirect_uri: parameters
                .get("post_logout_redirect_uri")
                .unwrap_or_default(),
            state: parameters.get("state").unwrap_or_default(),
        }))
    }

    /// Tells whether the hint is the ID token of a login in `current`: the proof that the
    /// client of that login asks.
    fn proves(&self, current: &session::Session) -> bool {
        let Some(hint) = &self.hint else {
            return false;
        };

        hint.sub == current.user_id && hint.sid.as_deref() == Some(current.id.as_str())
    }

    /// Returns where the browser goes afterwards: the address the request asks for, with
    /// `state`, when the client registered it for a logout.
    fn destination(&self) -> Option<String> {
        let client = self.client.as_ref()?;

        if !client.allows_post_logout_redirect(self.redirect_uri) {
            return None;
        }

        // The address matched a registered one, and those all parse.
        let mut location = url::Url::parse(self.redirect_uri).ok()?;

        if !self.state.is_empty() {
            location.query_pairs_mut().append_pair("state", self.state);
        }

        Some(String::from(location))
    }
}

/// Ends the session of the person who signs out, and records it.
async fn end(
    state: &server::State,
    current: &session::Session,
    address: &str,
) -> Result<(), page::Error> {
    session::revoke(state.store(), &current.id).await?;

    let entry = event::Entry::new(event::Kind::LoggedOut)
        .actor(current.user_id.as_str())
        .subject(current.user_id.as_str())
        .address(address)
        .detail("session_id", current.id.as_str());

    event::record(state.store(), entry).await;

    Ok(())
}

/// Answers `GET` and `POST /oauth/logout`.
async fn logout(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::RawForm(encoded): extract::RawForm,
) -> Result<axum::response::Response, page::Error> {
    let parameters = oauth::Parameters::parse(&encoded);

    let Some(request) = Request::read(&state, &parameters).await? else {
        let message = "The token and the client of this request do not belong together.";

        return Ok(page::notice(
            http::StatusCode::BAD_REQUEST,
            "This sign-out is not valid",
            message,
        ));
    };

    let settings = state.settings();
    let current = session::from_headers(state.store(), settings, &headers, store::now()).await?;

    let Some(current) = current else {
        return finish(&state, &request, Leave::Redirect);
    };

    // The answer of the person on our page. The form proves it came from that page.
    if parameters.get("confirm").is_some() {
        let csrf = parameters.get("csrf").unwrap_or_default();

        if let Err(refusal) = page::check_post(settings, &headers, csrf) {
            return Ok(refusal.into_response());
        }

        end(&state, &current, &address).await?;

        return finish(&state, &request, Leave::Forward);
    }

    if request.proves(&current) {
        end(&state, &current, &address).await?;

        return finish(&state, &request, Leave::Redirect);
    }

    ask(&state, &headers, &request, &current).await
}

/// How the browser is sent on after a logout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leave {
    /// With a redirect: the request came from the client.
    Redirect,

    /// With a page that sends the browser on: the request came from our form, and a
    /// redirect after a form cannot end at a client. See [`page::forward`].
    Forward,
}

/// Builds the answer of a logout that is done: the way to the client, or a page that
/// says so. Both tell the browser to forget its session.
fn finish(
    state: &server::State,
    request: &Request<'_>,
    leave: Leave,
) -> Result<axum::response::Response, page::Error> {
    let mut response = match (request.destination(), leave) {
        (Some(location), Leave::Redirect) => page::see_other(&location),
        (Some(location), Leave::Forward) => page::forward(&location)?,
        (None, _) => page::notice(
            http::StatusCode::OK,
            "You are signed out",
            "You can close this page.",
        ),
    };

    // The value names nothing of the browser, and has no character a header refuses.
    if let Ok(cleared) = http::HeaderValue::from_str(&session::clear_cookie(state.settings())) {
        response.headers_mut().append(header::SET_COOKIE, cleared);
    }

    Ok(response)
}

/// Shows the page that asks the person whether to sign out.
async fn ask(
    state: &server::State,
    headers: &http::HeaderMap,
    request: &Request<'_>,
    current: &session::Session,
) -> Result<axum::response::Response, page::Error> {
    let owner = user::find(state.store(), &current.user_id).await?;
    let (name, email) = owner.map_or_default(|user| (user.name, user.email));
    let csrf = page::Csrf::issue(state.settings(), headers)?;
    // The form names the client we found, so its answer needs no hint to find it again.
    let client_id = request
        .client
        .as_ref()
        .map_or("", |client| client.id.as_str());
    let question = SignOutPage {
        name: &name,
        email: &email,
        csrf: csrf.field(),
        client_id,
        post_logout_redirect_uri: request.redirect_uri,
        state: request.state,
    };

    Ok(csrf.attach(page::show(http::StatusCode::OK, "sign-out", &question)?))
}

/// Why the notice of a logout could not be made.
#[derive(Debug, thiserror::Error)]
pub(crate) enum NoticeError {
    /// The client could not be read.
    #[error("reading the client to tell about a logout")]
    Client(#[from] client::Error),

    /// The token could not be signed.
    #[error("signing the token about a logout")]
    Token(#[from] token::Error),
}

/// Makes the request that tells a client that a session has ended, or returns `None` when the
/// client is gone or does not want to know any more.
///
/// The token is signed for this try, so it is always fresh and the key is always the active one.
pub(crate) async fn notice(
    state: &server::State,
    delivery: &deliver::Delivery,
) -> Result<Option<outbound::Request>, NoticeError> {
    let Some(client) = client::find(state.store(), &delivery.receiver).await? else {
        return Ok(None);
    };

    let Some(address) = client.backchannel_logout_uri else {
        return Ok(None);
    };

    let issuer = state.settings().issuer.as_str();
    let user_id = delivery.user_id.as_deref().unwrap_or_default();
    let claims = token::LogoutClaims::new(issuer, client.id, store::now())
        .about(user_id, delivery.subject.as_str());
    let keys = state.keys().snapshot();
    let signed = token::sign_logout(&keys, client.signing_algorithm, &claims)?;
    let fields = [("logout_token", signed.as_str())];

    Ok(Some(outbound::Request::post_form(address, &fields)))
}
