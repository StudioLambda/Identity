//! Signing in with an email address and a password.
//!
//! `GET /login` shows the form, and `POST /login` checks it and starts a session. The
//! page works without JavaScript: it is a plain form.
//!
//! An unknown address, a wrong password and a disabled user all get the same answer after
//! the same work, so the page tells nobody which addresses have an account.

use askama::Template;
use axum::extract;
use axum::http;
use axum::http::header;
use axum::routing;

use crate::event;
use crate::limiter;
use crate::metric;
use crate::page;
use crate::password;
use crate::server;
use crate::session;
use crate::store;
use crate::throttle;
use crate::user;

/// The path of the login page.
pub const PATH: &str = "/login";

/// What the page says when the login failed, whatever the reason.
pub const FAILED: &str = "The email address or the password is not right.";

/// The login form.
#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage<'a> {
    /// The message above the form, when the last try failed.
    error: Option<&'a str>,

    /// The value of the hidden CSRF field.
    csrf: &'a str,

    /// The address typed at the last try, so it does not have to be typed again.
    email: &'a str,

    /// Where to send the browser after the login, or empty.
    return_to: &'a str,
}

/// What a signed-in user sees when there is nowhere to send them.
#[derive(Template)]
#[template(path = "signed-in.html")]
struct SignedInPage<'a> {
    /// The address of the user.
    email: &'a str,
}

/// The query of `GET /login`.
#[derive(Debug, serde::Deserialize)]
struct Query {
    /// Where to send the browser after the login: a path on this server.
    #[serde(default)]
    return_to: String,

    /// Set by a request that needs a new login: the form shows even to a browser that is
    /// signed in.
    #[serde(default)]
    reauth: String,
}

/// The fields of the login form.
#[derive(serde::Deserialize)]
struct Form {
    /// The hidden CSRF field.
    #[serde(default)]
    csrf: String,

    /// The address the person typed.
    #[serde(default)]
    email: String,

    /// The password the person typed.
    #[serde(default)]
    password: String,

    /// Where to send the browser after the login.
    #[serde(default)]
    return_to: String,
}

/// Returns the login routes, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::login::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new().route(PATH, routing::get(show).post(submit))
}

/// Answers `GET /login`: the form, or for a browser that is signed in already, the place
/// it was going to.
async fn show(
    extract::State(state): extract::State<server::State>,
    extract::Query(query): extract::Query<Query>,
    headers: http::HeaderMap,
) -> Result<axum::response::Response, page::Error> {
    let settings = state.settings();
    let current = session::from_headers(state.store(), settings, &headers, store::now()).await?;

    if let Some(current) = current.filter(|_| query.reauth.is_empty()) {
        return signed_in(&state, &current, &query.return_to).await;
    }

    let csrf = page::Csrf::issue(settings, &headers)?;
    let return_to = page::local_destination(&query.return_to).unwrap_or_default();
    let form = LoginPage {
        error: None,
        csrf: csrf.field(),
        email: "",
        return_to,
    };

    Ok(csrf.attach(page::html(http::StatusCode::OK, &form)?))
}

/// Sends a signed-in browser on to its destination, or shows who is signed in.
async fn signed_in(
    state: &server::State,
    current: &session::Session,
    return_to: &str,
) -> Result<axum::response::Response, page::Error> {
    if let Some(destination) = page::local_destination(return_to) {
        return Ok(page::see_other(destination));
    }

    let found = user::find(state.store(), &current.user_id).await?;
    let email = found.map_or_default(|user| user.email);

    page::html(http::StatusCode::OK, &SignedInPage { email: &email })
}

/// Answers `POST /login`: checks the form, the address and the password, and starts a
/// session.
async fn submit(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<Form>,
) -> Result<axum::response::Response, page::Error> {
    let settings = state.settings();

    if let Err(refusal) = page::check_post(settings, &headers, &form.csrf) {
        return Ok(axum::response::IntoResponse::into_response(refusal));
    }

    let Some(user) = attempt(&state, &form.email, &form.password, &address).await? else {
        let return_to = page::local_destination(&form.return_to).unwrap_or_default();
        let page = LoginPage {
            error: Some(FAILED),
            csrf: &form.csrf,
            email: &form.email,
            return_to,
        };

        return page::html(http::StatusCode::UNAUTHORIZED, &page);
    };

    let now = store::now();

    // A login always starts a new session. The one the browser had, if any, ends here, so
    // an id that was planted before the login is worth nothing after it.
    if let Some(previous) = session::from_headers(state.store(), settings, &headers, now).await? {
        session::revoke(state.store(), &previous.id).await?;
    }

    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok());
    let entry = event::Entry::new(event::Kind::LoginSucceeded)
        .actor(user.id.as_str())
        .subject(user.id.as_str())
        .address(address.as_str());
    let login = session::Login::new(user.id, ["pwd"])
        .user_agent(user_agent.unwrap_or_default())
        .address(address);
    let started = session::start(state.store(), settings, &login, now).await?;
    let entry = entry.detail("session_id", started.session.id.as_str());

    event::record(state.store(), entry).await;

    state.metrics().count_login(metric::Login::Succeeded);

    // On the way back to a client the answer is a page that sends the browser on, not a
    // redirect: see `page::forward`.
    let mut response = match page::local_destination(&form.return_to) {
        Some(destination) => page::forward(destination)?,
        None => page::see_other(PATH),
    };

    if let Ok(cookie) = http::HeaderValue::from_str(&session::cookie(settings, &started.token)) {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }

    Ok(response)
}

/// Makes one try to sign in, under the limit on failed logins of the account, and
/// returns the user, or `None`.
///
/// An account that has to wait is refused like a wrong password, with the same work and
/// the same words, and the try is not counted. Every other failure is counted, also for
/// an address nobody has, so the limit tells nothing about who has an account.
async fn attempt(
    state: &server::State,
    email: &str,
    password: &str,
    address: &str,
) -> Result<Option<user::User>, page::Error> {
    // An address that is none belongs to no account, and there is nothing to count.
    let Ok(account) = user::normalize_email(email) else {
        state.metrics().count_login(metric::Login::Failed);

        return authenticate(state, email, password).await;
    };

    let gate = throttle::check(state.store(), &account, store::now()).await?;

    let throttle::Gate::Open(before) = gate else {
        state.passwords().verify(password, None).await?;
        state.metrics().count_login(metric::Login::Locked);

        return Ok(None);
    };

    let Some(user) = authenticate(state, email, password).await? else {
        state.metrics().count_login(metric::Login::Failed);
        count_failure(state, &account, address).await?;

        return Ok(None);
    };

    if before.failures > 0 {
        throttle::clear(state.store(), &account).await?;
    }

    Ok(Some(user))
}

/// Counts a failed login of an account and records it. The event names the user, if the
/// account has one, and not the address: it may be a password in the wrong field.
pub(crate) async fn count_failure(
    state: &server::State,
    account: &str,
    address: &str,
) -> Result<(), page::Error> {
    let store = state.store();
    let count = throttle::fail(store, account, store::now()).await?;
    let user = user::find_by_email(store, account).await?;
    let about = |kind| {
        let entry = event::Entry::new(kind).address(address);

        match &user {
            Some(user) => entry.subject(user.id.as_str()),
            None => entry,
        }
    };

    event::record(store, about(event::Kind::LoginFailed)).await;

    if count.failures == throttle::LOCK_AFTER {
        tracing::warn!(account, "an account is locked after too many failed logins");
        event::record(store, about(event::Kind::AccountLocked)).await;
    }

    Ok(())
}

/// Returns the user an address and a password belong to, or `None`.
///
/// Whatever the outcome, one password hash is computed: against the hash of the user, or
/// against a decoy when there is no such user or no password. A disabled user is refused
/// after that work, not before it.
pub(crate) async fn authenticate(
    state: &server::State,
    email: &str,
    password: &str,
) -> Result<Option<user::User>, page::Error> {
    let found = user::find_credentials(state.store(), email).await?;
    let stored = found
        .as_ref()
        .and_then(|credentials| credentials.password_hash.as_deref());
    let verdict = state.passwords().verify(password, stored).await?;
    let user = found
        .map(|credentials| credentials.user)
        .filter(|user| !user.is_disabled());

    let Some(user) = user.filter(|_| verdict.is_match()) else {
        return Ok(None);
    };

    if verdict == password::Verdict::MatchNeedsRehash {
        upgrade_hash(state, &user.id, password).await;
    }

    Ok(Some(user))
}

/// Stores the password again, hashed at the current cost. A failure only delays the
/// upgrade to the next login, so it is logged and the login goes on.
async fn upgrade_hash(state: &server::State, user_id: &str, password: &str) {
    let hashed = state.passwords().hash(password).await;

    let stored = match hashed {
        Ok(hash) => user::set_password_hash(state.store(), user_id, &hash, store::now())
            .await
            .map(|_| ()),
        Err(error) => return tracing::warn!(error = %error, "hashing a password again failed"),
    };

    if let Err(error) = stored {
        tracing::warn!(error = %error, "storing an upgraded password hash failed");
    }
}
