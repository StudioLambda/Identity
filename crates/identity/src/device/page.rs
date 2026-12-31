//! `/device`: the page where a person lets a device in.
//!
//! 1. `GET /device` asks for the code that the device shows. An address with `user_code` fills
//!    it in, and the person still compares it.
//! 2. `POST /device` finds the request and says which app asks, for what, and from where.
//! 3. `POST /device/decide` opens a session for the device, or ends the request.
//!
//! Somebody can send their own code to a person and hope that they approve it. So the page says
//! what it does every time, for trusted clients too, and nothing here happens with one press.
//! Guessing the code of another device is counted for each person, as wrong passwords are.

use axum::extract;
use axum::http;
use axum::response::IntoResponse;
use axum::routing;

use crate::authorize;
use crate::client;
use crate::consent;
use crate::device;
use crate::event;
use crate::factor;
use crate::limiter;
use crate::login;
use crate::page;
use crate::server;
use crate::session;
use crate::store;
use crate::throttle;
use crate::user;

/// The path of the page.
pub const PATH: &str = "/device";

/// Where the answer of the person goes.
pub const DECIDE_PATH: &str = "/device/decide";

/// What the page says about a code that is not one, or not any more.
const WRONG: &str = "That code does not work. Look at your device again, it may show a new one.";

/// What the page says after too many wrong codes.
const TOO_MANY: &str = "Too many codes did not work. Wait a while and try again.";

/// The page that asks for the code.
#[derive(serde::Serialize)]
struct CodePage<'a> {
    /// The name of the person, or nothing.
    name: &'a str,

    /// The address of the person.
    email: &'a str,

    /// What went wrong, if anything.
    error: Option<&'a str>,

    /// The value that ties the form to this browser.
    csrf: &'a str,

    /// The code that the address had, or the one that was typed.
    user_code: &'a str,
}

/// The page that says what a device asks for.
#[derive(serde::Serialize)]
struct ConfirmPage<'a> {
    /// The name of the person, or nothing.
    name: &'a str,

    /// The address of the person.
    email: &'a str,

    /// The name of the client.
    client: &'a str,

    /// The network address the device asked from, or nothing when it is not known.
    address: &'a str,

    /// What the client will be able to do here, one line per scope.
    scopes: Vec<String>,

    /// The name of the API the client wants to use for the person, if there is one.
    api: Option<&'a str>,

    /// What the client will be able to do there, one line per scope.
    api_scopes: Vec<String>,

    /// The value that ties the form to this browser.
    csrf: &'a str,

    /// The code, as the device shows it.
    user_code: &'a str,
}

/// The page after the answer.
#[derive(serde::Serialize)]
struct DecidedPage {
    /// Whether the person let the device in.
    is_approved: bool,
}

/// What the address of the page may carry.
#[derive(serde::Deserialize)]
struct Query {
    /// The code, when the person followed a link or scanned a QR code.
    #[serde(default)]
    user_code: String,
}

/// The fields of both forms.
#[derive(serde::Deserialize)]
struct Form {
    /// The value that ties the form to the browser.
    #[serde(default)]
    csrf: String,

    /// The code that the person typed.
    #[serde(default)]
    user_code: String,

    /// `approve`, or anything else for no. Only the second form has it.
    #[serde(default)]
    decision: String,
}

/// Somebody who is signed in.
struct Person {
    /// The session of the browser.
    session: session::Session,

    /// Whose session it is.
    user: user::User,
}

/// A request that a person can decide about.
struct Question {
    /// The request.
    code: device::Code,

    /// The client that asks.
    client: client::Client,

    /// The scopes the person may give.
    scopes: Vec<String>,
}

/// Returns the routes of the page, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::device::page::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route(PATH, routing::get(show).post(look_up))
        .route(DECIDE_PATH, routing::post(decide))
}

/// Builds the address of the page with a code filled in. What is no code is left out.
fn with_code(user_code: &str) -> String {
    match device::read_user_code(user_code) {
        Some(code) => format!("{PATH}?user_code={}", device::shown(&code)),
        None => PATH.to_owned(),
    }
}

/// Returns who is signed in, or `None` when the browser has to go to the login page.
async fn person(
    state: &server::State,
    headers: &http::HeaderMap,
) -> Result<Option<Person>, page::Error> {
    let Some(session) = authorize::signed_in(state, headers, store::now()).await? else {
        return Ok(None);
    };

    let user = user::find(state.store(), &session.user_id).await?;

    Ok(user.map(|user| Person { session, user }))
}

/// Provides the pages about the person.
impl Person {
    /// Shows the page that asks for the code.
    fn ask(
        &self,
        csrf: &str,
        user_code: &str,
        error: Option<&str>,
    ) -> Result<axum::response::Response, page::Error> {
        let status = match error {
            Some(_) => http::StatusCode::UNPROCESSABLE_ENTITY,
            None => http::StatusCode::OK,
        };
        let page = CodePage {
            name: &self.user.name,
            email: &self.user.email,
            error,
            csrf,
            user_code,
        };

        page::show(status, "device", &page)
    }

    /// Finds the request behind the code of a form, and checks that the client lets the person
    /// in. The error is the answer when there is nothing to decide.
    ///
    /// A wrong code counts against the person, and a right one takes only its own try back. So
    /// asking for codes of one's own does not buy more guesses.
    async fn question(
        &self,
        state: &server::State,
        form: &Form,
        address: &str,
    ) -> Result<Result<Question, axum::response::Response>, page::Error> {
        let store = state.store();
        let now = store::now();
        let key = format!("device:{}", self.user.id);

        let throttle::Claim::Granted(ticket) = throttle::claim(store, &key, now).await? else {
            return self
                .ask(&form.csrf, &form.user_code, Some(TOO_MANY))
                .map(Err);
        };

        let Some(code) = device::find_waiting(store, &form.user_code, now).await? else {
            return self.ask(&form.csrf, &form.user_code, Some(WRONG)).map(Err);
        };

        throttle::release(store, &key, &ticket).await?;

        let Some(client) = client::find(store, &code.client_id).await? else {
            return self.ask(&form.csrf, &form.user_code, Some(WRONG)).map(Err);
        };

        if !client::admits(store, &client, &self.user.id).await? {
            authorize::record_denial(state, &client, &self.user.id, address).await;

            let message = "Ask whoever runs it for access, or sign in with another account.";
            let title = format!("You cannot use {}", client.name);

            return Ok(Err(page::notice(
                http::StatusCode::FORBIDDEN,
                &title,
                message,
            )));
        }

        if client.requires_second_factor && !self.session.has_second_factor() {
            let back = with_code(&form.user_code);
            let location = login::with_destination(factor::PATH, &back);

            return page::forward(&location).map(Err);
        }

        let scopes = user::allowed_scopes(store, &self.user.id, code.scopes()).await?;

        Ok(Ok(Question {
            code,
            client,
            scopes,
        }))
    }
}

/// Checks a form, and finds who sent it. The error is the answer for everybody else.
async fn sender(
    state: &server::State,
    headers: &http::HeaderMap,
    form: &Form,
) -> Result<Result<Person, axum::response::Response>, page::Error> {
    if let Err(refusal) = page::check_post(state.settings(), headers, &form.csrf) {
        return Ok(Err(refusal.into_response()));
    }

    Ok(person(state, headers)
        .await?
        .ok_or_else(|| factor::sign_in_again(&with_code(&form.user_code))))
}

/// Answers `GET /device`: the form for the code, for somebody who is signed in.
async fn show(
    extract::State(state): extract::State<server::State>,
    extract::Query(query): extract::Query<Query>,
    headers: http::HeaderMap,
) -> Result<axum::response::Response, page::Error> {
    let Some(person) = person(&state, &headers).await? else {
        return Ok(factor::sign_in_again(&with_code(&query.user_code)));
    };

    let csrf = page::Csrf::issue(state.settings(), &headers)?;
    let code = device::read_user_code(&query.user_code);
    let filled = code.map_or_default(|code| device::shown(&code));

    Ok(csrf.attach(person.ask(csrf.field(), &filled, None)?))
}

/// Answers `POST /device`: what the device with this code asks for.
async fn look_up(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<Form>,
) -> Result<axum::response::Response, page::Error> {
    let person = match sender(&state, &headers, &form).await? {
        Ok(person) => person,
        Err(response) => return Ok(response),
    };
    let question = match person.question(&state, &form, &address).await? {
        Ok(question) => question,
        Err(response) => return Ok(response),
    };
    let api = question.code.api.as_ref();
    let asks = consent::Asks::of(state.store(), &question.client, &question.scopes, api).await?;
    let code = device::read_user_code(&form.user_code).unwrap_or_default();
    let page = ConfirmPage {
        name: &person.user.name,
        email: &person.user.email,
        client: &question.client.name,
        address: &question.code.address,
        scopes: asks.here,
        api: api.map(|api| api.name.as_str()),
        api_scopes: asks.there,
        csrf: &form.csrf,
        user_code: &device::shown(&code),
    };

    page::show(http::StatusCode::OK, "device-confirm", &page)
}

/// Answers `POST /device/decide`: lets the device in, or not.
async fn decide(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<Form>,
) -> Result<axum::response::Response, page::Error> {
    let person = match sender(&state, &headers, &form).await? {
        Ok(person) => person,
        Err(response) => return Ok(response),
    };
    let question = match person.question(&state, &form, &address).await? {
        Ok(question) => question,
        Err(response) => return Ok(response),
    };
    let Question {
        code,
        client,
        scopes,
    } = question;
    let (store, now) = (state.store(), store::now());
    let is_approved = form.decision == "approve";
    let is_first = if is_approved {
        device::approve(
            store,
            state.settings(),
            &code,
            &person.session,
            &scopes,
            now,
        )
        .await?
    } else {
        device::refuse(store, &code, now).await?
    };

    // Somebody else decided in the meantime, or the code expired.
    if !is_first {
        return person.ask(&form.csrf, "", Some(WRONG));
    }

    let kind = if is_approved {
        event::Kind::DeviceApproved
    } else {
        event::Kind::DeviceRefused
    };
    let entry = event::Entry::new(kind)
        .actor(person.user.id.as_str())
        .subject(client.id.as_str())
        .address(address)
        .detail("device_address", code.address.as_str())
        .detail("scopes", scopes.as_slice());

    event::record(store, entry).await;

    // It is on the list of what the person allowed, where they can take it back.
    if is_approved && !client.trusted {
        let api_id = code.api.as_ref().map(|api| api.id.as_str());

        consent::record(store, &person.user.id, &client.id, &scopes, api_id, now).await?;
    }

    page::show(
        http::StatusCode::OK,
        "device-decided",
        &DecidedPage { is_approved },
    )
}
