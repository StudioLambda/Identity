//! The pages that get a second factor from a person, for a client that needs one.
//!
//! The authorization endpoint sends a browser to `GET /login/factor` when its session was opened
//! with a password alone and the client asks for more. What happens there depends on what the
//! person has:
//!
//! - An authenticator app: they sign in again, and the login asks for its code.
//! - Only a passkey: a page asks for it. Nothing can be added here, or a stolen password would
//!   be enough to add a factor of one's own.
//! - Nothing: they add a passkey or an app right here, and the session counts as one with a
//!   second factor from then on. The first one trusts the password, so the login has to be a
//!   few minutes old at most: see [`FRESH`].
//!
//! The management console can do the same, but it is optional, and these pages are always there.

use std::time::Duration;

use axum::extract;
use axum::http;
use axum::response::IntoResponse;
use axum::routing;

use crate::authorize;
use crate::event;
use crate::limiter;
use crate::login;
use crate::page;
use crate::passkey;
use crate::server;
use crate::session;
use crate::store;
use crate::totp;
use crate::user;

/// Where the browser gives or adds a second factor.
pub const PATH: &str = "/login/factor";

/// Where a person starts to add an authenticator app.
pub const APP_PATH: &str = "/login/factor/app";

/// Where a person proves that the app works.
pub const CONFIRM_PATH: &str = "/login/factor/app/confirm";

/// Where a person sends a new passkey.
pub const PASSKEY_PATH: &str = "/login/factor/passkey";

/// Where the script of the page gets the challenge for a new passkey.
pub const PASSKEY_OPTIONS_PATH: &str = "/login/factor/passkey/options";

/// How old a login may be to add the first factor. After that the person signs in again, so
/// a browser that somebody left open is not enough.
pub const FRESH: Duration = Duration::from_mins(10);

/// What the page says when a new passkey is refused.
const PASSKEY_REFUSED: &str = "That passkey could not be added. Try again.";

/// What the page says when the first code of an app is wrong.
const CODE_REFUSED: &str = "That is not the code the app shows now.";

/// The name of a passkey that is added here. The person can change it in the console.
const PASSKEY_NAME: &str = "Passkey";

/// The page that asks for a passkey, or offers to add a first factor.
#[derive(serde::Serialize)]
struct FactorPage<'a> {
    /// The name of the person, or nothing.
    name: &'a str,

    /// The address of the person.
    email: &'a str,

    /// What went wrong, if anything.
    error: Option<&'a str>,

    /// The value that ties the forms to this browser.
    csrf: &'a str,

    /// Where the browser goes afterwards.
    return_to: &'a str,

    /// Whether the person has a passkey, and only has to use it.
    has_passkey: bool,

    /// Whether this deployment can have passkeys.
    can_add_passkey: bool,
}

/// The page with the secret for a new app.
#[derive(serde::Serialize)]
struct AppPage<'a> {
    /// The name of the person, or nothing.
    name: &'a str,

    /// The address of the person.
    email: &'a str,

    /// What went wrong, if anything.
    error: Option<&'a str>,

    /// The value that ties the form to this browser.
    csrf: &'a str,

    /// Where the browser goes afterwards.
    return_to: &'a str,

    /// The secret in Base32.
    secret: &'a str,

    /// The same as an address that opens an app on this device.
    uri: &'a str,
}

/// The page with the recovery codes of a new app, which are shown once.
#[derive(serde::Serialize)]
struct CodesPage<'a> {
    /// The codes.
    codes: Vec<&'a str>,

    /// Where the person goes on to.
    next: &'a str,
}

/// What the address of the page may carry.
#[derive(serde::Deserialize)]
struct Query {
    /// Where to send the browser afterwards.
    #[serde(default)]
    return_to: String,
}

/// The forms of the pages. Each one uses what it needs.
#[derive(serde::Deserialize)]
struct Form {
    /// The value that ties the form to the browser.
    #[serde(default)]
    csrf: String,

    /// Where to send the browser afterwards.
    #[serde(default)]
    return_to: String,

    /// The code that the new app shows.
    #[serde(default)]
    code: String,

    /// The id of the challenge for a new passkey.
    #[serde(default)]
    ceremony: String,

    /// The new passkey, in JSON.
    #[serde(default)]
    credential: String,
}

/// A challenge for a new passkey, for the script of the page.
#[derive(serde::Serialize)]
struct Challenge {
    /// The id to send back with the passkey.
    id: String,

    /// The options for `navigator.credentials.create`.
    options: serde_json::Value,
}

/// Somebody who is signed in with a password alone.
struct Person {
    /// The session of the browser.
    session: session::Session,

    /// Whose session it is.
    user: user::User,
}

/// Provides the pages about the person, and what follows a new factor.
impl Person {
    /// Shows the page that asks for a passkey or offers to add a first factor.
    fn show(
        &self,
        state: &server::State,
        form: &Form,
        has_passkey: bool,
        error: Option<&str>,
    ) -> Result<axum::response::Response, page::Error> {
        let page = FactorPage {
            name: &self.user.name,
            email: &self.user.email,
            error,
            csrf: &form.csrf,
            return_to: page::local_destination(&form.return_to).unwrap_or_default(),
            has_passkey,
            can_add_passkey: passkey::is_available(state.settings()),
        };

        page::show(status_of(error), "factor", &page)
    }

    /// Shows the secret of a new app.
    fn show_app(
        &self,
        form: &Form,
        enrollment: &totp::Enrollment,
        error: Option<&str>,
    ) -> Result<axum::response::Response, page::Error> {
        let page = AppPage {
            name: &self.user.name,
            email: &self.user.email,
            error,
            csrf: &form.csrf,
            return_to: page::local_destination(&form.return_to).unwrap_or_default(),
            secret: &enrollment.secret,
            uri: &enrollment.uri,
        };

        page::show(status_of(error), "factor-app", &page)
    }

    /// Logs the new factor and counts the session as one with a second factor.
    async fn added(
        &self,
        state: &server::State,
        address: &str,
        factor: &str,
        methods: &[&str],
    ) -> Result<(), page::Error> {
        let entry = event::Entry::new(event::Kind::FactorAdded)
            .actor(self.user.id.as_str())
            .subject(self.user.id.as_str())
            .address(address)
            .detail("factor", factor);

        event::record(state.store(), entry).await;
        session::strengthen(state.store(), &self.session.id, methods).await?;

        Ok(())
    }
}

/// What a browser can do here.
enum Step {
    /// Nothing: this is where it goes instead.
    Leave(axum::response::Response),

    /// Use the passkey that the person has.
    Give(Person),

    /// Add a first factor.
    Add(Person),
}

/// Returns the status of a page: an error of the form, or none.
fn status_of(error: Option<&str>) -> http::StatusCode {
    match error {
        Some(_) => http::StatusCode::UNPROCESSABLE_ENTITY,
        None => http::StatusCode::OK,
    }
}

/// Sends the browser to where it was going, now that its session has a second factor.
fn go_on(return_to: &str) -> Result<axum::response::Response, page::Error> {
    match page::local_destination(return_to) {
        Some(destination) => page::forward(destination),
        None => Ok(page::see_other(login::PATH)),
    }
}

/// Sends the browser to the login page, for a new login even when it has a session.
pub(crate) fn sign_in_again(return_to: &str) -> axum::response::Response {
    let destination = page::local_destination(return_to).unwrap_or_default();
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("reauth", "1")
        .append_pair("return_to", destination)
        .finish();

    page::see_other(&format!("{}?{query}", login::PATH))
}

/// Finds out what the browser can do here.
async fn step(
    state: &server::State,
    headers: &http::HeaderMap,
    return_to: &str,
) -> Result<Step, page::Error> {
    let now = store::now();
    let store = state.store();

    let Some(session) = authorize::signed_in(state, headers, now).await? else {
        return Ok(Step::Leave(sign_in_again(return_to)));
    };

    if session.has_second_factor() {
        return go_on(return_to).map(Step::Leave);
    }

    let Some(user) = user::find(store, &session.user_id).await? else {
        return Ok(Step::Leave(sign_in_again(return_to)));
    };

    if totp::is_required(store, &user.id).await? {
        return Ok(Step::Leave(sign_in_again(return_to)));
    }

    let age = u64::try_from(now.saturating_sub(session.created_at)).unwrap_or_default();
    let person = Person { session, user };

    if !passkey::list(store, &person.user.id).await?.is_empty() {
        return Ok(Step::Give(person));
    }

    if age > FRESH.as_secs() {
        return Ok(Step::Leave(sign_in_again(return_to)));
    }

    Ok(Step::Add(person))
}

/// Checks a form of these pages, and that the person who sent it can add a first factor. The
/// error is the answer for everybody else.
async fn adding(
    state: &server::State,
    headers: &http::HeaderMap,
    form: &Form,
) -> Result<Result<Person, axum::response::Response>, page::Error> {
    if let Err(refusal) = page::check_post(state.settings(), headers, &form.csrf) {
        return Ok(Err(refusal.into_response()));
    }

    Ok(match step(state, headers, &form.return_to).await? {
        Step::Add(person) => Ok(person),
        Step::Give(person) => Err(person.show(state, form, true, None)?),
        Step::Leave(response) => Err(response),
    })
}

/// Returns the routes of these pages, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::factor::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route(PATH, routing::get(show))
        .route(APP_PATH, routing::post(start_app))
        .route(CONFIRM_PATH, routing::post(confirm_app))
        .route(PASSKEY_PATH, routing::post(add_passkey))
        .route(PASSKEY_OPTIONS_PATH, routing::post(passkey_options))
}

/// Answers `GET /login/factor`.
async fn show(
    extract::State(state): extract::State<server::State>,
    extract::Query(query): extract::Query<Query>,
    headers: http::HeaderMap,
) -> Result<axum::response::Response, page::Error> {
    let (person, has_passkey) = match step(&state, &headers, &query.return_to).await? {
        Step::Leave(response) => return Ok(response),
        Step::Give(person) => (person, true),
        Step::Add(person) => (person, false),
    };

    let csrf = page::Csrf::issue(state.settings(), &headers)?;
    let form = Form {
        csrf: csrf.field().to_owned(),
        return_to: query.return_to,
        code: String::new(),
        ceremony: String::new(),
        credential: String::new(),
    };

    Ok(csrf.attach(person.show(&state, &form, has_passkey, None)?))
}

/// Answers `POST /login/factor/app`: a new secret for an app.
async fn start_app(
    extract::State(state): extract::State<server::State>,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<Form>,
) -> Result<axum::response::Response, page::Error> {
    let person = match adding(&state, &headers, &form).await? {
        Ok(person) => person,
        Err(response) => return Ok(response),
    };

    let (store, settings, user) = (state.store(), state.settings(), &person.user);
    let started = totp::enroll(store, settings, &user.id, &user.email, store::now()).await?;

    // Another tab was faster, so there is an app to sign in with by now.
    let Some(enrollment) = started else {
        return Ok(sign_in_again(&form.return_to));
    };

    person.show_app(&form, &enrollment, None)
}

/// Answers `POST /login/factor/app/confirm`: checks the first code, and shows the recovery
/// codes.
async fn confirm_app(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<Form>,
) -> Result<axum::response::Response, page::Error> {
    let person = match adding(&state, &headers, &form).await? {
        Ok(person) => person,
        Err(response) => return Ok(response),
    };

    let (store, settings, user) = (state.store(), state.settings(), &person.user);

    match totp::confirm(store, settings, &user.id, &form.code, store::now()).await? {
        totp::Confirmation::Confirmed(codes) => {
            let methods = ["otp", session::MFA];

            person.added(&state, &address, "totp", &methods).await?;

            let page = CodesPage {
                codes: codes.iter().map(totp::RecoveryCode::expose).collect(),
                next: page::local_destination(&form.return_to).unwrap_or(login::PATH),
            };

            page::show(http::StatusCode::OK, "recovery-codes", &page)
        }
        totp::Confirmation::WrongCode => {
            match totp::pending(store, settings, &user.id, &user.email).await? {
                Some(enrollment) => person.show_app(&form, &enrollment, Some(CODE_REFUSED)),
                None => person.show(&state, &form, false, None),
            }
        }
        totp::Confirmation::NotPending => person.show(&state, &form, false, None),
    }
}

/// Answers `POST /login/factor/passkey/options`: a challenge for a new passkey.
async fn passkey_options(
    extract::State(state): extract::State<server::State>,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<Form>,
) -> Result<axum::response::Response, page::Error> {
    let person = adding(&state, &headers, &form).await?;

    // The script sends its form without a passkey then, and the browser goes where it should.
    let Some(person) = person
        .ok()
        .filter(|_| passkey::is_available(state.settings()))
    else {
        let message = "Go back and try again.";

        return Ok(page::notice(
            http::StatusCode::FORBIDDEN,
            "Nothing to add here",
            message,
        ));
    };

    let now = store::now();
    let started = passkey::start_registration(state.store(), state.settings(), &person.user, now);
    let ceremony = started.await?;
    let challenge = Challenge {
        id: ceremony.id,
        options: ceremony.options,
    };

    Ok(axum::Json(challenge).into_response())
}

/// Answers `POST /login/factor/passkey`: adds the new passkey and sends the browser on.
async fn add_passkey(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<Form>,
) -> Result<axum::response::Response, page::Error> {
    let person = match adding(&state, &headers, &form).await? {
        Ok(person) => person,
        Err(response) => return Ok(response),
    };

    let credential = serde_json::from_str(&form.credential);

    // The form is empty when the script got no challenge.
    let Some(credential) = credential
        .ok()
        .filter(|_| passkey::is_available(state.settings()))
    else {
        return person.show(&state, &form, false, Some(PASSKEY_REFUSED));
    };

    let answer = passkey::Answer::new(form.ceremony.as_str(), credential);
    let added = passkey::finish_registration(
        state.store(),
        state.settings(),
        &person.user.id,
        PASSKEY_NAME,
        answer,
        store::now(),
    );

    let passkey::Registered::Added(_) = added.await? else {
        return person.show(&state, &form, false, Some(PASSKEY_REFUSED));
    };

    let methods = [session::MFA];

    person.added(&state, &address, "passkey", &methods).await?;

    go_on(&form.return_to)
}
