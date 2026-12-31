//! The page for someone who forgot the password, which has a recovery link sent to them.
//!
//! `GET /forgot-password` shows the form and `POST` takes it. Neither is there without a
//! mail server in the settings.
//!
//! Anyone can send this form about anyone, so the answer never says whether an address has
//! an account. It is always the same page, and it goes out before any work that depends on
//! the address. A link sets a password and signs nobody in, so a second factor still counts.

use std::time::Duration;

use axum::extract;
use axum::http;
use axum::response::IntoResponse;
use axum::routing;

use crate::event;
use crate::limiter;
use crate::link;
use crate::mail;
use crate::page;
use crate::quota;
use crate::server;
use crate::store;
use crate::user;

/// The path of the page.
pub const PATH: &str = "/forgot-password";

/// How many links a person can have sent, by whoever asks. One over it issues nothing, so
/// nobody can keep replacing the link that is on its way.
const LINKS: quota::Quota = quota::Quota {
    most: 3,
    window: Duration::from_hours(1),
};

/// The data of the page with the form.
#[derive(serde::Serialize)]
struct ForgotPasswordPage<'a> {
    /// The CSRF field.
    csrf: &'a str,
}

/// What the form sends.
#[derive(serde::Deserialize)]
struct Form {
    /// The CSRF field.
    #[serde(default)]
    csrf: String,

    /// The address of the account.
    #[serde(default)]
    email: String,
}

/// Returns the routes of the page.
///
/// # Examples
///
/// ```
/// let routes = identity::forgot::routes();
/// # let _: axum::Router<identity::server::State> = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new().route(PATH, routing::get(show).post(submit))
}

/// The page of a deployment that sends no email.
fn unavailable() -> axum::response::Response {
    page::notice(
        http::StatusCode::NOT_FOUND,
        "Ask an administrator",
        "They can give you a link that sets a new password.",
    )
}

/// Shows the form.
async fn show(
    extract::State(state): extract::State<server::State>,
    headers: http::HeaderMap,
) -> Result<axum::response::Response, page::Error> {
    if !state.mailer().is_on() {
        return Ok(unavailable());
    }

    let csrf = page::Csrf::issue(state.settings(), &headers)?;
    let form = ForgotPasswordPage { csrf: csrf.field() };

    Ok(csrf.attach(page::show(http::StatusCode::OK, "forgot-password", &form)?))
}

/// Takes the form and answers the same for every address.
async fn submit(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<Form>,
) -> Result<axum::response::Response, page::Error> {
    if !state.mailer().is_on() {
        return Ok(unavailable());
    }

    if let Err(refusal) = page::check_post(state.settings(), &headers, &form.csrf) {
        return Ok(refusal.into_response());
    }

    if !mail::may_ask(&state, &address, store::now()).await? {
        return Ok(mail::asked_too_often());
    }

    // The answer does not wait for this, so how long it takes says nothing.
    tokio::spawn(recover(state, form.email, address));

    Ok(page::notice(
        http::StatusCode::OK,
        "Look at your email",
        "If the address has an account here, a link to set a new password is on its way.",
    ))
}

/// Has a link sent when the address has an account, and logs what went wrong.
async fn recover(state: server::State, email: String, address: String) {
    if let Err(error) = try_recover(state, &email, &address).await {
        let cause = std::error::Error::source(&error);

        tracing::error!(error = %error, cause = ?cause, "issuing a recovery link failed");
    }
}

/// Issues the link and hands it to the mailer. An address with no account, a user who is
/// disabled and one who had enough links all end it without a word.
async fn try_recover(state: server::State, email: &str, address: &str) -> Result<(), page::Error> {
    let now = store::now();

    let Ok(email) = user::normalize_email(email) else {
        return Ok(());
    };

    let found = user::find_by_email(state.store(), &email).await?;

    let Some(user) = found.filter(|user| !user.is_disabled()) else {
        return Ok(());
    };

    let key = format!("recovery:{}", user.id);

    if !quota::take(state.store(), &key, LINKS, now).await? {
        return Ok(());
    }

    let purpose = link::Purpose::Recovery;
    let issued = link::issue_by_email(state.store(), &user, purpose, now).await?;
    let entry = event::Entry::new(event::Kind::LinkIssued)
        .actor(user.id.as_str())
        .subject(user.id.as_str())
        .address(address)
        .detail("purpose", purpose.as_str())
        .detail("by_email", true);

    event::record(state.store(), entry).await;

    let url = link::url(state.settings(), issued.token.expose());
    let letter = mail::Letter {
        user_id: Some(user.id),
        to: user.email,
        message: mail::Message::Recovery(url),
    };

    mail::send_later(state, letter).await;

    Ok(())
}
