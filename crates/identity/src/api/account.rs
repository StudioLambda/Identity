//! `/account`: what signed-in users do for themselves.
//!
//! Every handler takes a [`Person`], which comes from the token, and no route names a
//! user. So nobody can reach the account of someone else through here.

use std::time::Duration;

use axum::extract;
use axum::http;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::Body;
use super::List;
use super::Paging;
use super::Person;
use super::Problem;
use super::Time;
use super::contract::Id;
use crate::attribute;
use crate::event;
use crate::login;
use crate::mail;
use crate::mailbox;
use crate::password;
use crate::quota;
use crate::server;
use crate::session;
use crate::store;
use crate::throttle;
use crate::totp;
use crate::user;

/// Returns the routes of the account.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new()
        .routes(routes!(show, update))
        .routes(routes!(change_password))
        .routes(routes!(change_email))
        .routes(routes!(sessions, end_other_sessions))
        .routes(routes!(end_session))
}

/// The account, as its user sees it.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a field of the contract, and none excludes another"
)]
#[schema(
    as = Account,
    example = json!({
        "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c3d",
        "email": "ada@example.com",
        "email_verified": true,
        "name": "Ada Lovelace",
        "has_password": true,
        "has_totp": false,
        "recovery_codes_left": 0,
        "needs_second_factor": false,
        "groups": ["admins"],
        "attributes": { "department": "Research" },
        "can_change_email": true,
        "created_at": "2026-12-30T10:00:00Z",
        "updated_at": "2026-12-30T10:00:00Z"
    }),
)]
struct View {
    /// The id of the user.
    #[schema(value_type = Id)]
    id: String,

    /// What the user signs in with.
    #[schema(format = "email")]
    email: String,

    /// Whether the address is proven to be theirs.
    email_verified: bool,

    /// The display name.
    name: String,

    /// Whether the user has set a password.
    has_password: bool,

    /// Whether a login asks for a code of an authenticator app.
    has_totp: bool,

    /// How many recovery codes are not used yet.
    #[schema(minimum = 0)]
    recovery_codes_left: i64,

    /// Whether you are an administrator who cannot manage in this login, because it has no
    /// second factor.
    needs_second_factor: bool,

    /// Whether you can move to another address on your own.
    can_change_email: bool,

    /// The names of your groups.
    groups: Vec<String>,

    /// What the deployment keeps about you besides, by name. Only an administrator can change
    /// it.
    #[schema(value_type = std::collections::BTreeMap<String, String>)]
    attributes: attribute::Values,

    /// When the user was created.
    created_at: Time,

    /// When the user changed last.
    updated_at: Time,
}

/// Provides reading what the account has besides its user.
impl View {
    /// Describes the account of a user in their session.
    async fn of(state: &server::State, person: Person) -> Result<Self, Problem> {
        let needs_second_factor = person.needs_second_factor(state).await?;
        let user = person.user;
        let groups = user::groups_of(state.store(), &user.id).await?;
        let mut values = attribute::of_users(state.store(), &[&user.id]).await?;
        let attributes = values.remove(&user.id).unwrap_or_default();
        let factor = totp::find(state.store(), &user.id)
            .await?
            .filter(totp::Factor::is_confirmed);

        Ok(Self {
            id: user.id,
            email: user.email,
            email_verified: user.email_verified,
            name: user.name,
            has_password: user.has_password,
            has_totp: factor.is_some(),
            recovery_codes_left: factor.map_or(0, |factor| factor.recovery_codes_left),
            needs_second_factor,
            can_change_email: can_change_email(state),
            groups,
            attributes,
            created_at: Time(user.created_at),
            updated_at: Time(user.updated_at),
        })
    }
}

/// Read your account
#[utoipa::path(
    get,
    path = "/account",
    operation_id = "getAccount",
    responses(
        (status = 200, description = "The account of the user the token is about.", body = View),
    ),
)]
async fn show(
    person: Person,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<View>, Problem> {
    let view = View::of(&state, person).await?;

    Ok(axum::Json(view))
}

/// What a user may change about themselves. The email address has a call of its own, because
/// it is what they sign in with.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AccountUpdate, example = json!({"name": "Ada King"}))]
struct Update {
    /// The new display name.
    #[schema(value_type = String, max_length = 200)]
    #[serde(default, deserialize_with = "super::present")]
    name: Option<String>,
}

/// Change your account
///
/// The email address has a call of its own, because it is what you sign in with.
#[utoipa::path(
    patch,
    path = "/account",
    operation_id = "updateAccount",
    request_body = Update,
    responses((status = 200, description = "The account as it is now.", body = View)),
)]
async fn update(
    person: Person,
    extract::State(state): extract::State<server::State>,
    Body(update): Body<Update>,
) -> Result<axum::Json<View>, Problem> {
    let fields = super::fields(&[("name", update.name.is_some())]);
    let changes = user::Changes {
        name: update.name,
        ..user::Changes::default()
    };
    let stored = user::update(state.store(), &person.user.id, &changes, store::now()).await?;

    // The user was deleted since the token was checked.
    let user = stored.ok_or_else(Problem::invalid_token)?;
    let entry = person.event(event::Kind::UserUpdated);

    event::record(state.store(), entry.detail("fields", fields)).await;

    let view = View::of(&state, Person { user, ..person }).await?;

    Ok(axum::Json(view))
}

/// How long a login counts in place of a password, in seconds.
const RECENT: i64 = 10 * 60;

/// Checks the password of a signed-in user again, for a change that a stolen token must
/// not make.
///
/// A wrong one counts as a failed login, under the same limit, so this is no way around
/// it. An account without a password needs a login of the last [`RECENT`] seconds instead: a
/// provider or a passkey opened it, and only a login asks for those.
pub(crate) async fn reauthenticate(
    state: &server::State,
    person: &Person,
    password: Option<&str>,
) -> Result<(), Problem> {
    let store = state.store();
    let email = person.user.email.as_str();
    let now = store::now();

    if !person.user.has_password {
        let is_recent = now - person.session.created_at < RECENT;

        return if is_recent {
            Ok(())
        } else {
            Err(Problem::login_required())
        };
    }

    let Some(password) = password else {
        return Err(Problem::invalid("current_password", "is required"));
    };

    let ticket = match throttle::claim(store, email, now).await? {
        throttle::Claim::Granted(ticket) => ticket,
        throttle::Claim::Blocked(until) => return Err(Problem::throttled(until - now)),
        throttle::Claim::Crowded(count) => {
            login::record_failure_of(store, email, &person.address, count).await?;

            return Err(Problem::throttled(count.blocked_until() - now));
        }
    };

    if login::authenticate(state, email, password).await?.is_none() {
        login::record_failure_of(store, email, &person.address, ticket.count).await?;

        return Err(Problem::invalid("current_password", "is not your password"));
    }

    Ok(throttle::clear(store, email).await?)
}

/// The body of a password change.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    example = json!({
        "current_password": "correct horse battery",
        "new_password": "a much longer passphrase"
    }),
)]
struct PasswordChange {
    /// The password the account has now.
    #[schema(format = "password")]
    current_password: String,

    /// At least 15 characters, or 8 when the account has an authenticator app.
    #[schema(format = "password")]
    new_password: String,
}

/// Change your password
///
/// Ends every other session of the account. A wrong current password counts as a failed
/// login.
#[utoipa::path(
    post,
    path = "/account/password",
    operation_id = "changePassword",
    request_body = PasswordChange,
    responses((status = 204, description = "The new password is set.")),
)]
// The other sessions end: whoever made the user want a new password may be in one of them.
async fn change_password(
    person: Person,
    extract::State(state): extract::State<server::State>,
    Body(change): Body<PasswordChange>,
) -> Result<http::StatusCode, Problem> {
    // The first password proves who holds the account, and only a link can do that.
    if !person.user.has_password {
        return Err(Problem::conflict(
            "the account has no password yet, ask an administrator for a link",
        ));
    }

    let has_factor = totp::is_required(state.store(), &person.user.id).await?;

    if let Err(weakness) = password::check(&change.new_password, has_factor) {
        return Err(Problem::invalid("new_password", weakness.to_string()));
    }

    reauthenticate(&state, &person, Some(&change.current_password)).await?;

    let hash = state.passwords().hash(&change.new_password).await?;
    let id = &person.user.id;

    user::change_password(state.store(), id, &hash, &person.session.id, store::now()).await?;
    event::record(state.store(), person.event(event::Kind::PasswordSet)).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// How many messages a user can have sent about an address.
const EMAIL_CHANGES: quota::Quota = quota::Quota {
    most: 5,
    window: Duration::from_hours(1),
};

/// Tells whether people move to another address on their own in this deployment.
fn can_change_email(state: &server::State) -> bool {
    state.mailer().is_on() && state.settings().account_email_change
}

/// The body that proves an address, or moves to another one.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    example = json!({
        "email": "ada@example.org",
        "current_password": "correct horse battery"
    }),
)]
struct EmailChange {
    /// The address you have, to prove that it is yours, or the one to move to.
    #[schema(format = "email", max_length = 254)]
    email: String,

    /// The password the account has now. An account without one leaves it out, and needs a
    /// login of the last ten minutes.
    #[schema(format = "password", value_type = String)]
    #[serde(default)]
    current_password: Option<String>,
}

/// Confirm or change your email address
///
/// Sends a link to the address. It becomes your verified address once you open the link and
/// confirm, within an hour. When it is another one than before, every other session of the
/// account ends then, and the address before gets a message about it.
///
/// The answer is the same when somebody else has the address, and then no message is sent.
/// Without a mail server it is a conflict, and so is another address where only an
/// administrator changes those. A wrong password counts as a failed login.
#[utoipa::path(
    post,
    path = "/account/email",
    operation_id = "changeEmail",
    request_body = EmailChange,
    responses((status = 204, description = "The message is on its way.")),
)]
async fn change_email(
    person: Person,
    extract::State(state): extract::State<server::State>,
    Body(change): Body<EmailChange>,
) -> Result<http::StatusCode, Problem> {
    let email = user::normalize_email(&change.email)?;

    if !state.mailer().is_on() {
        return Err(mail::Error::Off.into());
    }

    if email != person.user.email && !can_change_email(&state) {
        return Err(Problem::conflict(
            "only an administrator changes email addresses here",
        ));
    }

    reauthenticate(&state, &person, change.current_password.as_deref()).await?;

    let now = store::now();
    let id = &person.user.id;

    if !quota::take(state.store(), &format!("mailbox:{id}"), EMAIL_CHANGES, now).await? {
        return Err(Problem::throttled(
            i64::try_from(EMAIL_CHANGES.window.as_secs()).unwrap_or(i64::MAX),
        ));
    }

    let owner = user::find_by_email(state.store(), &email).await?;

    // The caller cannot be told that somebody else has the address, nor can that person be
    // bothered with it.
    if owner.is_some_and(|owner| owner.id != *id) {
        return Ok(http::StatusCode::NO_CONTENT);
    }

    let token = mailbox::issue(state.store(), &person.user, &person.session, &email, now).await?;
    let letter = mail::Letter {
        user_id: Some(id.clone()),
        to: email,
        message: mail::Message::Confirm(mailbox::url(state.settings(), &token)),
    };

    // The answer does not wait, or how long it takes would tell the two cases apart.
    tokio::spawn(mail::send_later(state, letter));

    Ok(http::StatusCode::NO_CONTENT)
}

/// A browser that is signed in.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Session,
    example = json!({
        "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c3e",
        "amr": ["pwd"],
        "user_agent": "Mozilla/5.0",
        "address": "203.0.113.7",
        "app": null,
        "created_at": "2026-12-30T10:00:00Z",
        "last_seen_at": "2026-12-30T11:00:00Z",
        "expires_at": "2027-01-13T10:00:00Z",
        "current": false
    }),
)]
pub(super) struct SessionView {
    /// The id of the session.
    #[schema(value_type = Id)]
    id: String,

    /// How the user signed in (RFC 8176): `pwd`, `otp`, `hwk` or `mfa`.
    amr: Vec<String>,

    /// What the browser says it is, or an empty text.
    user_agent: String,

    /// The IP address of the login, or an empty text when it is not known.
    address: String,

    /// The name of the client on a device that the session is for, or `null` for a browser.
    app: Option<String>,

    /// When the user signed in.
    created_at: Time,

    /// When the session was last used.
    last_seen_at: Time,

    /// When the session ends at the latest.
    expires_at: Time,

    /// Whether the token of this request belongs to it.
    current: bool,
}

/// Returns a page of the sessions of a user. `current` is the session of the caller.
pub(super) async fn session_list(
    state: &server::State,
    paging: &Paging,
    user_id: &str,
    current: Option<&str>,
) -> Result<List<SessionView>, Problem> {
    let page = paging.page();
    let read = session::list(
        state.store(),
        state.settings(),
        user_id,
        &page,
        store::now(),
    );

    let views = read.await?.into_iter().map(|session| SessionView {
        current: current == Some(session.id.as_str()),
        id: session.id,
        amr: session.amr,
        user_agent: session.user_agent,
        address: session.address,
        app: session.app,
        created_at: Time(session.created_at),
        last_seen_at: Time(session.last_seen_at),
        expires_at: Time(session.expires_at),
    });

    Ok(paging.list(views.collect(), |view| &view.id))
}

/// List your sessions
///
/// Only sessions that are still good, the newest first.
#[utoipa::path(
    get,
    path = "/account/sessions",
    operation_id = "listAccountSessions",
    params(super::PagingQuery),
    responses((status = 200, description = "A page of sessions.", body = List<SessionView>)),
)]
async fn sessions(
    person: Person,
    paging: Paging,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<SessionView>>, Problem> {
    let current = Some(person.session.id.as_str());
    let list = session_list(&state, &paging, &person.user.id, current).await?;

    Ok(axum::Json(list))
}

/// End your other sessions
///
/// The session this token belongs to stays.
#[utoipa::path(
    delete,
    path = "/account/sessions",
    operation_id = "revokeOtherAccountSessions",
    responses((status = 204, description = "Only the session of this token is left.")),
)]
// only the session of the token stays.
async fn end_other_sessions(
    person: Person,
    extract::State(state): extract::State<server::State>,
) -> Result<http::StatusCode, Problem> {
    session::revoke_others(state.store(), &person.user.id, &person.session.id).await?;
    event::record(state.store(), person.event(event::Kind::SessionRevoked)).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// End one of your sessions
#[utoipa::path(
    delete,
    path = "/account/sessions/{session_id}",
    operation_id = "revokeAccountSession",
    responses((status = 204, description = "The session has ended.")),
)]
async fn end_session(
    person: Person,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    if !session::revoke_of(state.store(), &person.user.id, &id).await? {
        return Err(Problem::not_found());
    }

    let entry = person.event(event::Kind::SessionRevoked);

    event::record(state.store(), entry.detail("session_id", id)).await;

    Ok(http::StatusCode::NO_CONTENT)
}
