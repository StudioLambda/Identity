//! `/account`: what signed-in users do for themselves.
//!
//! Every handler takes a [`Person`], which comes from the token, and no route names a
//! user. So nobody can reach the account of someone else through here.

use axum::extract;
use axum::http;
use axum::routing;

use super::Body;
use super::List;
use super::Paging;
use super::Person;
use super::Problem;
use super::Time;
use crate::event;
use crate::login;
use crate::password;
use crate::server;
use crate::session;
use crate::store;
use crate::throttle;
use crate::totp;
use crate::user;

/// Returns the routes of the account.
pub(super) fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route("/account", routing::get(show).patch(update))
        .route("/account/password", routing::post(change_password))
        .route(
            "/account/sessions",
            routing::get(sessions).delete(end_other_sessions),
        )
        .route("/account/sessions/{id}", routing::delete(end_session))
}

/// The account, as its user sees it.
#[derive(serde::Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a field of the contract, and none excludes another"
)]
struct View {
    /// The id of the user.
    id: String,

    /// What the user signs in with.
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
    recovery_codes_left: i64,

    /// Whether the user is an administrator who can manage only after a second factor.
    needs_second_factor: bool,

    /// The names of the groups of the user.
    groups: Vec<String>,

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
            groups,
            created_at: Time(user.created_at),
            updated_at: Time(user.updated_at),
        })
    }
}

/// Answers `GET /account`.
async fn show(
    person: Person,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<View>, Problem> {
    let view = View::of(&state, person).await?;

    Ok(axum::Json(view))
}

/// What a user may change about themselves. The email address is not here: it is what they
/// sign in with, and nothing proves that a new one is theirs.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    /// The new display name.
    #[serde(default, deserialize_with = "super::present")]
    name: Option<String>,
}

/// Answers `PATCH /account`.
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

/// Checks the password of a signed-in user again, for a change that a stolen token must
/// not make.
///
/// A wrong one counts as a failed login, under the same limit, so this is no way around
/// it. An account without a password passes: there is nothing to ask for.
pub(crate) async fn reauthenticate(
    state: &server::State,
    person: &Person,
    password: Option<&str>,
) -> Result<(), Problem> {
    let store = state.store();
    let email = person.user.email.as_str();
    let now = store::now();

    if !person.user.has_password {
        return Ok(());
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
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordChange {
    /// The password the account has now.
    current_password: String,

    /// The password it gets.
    new_password: String,
}

/// Answers `POST /account/password`. The other sessions end: whoever made the user want a
/// new password may be in one of them.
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

/// A session, for its user and for an administrator.
#[derive(serde::Serialize)]
pub(super) struct SessionView {
    /// The id of the session.
    id: String,

    /// How the user signed in.
    amr: Vec<String>,

    /// What the browser says it is.
    user_agent: String,

    /// The address the login came from.
    address: String,

    /// When the user signed in.
    created_at: Time,

    /// When the session was last used.
    last_seen_at: Time,

    /// When the session ends at the latest.
    expires_at: Time,

    /// Whether the token of the request belongs to the session.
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
        created_at: Time(session.created_at),
        last_seen_at: Time(session.last_seen_at),
        expires_at: Time(session.expires_at),
    });

    Ok(paging.list(views.collect(), |view| &view.id))
}

/// Answers `GET /account/sessions`.
async fn sessions(
    person: Person,
    paging: Paging,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<SessionView>>, Problem> {
    let current = Some(person.session.id.as_str());
    let list = session_list(&state, &paging, &person.user.id, current).await?;

    Ok(axum::Json(list))
}

/// Answers `DELETE /account/sessions`: only the session of the token stays.
async fn end_other_sessions(
    person: Person,
    extract::State(state): extract::State<server::State>,
) -> Result<http::StatusCode, Problem> {
    session::revoke_others(state.store(), &person.user.id, &person.session.id).await?;
    event::record(state.store(), person.event(event::Kind::SessionRevoked)).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// Answers `DELETE /account/sessions/{id}`.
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
