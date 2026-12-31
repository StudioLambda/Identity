//! `/account/totp` and `/account/passkeys`: how signed-in users add and remove what they
//! sign in with besides the password.
//!
//! Adding takes two requests. The first hands out a key or a challenge, the second proves that
//! the app or the device has what it needs. Adding either, and removing the app, need the
//! current password: a stolen token must not be enough to stay in the account or to weaken it.
//!
//! Adding one proves it, so the session counts as one with a second factor from then on. An
//! administrator who may manage only with a second factor gets there that way: see
//! [`check_factor_change`] for why the first one is the only one a password alone can add.

use axum::extract;
use axum::http;
use axum::routing;

use super::Administrator;
use super::Body;
use super::List;
use super::Person;
use super::Problem;
use super::Time;
use super::account;
use super::users;
use crate::event;
use crate::passkey;
use crate::password;
use crate::server;
use crate::session;
use crate::store;
use crate::totp;

/// The name of an authenticator app in the API and in the events.
const TOTP: &str = "totp";

/// The name of a passkey in the API and in the events.
const PASSKEY: &str = "passkey";

/// Returns the routes of the second factors.
pub(super) fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route("/users/{id}/factors", routing::get(factors))
        .route(
            "/users/{id}/factors/{factor_id}",
            routing::delete(remove_factor),
        )
        .route("/account/totp", routing::post(start_totp))
        .route("/account/totp/confirm", routing::post(confirm_totp))
        .route("/account/totp/remove", routing::post(remove_totp))
        .route(
            "/account/passkeys",
            routing::get(passkeys).post(add_passkey),
        )
        .route(
            "/account/passkeys/registrations",
            routing::post(start_passkey),
        )
        .route(
            "/account/passkeys/{id}",
            routing::patch(rename_passkey).delete(remove_passkey),
        )
}

/// Refuses to change the factors of an administrator whose login skipped the ones they have.
///
/// A password alone signs in to an account that only has a passkey. Whoever stole it could
/// otherwise add a factor of their own and manage with that one, which is what the second
/// factor is there to stop. An account with no factor passes, or nobody could add the first.
async fn check_factor_change(state: &server::State, person: &Person) -> Result<(), Problem> {
    if !person.needs_second_factor(state).await? {
        return Ok(());
    }

    let (store, user_id) = (state.store(), &person.user.id);
    let has_app = totp::is_required(store, user_id).await?;

    if has_app || !passkey::list(store, user_id).await?.is_empty() {
        return Err(Problem::second_factor_required());
    }

    Ok(())
}

/// Counts the session as one with a second factor, after its user proved the new one.
///
/// A failure is only logged. The factor is stored by then, and its recovery codes are shown
/// once, so the answer matters more: the next login has the second factor anyway.
async fn strengthen(state: &server::State, person: &Person, methods: &[&str]) {
    let strengthened = session::strengthen(state.store(), &person.session.id, methods).await;

    if let Err(error) = strengthened {
        tracing::warn!(error = %error, "a session did not get its second factor");
    }
}

/// The body of a change that needs the current password.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Reauthentication {
    /// The password of the account. Only an account without one may leave it out.
    current_password: Option<String>,
}

/// The key of a new authenticator app.
#[derive(serde::Serialize)]
struct TotpSetup {
    /// The key in base 32.
    secret: String,

    /// The `otpauth` address for a QR code.
    otpauth_uri: String,
}

/// Answers `POST /account/totp`.
async fn start_totp(
    person: Person,
    extract::State(state): extract::State<server::State>,
    Body(proof): Body<Reauthentication>,
) -> Result<(http::StatusCode, axum::Json<TotpSetup>), Problem> {
    check_factor_change(&state, &person).await?;
    account::reauthenticate(&state, &person, proof.current_password.as_deref()).await?;

    let user = &person.user;
    let settings = state.settings();
    let started = totp::enroll(state.store(), settings, &user.id, &user.email, store::now());

    let Some(enrollment) = started.await? else {
        return Err(Problem::conflict(
            "the account has an authenticator app, remove it first",
        ));
    };

    let setup = TotpSetup {
        secret: enrollment.secret.clone(),
        otpauth_uri: enrollment.uri.clone(),
    };

    Ok((http::StatusCode::CREATED, axum::Json(setup)))
}

/// The body that proves that the app works.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TotpConfirm {
    /// The code the app shows now.
    code: String,
}

/// The codes that replace a lost app.
#[derive(serde::Serialize)]
struct RecoveryCodes {
    /// Every code, in clear. They are not shown again.
    recovery_codes: Vec<String>,
}

/// Answers `POST /account/totp/confirm`.
async fn confirm_totp(
    person: Person,
    extract::State(state): extract::State<server::State>,
    Body(proof): Body<TotpConfirm>,
) -> Result<axum::Json<RecoveryCodes>, Problem> {
    check_factor_change(&state, &person).await?;

    let settings = state.settings();
    let user_id = &person.user.id;
    let confirmed = totp::confirm(state.store(), settings, user_id, &proof.code, store::now());

    match confirmed.await? {
        totp::Confirmation::Confirmed(codes) => {
            let entry = person.event(event::Kind::FactorAdded);

            event::record(state.store(), entry.detail("factor", TOTP)).await;
            strengthen(&state, &person, &["otp", session::MFA]).await;

            let recovery_codes = codes.iter().map(|code| code.expose().to_owned()).collect();

            Ok(axum::Json(RecoveryCodes { recovery_codes }))
        }
        totp::Confirmation::WrongCode => Err(Problem::invalid(
            "code",
            "is not the code the app shows now",
        )),
        totp::Confirmation::NotPending => Err(Problem::conflict(
            "no authenticator app waits to be confirmed",
        )),
    }
}

/// Answers `POST /account/totp/remove`.
///
/// A password that was only long enough next to a second factor must be replaced first:
/// after this it protects the account alone.
async fn remove_totp(
    person: Person,
    extract::State(state): extract::State<server::State>,
    Body(proof): Body<Reauthentication>,
) -> Result<http::StatusCode, Problem> {
    let password = proof.current_password.as_deref();

    check_factor_change(&state, &person).await?;
    account::reauthenticate(&state, &person, password).await?;

    let is_weak_alone = password
        .filter(|_| person.user.has_password)
        .is_some_and(|password| password::check(password, false).is_err());

    if is_weak_alone && totp::is_required(state.store(), &person.user.id).await? {
        return Err(Problem::invalid(
            "current_password",
            "is too short to protect the account alone, choose a longer one first",
        ));
    }

    if !totp::remove(state.store(), &person.user.id).await? {
        return Err(Problem::not_found());
    }

    let entry = person.event(event::Kind::FactorRemoved);

    event::record(state.store(), entry.detail("factor", TOTP)).await;

    Ok(http::StatusCode::NO_CONTENT)
}

/// A passkey, for its user.
#[derive(serde::Serialize)]
struct PasskeyView {
    /// The id of the passkey.
    id: String,

    /// What the user calls it.
    name: String,

    /// When it was added.
    created_at: Time,

    /// When it last signed the user in.
    last_used_at: Option<Time>,
}

/// Describes a stored passkey.
impl From<passkey::Passkey> for PasskeyView {
    fn from(passkey: passkey::Passkey) -> Self {
        Self {
            id: passkey.id,
            name: passkey.name,
            created_at: Time(passkey.created_at),
            last_used_at: passkey.last_used_at.map(Time),
        }
    }
}

/// Answers `GET /account/passkeys`.
async fn passkeys(
    person: Person,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<PasskeyView>>, Problem> {
    let passkeys = passkey::list(state.store(), &person.user.id).await?;
    let views = passkeys.into_iter().map(PasskeyView::from).collect();

    Ok(axum::Json(List::whole(views)))
}

/// What the browser needs to make a passkey.
#[derive(serde::Serialize)]
struct Registration {
    /// The id to send back with the credential.
    id: String,

    /// The options for `navigator.credentials.create`.
    options: serde_json::Value,

    /// When the registration can no longer be finished.
    expires_at: Time,
}

/// Answers `POST /account/passkeys/registrations`.
async fn start_passkey(
    person: Person,
    extract::State(state): extract::State<server::State>,
    Body(proof): Body<Reauthentication>,
) -> Result<(http::StatusCode, axum::Json<Registration>), Problem> {
    check_factor_change(&state, &person).await?;
    account::reauthenticate(&state, &person, proof.current_password.as_deref()).await?;

    let settings = state.settings();
    let started =
        passkey::start_registration(state.store(), settings, &person.user, store::now()).await?;
    let registration = Registration {
        id: started.id,
        options: started.options,
        expires_at: Time(started.expires_at),
    };

    Ok((http::StatusCode::CREATED, axum::Json(registration)))
}

/// The body that finishes a registration.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyCreate {
    /// The id of the registration.
    registration_id: String,

    /// What the user calls the passkey.
    name: String,

    /// What the browser made, as `toJSON()` writes it.
    credential: serde_json::Value,
}

/// Answers `POST /account/passkeys`.
async fn add_passkey(
    person: Person,
    extract::State(state): extract::State<server::State>,
    Body(create): Body<PasskeyCreate>,
) -> Result<(http::StatusCode, axum::Json<PasskeyView>), Problem> {
    check_factor_change(&state, &person).await?;

    let outcome = passkey::finish_registration(
        state.store(),
        state.settings(),
        &person.user.id,
        &create.name,
        passkey::Answer::new(create.registration_id, create.credential),
        store::now(),
    );

    match outcome.await? {
        passkey::Registered::Added(passkey) => {
            let entry = person.event(event::Kind::FactorAdded);

            event::record(state.store(), entry.detail("factor", PASSKEY)).await;
            strengthen(&state, &person, &[session::MFA]).await;

            Ok((http::StatusCode::CREATED, axum::Json(passkey.into())))
        }
        passkey::Registered::Gone => Err(Problem::invalid(
            "registration_id",
            "was used already or has expired, start again",
        )),
        passkey::Registered::Refused => Err(Problem::invalid(
            "credential",
            "does not answer the registration",
        )),
        passkey::Registered::Taken => Err(Problem::conflict("the passkey is registered already")),
    }
}

/// What a user may change about a passkey.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyUpdate {
    /// The new name.
    #[serde(default, deserialize_with = "super::present")]
    name: Option<String>,
}

/// Answers `PATCH /account/passkeys/{id}`. A body without a name changes nothing.
async fn rename_passkey(
    person: Person,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
    Body(update): Body<PasskeyUpdate>,
) -> Result<axum::Json<PasskeyView>, Problem> {
    let store = state.store();
    let user_id = &person.user.id;

    let passkey = match update.name {
        Some(name) => passkey::rename(store, user_id, &id, &name).await?,
        None => passkey::list(store, user_id)
            .await?
            .into_iter()
            .find(|passkey| passkey.id == id),
    };

    let passkey = passkey.ok_or_else(Problem::not_found)?;

    Ok(axum::Json(passkey.into()))
}

/// Answers `DELETE /account/passkeys/{id}`.
async fn remove_passkey(
    person: Person,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<http::StatusCode, Problem> {
    check_factor_change(&state, &person).await?;

    match passkey::remove(state.store(), &person.user.id, &id).await? {
        passkey::Removal::Removed => {
            let entry = person.event(event::Kind::FactorRemoved);

            event::record(state.store(), entry.detail("factor", PASSKEY)).await;

            Ok(http::StatusCode::NO_CONTENT)
        }
        passkey::Removal::NotFound => Err(Problem::not_found()),
        passkey::Removal::LastWayIn => Err(Problem::conflict(
            "the account has no password, so its last passkey has to stay",
        )),
    }
}

/// A second factor of any kind, for an administrator.
#[derive(serde::Serialize)]
struct FactorView {
    /// The id of the factor.
    id: String,

    /// What it is: `totp` or `passkey`.
    kind: &'static str,

    /// The name of a passkey, or an empty text.
    name: String,

    /// When it was added.
    created_at: Time,

    /// When it last signed the user in.
    last_used_at: Option<Time>,
}

/// Describes a passkey.
impl From<passkey::Passkey> for FactorView {
    fn from(passkey: passkey::Passkey) -> Self {
        Self {
            id: passkey.id,
            kind: PASSKEY,
            name: passkey.name,
            created_at: Time(passkey.created_at),
            last_used_at: passkey.last_used_at.map(Time),
        }
    }
}

/// Describes an authenticator app.
impl From<totp::Factor> for FactorView {
    fn from(factor: totp::Factor) -> Self {
        Self {
            id: factor.id,
            kind: TOTP,
            name: String::new(),
            created_at: Time(factor.created_at),
            last_used_at: factor.last_used_at.map(Time),
        }
    }
}

/// Answers `GET /users/{id}/factors`.
async fn factors(
    _: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
) -> Result<axum::Json<List<FactorView>>, Problem> {
    users::existing(&state, &id).await?;

    let app = totp::find(state.store(), &id).await?;
    let app = app.filter(|factor| factor.confirmed_at.is_some());
    let passkeys = passkey::list(state.store(), &id).await?;
    let mut views: Vec<FactorView> = passkeys.into_iter().map(FactorView::from).collect();

    views.extend(app.map(FactorView::from));
    // Ids are UUIDs of version 7, so their order is the order of creation.
    views.sort_by(|one, other| one.id.cmp(&other.id));

    Ok(axum::Json(List::whole(views)))
}

/// The ids in the address of a factor.
#[derive(serde::Deserialize)]
struct FactorPath {
    /// The id of the user.
    id: String,

    /// The id of the factor.
    factor_id: String,
}

/// Answers `DELETE /users/{id}/factors/{factor_id}`.
///
/// Unlike the user, an administrator may remove the last way in: the user lost it, and gets
/// back with a one-time link.
async fn remove_factor(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(path): extract::Path<FactorPath>,
) -> Result<http::StatusCode, Problem> {
    let store = state.store();
    let app = totp::find(store, &path.id).await?;
    let app = app.filter(|factor| factor.confirmed_at.is_some() && factor.id == path.factor_id);

    let (kind, is_removed) = if app.is_some() {
        (TOTP, totp::remove(store, &path.id).await?)
    } else {
        let is_removed = passkey::revoke(store, &path.id, &path.factor_id).await?;

        (PASSKEY, is_removed)
    };

    if !is_removed {
        return Err(Problem::not_found());
    }

    let entry = admin.event(event::Kind::FactorRemoved).subject(path.id);

    event::record(store, entry.detail("factor", kind)).await;

    Ok(http::StatusCode::NO_CONTENT)
}
