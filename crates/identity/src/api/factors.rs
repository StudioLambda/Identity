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
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::Administrator;
use super::Body;
use super::List;
use super::Person;
use super::Problem;
use super::Time;
use super::account;
use super::contract::Conflict;
use super::contract::Id;
use super::contract::NotFound;
use super::users;
use crate::event;
use crate::passkey;
use crate::password;
use crate::server;
use crate::session;
use crate::store;
use crate::totp;

/// The kinds of factors, for the contract.
#[derive(utoipa::ToSchema)]
#[schema(rename_all = "snake_case")]
#[expect(
    dead_code,
    reason = "a view holds the name of its kind, and only the contract lists them"
)]
enum FactorKind {
    /// An authenticator app.
    Totp,

    /// A passkey.
    Passkey,
}

/// The name of an authenticator app in the API and in the events.
const TOTP: &str = "totp";

/// The name of a passkey in the API and in the events.
const PASSKEY: &str = "passkey";

/// Returns the routes of the second factors.
pub(super) fn routes() -> OpenApiRouter<server::State> {
    OpenApiRouter::new()
        .routes(routes!(factors))
        .routes(routes!(remove_factor))
        .routes(routes!(start_totp))
        .routes(routes!(confirm_totp))
        .routes(routes!(remove_totp))
        .routes(routes!(passkeys, add_passkey))
        .routes(routes!(start_passkey))
        .routes(routes!(rename_passkey, remove_passkey))
}

/// Refuses to change the factors of an administrator whose login skipped the ones they have.
///
/// A password alone signs in to an account that only has a passkey. Whoever stole it could
/// otherwise add a factor of their own and manage with that one, which is what the second
/// factor is there to stop. An account with no factor passes, or nobody could add the first.
pub(super) async fn check_factor_change(
    state: &server::State,
    person: &Person,
) -> Result<(), Problem> {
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

/// Proof that the person is still there, for a change that a stolen token must not make.
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(example = json!({"current_password": "correct horse battery"}))]
struct Reauthentication {
    /// Required when the account has a password. A wrong one counts as a failed login.
    #[schema(required = false, value_type = String, format = "password")]
    current_password: Option<String>,
}

/// The key of a new authenticator app.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    example = json!({
        "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
        "otpauth_uri": "otpauth://totp/id.example.com:ada%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=id.example.com"
    }),
)]
struct TotpSetup {
    /// The secret in Base32, to type into the app.
    secret: String,

    /// The same as an `otpauth://` address, to show as a QR code.
    #[schema(format = "uri")]
    otpauth_uri: String,
}

/// Start adding an authenticator app
///
/// Answers with the secret for the app, which is in this response and nowhere else. The
/// app is not asked for at login until `POST /account/totp/confirm` proves that it works.
/// Starting again replaces a secret that was not confirmed.
#[utoipa::path(
    post,
    path = "/account/totp",
    operation_id = "startTotp",
    request_body = Reauthentication,
    responses(
        (status = 201, description = "The secret for the app.", body = TotpSetup),
        (status = 409, response = Conflict),
    ),
)]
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
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(example = json!({"code": "123456"}))]
struct TotpConfirm {
    /// The code the app shows now.
    #[schema(pattern = r"^[0-9]{6}$")]
    code: String,
}

/// The codes that replace a lost app.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(example = json!({"recovery_codes": ["k7qm-x2fp-9wtd-0a4e", "h3vn-c8rj-5bzs-m61y"]}))]
struct RecoveryCodes {
    /// Ten codes. They are not shown again.
    recovery_codes: Vec<String>,
}

/// Confirm an authenticator app
///
/// From now on a login asks for a code. The recovery codes are in this response and
/// nowhere else. Each one replaces a code of the app once.
#[utoipa::path(
    post,
    path = "/account/totp/confirm",
    operation_id = "confirmTotp",
    request_body = TotpConfirm,
    responses(
        (status = 200, description = "The recovery codes.", body = RecoveryCodes),
        (status = 409, response = Conflict),
    ),
)]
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

/// Remove your authenticator app
///
/// The recovery codes go with it. A password of fewer than 15 characters has to be
/// replaced first, because it would protect the account alone. It is a `POST` because it needs
/// the current password,
/// and a `DELETE` has no body that every client and proxy passes on.
#[utoipa::path(
    post,
    path = "/account/totp/remove",
    operation_id = "removeTotp",
    request_body = Reauthentication,
    responses(
        (status = 204, description = "A login does not ask for a code any more."),
        (status = 404, response = NotFound),
    ),
)]
// A password that was only long enough next to a second factor must be replaced first: after
// this it protects the account alone.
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
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Passkey,
    example = json!({
        "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c45",
        "name": "Laptop",
        "created_at": "2026-12-30T10:00:00Z",
        "last_used_at": null
    }),
)]
struct PasskeyView {
    /// The id of the passkey.
    #[schema(value_type = Id)]
    id: String,

    /// A name to tell your passkeys apart.
    #[schema(min_length = 1, max_length = 64)]
    name: String,

    /// When it was added.
    created_at: Time,

    /// When it last signed you in.
    #[schema(required, value_type = Option<String>, format = "date-time")]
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

/// List your passkeys
///
/// In the order they were added. The list is short and has one page.
#[utoipa::path(
    get,
    path = "/account/passkeys",
    operation_id = "listPasskeys",
    responses(
        (status = 200, description = "Every passkey of the account.", body = List<PasskeyView>),
    ),
)]
async fn passkeys(
    person: Person,
    extract::State(state): extract::State<server::State>,
) -> Result<axum::Json<List<PasskeyView>>, Problem> {
    let passkeys = passkey::list(state.store(), &person.user.id).await?;
    let views = passkeys.into_iter().map(PasskeyView::from).collect();

    Ok(axum::Json(List::whole(views)))
}

/// What the browser needs to make a passkey.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = PasskeyRegistration,
    example = json!({
        "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c44",
        "options": {
            "challenge": "c29tZSBjaGFsbGVuZ2U",
            "rp": {"id": "id.example.com", "name": "Identity"}
        },
        "expires_at": "2026-12-30T10:05:00Z"
    }),
)]
struct Registration {
    /// The id to send back with the credential.
    #[schema(value_type = Id)]
    id: String,

    /// A `PublicKeyCredentialCreationOptionsJSON` (WebAuthn Level 3). Pass it through
    /// `PublicKeyCredential.parseCreationOptionsFromJSON` to `navigator.credentials.create`.
    #[schema(value_type = serde_json::Map<String, serde_json::Value>)]
    options: serde_json::Value,

    /// When the registration can no longer be finished.
    expires_at: Time,
}

/// Start adding a passkey
///
/// The registration can be finished once, within a few minutes. A deployment whose issuer
/// is an IP address answers with a conflict: a passkey belongs to a host name.
#[utoipa::path(
    post,
    path = "/account/passkeys/registrations",
    operation_id = "startPasskey",
    request_body = Reauthentication,
    responses(
        (status = 201, description = "What to pass to the browser.", body = Registration),
        (status = 409, response = Conflict),
    ),
)]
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
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(
    example = json!({
        "registration_id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c44",
        "name": "Laptop",
        "credential": {"id": "bXkgY3JlZGVudGlhbA", "type": "public-key"}
    }),
)]
struct PasskeyCreate {
    /// The id of the registration.
    #[schema(value_type = Id)]
    registration_id: String,

    /// A name to tell your passkeys apart.
    #[schema(min_length = 1, max_length = 64)]
    name: String,

    /// The `toJSON()` of the credential that the browser made (`RegistrationResponseJSON`).
    #[schema(value_type = serde_json::Map<String, serde_json::Value>)]
    credential: serde_json::Value,
}

/// Finish adding a passkey
///
/// Takes what the browser made of the options of `POST /account/passkeys/registrations`.
#[utoipa::path(
    post,
    path = "/account/passkeys",
    operation_id = "createPasskey",
    request_body = PasskeyCreate,
    responses(
        (status = 201, description = "The passkey that was added.", body = PasskeyView),
        (status = 409, response = Conflict),
    ),
)]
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
#[derive(serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(example = json!({"name": "Old laptop"}))]
struct PasskeyUpdate {
    /// A name to tell your passkeys apart.
    #[schema(value_type = String, min_length = 1, max_length = 64)]
    #[serde(default, deserialize_with = "super::present")]
    name: Option<String>,
}

/// Rename a passkey
#[utoipa::path(
    patch,
    path = "/account/passkeys/{passkey_id}",
    operation_id = "updatePasskey",
    request_body = PasskeyUpdate,
    responses((status = 200, description = "The passkey as it is now.", body = PasskeyView)),
)]
// A body without a name changes nothing.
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

/// Remove a passkey
///
/// The last passkey of an account that has no password cannot be removed.
#[utoipa::path(
    delete,
    path = "/account/passkeys/{passkey_id}",
    operation_id = "deletePasskey",
    responses(
        (status = 204, description = "The passkey does not sign in any more."),
        (status = 409, response = Conflict),
    ),
)]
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
            "it is the only way to sign in to this account",
        )),
    }
}

/// Something a user proves who they are with, besides the password.
#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(
    as = Factor,
    example = json!({
        "id": "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c3f",
        "kind": "totp",
        "name": "",
        "created_at": "2026-12-30T10:00:00Z",
        "last_used_at": null
    }),
)]
struct FactorView {
    /// The id of the factor.
    #[schema(value_type = Id)]
    id: String,

    /// `totp` is an authenticator app.
    #[schema(value_type = FactorKind)]
    kind: &'static str,

    /// The name of a passkey, or an empty text.
    name: String,

    /// When it was added.
    created_at: Time,

    /// When it last signed the user in.
    #[schema(required, value_type = Option<String>, format = "date-time")]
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

/// List the factors of a user
///
/// The authenticator app and the passkeys, in the order they were added. A factor that
/// was never confirmed is not listed. The list is short and has one page.
#[utoipa::path(
    get,
    path = "/users/{user_id}/factors",
    operation_id = "listUserFactors",
    responses(
        (status = 200, description = "Every factor of the user.", body = List<FactorView>),
    ),
)]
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
    user_id: String,

    /// The id of the factor.
    factor_id: String,
}

/// Remove a factor of a user
///
/// For a user who lost it. Removing the authenticator app removes the recovery codes too.
#[utoipa::path(
    delete,
    path = "/users/{user_id}/factors/{factor_id}",
    operation_id = "removeUserFactor",
    responses((status = 204, description = "The factor is gone.")),
)]
// Unlike the user, an administrator may remove the last way in: the user lost it, and gets
// back with a one-time link.
async fn remove_factor(
    admin: Administrator,
    extract::State(state): extract::State<server::State>,
    extract::Path(path): extract::Path<FactorPath>,
) -> Result<http::StatusCode, Problem> {
    let store = state.store();
    let app = totp::find(store, &path.user_id).await?;
    let app = app.filter(|factor| factor.confirmed_at.is_some() && factor.id == path.factor_id);

    let (kind, is_removed) = if app.is_some() {
        (TOTP, totp::remove(store, &path.user_id).await?)
    } else {
        let is_removed = passkey::revoke(store, &path.user_id, &path.factor_id).await?;

        (PASSKEY, is_removed)
    };

    if !is_removed {
        return Err(Problem::not_found());
    }

    let entry = admin
        .event(event::Kind::FactorRemoved)
        .subject(path.user_id);

    event::record(store, entry.detail("factor", kind)).await;

    Ok(http::StatusCode::NO_CONTENT)
}
