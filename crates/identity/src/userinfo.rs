//! What a scope tells a client about a user, and the `UserInfo` endpoint.
//!
//! One place decides which claims a scope releases, so the ID token and `UserInfo` never
//! disagree:
//!
//! | Scope     | Claims                    |
//! | --------- | ------------------------- |
//! | `openid`  | `sub`                     |
//! | `profile` | `name`, `updated_at`      |
//! | `email`   | `email`, `email_verified` |
//! | `groups`  | `groups`                  |
//!
//! The attributes of the deployment add to it: see [`attribute`]. Each one is released by the
//! scope with its name, or by `profile`.
//!
//! [`Claims::of`] applies the table. `GET` and `POST /oauth/userinfo` answer with those
//! claims for the access token in the `Authorization` header (OIDC Core, section 5.3).
//! The token must carry `openid`, and its login must still be good: a token of a session
//! that was signed out, or of a user who was disabled, is refused before it expires.
//!
//! A failure is the `WWW-Authenticate` header of RFC 6750, section 3.

use axum::extract;
use axum::http;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing;

use crate::attribute;
use crate::document;
use crate::oauth;
use crate::server;
use crate::session;
use crate::store;
use crate::token;
use crate::user;

/// The scope that makes a login an `OpenID` Connect login. `UserInfo` asks for it.
const OPENID: &str = "openid";

/// Why the claims of a user could not be read.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user: &identity::user::User) {
/// use identity::userinfo;
///
/// if let Err(userinfo::Error::User(cause)) = userinfo::Claims::of(store, user, "openid", "wiki").await {
///     println!("the groups could not be read: {cause}");
/// }
/// # }
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The user or their groups could not be read.
    #[error(transparent)]
    User(#[from] user::Error),

    /// The attributes of the user could not be read.
    #[error(transparent)]
    Attribute(#[from] attribute::Error),

    /// The session of the token could not be read.
    #[error(transparent)]
    Session(#[from] session::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// What the granted scopes tell a client about a user. A claim whose scope was not
/// granted is absent, and is left out of the JSON.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user: &identity::user::User)
/// # -> Result<(), identity::userinfo::Error> {
/// use identity::userinfo;
///
/// let claims = userinfo::Claims::of(store, user, "openid email", "wiki").await?;
///
/// assert_eq!(claims.sub, user.id);
/// assert_eq!(claims.email.as_deref(), Some(user.email.as_str()));
/// assert_eq!(claims.name, None);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Claims {
    /// The id of the user, which never changes. Every answer carries it.
    pub sub: String,

    /// The display name of the user, with the `profile` scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// When the user was last changed, in Unix seconds, with the `profile` scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<i64>,

    /// The email address of the user, with the `email` scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,

    /// Whether the user has proven that the address is theirs, with the `email` scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,

    /// The names of the groups of the user, with the `groups` scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<String>>,

    /// The attributes of the user whose scope was granted, each one a claim of its own.
    #[serde(flatten)]
    pub attributes: attribute::Values,
}

/// Provides the mapping from scopes to claims.
impl Claims {
    /// Returns what `scope`, a list separated by spaces, releases about `user`.
    ///
    /// The groups are read only when the `groups` scope asks for them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::User`] when the groups cannot be read.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(store: &identity::store::Store, user: &identity::user::User)
    /// # -> Result<(), identity::userinfo::Error> {
    /// let claims = identity::userinfo::Claims::of(store, user, "openid groups", "wiki").await?;
    ///
    /// println!("{} is in {:?}", claims.sub, claims.groups);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn of(
        store: &store::Store,
        user: &user::User,
        scope: &str,
        client_id: &str,
    ) -> Result<Self> {
        let has = |name: &str| scope.split(' ').any(|granted| granted == name);
        let profile = has("profile");
        let email = has("email");

        let groups = if has("groups") {
            Some(user::groups_of(store, &user.id).await?)
        } else {
            None
        };

        // What the company keeps about people is not for a client that nobody registered.
        let attributes = if document::is_address(client_id) {
            attribute::Values::new()
        } else {
            attribute::released(store, &user.id, scope).await?
        };

        Ok(Self {
            sub: user.id.clone(),
            name: profile.then(|| user.name.clone()),
            updated_at: profile.then_some(user.updated_at),
            email: email.then(|| user.email.clone()),
            email_verified: email.then_some(user.email_verified),
            groups,
            attributes,
        })
    }
}

/// Returns the route of the `UserInfo` endpoint, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::userinfo::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new().route(oauth::USERINFO_PATH, routing::get(userinfo).post(userinfo))
}

/// Why a request with a bearer token is refused, as RFC 6750 names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// No token came with the request: the answer only names the scheme.
    Missing,

    /// The token is malformed, forged, expired, or its login has ended.
    InvalidToken,

    /// The token is good and lacks the `openid` scope.
    InsufficientScope,

    /// Something failed on our side.
    Fault,
}

/// Writes the refusal as a status and the `WWW-Authenticate` header of RFC 6750.
impl IntoResponse for Refusal {
    fn into_response(self) -> axum::response::Response {
        let (status, challenge) = match self {
            Self::Missing => (http::StatusCode::UNAUTHORIZED, "Bearer"),
            Self::InvalidToken => (
                http::StatusCode::UNAUTHORIZED,
                r#"Bearer error="invalid_token", error_description="the access token is not good""#,
            ),
            Self::InsufficientScope => (
                http::StatusCode::FORBIDDEN,
                r#"Bearer error="insufficient_scope", scope="openid""#,
            ),
            Self::Fault => return http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
        let headers = [
            (header::WWW_AUTHENTICATE, challenge),
            (header::CACHE_CONTROL, "no-store"),
        ];

        (status, headers).into_response()
    }
}

/// Returns the token of an `Authorization: Bearer` header. The scheme matches in any
/// case, as HTTP asks.
pub(crate) fn bearer(headers: &http::HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();

    (scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty()).then_some(token)
}

/// A login that is still good.
pub(crate) struct SignedIn {
    /// The user, as stored now.
    pub(crate) user: user::User,

    /// The session of the login.
    pub(crate) session: session::Session,
}

/// Returns the user and the session of a login, when it is still good: the session is alive
/// and belongs to the user, and the user exists and is not disabled.
pub(crate) async fn person(
    state: &server::State,
    session_id: &str,
    user_id: &str,
    now: i64,
) -> Result<Option<SignedIn>> {
    let alive = session::get(state.store(), state.settings(), session_id, now).await?;

    // A session of another user cannot come with a token we signed. This holds anyway.
    let Some(session) = alive.filter(|session| session.user_id == user_id) else {
        return Ok(None);
    };

    let found = user::find(state.store(), user_id).await?;
    let user = found.filter(|user| !user.is_disabled());

    Ok(user.map(|user| SignedIn { user, session }))
}

/// Answers `GET` and `POST /oauth/userinfo`.
async fn userinfo(
    extract::State(state): extract::State<server::State>,
    headers: http::HeaderMap,
) -> axum::response::Response {
    answer(&state, &headers)
        .await
        .unwrap_or_else(Refusal::into_response)
}

/// Checks the token and builds the answer.
async fn answer(
    state: &server::State,
    headers: &http::HeaderMap,
) -> std::result::Result<axum::response::Response, Refusal> {
    let presented = bearer(headers).ok_or(Refusal::Missing)?;
    let issuer = state.settings().issuer.as_str();
    let now = store::now();
    let expected = token::Expected {
        issuer,
        audience: Some(issuer),
        now,
    };
    let keys = state.keys().snapshot();
    let verified = token::verify_access(&keys, &expected, presented);
    let access = verified.map_err(|_| Refusal::InvalidToken)?;

    if !access.has_scope(OPENID) {
        return Err(Refusal::InsufficientScope);
    }

    // A token of a client that acts for itself has no session, and is about no user.
    let session_id = access.sid.as_deref().ok_or(Refusal::InvalidToken)?;
    let found = person(state, session_id, &access.sub, now).await;
    let user = found
        .map_err(|error| fault(&error))?
        .ok_or(Refusal::InvalidToken)?
        .user;
    let claims = Claims::of(state.store(), &user, &access.scope, &access.client_id).await;
    let body = axum::Json(claims.map_err(|error| fault(&error))?);

    Ok(([(header::CACHE_CONTROL, "no-store")], body).into_response())
}

/// Logs a failure on our side and names the refusal that hides it from the client.
fn fault(cause: &Error) -> Refusal {
    tracing::error!(error = %cause, "a userinfo request failed");

    Refusal::Fault
}
