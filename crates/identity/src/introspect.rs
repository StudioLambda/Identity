//! Ending a token, and asking whether one is still good.
//!
//! Both endpoints take a form with a `token` from a client that says who it is, as at
//! the token endpoint, and answer with JSON that is never cached.
//!
//! - `POST /oauth/revoke` (RFC 7009) ends a refresh token and, with it, every token of
//!   its login. A token we do not know, or one of another client, is answered with 200
//!   as well: the client wanted it gone, and for that client it is. An access token
//!   cannot be ended before it expires, minutes after it was signed, and the answer says
//!   so instead of pretending.
//! - `POST /oauth/introspect` (RFC 7662) tells a confidential client whether a token is
//!   active. An access token is active while its signature, its expiry and its login are
//!   good: a token of a session that was signed out is not, although it has not expired.
//!   A refresh token is active for the client it was issued to, until it is used.
//!   Everything else gets `{"active": false}` and nothing more.

use axum::extract;
use axum::http;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing;

use crate::client;
use crate::document;
use crate::exchange;
use crate::grant;
use crate::oauth;
use crate::oauth::Failure;
use crate::resource;
use crate::server;
use crate::store;
use crate::token;
use crate::user;
use crate::userinfo;

/// Returns the routes of both endpoints, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::introspect::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route(oauth::REVOKE_PATH, routing::post(revoke))
        .route(oauth::INTROSPECT_PATH, routing::post(introspect))
}

/// What introspection says about a token (RFC 7662, section 2.2). A token that is not
/// active says only that.
#[derive(Debug, Default, serde::Serialize)]
struct Verdict {
    /// Whether the token is good right now.
    active: bool,

    /// The granted scopes, separated by a space.
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,

    /// The client the token was issued to.
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,

    /// `Bearer` for an access token, `refresh_token` for a refresh token.
    #[serde(skip_serializing_if = "Option::is_none")]
    token_type: Option<&'static str>,

    /// When the token stops working, in Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    exp: Option<i64>,

    /// When the token was issued, in Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    iat: Option<i64>,

    /// The user the token is about, or the client when it acts for itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    sub: Option<String>,

    /// The resource an access token is for.
    #[serde(skip_serializing_if = "Option::is_none")]
    aud: Option<String>,

    /// The issuer: the address of this deployment.
    #[serde(skip_serializing_if = "Option::is_none")]
    iss: Option<String>,

    /// The id of an access token.
    #[serde(skip_serializing_if = "Option::is_none")]
    jti: Option<String>,

    /// The session of the login the token belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    sid: Option<String>,

    /// The service that acts for the user, when the token comes from an exchange.
    #[serde(skip_serializing_if = "Option::is_none")]
    act: Option<token::Actor>,
}

/// Provides the verdicts on the two kinds of token.
impl Verdict {
    /// Describes an access token that is good.
    fn access(claims: token::AccessClaims) -> Self {
        Self {
            active: true,
            scope: Some(claims.scope),
            client_id: Some(claims.client_id),
            token_type: Some("Bearer"),
            exp: Some(claims.exp),
            iat: Some(claims.iat),
            sub: Some(claims.sub),
            aud: Some(claims.aud),
            iss: Some(claims.iss),
            jti: Some(claims.jti),
            sid: claims.sid,
            act: claims.act,
        }
    }

    /// Describes a refresh token that is good.
    fn refresh(held: grant::Refresh, issuer: &str) -> Self {
        Self {
            active: true,
            scope: Some(held.scope),
            client_id: Some(held.client_id),
            token_type: Some("refresh_token"),
            exp: Some(held.expires_at),
            iat: Some(held.created_at),
            sub: Some(held.user_id),
            iss: Some(issuer.to_owned()),
            sid: Some(held.session_id),
            ..Self::default()
        }
    }
}

/// Reads the form of either endpoint: who asks, and about which token.
async fn read<'a>(
    state: &server::State,
    headers: &http::HeaderMap,
    parameters: &'a oauth::Parameters,
) -> Result<(client::Client, &'a str), Failure> {
    if parameters.has_repeats() {
        return Err(Failure::invalid_request("a parameter is repeated"));
    }

    let client = exchange::authenticate(state, headers, parameters).await?;
    let token = parameters.get("token").filter(|token| !token.is_empty());
    let token = token.ok_or_else(|| Failure::invalid_request("token is required"))?;

    Ok((client, token))
}

/// Writes an answer of either endpoint, which no cache may keep.
fn answer(result: Result<axum::response::Response, Failure>) -> axum::response::Response {
    let mut response = result.unwrap_or_else(Failure::into_response);
    let no_store = http::HeaderValue::from_static("no-store");

    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, no_store);

    response
}

/// Verifies an access token of ours, for whichever API it is: its signature, issuer and
/// expiry.
fn verify(state: &server::State, presented: &str, now: i64) -> Option<token::AccessClaims> {
    let issuer = state.settings().issuer.as_str();
    let expected = token::Expected {
        issuer,
        audience: None,
        now,
    };

    token::verify_access(&state.keys().snapshot(), &expected, presented).ok()
}

/// Answers `POST /oauth/revoke`.
async fn revoke(
    extract::State(state): extract::State<server::State>,
    headers: http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let parameters = oauth::Parameters::parse(&body);

    answer(end(&state, &headers, &parameters).await)
}

/// Ends the refresh token of a revocation request, with its family.
async fn end(
    state: &server::State,
    headers: &http::HeaderMap,
    parameters: &oauth::Parameters,
) -> Result<axum::response::Response, Failure> {
    let (client, presented) = read(state, headers, parameters).await?;
    let found = grant::find_refresh(state.store(), presented, &client.id).await;

    if let Some(held) = found.map_err(|error| Failure::fault(&error))? {
        let revoked = grant::revoke_family(state.store(), &held.family_id).await;
        let ended = revoked.map_err(|error| Failure::fault(&error))?;

        tracing::info!(
            client = client.id,
            family = held.family_id,
            ended,
            "a client revoked a login"
        );

        return Ok(http::StatusCode::OK.into_response());
    }

    // Saying yes to an access token would be a lie: it works until it expires.
    if verify(state, presented, store::now()).is_some() {
        return Err(Failure::unsupported_token_type(
            "an access token cannot be revoked, it expires on its own: revoke the refresh token",
        ));
    }

    // Unknown, already gone, or of another client: for this client there is nothing left.
    Ok(http::StatusCode::OK.into_response())
}

/// Answers `POST /oauth/introspect`.
async fn introspect(
    extract::State(state): extract::State<server::State>,
    headers: http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let parameters = oauth::Parameters::parse(&body);

    answer(judge(&state, &headers, &parameters).await)
}

/// Judges the token of an introspection request.
async fn judge(
    state: &server::State,
    headers: &http::HeaderMap,
    parameters: &oauth::Parameters,
) -> Result<axum::response::Response, Failure> {
    let (client, presented) = read(state, headers, parameters).await?;

    // A public client proves nothing, and whoever holds a token could ask in its name.
    if client.kind != client::Kind::Confidential {
        return Err(Failure::invalid_client(
            "only a confidential client may introspect a token",
            false,
        ));
    }

    let now = store::now();

    let verdict = match verify(state, presented, now) {
        Some(claims) => still_good(state, claims, now)
            .await?
            .map_or_else(Verdict::default, Verdict::access),
        None => refresh_verdict(state, &client, presented, now).await?,
    };

    Ok(axum::Json(verdict).into_response())
}

/// Tells whether the login behind a token is still good.
async fn login_is_good(
    state: &server::State,
    session_id: &str,
    user_id: &str,
    now: i64,
) -> Result<bool, Failure> {
    let found = userinfo::person(state, session_id, user_id, now).await;

    Ok(found.map_err(|error| Failure::fault(&error))?.is_some())
}

/// Tells whether a client still lets a person in.
async fn lets_in(
    state: &server::State,
    client: &client::Client,
    user_id: &str,
) -> Result<bool, Failure> {
    let admitted = client::admits(state.store(), client, user_id).await;

    admitted.map_err(|error| Failure::fault(&error))
}

/// Tells whether the API that a token is for is still there. Identity itself always is.
async fn audience_exists(state: &server::State, audience: &str) -> Result<bool, Failure> {
    if audience == state.settings().issuer {
        return Ok(true);
    }

    let found = resource::exists(state.store(), audience).await;

    found.map_err(|error| Failure::fault(&error))
}

/// Returns the scopes of a token that still hold: the client is registered for them, and the
/// person, when it is about one, may have them.
async fn held_scope(
    state: &server::State,
    client: &client::Client,
    claims: &token::AccessClaims,
) -> Result<String, Failure> {
    let scopes = claims.scope.split(' ');
    let registered = scopes.filter(|scope| client.allows_scope(scope));
    let registered: Vec<String> = registered.map(str::to_owned).collect();

    if claims.sid.is_none() {
        return Ok(registered.join(" "));
    }

    let allowed = user::allowed_scopes(state.store(), &claims.sub, registered).await;

    Ok(allowed.map_err(|error| Failure::fault(&error))?.join(" "))
}

/// Returns the claims of an access token of ours that is good in every way, with the scopes
/// that still hold, for whichever API it is.
pub(crate) async fn good_access(
    state: &server::State,
    presented: &str,
    now: i64,
) -> Result<Option<token::AccessClaims>, Failure> {
    match verify(state, presented, now) {
        Some(claims) => still_good(state, claims, now).await,
        None => Ok(None),
    }
}

/// Looks at what an access token with a good signature and expiry stands for. A token of a
/// person is good while their login is and the client lets them in, and a token of a machine
/// while the machine exists. The claims that come back have the scopes that still hold.
async fn still_good(
    state: &server::State,
    mut claims: token::AccessClaims,
    now: i64,
) -> Result<Option<token::AccessClaims>, Failure> {
    let found = client::find(state.store(), &claims.client_id).await;

    let Some(client) = found.map_err(|error| Failure::fault(&error))? else {
        return Ok(None);
    };

    if !document::is_accepted(state.settings(), &client.id) {
        return Ok(None);
    }

    let is_good = match claims.sid.as_deref() {
        Some(session_id) => {
            lets_in(state, &client, &claims.sub).await?
                && login_is_good(state, session_id, &claims.sub, now).await?
        }
        None => true,
    };

    if !is_good || !audience_exists(state, &claims.aud).await? {
        return Ok(None);
    }

    claims.scope = held_scope(state, &client, &claims).await?;

    Ok(Some(claims))
}

/// Judges anything that is not an access token of ours: a refresh token of the client
/// that asks is active until it is used or expires, while its login is good.
async fn refresh_verdict(
    state: &server::State,
    client: &client::Client,
    presented: &str,
    now: i64,
) -> Result<Verdict, Failure> {
    let found = grant::find_refresh(state.store(), presented, &client.id).await;
    let usable = |held: &grant::Refresh| held.rotated_at.is_none() && held.expires_at > now;

    let Some(held) = found
        .map_err(|error| Failure::fault(&error))?
        .filter(usable)
    else {
        return Ok(Verdict::default());
    };

    let good = lets_in(state, client, &held.user_id).await?
        && login_is_good(state, &held.session_id, &held.user_id, now).await?;

    if !good {
        return Ok(Verdict::default());
    }

    Ok(Verdict::refresh(held, &state.settings().issuer))
}
