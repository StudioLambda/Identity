//! The protocol routes, the ones OAuth and OIDC fix the behavior of.
//!
//! This module holds what a client reads before it does anything else: the public keys
//! and the two discovery documents. Both are answered from memory, with no query.
//!
//! It also holds what the endpoints share: the paths, the scopes, the [`Parameters`] of a
//! request, and the [`Failure`] that answers one in the format of RFC 6749.

use std::collections::HashSet;

use axum::extract;
use axum::http;
use axum::response::IntoResponse;
use axum::routing;

use crate::client;
use crate::key;
use crate::server;

/// The path of the JWKS document.
pub const JWKS_PATH: &str = "/oauth/jwks";

/// The path of the authorization endpoint.
pub const AUTHORIZE_PATH: &str = "/oauth/authorize";

/// The path of the token endpoint.
pub const TOKEN_PATH: &str = "/oauth/token";

/// The path where a device without a browser asks for its codes (RFC 8628).
pub const DEVICE_PATH: &str = "/oauth/device";

/// The path of the `UserInfo` endpoint.
pub const USERINFO_PATH: &str = "/oauth/userinfo";

/// The path of the revocation endpoint.
pub const REVOKE_PATH: &str = "/oauth/revoke";

/// The path of the introspection endpoint.
pub const INTROSPECT_PATH: &str = "/oauth/introspect";

/// The path of the logout endpoint.
pub const LOGOUT_PATH: &str = "/oauth/logout";

/// The path of the OIDC discovery document.
pub const OPENID_CONFIGURATION_PATH: &str = "/.well-known/openid-configuration";

/// The path of the OAuth 2.0 metadata document (RFC 8414), which holds the same content.
pub const AUTHORIZATION_SERVER_PATH: &str = "/.well-known/oauth-authorization-server";

/// How long a client or a proxy may reuse the keys and the metadata: five minutes.
///
/// The delays of a key rotation are built on this value. A key waits longer than this
/// between being published and signing, so no cache misses it.
pub const PUBLIC_CACHE_CONTROL: &str = "public, max-age=300";

/// The scopes a client may ask for.
///
/// `openid` makes a request an OIDC one, `profile`, `email` and `groups` each release
/// claims of the user, and `offline_access` asks for a refresh token.
pub const SCOPES: [&str; 5] = ["openid", "profile", "email", "groups", "offline_access"];

/// The scope that lets a token manage users, clients and keys through the API.
pub const MANAGE_SCOPE: &str = "identity:manage";

/// The scope that lets a token manage the account of its own user through the API.
pub const ACCOUNT_SCOPE: &str = "identity:account";

/// Tells whether `scope` is built in: one of [`SCOPES`], or one of the two of
/// its own API. The APIs of the deployment define others, see [`crate::resource`].
///
/// # Examples
///
/// ```
/// use identity::oauth;
///
/// assert!(oauth::is_scope("openid"));
/// assert!(oauth::is_scope(oauth::MANAGE_SCOPE));
/// assert!(!oauth::is_scope("admin"));
/// ```
pub fn is_scope(scope: &str) -> bool {
    SCOPES.contains(&scope) || scope == MANAGE_SCOPE || scope == ACCOUNT_SCOPE
}

/// Tells whether `scope` belongs to the API of Identity itself.
pub(crate) fn is_own_api(scope: &str) -> bool {
    scope == MANAGE_SCOPE || scope == ACCOUNT_SCOPE
}

/// Tells whether no API may define `scope`: it means something in `OpenID` Connect, or it is
/// ours.
pub(crate) fn is_reserved(scope: &str) -> bool {
    let standard = ["address", "phone"];

    is_scope(scope) || standard.contains(&scope) || scope.starts_with("identity:")
}

/// The parameters of a protocol request, decoded from a query string or a form body, in
/// the order they arrived.
pub(crate) struct Parameters {
    /// Every name and value.
    pairs: Vec<(String, String)>,
}

/// Provides reading the parameters by name.
impl Parameters {
    /// Decodes a query string or a form body.
    pub(crate) fn parse(encoded: &[u8]) -> Self {
        let pairs = url::form_urlencoded::parse(encoded).into_owned();

        Self {
            pairs: pairs.collect(),
        }
    }

    /// Returns the value of `name`, or `None` when it is absent or empty.
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        let found = self.pairs.iter().find(|(key, _)| key == name);

        found
            .map(|(_, value)| value.as_str())
            .filter(|value| !value.is_empty())
    }

    /// Returns how many times `name` arrived.
    pub(crate) fn count(&self, name: &str) -> usize {
        self.pairs.iter().filter(|(key, _)| key == name).count()
    }

    /// Tells whether any parameter arrived more than once. A request may not repeat one,
    /// because two parties could then read two different requests.
    pub(crate) fn has_repeats(&self) -> bool {
        let mut seen = HashSet::with_capacity(self.pairs.len());

        // One pass: a body holds thousands of names, and anyone may send one.
        self.pairs.iter().any(|(key, _)| !seen.insert(key))
    }

    /// Returns every name and value, in order.
    pub(crate) fn pairs(&self) -> &[(String, String)] {
        &self.pairs
    }
}

/// The answer to a protocol request that failed: an error code of RFC 6749 and words for
/// the developer of the client, as JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Failure {
    /// The HTTP status: 400 for most, 401 when the client did not prove itself.
    status: http::StatusCode,

    /// The `error` value.
    error: &'static str,

    /// The `error_description` value.
    description: &'static str,

    /// Whether the answer names the `Basic` scheme, as RFC 6749 asks when a client that
    /// used it fails.
    challenge: bool,
}

/// Provides the failures by their error code.
impl Failure {
    /// Builds a failure with status 400.
    fn bad_request(error: &'static str, description: &'static str) -> Self {
        Self {
            status: http::StatusCode::BAD_REQUEST,
            error,
            description,
            challenge: false,
        }
    }

    /// A parameter is missing, repeated or malformed.
    pub(crate) fn invalid_request(description: &'static str) -> Self {
        Self::bad_request("invalid_request", description)
    }

    /// The code, the verifier or the refresh token is not good.
    pub(crate) fn invalid_grant(description: &'static str) -> Self {
        Self::bad_request("invalid_grant", description)
    }

    /// A scope is unknown, not registered for the client, or more than was granted.
    pub(crate) fn invalid_scope(description: &'static str) -> Self {
        Self::bad_request("invalid_scope", description)
    }

    /// The API is unknown, is not the one of the login, or there is more than one
    /// (RFC 8707).
    pub(crate) fn invalid_target(description: &'static str) -> Self {
        Self::bad_request("invalid_target", description)
    }

    /// The client is not registered for the grant.
    pub(crate) fn unauthorized_client(description: &'static str) -> Self {
        Self::bad_request("unauthorized_client", description)
    }

    /// The grant type does not exist here.
    pub(crate) fn unsupported_grant_type(description: &'static str) -> Self {
        Self::bad_request("unsupported_grant_type", description)
    }

    /// The token is of a kind that cannot be revoked (RFC 7009).
    pub(crate) fn unsupported_token_type(description: &'static str) -> Self {
        Self::bad_request("unsupported_token_type", description)
    }

    /// Nobody has approved the login of the device yet (RFC 8628, section 3.5).
    pub(crate) fn authorization_pending() -> Self {
        Self::bad_request("authorization_pending", "nobody has approved it yet")
    }

    /// The device has to wait five seconds more between two questions, from now on.
    pub(crate) fn slow_down() -> Self {
        Self::bad_request("slow_down", "the device asks too often")
    }

    /// The person refused the login of the device.
    pub(crate) fn access_denied() -> Self {
        Self::bad_request("access_denied", "the person refused")
    }

    /// Nobody approved the login of the device in time.
    pub(crate) fn expired_token() -> Self {
        Self::bad_request("expired_token", "the codes are too old, ask for new ones")
    }

    /// The client is unknown or did not prove itself. `basic` says whether it tried with
    /// the `Authorization` header.
    pub(crate) fn invalid_client(description: &'static str, basic: bool) -> Self {
        Self {
            status: http::StatusCode::UNAUTHORIZED,
            error: "invalid_client",
            description,
            challenge: basic,
        }
    }

    /// Something failed on our side. The cause is logged here, and the client learns
    /// nothing about it.
    pub(crate) fn fault(cause: &dyn std::error::Error) -> Self {
        tracing::error!(error = %cause, cause = ?cause.source(), "a protocol request failed");

        Self {
            status: http::StatusCode::INTERNAL_SERVER_ERROR,
            error: "server_error",
            description: "the request failed on the server, try again",
            challenge: false,
        }
    }
}

/// Writes the failure as the JSON object of RFC 6749, section 5.2.
impl IntoResponse for Failure {
    fn into_response(self) -> axum::response::Response {
        let body = serde_json::json!({
            "error": self.error,
            "error_description": self.description,
        });
        let mut response = (self.status, axum::Json(body)).into_response();

        if self.challenge {
            let scheme = http::HeaderValue::from_static(r#"Basic realm="identity""#);

            response
                .headers_mut()
                .insert(http::header::WWW_AUTHENTICATE, scheme);
        }

        response
    }
}

/// Returns the protocol routes, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::oauth::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route(JWKS_PATH, routing::get(jwks))
        .route(OPENID_CONFIGURATION_PATH, routing::get(discovery))
        .route(AUTHORIZATION_SERVER_PATH, routing::get(discovery))
}

/// Answers `GET /oauth/jwks` with the public part of every signing key.
async fn jwks(extract::State(state): extract::State<server::State>) -> impl IntoResponse {
    let headers = [
        (http::header::CONTENT_TYPE, "application/json"),
        (http::header::CACHE_CONTROL, PUBLIC_CACHE_CONTROL),
    ];

    (headers, state.keys().snapshot().jwks().to_owned())
}

/// Answers both discovery routes with the metadata of this provider.
async fn discovery(extract::State(state): extract::State<server::State>) -> impl IntoResponse {
    let headers = [(http::header::CACHE_CONTROL, PUBLIC_CACHE_CONTROL)];
    let mut document = metadata(&state.settings().issuer);

    // Only when it is on: a client that sees it does not look for another way to register.
    if !state.settings().client_hosts.is_empty() {
        document["client_id_metadata_document_supported"] = true.into();
    }

    (headers, axum::Json(document))
}

/// Builds the discovery document for `issuer`.
///
/// It holds every field OIDC Discovery requires, and says what Identity refuses by
/// leaving it out: only the code flow, only `S256` for PKCE, and no `none` algorithm.
///
/// # Examples
///
/// ```
/// let document = identity::oauth::metadata("https://id.example.com");
///
/// assert_eq!(document["issuer"], "https://id.example.com");
/// assert_eq!(document["jwks_uri"], "https://id.example.com/oauth/jwks");
/// assert_eq!(document["code_challenge_methods_supported"][0], "S256");
/// ```
pub fn metadata(issuer: &str) -> serde_json::Value {
    let at = |path: &str| format!("{issuer}{path}");
    let algorithms = key::Algorithm::ALL.map(key::Algorithm::as_str);
    let client_authentication = ["client_secret_basic", "client_secret_post"];

    serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": at(AUTHORIZE_PATH),
        "token_endpoint": at(TOKEN_PATH),
        "device_authorization_endpoint": at(DEVICE_PATH),
        "userinfo_endpoint": at(USERINFO_PATH),
        "jwks_uri": at(JWKS_PATH),
        "revocation_endpoint": at(REVOKE_PATH),
        "introspection_endpoint": at(INTROSPECT_PATH),
        "end_session_endpoint": at(LOGOUT_PATH),
        "scopes_supported": SCOPES,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": client::Grant::ALL.map(client::Grant::as_str),
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": algorithms,
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "revocation_endpoint_auth_methods_supported": client_authentication,
        "introspection_endpoint_auth_methods_supported": client_authentication,
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
        "claims_supported": [
            "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "sid",
            "name", "updated_at", "email", "email_verified", "groups",
        ],
    })
}
