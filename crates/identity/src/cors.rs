//! Cross-origin requests: which web applications may read our answers from a browser.
//!
//! An application that runs in the browser, on an origin of its own, trades its code at
//! the token endpoint and may call `UserInfo` and the management API. The browser lets it
//! read the answers only when we name its origin. We do so for an origin where a
//! registered client gets its answers, and for the ones in
//! [`crate::config::Settings::cors_origins`].
//!
//! It is no protection of ours: those paths take a token or a secret from the request and
//! never a cookie, and `Access-Control-Allow-Credentials` is never sent. The pages, which do
//! read cookies, are not covered, so no other origin can read them.

use axum::extract;
use axum::http;
use axum::http::header;
use axum::middleware;
use axum::response;
use axum::response::IntoResponse;

use crate::api;
use crate::client;
use crate::oauth;
use crate::server;

/// The methods the covered paths take.
const METHODS: &str = "GET, POST, PUT, PATCH, DELETE";

/// The request headers they read.
const REQUEST_HEADERS: &str = "authorization, content-type";

/// The response headers an application may read, besides the ones it always may.
const RESPONSE_HEADERS: &str = "www-authenticate, retry-after, x-request-id";

/// How long a browser remembers the answer to a preflight, in seconds.
const MAX_AGE: &str = "600";

/// Tells whether an application in a browser has a reason to call `path`.
fn covers(path: &str) -> bool {
    let protocol = [
        oauth::TOKEN_PATH,
        oauth::USERINFO_PATH,
        oauth::REVOKE_PATH,
        oauth::JWKS_PATH,
        oauth::OPENID_CONFIGURATION_PATH,
        oauth::AUTHORIZATION_SERVER_PATH,
    ];

    protocol.contains(&path) || path.starts_with(api::PREFIX)
}

/// Tells whether an application on `origin` may read our answers.
async fn is_allowed(state: &server::State, origin: &str) -> bool {
    let listed: &[String] = &state.settings().cors_origins;

    if listed.iter().any(|allowed| allowed == origin) {
        return true;
    }

    client::has_origin(state.store(), origin)
        .await
        .unwrap_or_else(|error| {
            tracing::error!(error = %error, "looking for the client of an origin failed");

            false
        })
}

/// Answers preflights, and names the origin on the answers it may read.
pub(crate) async fn share(
    extract::State(state): extract::State<server::State>,
    request: extract::Request,
    next: middleware::Next,
) -> response::Response {
    if !covers(request.uri().path()) {
        return next.run(request).await;
    }

    let origin = request.headers().get(header::ORIGIN).cloned();
    let is_preflight = request.method() == http::Method::OPTIONS
        && request
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);

    let mut response = if is_preflight {
        http::StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(request).await
    };

    // The answer depends on the origin, so a cache must not give it to another one.
    response
        .headers_mut()
        .append(header::VARY, http::HeaderValue::from_static("origin"));

    let Some(origin) = origin else {
        return response;
    };

    if is_allowed(&state, origin.to_str().unwrap_or_default()).await {
        allow(response.headers_mut(), origin, is_preflight);
    }

    response
}

/// Writes the headers that let `origin` read an answer, or send the request a preflight
/// asked about.
fn allow(headers: &mut http::HeaderMap, origin: http::HeaderValue, is_preflight: bool) {
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);

    if !is_preflight {
        let exposed = http::HeaderValue::from_static(RESPONSE_HEADERS);

        headers.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, exposed);

        return;
    }

    let answers = [
        (header::ACCESS_CONTROL_ALLOW_METHODS, METHODS),
        (header::ACCESS_CONTROL_ALLOW_HEADERS, REQUEST_HEADERS),
        (header::ACCESS_CONTROL_MAX_AGE, MAX_AGE),
    ];

    for (name, value) in answers {
        headers.insert(name, http::HeaderValue::from_static(value));
    }
}
