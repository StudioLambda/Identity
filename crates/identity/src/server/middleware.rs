//! What every request passes through before and after its handler.
//!
//! [`apply`] wraps a router in four layers, from the outside in:
//!
//! 1. A request id, made here, that is on every log line of the request and on the response
//!    as `x-request-id`, so an operator can match a report to its logs.
//! 2. Limits: a body larger than [`config::Settings::request_body_limit`] is refused with
//!    413, and a request slower than [`config::Settings::request_timeout`] is answered with
//!    408 and its handler dropped.
//! 3. The format of the errors of the management API, for the ones that no handler made.
//! 4. The baseline browser headers, on every response that did not set its own.

use axum::extract;
use axum::http;
use axum::http::header;
use axum::middleware;
use axum::response;
use tracing::Instrument;

use crate::api::problem;
use crate::config;
use crate::link;
use crate::mailbox;
use crate::sign_up;

/// The header that carries the request id on the response.
pub const REQUEST_ID: http::HeaderName = http::HeaderName::from_static("x-request-id");

/// The content security policy of a response that did not set one: nothing may load, nothing
/// may frame the page, and a form may post only to this origin. The login pages set their own
/// policy, which adds their stylesheet.
pub const DEFAULT_CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// No other origin ever learns the address of a page. It is not `no-referrer`: under that
/// policy a browser sends `Origin: null` with a form, even to its own origin, and the check
/// in [`crate::page::check_post`] would refuse every form of ours.
pub const REFERRER_POLICY: &str = "same-origin";

/// Two years of HTTPS only, subdomains included, as browsers recommend for a login origin.
pub const STRICT_TRANSPORT_SECURITY: &str = "max-age=63072000; includeSubDomains";

/// Wraps `router` in the request id, the limits and the security headers.
///
/// [`crate::server::router`] calls it for the real routes. It is public so a test can wrap a
/// route of its own, such as one that never answers.
///
/// # Examples
///
/// ```
/// use axum::routing;
/// use identity::config;
/// use identity::server;
///
/// let settings = config::Settings::builder("data", "https://id.example.com")
///     .master_key(config::MasterKey::new([7; 32]))
///     .build()
///     .unwrap();
///
/// let routes = axum::Router::new().route("/hello", routing::get(|| async { "hello" }));
/// let router = server::middleware::apply(routes, &settings);
/// # let _ = router;
/// ```
pub fn apply(router: axum::Router, settings: &config::Settings) -> axum::Router {
    let status = http::StatusCode::REQUEST_TIMEOUT;
    let timeout =
        tower_http::timeout::TimeoutLayer::with_status_code(status, settings.request_timeout);
    let limit = tower_http::limit::RequestBodyLimitLayer::new(settings.request_body_limit);
    let strict_transport = settings.issuer.starts_with("https://");

    // Layers run from the last one added to the first, so the request id sees everything.
    router
        .layer(extract::DefaultBodyLimit::max(settings.request_body_limit))
        .layer(timeout)
        .layer(limit)
        .layer(middleware::from_fn(problem::problems))
        .layer(middleware::from_fn(move |request, next| {
            security_headers(strict_transport, request, next)
        }))
        .layer(middleware::from_fn(request_id))
}

/// Gives the request an id, logs its outcome and returns the id on the response.
///
/// The id is made here and never taken from the request, so a client cannot choose what the
/// logs say. The log line carries the path without its query, which can hold codes.
async fn request_id(request: extract::Request, next: middleware::Next) -> response::Response {
    let id = uuid::Uuid::now_v7().to_string();
    let method = request.method().clone();
    let path = loggable_path(request.uri().path()).to_owned();
    let span = tracing::info_span!("request", request_id = %id, %method, %path);
    let started = std::time::Instant::now();
    let mut response = next.run(request).instrument(span.clone()).await;
    let status = response.status().as_u16();
    let milliseconds = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    span.in_scope(|| tracing::info!(status, milliseconds, "request finished"));

    // A UUID is made of hexadecimal digits and dashes, which are always a valid header value.
    if let Ok(value) = http::HeaderValue::from_str(&id) {
        response.headers_mut().insert(REQUEST_ID, value);
    }

    response
}

/// Adds the baseline browser headers to a response, keeping any the handler set itself.
///
/// `Cache-Control: no-store` is the default because most answers carry tokens or personal
/// data. A route that is safe to cache, such as the public keys, sets its own.
async fn security_headers(
    strict_transport: bool,
    request: extract::Request,
    next: middleware::Next,
) -> response::Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();

    set_default(headers, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set_default(headers, header::REFERRER_POLICY, REFERRER_POLICY);
    set_default(headers, header::X_FRAME_OPTIONS, "DENY");
    set_default(
        headers,
        header::CONTENT_SECURITY_POLICY,
        DEFAULT_CONTENT_SECURITY_POLICY,
    );
    set_default(headers, header::CACHE_CONTROL, "no-store");

    // A browser must not learn HTTPS-only from a development server on plain HTTP.
    if strict_transport {
        set_default(
            headers,
            header::STRICT_TRANSPORT_SECURITY,
            STRICT_TRANSPORT_SECURITY,
        );
    }

    response
}

/// Returns the path of a request as the log may hold it.
///
/// The path of a one-time link is a secret that sets a password, proves an address or makes an
/// account, so whoever reads the log could use a link that was opened and not used yet.
fn loggable_path(path: &str) -> &str {
    let links = [
        link::PATH_PREFIX,
        mailbox::PATH_PREFIX,
        sign_up::LINK_PREFIX,
    ];
    let link = links.into_iter().find(|prefix| path.starts_with(prefix));

    link.unwrap_or(path)
}

/// Sets a header to a fixed value unless the handler already set it.
fn set_default(headers: &mut http::HeaderMap, name: http::HeaderName, value: &'static str) {
    headers
        .entry(name)
        .or_insert(http::HeaderValue::from_static(value));
}
