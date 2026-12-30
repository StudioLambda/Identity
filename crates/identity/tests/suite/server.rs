//! The routes every instance answers, called through the router with no socket.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::time::Duration;

use axum::body::Body;
use axum::http;
use axum::routing;
use identity::server;

use crate::common;

/// The headers every response carries, whatever its route or content type.
const BASELINE: [(&str, &str); 5] = [
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "same-origin"),
    ("x-frame-options", "DENY"),
    (
        "content-security-policy",
        server::middleware::DEFAULT_CONTENT_SECURITY_POLICY,
    ),
    ("cache-control", "no-store"),
];

crate::harness![
    every_response_carries_the_baseline_headers,
    https_issuer_adds_strict_transport_security,
    loopback_http_issuer_sends_no_strict_transport_security,
    handler_headers_win_over_the_baseline,
    every_response_carries_its_own_request_id,
    body_over_the_limit_is_refused_with_413,
    slow_handler_is_answered_with_408,
    plain_build_has_no_console_even_when_it_is_on,
    healthz_answers_ok,
    readyz_answers_ready_on_a_migrated_store,
    unknown_route_answers_not_found,
];

async fn healthz_answers_ok(app: common::App) {
    let response = common::get(&app.router(), "/healthz").await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(common::text(response).await, "ok");
}

async fn readyz_answers_ready_on_a_migrated_store(app: common::App) {
    let response = common::get(&app.router(), "/readyz").await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(common::text(response).await, "ready");
}

async fn unknown_route_answers_not_found(app: common::App) {
    let response = common::get(&app.router(), "/nothing-here").await;

    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
}

/// Wraps routes of the test's own in the server's middleware, with adjusted test settings.
fn wrap(
    routes: axum::Router,
    adjust: impl FnOnce(identity::config::Builder) -> identity::config::Builder,
) -> axum::Router {
    let settings = adjust(common::settings("unused")).build().unwrap();

    server::middleware::apply(routes, &settings)
}

async fn every_response_carries_the_baseline_headers(app: common::App) {
    let json = routing::get(|| async { axum::Json(serde_json::json!({ "ok": true })) });
    let html = routing::get(|| async { axum::response::Html("<p>ok</p>") });
    let routes = axum::Router::new()
        .route("/json", json)
        .route("/html", html);
    let wrapped = wrap(routes, |builder| builder);

    for (router, path) in [
        (&wrapped, "/json"),
        (&wrapped, "/html"),
        (&app.router(), "/healthz"),
        (&app.router(), "/missing"),
    ] {
        let response = common::get(router, path).await;

        for (name, value) in BASELINE {
            assert_eq!(
                response.headers().get(name).unwrap(),
                value,
                "{name} on {path}"
            );
        }
    }
}

async fn https_issuer_adds_strict_transport_security(_app: common::App) {
    let builder = identity::config::Settings::builder("unused", "https://id.example.com");
    let settings = builder
        .master_key(identity::config::MasterKey::new([7; 32]))
        .build()
        .unwrap();
    let routes = axum::Router::new().route("/", routing::get(|| async { "ok" }));
    let response = common::get(&server::middleware::apply(routes, &settings), "/").await;
    let header = response.headers().get("strict-transport-security").unwrap();

    assert_eq!(header, server::middleware::STRICT_TRANSPORT_SECURITY);
}

async fn loopback_http_issuer_sends_no_strict_transport_security(app: common::App) {
    let response = common::get(&app.router(), "/healthz").await;

    assert!(
        response
            .headers()
            .get("strict-transport-security")
            .is_none()
    );
}

async fn handler_headers_win_over_the_baseline(_app: common::App) {
    let cached =
        routing::get(|| async { ([(http::header::CACHE_CONTROL, "max-age=300")], "keys") });
    let router = wrap(axum::Router::new().route("/cached", cached), |builder| {
        builder
    });
    let response = common::get(&router, "/cached").await;

    assert_eq!(
        response.headers().get("cache-control").unwrap(),
        "max-age=300"
    );
    assert_eq!(
        response.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
}

async fn every_response_carries_its_own_request_id(app: common::App) {
    let router = app.router();
    let request = http::Request::get("/healthz").header("x-request-id", "chosen-by-the-client");
    let first = common::send(&router, request.body(Body::empty()).unwrap()).await;
    let second = common::get(&router, "/healthz").await;
    let first = first
        .headers()
        .get(server::middleware::REQUEST_ID)
        .unwrap()
        .clone();
    let second = second
        .headers()
        .get(server::middleware::REQUEST_ID)
        .unwrap()
        .clone();

    assert_eq!(first.len(), 36);
    assert_ne!(first, "chosen-by-the-client");
    assert_ne!(first, second);
}

async fn body_over_the_limit_is_refused_with_413(_app: common::App) {
    let echo = routing::post(|body: String| async move { body });
    let router = wrap(axum::Router::new().route("/echo", echo), |builder| {
        builder.request_body_limit(16)
    });
    let small = http::Request::post("/echo")
        .body(Body::from("sixteen bytes ok"))
        .unwrap();
    let large = http::Request::post("/echo")
        .body(Body::from("seventeen bytes!!"))
        .unwrap();
    let streamed = http::Request::post("/echo").body(chunked_body()).unwrap();

    assert_eq!(
        common::send(&router, small).await.status(),
        http::StatusCode::OK
    );
    assert_eq!(
        common::send(&router, large).await.status(),
        http::StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        common::send(&router, streamed).await.status(),
        http::StatusCode::PAYLOAD_TOO_LARGE
    );
}

/// Returns a body of 32 bytes that declares no length, as a chunked upload does.
fn chunked_body() -> Body {
    let chunks = [
        Ok::<_, std::io::Error>("sixteen bytes ok"),
        Ok("and sixteen more"),
    ];

    Body::from_stream(futures_util::stream::iter(chunks))
}

async fn slow_handler_is_answered_with_408(_app: common::App) {
    let never = routing::get(std::future::pending::<&'static str>);
    let slow = axum::Router::new().route("/never", never);
    let router = wrap(slow, |builder| {
        builder.request_timeout(Duration::from_millis(1))
    });
    let response = common::get(&router, "/never").await;

    assert_eq!(response.status(), http::StatusCode::REQUEST_TIMEOUT);
    assert!(
        response
            .headers()
            .get(server::middleware::REQUEST_ID)
            .is_some()
    );
}

/// The setting still registers the client, for a console that is hosted elsewhere.
async fn plain_build_has_no_console_even_when_it_is_on(app: common::App) {
    if cfg!(feature = "console") {
        return;
    }

    let router = app.router_with(|builder| builder.console(true));
    let response = common::get(&router, "/console/").await;

    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
}
