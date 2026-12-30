//! The routes every instance answers, called through the router with no socket.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;

mod common;

harness![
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
