//! What every route of the management API shares, and its contract.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;

mod common;

harness![contract_is_served_as_json_without_a_token];

async fn contract_is_served_as_json_without_a_token(app: common::App) {
    let response = common::get(&app.router(), "/api/v1/openapi.json").await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/json");

    let contract: serde_json::Value =
        serde_json::from_str(&common::text(response).await).expect("the contract is JSON");

    assert_eq!(contract["openapi"], "3.1.0");
    assert_eq!(contract["servers"][0]["url"], "/api/v1");
}
