//! The management API under `/api/v1`, and the contract that describes it.
//!
//! The contract is written by hand in `api/openapi.yaml`, before any handler. The server
//! carries it as JSON, so a deployment always serves the contract of its own version.

use axum::http::header;
use axum::response::IntoResponse;
use axum::routing;

use crate::server;

/// The path every route of the management API starts with.
pub const PREFIX: &str = "/api/v1";

/// The contract as JSON, written by `npm run build` in `api/`.
const CONTRACT: &str = include_str!("../assets/openapi.json");

/// Returns the routes of the management API.
///
/// # Examples
///
/// ```
/// let routes = identity::api::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    let routes = axum::Router::new().route("/openapi.json", routing::get(contract));

    axum::Router::new().nest(PREFIX, routes)
}

/// Answers `GET /api/v1/openapi.json`. It needs no token: the contract is the same for
/// every deployment of a version, and says nothing about this one.
async fn contract() -> impl IntoResponse {
    let headers = [(header::CONTENT_TYPE, "application/json")];

    (headers, CONTRACT)
}
