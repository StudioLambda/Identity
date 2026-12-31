//! The management console: the static files of `ui/console`, inside the binary.
//!
//! This module exists only with the Cargo feature `console`, and its routes only when
//! [`crate::config::CONSOLE`] is `true` too. The console has no other tie to the server.
//! It signs in as the public client [`bootstrap::CONSOLE_CLIENT_ID`] and calls the same
//! API as any script.
//!
//! The build writes every address in the page relative to it, so `/console` without the
//! slash redirects.

use axum::extract;
use axum::http;
use axum::http::header;
use axum::response;
use axum::response::IntoResponse;
use axum::routing;

use crate::bootstrap;
use crate::server;

/// The content security policy of the console: only its own files, and calls only to this
/// server. A `blob:` image is a file that someone just chose, before it is sent.
///
/// The components set their spacing through `style` attributes, so those are allowed. An
/// inline script is not, and neither is an inline stylesheet, except for an empty one: the
/// hash is that of no text. The animation library of the toasts adds one, and fills it
/// through the CSSOM, which only a script that already runs can do.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='; style-src-attr 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

/// The page of the console.
const PAGE: &str = "index.html";

/// The folder of the files whose names carry a hash of their content.
const HASHED: &str = "assets/";

/// The files, which `build.rs` had npm write.
#[derive(rust_embed::Embed)]
#[folder = "../../ui/console/dist/client"]
struct Files;

/// Returns the routes of the console, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::console::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    let without_slash = bootstrap::CONSOLE_PATH.trim_end_matches('/');
    let redirect = response::Redirect::permanent(bootstrap::CONSOLE_PATH);
    let files = format!("{}{{*path}}", bootstrap::CONSOLE_PATH);

    axum::Router::new()
        .route(without_slash, routing::get(redirect))
        .route(bootstrap::CONSOLE_PATH, routing::get(async || answer(PAGE)))
        .route(&files, routing::get(file))
}

/// Answers a request for one file of the console.
async fn file(extract::Path(path): extract::Path<String>) -> response::Response {
    answer(&path)
}

/// Builds the answer for the file at `path`, or a 404 when the console has none there.
///
/// A file with a hash in its name never changes, so a browser keeps it for a year. The
/// others name those files, and get the `no-store` that every answer has by default.
fn answer(path: &str) -> response::Response {
    let Some(file) = Files::get(path) else {
        return http::StatusCode::NOT_FOUND.into_response();
    };

    let headers = [
        (header::CONTENT_TYPE, content_type(path)),
        (header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY),
    ];
    let mut response = (headers, file.data).into_response();

    if path.starts_with(HASHED) {
        let forever = http::HeaderValue::from_static("public, max-age=31536000, immutable");

        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, forever);
    }

    response
}

/// Returns the media type of a file, by the end of its name.
fn content_type(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, extension)| extension) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("rsc") => "text/x-component; charset=utf-8",
        _ => "application/octet-stream",
    }
}
