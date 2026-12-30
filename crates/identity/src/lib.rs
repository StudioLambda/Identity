//! Identity, a small, API-first identity provider.
//!
//! The library holds everything the server does, so the binary stays a thin wrapper and the
//! tests reach the same public API. Each module is one idea and keeps its types and its
//! `Error` together:
//!
//! - [`config`]: the validated [`config::Settings`] every other module receives by reference.
//! - [`server`]: the HTTP server, its shared [`server::State`] and its routes.

pub mod config;
pub mod server;
