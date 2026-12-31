//! Identity, a small, API-first identity provider.
//!
//! The library holds everything the server does, so the binary stays a thin wrapper and the
//! tests reach the same public API. Each module is one idea and keeps its types and its
//! `Error` together:
//!
//! - [`api`]: the management API and its contract.
//! - [`attribute`]: what the deployment keeps about its users, such as a department.
//! - [`authorize`]: the authorization endpoint, where a client sends a browser to sign in.
//! - [`bootstrap`]: the first administrator, made at the first start.
//! - [`brand`]: the primary color and the logo of the public pages and the console.
//! - [`cleanup`]: removing the rows that have expired.
//! - [`change`]: what a change does to a value that can also be absent, and why it is refused.
//! - [`client`]: the registered applications, their secrets and their redirect rules.
//! - [`config`]: the validated [`config::Settings`] every other module receives by reference.
//! - `console`: the management console, only with the Cargo feature `console`.
//! - [`connection`]: the accounts at providers that sign users in.
//! - [`consent`]: what each user allowed each client to see, and the page that asks.
//! - `cors`: which web applications may read answers from a browser.
//! - [`deliver`]: the queue of calls to other servers.
//! - [`device`]: logins on devices without a browser, which a person approves on another one.
//! - `event`: the audit log, which records who did what.
//! - [`exchange`]: the token endpoint, where a client trades a code for tokens.
//! - [`federation`]: speaking to a provider that says who somebody is.
//! - [`forgot`]: the page that has a recovery link sent to someone.
//! - [`grant`]: what a login grants a client, and the authorization code that carries it.
//! - [`introspect`]: ending a token, and asking whether one is still good.
//! - [`key`]: the signing keys, made once and stored sealed.
//! - [`limiter`]: requests per client address, limited in memory.
//! - [`link`]: one-time links that let a user set a password.
//! - [`login`]: signing in with an email address and a password.
//! - [`logout`]: signing out, started by a client.
//! - [`mail`]: what is sent by email, and the server that takes it.
//! - [`mailbox`]: proving that a person reads an address, and moving their account to it.
//! - [`metric`]: the counts of an instance, as Prometheus text.
//! - [`oauth`]: the protocol routes: JWKS and the discovery documents.
//! - [`outbound`]: the one way to call other servers, and which addresses it may reach.
//! - [`page`]: what the HTML pages share: their policy, CSRF protection and stylesheet.
//! - [`passkey`]: signing in with a key that a device keeps (WebAuthn).
//! - [`password`]: the password policy, and Argon2id hashing behind a limit.
//! - [`provider`]: the providers that people can sign in with.
//! - [`quota`]: how often something may be done, counted for the whole cluster.
//! - [`reseal`]: changing the master key.
//! - [`resource`]: the APIs that accept our tokens, and the scopes they define.
//! - [`secret`]: random tokens, their digests, and sealing under the master key.
//! - [`server`]: the HTTP server, its shared [`server::State`] and its routes.
//! - [`session`]: browser sessions, their cookie and their expiry.
//! - [`sign_up`]: people who make an account on their own, where they can.
//! - [`store`]: the embedded, replicated SQLite every instance carries.
//! - [`throttle`]: failed logins per account, counted for the whole cluster.
//! - [`token`]: the claims of ID and access tokens, signing them and verifying our own.
//! - [`totp`]: the second factor: an authenticator app and recovery codes.
//! - [`factor`]: the pages that get a second factor, for a client that needs one.
//! - [`user`]: the people who sign in, and their groups.
//! - [`userinfo`]: what a scope tells a client about a user, and the `UserInfo` endpoint.
//! - [`webhook`]: the servers that hear what happens here.

pub mod api;
pub mod attribute;
pub mod authorize;
pub mod backup;
pub mod bootstrap;
pub mod brand;
pub mod change;
pub mod cleanup;
pub mod client;
pub mod config;
pub mod connection;
pub mod consent;
#[cfg(feature = "console")]
pub mod console;
mod cors;
pub mod deliver;
pub mod device;
pub mod document;
mod event;
pub mod exchange;
pub mod factor;
pub mod federation;
pub mod forgot;
pub mod grant;
pub mod introspect;
pub mod key;
pub mod limiter;
pub mod link;
pub mod login;
pub mod logout;
pub mod mail;
pub mod mailbox;
pub mod metric;
pub mod oauth;
pub mod outbound;
pub mod page;
pub mod passkey;
pub mod password;
pub mod provider;
pub mod quota;
pub mod reseal;
pub mod resource;
pub mod secret;
pub mod server;
pub mod session;
pub mod sign_up;
pub mod store;
pub mod throttle;
pub mod token;
pub mod totp;
pub mod user;
pub mod userinfo;
pub mod webhook;
