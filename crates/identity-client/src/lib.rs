//! A client for the management API of Identity.
//!
//! A [`Client`] knows a deployment and how to prove itself to it. One method on it leads to
//! each resource, and every operation of the contract is one method there:
//!
//! - [`Client::users`]: the people who sign in.
//! - [`Client::groups`]: groups of users.
//! - [`Client::clients`]: the applications.
//! - [`Client::apis`]: the APIs that accept access tokens.
//! - [`Client::attributes`]: what the deployment keeps about its users.
//! - [`Client::keys`]: the signing keys.
//! - [`Client::events`]: the audit log.
//! - [`Client::brand`]: the primary color and the logo.
//! - [`Client::providers`]: the places that people can sign in with.
//! - [`Client::webhooks`]: the servers that hear what happens here.
//! - [`Client::sign_up`]: who can make an account.
//! - [`Client::instance`]: what the deployment is set up to do.
//! - [`Client::account`]: what users do for themselves, with a token of their own.
//!
//! Whatever goes wrong is an [`Error`], and what the server says about it is a [`Problem`].
//!
//! # Examples
//!
//! ```no_run
//! # async fn run(secret: String) -> Result<(), identity_client::Error> {
//! use identity_client::Client;
//! use identity_client::Page;
//! use identity_client::users;
//!
//! let identity = Client::builder("https://id.example.com")
//!     .credentials("provisioning", secret)
//!     .build()?;
//!
//! let draft = users::Create::new("ada@example.com").name("Ada Lovelace");
//! let ada = identity.users().create(&draft).await?;
//! let invite = identity.users().link(&ada.id, users::Purpose::Invite).await?;
//!
//! println!("send {:?} to {}", invite.url, ada.email);
//!
//! let everyone = identity.users().list(&Page::first()).await?;
//! # let _ = everyone;
//! # Ok(())
//! # }
//! ```

pub mod account;
pub mod apis;
pub mod attributes;
pub mod brand;
pub mod client;
pub mod clients;
pub mod consents;
pub mod events;
pub mod groups;
pub mod instance;
pub mod keys;
pub mod page;
pub mod problem;
pub mod providers;
pub mod sign_up;
pub mod users;
pub mod webhooks;

pub use client::Client;
pub use page::List;
pub use page::Page;
pub use problem::Error;
pub use problem::Problem;
