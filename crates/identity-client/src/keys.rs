//! The keys that sign tokens.

use reqwest::Method;
use time::OffsetDateTime;

use crate::client::Client;
use crate::clients::Algorithm;
use crate::page::List;
use crate::problem::Error;

/// Where a key is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// It is published and does not sign yet.
    Next,

    /// It signs.
    Active,

    /// It only verifies, until its last token has expired.
    Retired,
}

/// A signing key, without its private part.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Key {
    /// The `kid` of the tokens it signed.
    pub id: String,

    /// The algorithm it signs with.
    pub algorithm: Algorithm,

    /// Where it is in its life.
    pub state: State,

    /// When it was made.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,

    /// When it started to sign.
    #[serde(with = "time::serde::rfc3339::option")]
    pub activated_at: Option<OffsetDateTime>,

    /// When it stopped signing.
    #[serde(with = "time::serde::rfc3339::option")]
    pub retired_at: Option<OffsetDateTime>,
}

/// The signing keys of a deployment. [`Client::keys`] leads here.
#[derive(Clone, Copy)]
pub struct Keys<'a> {
    /// The client that sends the calls.
    pub(crate) client: &'a Client,
}

/// Provides one method for each operation. Every one returns [`Error`] when the call fails.
#[expect(
    clippy::missing_errors_doc,
    reason = "every method fails in the ways the block names"
)]
impl Keys<'_> {
    /// Lists every signing key, the oldest first.
    pub async fn list(&self) -> Result<List<Key>, Error> {
        let call = self.client.call(Method::GET, &["keys"])?;

        self.client.fetch(call).await
    }

    /// Starts a rotation, or takes the next step of one when it is due, and returns every
    /// key as it is now.
    pub async fn rotate(&self) -> Result<List<Key>, Error> {
        let call = self.client.call(Method::POST, &["keys", "rotate"])?;

        self.client.fetch(call).await
    }
}
