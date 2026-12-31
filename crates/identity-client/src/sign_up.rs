//! Who can make an account without an invitation.

use reqwest::Method;

use crate::client::Client;
use crate::problem::Error;

/// Who can make an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Only people who are invited.
    Closed,

    /// Anyone with an address at one of the domains.
    Domains,

    /// Anyone with an address.
    Open,
}

/// Who can make an account in a deployment.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Policy {
    /// Who can.
    pub mode: Mode,

    /// The domains, which are also kept while the mode is another one.
    pub domains: Vec<String>,

    /// Whether the deployment was started with it, so that no call changes it.
    pub fixed: bool,
}

/// What to change. What is not set stays as it is.
///
/// # Examples
///
/// ```
/// use identity_client::sign_up;
///
/// let changes = sign_up::Update::new()
///     .mode(sign_up::Mode::Domains)
///     .domains(["example.com"]);
/// # let _ = changes;
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[must_use]
pub struct Update {
    /// Who can from now on.
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<Mode>,

    /// The domains from now on.
    #[serde(skip_serializing_if = "Option::is_none")]
    domains: Option<Vec<String>>,
}

/// Provides the changes.
impl Update {
    /// Changes nothing yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets who can make an account.
    pub fn mode(mut self, mode: Mode) -> Self {
        self.mode = Some(mode);

        self
    }

    /// Sets the domains, in place of the ones before.
    pub fn domains(mut self, domains: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.domains = Some(domains.into_iter().map(Into::into).collect());

        self
    }
}

/// The sign-up of a deployment. [`Client::sign_up`] leads here.
#[derive(Clone, Copy)]
pub struct SignUp<'a> {
    /// The client that sends the calls.
    pub(crate) client: &'a Client,
}

/// Provides one method for each operation. Every one returns [`Error`] when the call fails.
#[expect(
    clippy::missing_errors_doc,
    reason = "every method fails in the ways the block names"
)]
impl SignUp<'_> {
    /// Reads who can make an account.
    pub async fn get(&self) -> Result<Policy, Error> {
        let call = self.client.call(Method::GET, &["sign-up"])?;

        self.client.fetch(call).await
    }

    /// Changes who can make an account, from the next request on.
    pub async fn update(&self, changes: &Update) -> Result<Policy, Error> {
        let call = self.client.call(Method::PATCH, &["sign-up"])?;

        self.client.fetch(call.body(changes)).await
    }
}
