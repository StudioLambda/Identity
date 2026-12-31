//! The providers that people can sign in with, and the accounts there that do.

use reqwest::Method;
use time::OffsetDateTime;

use crate::client::Client;
use crate::page::List;
use crate::problem::Error;

/// How a provider is spoken to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// `OpenID` Connect.
    Openid,

    /// GitHub, or a GitHub Enterprise Server.
    Github,
}

/// A provider that people can sign in with.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Provider {
    /// The id of the provider.
    pub id: String,

    /// What the button on the login page says.
    pub name: String,

    /// How it is spoken to.
    pub kind: Kind,

    /// Its issuer, or the address of a GitHub.
    pub issuer: String,

    /// Who Identity is there.
    pub client_id: String,

    /// What it is asked for.
    pub scopes: Vec<String>,

    /// Whether somebody who has no account here gets one.
    pub creates_users: bool,

    /// The domains whose addresses get an account. None means all of them.
    pub domains: Vec<String>,

    /// Whether an address that it has verified finds the user who has it here.
    pub trusts_email: bool,

    /// The address to register there as the redirect URI.
    pub callback_url: String,

    /// How many accounts there are connected to a user here.
    pub connections: i64,

    /// When it was added.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,

    /// When it changed last.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// An account at a provider that signs a user in.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Connection {
    /// The id of the connection.
    pub id: String,

    /// The id of the provider.
    pub provider_id: String,

    /// The name of the provider.
    pub provider_name: String,

    /// The address or the name of the account there.
    pub label: String,

    /// When it was connected.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,

    /// When it signed the user in last.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

/// A provider to add.
///
/// # Examples
///
/// ```
/// use identity_client::providers;
///
/// let provider = providers::Create::new("Google", "client-id", "client-secret")
///     .issuer("https://accounts.google.com")
///     .creates_users(true)
///     .domains(["example.com"]);
/// # let _ = provider;
/// ```
#[derive(Clone, serde::Serialize)]
#[must_use]
pub struct Create {
    /// The secret of the client. It has to be there, unlike in a change.
    client_secret: String,

    /// How it is spoken to.
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<Kind>,

    /// Its issuer.
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,

    /// The rest, which can also change later.
    #[serde(flatten)]
    choices: Update,
}

/// Provides the optional facts.
impl Create {
    /// Describes an `OpenID` Connect provider with the client that Identity is there.
    pub fn new(
        name: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        Self {
            client_secret: client_secret.into(),
            kind: None,
            issuer: None,
            choices: Update::new().name(name).client_id(client_id),
        }
    }

    /// Sets how it is spoken to.
    pub fn kind(mut self, kind: Kind) -> Self {
        self.kind = Some(kind);

        self
    }

    /// Sets its issuer, or the address of a GitHub Enterprise Server.
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());

        self
    }

    /// Sets what to ask it for.
    pub fn scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.choices = self.choices.scopes(scopes);

        self
    }

    /// Sets whether somebody who has no account here gets one.
    pub fn creates_users(mut self, creates_users: bool) -> Self {
        self.choices = self.choices.creates_users(creates_users);

        self
    }

    /// Sets the domains whose addresses get an account.
    pub fn domains(mut self, domains: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.choices = self.choices.domains(domains);

        self
    }

    /// Sets whether an address that it has verified finds the user who has it here.
    pub fn trusts_email(mut self, trusts_email: bool) -> Self {
        self.choices = self.choices.trusts_email(trusts_email);

        self
    }
}

/// What to change about a provider. What is not set stays as it is.
///
/// # Examples
///
/// ```
/// let changes = identity_client::providers::Update::new().creates_users(false);
/// # let _ = changes;
/// ```
#[derive(Clone, Default, serde::Serialize)]
#[must_use]
pub struct Update {
    /// What the button says.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,

    /// Who Identity is there.
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,

    /// The new secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,

    /// What to ask it for.
    #[serde(skip_serializing_if = "Option::is_none")]
    scopes: Option<Vec<String>>,

    /// Whether somebody who has no account here gets one.
    #[serde(skip_serializing_if = "Option::is_none")]
    creates_users: Option<bool>,

    /// The domains whose addresses get an account.
    #[serde(skip_serializing_if = "Option::is_none")]
    domains: Option<Vec<String>>,

    /// Whether an address that it has verified finds the user who has it here.
    #[serde(skip_serializing_if = "Option::is_none")]
    trusts_email: Option<bool>,
}

/// Provides the changes.
impl Update {
    /// Changes nothing yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets what the button says.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());

        self
    }

    /// Sets who Identity is there.
    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());

        self
    }

    /// Sets the new secret.
    pub fn client_secret(mut self, client_secret: impl Into<String>) -> Self {
        self.client_secret = Some(client_secret.into());

        self
    }

    /// Sets what to ask it for.
    pub fn scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.scopes = Some(scopes.into_iter().map(Into::into).collect());

        self
    }

    /// Sets whether somebody who has no account here gets one.
    pub fn creates_users(mut self, creates_users: bool) -> Self {
        self.creates_users = Some(creates_users);

        self
    }

    /// Sets the domains whose addresses get an account.
    pub fn domains(mut self, domains: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.domains = Some(domains.into_iter().map(Into::into).collect());

        self
    }

    /// Sets whether an address that it has verified finds the user who has it here.
    pub fn trusts_email(mut self, trusts_email: bool) -> Self {
        self.trusts_email = Some(trusts_email);

        self
    }
}

/// The providers of a deployment. [`Client::providers`] leads here.
#[derive(Clone, Copy)]
pub struct Providers<'a> {
    /// The client that sends the calls.
    pub(crate) client: &'a Client,
}

/// Provides one method for each operation. Every one returns [`Error`] when the call fails.
#[expect(
    clippy::missing_errors_doc,
    reason = "every method fails in the ways the block names"
)]
impl Providers<'_> {
    /// Lists every provider, in the order of the buttons on the login page.
    pub async fn list(&self) -> Result<List<Provider>, Error> {
        let call = self.client.call(Method::GET, &["providers"])?;

        self.client.fetch(call).await
    }

    /// Adds a provider. Register the `callback_url` of the answer there.
    pub async fn create(&self, provider: &Create) -> Result<Provider, Error> {
        let call = self.client.call(Method::POST, &["providers"])?;

        self.client.fetch(call.body(provider)).await
    }

    /// Reads a provider.
    pub async fn get(&self, id: &str) -> Result<Provider, Error> {
        let call = self.client.call(Method::GET, &["providers", id])?;

        self.client.fetch(call).await
    }

    /// Changes a provider.
    pub async fn update(&self, id: &str, changes: &Update) -> Result<Provider, Error> {
        let call = self.client.call(Method::PATCH, &["providers", id])?;

        self.client.fetch(call.body(changes)).await
    }

    /// Deletes a provider with every connection to it.
    pub async fn delete(&self, id: &str) -> Result<(), Error> {
        let call = self.client.call(Method::DELETE, &["providers", id])?;

        self.client.run(call).await
    }
}
