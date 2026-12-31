//! The applications that sign people in or act for themselves.
//!
//! [`Registration`] is such an application. [`crate::Client`] is this crate's own client of
//! the API.

use std::time::Duration;

use reqwest::Method;
use serde_json::Value;
use time::OffsetDateTime;

use crate::client::Client;
use crate::page::List;
use crate::page::Page;
use crate::problem::Error;

/// Whether an application can keep a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// It runs on a server and has a secret.
    Confidential,

    /// It runs where users can read it, such as a browser or a phone.
    Public,
}

/// A way to get tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grant {
    /// A person signs in, and the application trades a code.
    AuthorizationCode,

    /// The application goes on with a login.
    RefreshToken,

    /// The application acts for itself.
    ClientCredentials,

    /// A service trades the token it was called with for one for another API.
    #[serde(rename = "urn:ietf:params:oauth:grant-type:token-exchange")]
    TokenExchange,

    /// A device shows a code, and a person approves it on another one.
    #[serde(rename = "urn:ietf:params:oauth:grant-type:device_code")]
    DeviceCode,
}

/// The algorithm the tokens of an application are signed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Algorithm {
    /// ECDSA with P-256, the default.
    Es256,

    /// RSA, for applications that know nothing else.
    Rs256,
}

/// An application that is registered, without its secret.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Registration {
    /// The `client_id`. For an application that nobody registered it is the address of the
    /// document that describes it.
    pub id: String,

    /// Whether an administrator registered it. Of the others, only the groups and the second
    /// factor can change.
    pub registered: bool,

    /// What the consent page shows.
    pub name: String,

    /// Whether it can keep a secret.
    pub kind: Kind,

    /// Where a login may send its answer.
    pub redirect_uris: Vec<String>,

    /// Where a logout may send the browser.
    pub post_logout_redirect_uris: Vec<String>,

    /// Where Identity tells it that a session it had a login in has ended, or `None`.
    pub backchannel_logout_uri: Option<String>,

    /// The scopes it may ask for.
    pub scopes: Vec<String>,

    /// How it may get tokens.
    pub grants: Vec<Grant>,

    /// The algorithm of its tokens.
    pub signing_algorithm: Algorithm,

    /// Whether its users are not asked for consent.
    pub trusted: bool,

    /// Whether a login for it needs a second factor.
    pub requires_second_factor: bool,

    /// The ids of the groups whose members may use it, or `None` when everyone may. An empty
    /// list lets in nobody.
    pub groups: Option<Vec<String>>,

    /// When the secret before the current one stops working, or `None` when only one works.
    #[serde(with = "time::serde::rfc3339::option")]
    pub old_secret_expires_at: Option<OffsetDateTime>,

    /// When it was registered.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,

    /// When it changed last.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// An application to register.
///
/// # Examples
///
/// ```
/// use identity_client::clients;
///
/// let wiki = clients::Create::new("Wiki", clients::Kind::Confidential)
///     .redirect_uri("https://wiki.example.com/callback")
///     .scope("openid")
///     .scope("email")
///     .grant(clients::Grant::AuthorizationCode)
///     .grant(clients::Grant::RefreshToken)
///     .trusted(true);
/// # let _ = wiki;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Create {
    /// The `client_id`, or nothing to have one made.
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,

    /// What the consent page shows.
    name: String,

    /// Whether it can keep a secret.
    kind: Kind,

    /// Where a login may send its answer.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    redirect_uris: Vec<String>,

    /// Where a logout may send the browser.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    post_logout_redirect_uris: Vec<String>,

    /// Where to tell it that a session has ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    backchannel_logout_uri: Option<String>,

    /// The scopes it may ask for.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scopes: Vec<String>,

    /// How it may get tokens.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    grants: Vec<Grant>,

    /// The algorithm of its tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_algorithm: Option<Algorithm>,

    /// Whether its users are not asked for consent.
    #[serde(skip_serializing_if = "Option::is_none")]
    trusted: Option<bool>,

    /// Whether a login for it needs a second factor.
    #[serde(skip_serializing_if = "Option::is_none")]
    requires_second_factor: Option<bool>,

    /// The ids of the groups whose members may use it.
    #[serde(skip_serializing_if = "Option::is_none")]
    groups: Option<Vec<String>>,
}

/// Provides building an application. A list setting adds one entry for each call.
impl Create {
    /// Starts an application with the name the consent page shows.
    pub fn new(name: impl Into<String>, kind: Kind) -> Self {
        Self {
            id: None,
            name: name.into(),
            kind,
            redirect_uris: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            scopes: Vec::new(),
            grants: Vec::new(),
            signing_algorithm: None,
            trusted: None,
            requires_second_factor: None,
            groups: None,
        }
    }

    /// Picks the `client_id`. Without it the server makes one.
    #[must_use]
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());

        self
    }

    /// Adds an address a login may send its answer to.
    #[must_use]
    pub fn redirect_uri(mut self, uri: impl Into<String>) -> Self {
        self.redirect_uris.push(uri.into());

        self
    }

    /// Adds an address a logout may send the browser to.
    #[must_use]
    pub fn post_logout_redirect_uri(mut self, uri: impl Into<String>) -> Self {
        self.post_logout_redirect_uris.push(uri.into());

        self
    }

    /// Sets where Identity tells it that a session it had a login in has ended.
    #[must_use]
    pub fn backchannel_logout_uri(mut self, uri: impl Into<String>) -> Self {
        self.backchannel_logout_uri = Some(uri.into());

        self
    }

    /// Adds a scope the application may ask for.
    #[must_use]
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scopes.push(scope.into());

        self
    }

    /// Adds a way to get tokens. An application needs one at least.
    #[must_use]
    pub fn grant(mut self, grant: Grant) -> Self {
        self.grants.push(grant);

        self
    }

    /// Sets the algorithm of its tokens. The default is [`Algorithm::Es256`].
    #[must_use]
    pub fn signing_algorithm(mut self, algorithm: Algorithm) -> Self {
        self.signing_algorithm = Some(algorithm);

        self
    }

    /// Signs users in without asking them for consent, for an application of your own.
    #[must_use]
    pub fn trusted(mut self, trusted: bool) -> Self {
        self.trusted = Some(trusted);

        self
    }

    /// Says whether a login for it needs a second factor.
    #[must_use]
    pub fn requires_second_factor(mut self, required: bool) -> Self {
        self.requires_second_factor = Some(required);

        self
    }

    /// Lets in only the members of these groups, by their ids. An empty list lets in
    /// nobody. Without it everyone may use the application.
    #[must_use]
    pub fn groups(mut self, ids: Vec<String>) -> Self {
        self.groups = Some(ids);

        self
    }
}

/// What to change about an application. What is not set stays as it is, and a list takes
/// the place of the one before it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Update {
    /// The new name.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,

    /// The new addresses for a login.
    #[serde(skip_serializing_if = "Option::is_none")]
    redirect_uris: Option<Vec<String>>,

    /// The new addresses for a logout.
    #[serde(skip_serializing_if = "Option::is_none")]
    post_logout_redirect_uris: Option<Vec<String>>,

    /// Where to tell it that a session has ended. `Value::Null` stops that.
    #[serde(skip_serializing_if = "Option::is_none")]
    backchannel_logout_uri: Option<Value>,

    /// The new scopes.
    #[serde(skip_serializing_if = "Option::is_none")]
    scopes: Option<Vec<String>>,

    /// The new ways to get tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    grants: Option<Vec<Grant>>,

    /// The new algorithm of its tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_algorithm: Option<Algorithm>,

    /// Whether its users are not asked for consent.
    #[serde(skip_serializing_if = "Option::is_none")]
    trusted: Option<bool>,

    /// Whether a login for it needs a second factor.
    #[serde(skip_serializing_if = "Option::is_none")]
    requires_second_factor: Option<bool>,

    /// The ids of the groups whose members may use it. `Value::Null` lets everyone in.
    #[serde(skip_serializing_if = "Option::is_none")]
    groups: Option<Value>,
}

/// Provides building a change.
impl Update {
    /// Starts a change that changes nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the name the consent page shows.
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());

        self
    }

    /// Replaces the addresses a login may send its answer to.
    #[must_use]
    pub fn redirect_uris(mut self, uris: Vec<String>) -> Self {
        self.redirect_uris = Some(uris);

        self
    }

    /// Replaces the addresses a logout may send the browser to.
    #[must_use]
    pub fn post_logout_redirect_uris(mut self, uris: Vec<String>) -> Self {
        self.post_logout_redirect_uris = Some(uris);

        self
    }

    /// Sets where Identity tells it that a session it had a login in has ended.
    #[must_use]
    pub fn backchannel_logout_uri(mut self, uri: impl Into<String>) -> Self {
        self.backchannel_logout_uri = Some(Value::from(uri.into()));

        self
    }

    /// Stops telling it that a session has ended.
    #[must_use]
    pub fn without_backchannel_logout(mut self) -> Self {
        self.backchannel_logout_uri = Some(Value::Null);

        self
    }

    /// Replaces the scopes the application may ask for.
    #[must_use]
    pub fn scopes(mut self, scopes: Vec<String>) -> Self {
        self.scopes = Some(scopes);

        self
    }

    /// Replaces the ways to get tokens.
    #[must_use]
    pub fn grants(mut self, grants: Vec<Grant>) -> Self {
        self.grants = Some(grants);

        self
    }

    /// Sets the algorithm of its tokens.
    #[must_use]
    pub fn signing_algorithm(mut self, algorithm: Algorithm) -> Self {
        self.signing_algorithm = Some(algorithm);

        self
    }

    /// Says whether its users are not asked for consent.
    #[must_use]
    pub fn trusted(mut self, trusted: bool) -> Self {
        self.trusted = Some(trusted);

        self
    }

    /// Says whether a login for it needs a second factor.
    #[must_use]
    pub fn requires_second_factor(mut self, required: bool) -> Self {
        self.requires_second_factor = Some(required);

        self
    }

    /// Lets in only the members of these groups, by their ids. An empty list lets in
    /// nobody.
    #[must_use]
    pub fn groups(mut self, ids: Vec<String>) -> Self {
        self.groups = Some(Value::from(ids));

        self
    }

    /// Lets everyone in.
    #[must_use]
    pub fn for_everyone(mut self) -> Self {
        self.groups = Some(Value::Null);

        self
    }
}

/// An application that was just registered.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Created {
    /// The application.
    pub client: Registration,

    /// Its secret, or `None` for a public one. No other answer has it.
    pub secret: Option<String>,
}

/// The body that replaces a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
struct SecretCreate {
    /// How many seconds the old secret goes on working.
    keep_old_for: u64,
}

/// A new secret.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Secret {
    /// The secret. No other answer has it.
    pub secret: String,
}

/// The applications of a deployment. [`Client::clients`] leads here.
#[derive(Clone, Copy)]
pub struct Clients<'a> {
    /// The client that sends the calls.
    pub(crate) client: &'a Client,
}

/// Provides one method for each operation. Every one returns [`Error`] when the call fails.
#[expect(
    clippy::missing_errors_doc,
    reason = "every method fails in the ways the block names"
)]
impl Clients<'_> {
    /// Lists the applications, in the order of their ids.
    pub async fn list(&self, page: &Page) -> Result<List<Registration>, Error> {
        let call = self.client.call(Method::GET, &["clients"])?;

        self.client.fetch(call.query(page)).await
    }

    /// Lists only the applications that an administrator registered, or with `false` only the
    /// others.
    pub async fn list_registered(
        &self,
        registered: bool,
        page: &Page,
    ) -> Result<List<Registration>, Error> {
        let call = self.client.call(Method::GET, &["clients"])?;
        let call = call.query(page).query(&[("registered", registered)]);

        self.client.fetch(call).await
    }

    /// Registers an application. The secret of a confidential one is in this answer and
    /// nowhere else.
    pub async fn create(&self, client: &Create) -> Result<Created, Error> {
        let call = self.client.call(Method::POST, &["clients"])?;

        self.client.fetch(call.body(client)).await
    }

    /// Reads an application.
    pub async fn get(&self, id: &str) -> Result<Registration, Error> {
        let call = self.client.call(Method::GET, &["clients", id])?;

        self.client.fetch(call).await
    }

    /// Changes an application, and returns it as it is now.
    pub async fn update(&self, id: &str, changes: &Update) -> Result<Registration, Error> {
        let call = self.client.call(Method::PATCH, &["clients", id])?;

        self.client.fetch(call.body(changes)).await
    }

    /// Deletes an application with its tokens and consents. It cannot be undone.
    pub async fn delete(&self, id: &str) -> Result<(), Error> {
        let call = self.client.call(Method::DELETE, &["clients", id])?;

        self.client.run(call).await
    }

    /// Replaces the secret of an application. The old one goes on working for `keep_old_for`,
    /// at most seven days. With [`Duration::ZERO`] it stops at once, which is what a secret
    /// that leaked needs.
    pub async fn rotate_secret(&self, id: &str, keep_old_for: Duration) -> Result<Secret, Error> {
        let call = self.client.call(Method::POST, &["clients", id, "secret"])?;
        let keep_old_for = keep_old_for.as_secs();

        self.client
            .fetch(call.body(&SecretCreate { keep_old_for }))
            .await
    }

    /// Ends the secret before the current one, once every copy of a service has the new one.
    pub async fn end_old_secret(&self, id: &str) -> Result<(), Error> {
        let path = ["clients", id, "old-secret"];
        let call = self.client.call(Method::DELETE, &path)?;

        self.client.run(call).await
    }
}
