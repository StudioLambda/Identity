//! The APIs that accept the access tokens of a deployment, and the scopes they define.

use reqwest::Method;
use serde_json::Value;
use time::OffsetDateTime;

use crate::client::Client;
use crate::page::List;
use crate::page::Page;
use crate::problem::Error;

/// A scope that an API defines.
///
/// # Examples
///
/// ```
/// use identity_client::apis;
///
/// let read = apis::Scope::new("orders:read", "See your orders");
/// let refund = apis::Scope::new("orders:refund", "Give money back").groups(Vec::new());
/// # let _ = (read, refund);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Scope {
    /// The name, which is unique in the deployment.
    pub name: String,

    /// What it lets an application do, in words for the person who is asked.
    pub description: String,

    /// The ids of the groups whose members may hold it, or `None` when everyone may. An empty
    /// list lets nobody hold it.
    pub groups: Option<Vec<String>>,
}

/// Provides building a scope.
impl Scope {
    /// Makes a scope that everyone may hold.
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            groups: None,
        }
    }

    /// Lets only the members of these groups hold it, by their ids.
    #[must_use]
    pub fn groups(mut self, ids: Vec<String>) -> Self {
        self.groups = Some(ids);

        self
    }
}

/// An API that is registered.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Api {
    /// The id of the API.
    pub id: String,

    /// The `aud` of its tokens, and the `resource` of a request for one.
    pub identifier: String,

    /// What the consent page shows.
    pub name: String,

    /// The scopes it defines, in the order of their names.
    pub scopes: Vec<Scope>,

    /// The `client_id` that the API calls other APIs with, or `None` when it calls none.
    pub client_id: Option<String>,

    /// Whether applications that nobody registered may ask people for its scopes.
    pub allows_unregistered: bool,

    /// When it was registered.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,

    /// When it changed last.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// An API to register.
///
/// # Examples
///
/// ```
/// use identity_client::apis;
///
/// let orders = apis::Create::new("https://orders.example.com", "Orders")
///     .scope(apis::Scope::new("orders:read", "See your orders"));
/// # let _ = orders;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Create {
    /// The identifier.
    identifier: String,

    /// What the consent page shows.
    name: String,

    /// The scopes it defines.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scopes: Vec<Scope>,

    /// The client that it calls other APIs with.
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,

    /// Whether applications that nobody registered may ask people for its scopes.
    #[serde(skip_serializing_if = "Option::is_none")]
    allows_unregistered: Option<bool>,
}

/// Provides building an API.
impl Create {
    /// Starts an API with its identifier, which never changes, and its name.
    pub fn new(identifier: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            identifier: identifier.into(),
            name: name.into(),
            scopes: Vec::new(),
            client_id: None,
            allows_unregistered: None,
        }
    }

    /// Adds a scope.
    #[must_use]
    pub fn scope(mut self, scope: Scope) -> Self {
        self.scopes.push(scope);

        self
    }

    /// Sets the client that the API calls other APIs with, by its `client_id`.
    #[must_use]
    pub fn client_id(mut self, id: impl Into<String>) -> Self {
        self.client_id = Some(id.into());

        self
    }

    /// Says whether applications that nobody registered may ask people for its scopes. The default
    /// is no.
    #[must_use]
    pub fn allows_unregistered(mut self, allowed: bool) -> Self {
        self.allows_unregistered = Some(allowed);

        self
    }
}

/// What to change about an API. What is not set stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Update {
    /// The new name.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,

    /// Every scope from now on.
    #[serde(skip_serializing_if = "Option::is_none")]
    scopes: Option<Vec<Scope>>,

    /// The client from now on, or `null` for none.
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<Value>,

    /// Whether applications that nobody registered may ask people for its scopes.
    #[serde(skip_serializing_if = "Option::is_none")]
    allows_unregistered: Option<bool>,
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

    /// Replaces the scopes. One that is left out is deleted, and every application loses it.
    #[must_use]
    pub fn scopes(mut self, scopes: Vec<Scope>) -> Self {
        self.scopes = Some(scopes);

        self
    }

    /// Sets the client that the API calls other APIs with, by its `client_id`.
    #[must_use]
    pub fn client_id(mut self, id: impl Into<String>) -> Self {
        self.client_id = Some(Value::from(id.into()));

        self
    }

    /// Lets no client call other APIs for it.
    #[must_use]
    pub fn without_client(mut self) -> Self {
        self.client_id = Some(Value::Null);

        self
    }

    /// Says whether applications that nobody registered may ask people for its scopes. With
    /// `false`, the logins they have for it end.
    #[must_use]
    pub fn allows_unregistered(mut self, allowed: bool) -> Self {
        self.allows_unregistered = Some(allowed);

        self
    }
}

/// The APIs of a deployment. [`Client::apis`] leads here.
#[derive(Clone, Copy)]
pub struct Apis<'a> {
    /// The client that sends the calls.
    pub(crate) client: &'a Client,
}

/// Provides one method for each operation. Every one returns [`Error`] when the call fails.
#[expect(
    clippy::missing_errors_doc,
    reason = "every method fails in the ways the block names"
)]
impl Apis<'_> {
    /// Lists the APIs, in the order they were registered.
    pub async fn list(&self, page: &Page) -> Result<List<Api>, Error> {
        let call = self.client.call(Method::GET, &["apis"])?;

        self.client.fetch(call.query(page)).await
    }

    /// Registers an API.
    pub async fn create(&self, api: &Create) -> Result<Api, Error> {
        let call = self.client.call(Method::POST, &["apis"])?;

        self.client.fetch(call.body(api)).await
    }

    /// Reads an API.
    pub async fn get(&self, id: &str) -> Result<Api, Error> {
        let call = self.client.call(Method::GET, &["apis", id])?;

        self.client.fetch(call).await
    }

    /// Changes an API, and returns it as it is now.
    pub async fn update(&self, id: &str, changes: &Update) -> Result<Api, Error> {
        let call = self.client.call(Method::PATCH, &["apis", id])?;

        self.client.fetch(call.body(changes)).await
    }

    /// Deletes an API with its scopes. Every login for it ends. It cannot be undone.
    pub async fn delete(&self, id: &str) -> Result<(), Error> {
        let call = self.client.call(Method::DELETE, &["apis", id])?;

        self.client.run(call).await
    }
}
