//! What a deployment keeps about its users besides a name and an address.

use reqwest::Method;
use time::OffsetDateTime;

use crate::client::Client;
use crate::page::List;
use crate::problem::Error;

/// Something a deployment keeps about its users.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Attribute {
    /// The claim that carries it, and its scope unless it goes with `profile`.
    pub name: String,

    /// What an application learns, in words for the person who is asked.
    pub description: String,

    /// Whether an application gets it with the scope `profile`.
    pub with_profile: bool,

    /// When it was defined.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,

    /// When it changed last.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// An attribute to define.
///
/// # Examples
///
/// ```
/// use identity_client::attributes;
///
/// let department = attributes::Create::new("department", "See your department");
/// let nickname = attributes::Create::new("nickname", "See your nickname").with_profile(true);
/// # let _ = (department, nickname);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Create {
    /// The name, which never changes.
    name: String,

    /// What an application learns.
    description: String,

    /// Whether it goes with `profile`.
    #[serde(skip_serializing_if = "Option::is_none")]
    with_profile: Option<bool>,
}

/// Provides building an attribute.
impl Create {
    /// Starts an attribute with its name, which never changes, and what an application learns.
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            with_profile: None,
        }
    }

    /// Says whether every application with the scope `profile` gets it, instead of the ones
    /// with a scope of its own. It never changes.
    #[must_use]
    pub fn with_profile(mut self, with_profile: bool) -> Self {
        self.with_profile = Some(with_profile);

        self
    }
}

/// What to change about an attribute. What is not set stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Update {
    /// The new description.
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
}

/// Provides building a change.
impl Update {
    /// Starts a change that changes nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets what an application learns, in words for the person who is asked.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());

        self
    }
}

/// The attributes of a deployment. [`Client::attributes`] leads here.
#[derive(Clone, Copy)]
pub struct Attributes<'a> {
    /// The client that sends the calls.
    pub(crate) client: &'a Client,
}

/// Provides one method for each operation. Every one returns [`Error`] when the call fails.
#[expect(
    clippy::missing_errors_doc,
    reason = "every method fails in the ways the block names"
)]
impl Attributes<'_> {
    /// Lists every attribute, in the order of their names.
    pub async fn list(&self) -> Result<List<Attribute>, Error> {
        let call = self.client.call(Method::GET, &["attributes"])?;

        self.client.fetch(call).await
    }

    /// Defines an attribute.
    pub async fn create(&self, attribute: &Create) -> Result<Attribute, Error> {
        let call = self.client.call(Method::POST, &["attributes"])?;

        self.client.fetch(call.body(attribute)).await
    }

    /// Reads an attribute.
    pub async fn get(&self, name: &str) -> Result<Attribute, Error> {
        let call = self.client.call(Method::GET, &["attributes", name])?;

        self.client.fetch(call).await
    }

    /// Changes an attribute, and returns it as it is now.
    pub async fn update(&self, name: &str, changes: &Update) -> Result<Attribute, Error> {
        let call = self.client.call(Method::PATCH, &["attributes", name])?;

        self.client.fetch(call.body(changes)).await
    }

    /// Deletes an attribute with every value of it. It cannot be undone.
    pub async fn delete(&self, name: &str) -> Result<(), Error> {
        let call = self.client.call(Method::DELETE, &["attributes", name])?;

        self.client.run(call).await
    }
}
