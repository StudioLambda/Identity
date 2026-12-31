//! The webhooks: the servers that hear what happens here.

use reqwest::Method;
use serde_json::Value;
use time::OffsetDateTime;

use crate::client::Client;
use crate::page::List;
use crate::problem::Error;

/// A webhook, without its secret.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Webhook {
    /// The id of the webhook.
    pub id: String,

    /// What it is called.
    pub name: String,

    /// Where the calls go.
    pub address: String,

    /// The kinds of events it hears of. `None` means all of them.
    pub events: Option<Vec<String>>,

    /// Whether it is called.
    pub enabled: bool,

    /// When it was called last.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_call_at: Option<OffsetDateTime>,

    /// The status it answered with then, or `None` when there was no answer.
    pub last_call_status: Option<i64>,

    /// When it was added.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,

    /// When it changed last.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// A webhook that was just added.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Created {
    /// The webhook.
    pub webhook: Webhook,

    /// What its calls are signed with. It is not shown again.
    pub secret: String,
}

/// The new secret of a webhook. It is not shown again.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Secret {
    /// What its calls are signed with from now on.
    pub secret: String,
}

/// What came of a test.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Trial {
    /// The status it answered with, or `None` when there was no answer.
    pub status: Option<u16>,

    /// Why there was no answer.
    pub failure: Option<String>,
}

/// A webhook to add. It hears of every event, unless [`Create::events`] says which.
///
/// # Examples
///
/// ```
/// use identity_client::webhooks;
///
/// let webhook = webhooks::Create::new("Chat", "https://chat.example.com/hooks/identity")
///     .events(["account_locked", "user_created"]);
/// # let _ = webhook;
/// ```
#[derive(Debug, Clone, serde::Serialize)]
#[must_use]
pub struct Create(Update);

/// Provides the optional facts.
impl Create {
    /// Describes a webhook that hears of every event.
    pub fn new(name: impl Into<String>, address: impl Into<String>) -> Self {
        Self(Update::new().name(name).address(address))
    }

    /// Sets the kinds of events it hears of.
    pub fn events(self, events: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self(self.0.events(events))
    }

    /// Sets whether it is called.
    pub fn enabled(self, enabled: bool) -> Self {
        Self(self.0.enabled(enabled))
    }
}

/// What to change about a webhook. What is not set stays as it is.
///
/// # Examples
///
/// ```
/// let changes = identity_client::webhooks::Update::new().enabled(false);
/// # let _ = changes;
/// ```
#[derive(Debug, Clone, Default, serde::Serialize)]
#[must_use]
pub struct Update {
    /// What it is called.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,

    /// Where the calls go.
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,

    /// The kinds of events, or `null` for all of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    events: Option<Value>,

    /// Whether it is called.
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
}

/// Provides the changes.
impl Update {
    /// Changes nothing yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets what it is called.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());

        self
    }

    /// Sets where the calls go.
    pub fn address(mut self, address: impl Into<String>) -> Self {
        self.address = Some(address.into());

        self
    }

    /// Sets the kinds of events it hears of.
    pub fn events(mut self, events: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let events: Vec<String> = events.into_iter().map(Into::into).collect();

        self.events = Some(Value::from(events));

        self
    }

    /// Has it hear of every event, also of the kinds that are added later.
    pub fn every_event(mut self) -> Self {
        self.events = Some(Value::Null);

        self
    }

    /// Sets whether it is called.
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = Some(enabled);

        self
    }
}

/// The webhooks of a deployment. [`Client::webhooks`] leads here.
#[derive(Clone, Copy)]
pub struct Webhooks<'a> {
    /// The client that sends the calls.
    pub(crate) client: &'a Client,
}

/// Provides one method for each operation. Every one returns [`Error`] when the call fails.
#[expect(
    clippy::missing_errors_doc,
    reason = "every method fails in the ways the block names"
)]
impl Webhooks<'_> {
    /// Lists every webhook, in the order of their names.
    pub async fn list(&self) -> Result<List<Webhook>, Error> {
        let call = self.client.call(Method::GET, &["webhooks"])?;

        self.client.fetch(call).await
    }

    /// Adds a webhook. Give the secret of the answer to the receiver.
    pub async fn create(&self, webhook: &Create) -> Result<Created, Error> {
        let call = self.client.call(Method::POST, &["webhooks"])?;

        self.client.fetch(call.body(webhook)).await
    }

    /// Reads a webhook.
    pub async fn get(&self, id: &str) -> Result<Webhook, Error> {
        let call = self.client.call(Method::GET, &["webhooks", id])?;

        self.client.fetch(call).await
    }

    /// Changes a webhook.
    pub async fn update(&self, id: &str, changes: &Update) -> Result<Webhook, Error> {
        let call = self.client.call(Method::PATCH, &["webhooks", id])?;

        self.client.fetch(call.body(changes)).await
    }

    /// Deletes a webhook, with the calls that still wait.
    pub async fn delete(&self, id: &str) -> Result<(), Error> {
        let call = self.client.call(Method::DELETE, &["webhooks", id])?;

        self.client.run(call).await
    }

    /// Gives a webhook a new secret. Calls are signed with the old one as well for a day.
    pub async fn rotate_secret(&self, id: &str) -> Result<Secret, Error> {
        let call = self
            .client
            .call(Method::POST, &["webhooks", id, "secret"])?;

        self.client.fetch(call).await
    }

    /// Calls a webhook once, right now, also when it is turned off.
    pub async fn test(&self, id: &str) -> Result<Trial, Error> {
        let call = self.client.call(Method::POST, &["webhooks", id, "test"])?;

        self.client.fetch(call).await
    }
}
