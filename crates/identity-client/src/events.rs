//! The audit log: who did what, and when.

use reqwest::Method;
use time::OffsetDateTime;

use crate::client::Client;
use crate::page::List;
use crate::page::Page;
use crate::problem::Error;

/// Something that happened.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Event {
    /// The id of the event.
    pub id: String,

    /// What happened, such as `login_failed`. New kinds are added over time.
    pub kind: String,

    /// The id of the user or the client who did it, when that is known.
    pub actor: Option<String>,

    /// The email address of that user or the name of that client, as it is now. `None` when
    /// they were deleted since.
    pub actor_name: Option<String>,

    /// The id of the user, client, group or key it was done to.
    pub subject: Option<String>,

    /// The same for the subject. A group has its name, and a key has none.
    pub subject_name: Option<String>,

    /// The IP address of the request, or an empty text.
    pub address: String,

    /// What else is known.
    pub details: serde_json::Map<String, serde_json::Value>,

    /// When it happened.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Which events to read. What is not set lets every event through.
///
/// # Examples
///
/// ```no_run
/// # async fn run(identity: &identity_client::Client) -> Result<(), identity_client::Error> {
/// use identity_client::Page;
/// use identity_client::events;
///
/// let failures = events::Filter::new().kind("login_failed");
/// let latest = identity.events().list(&failures, &Page::first()).await?;
/// # let _ = latest;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Filter {
    /// The name of a kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<String>,

    /// The id of who did it.
    #[serde(skip_serializing_if = "Option::is_none")]
    actor: Option<String>,

    /// The id of whom or what it was done to.
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<String>,

    /// The first moment.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    since: Option<OffsetDateTime>,

    /// The moment after the last one.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    until: Option<OffsetDateTime>,
}

/// Provides building a filter.
impl Filter {
    /// Starts a filter that lets every event through.
    pub fn new() -> Self {
        Self::default()
    }

    /// Keeps the events of one kind.
    #[must_use]
    pub fn kind(mut self, kind: impl Into<String>) -> Self {
        self.kind = Some(kind.into());

        self
    }

    /// Keeps what one user or client did.
    #[must_use]
    pub fn actor(mut self, id: impl Into<String>) -> Self {
        self.actor = Some(id.into());

        self
    }

    /// Keeps what was done to one user, client, group or key.
    #[must_use]
    pub fn subject(mut self, id: impl Into<String>) -> Self {
        self.subject = Some(id.into());

        self
    }

    /// Keeps the events at this moment or after it.
    #[must_use]
    pub fn since(mut self, moment: OffsetDateTime) -> Self {
        self.since = Some(moment);

        self
    }

    /// Keeps the events before this moment.
    #[must_use]
    pub fn until(mut self, moment: OffsetDateTime) -> Self {
        self.until = Some(moment);

        self
    }
}

/// The audit log of a deployment. [`Client::events`] leads here.
#[derive(Clone, Copy)]
pub struct Events<'a> {
    /// The client that sends the calls.
    pub(crate) client: &'a Client,
}

/// Provides reading the log.
impl Events<'_> {
    /// Lists the events a filter lets through, the newest first.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] when the call fails.
    pub async fn list(&self, filter: &Filter, page: &Page) -> Result<List<Event>, Error> {
        let call = self.client.call(Method::GET, &["events"])?;

        self.client.fetch(call.query(filter).query(page)).await
    }
}
