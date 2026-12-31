//! The webhooks: servers that hear what happens here.
//!
//! An administrator says which events go to which address. [`crate::event`] puts a call in the
//! queue of [`crate::deliver`] for each one that asked for an event, in the transaction that
//! writes the event. [`request`] then makes the call, in the format of
//! [Standard Webhooks](https://www.standardwebhooks.com), so that a receiver can check it with a
//! library that exists already.
//!
//! A call has the event as the audit log has it, with ids and without the names of people. The
//! receiver reads what else it needs from the API.

use axum::http;
use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::api;
use crate::change;
use crate::config;
use crate::deliver;
use crate::event;
use crate::outbound;
use crate::secret;
use crate::server;
use crate::store;

/// The most characters a name may have.
const MAX_NAME: usize = 64;

/// The most characters an address may have.
const MAX_ADDRESS: usize = 2048;

/// How long calls are signed with the old secret as well after it was replaced, in seconds.
const OLD_SECRET_LIFE: i64 = 24 * 60 * 60;

/// Puts a call in the queue for every webhook that wants to hear of an event. `?1` is the id of
/// the event and `?2` its kind. It writes nothing when there is none, or when the call waits
/// already.
pub(crate) const QUEUE_EVENT: &str = sql!(
    "INSERT OR IGNORE INTO deliveries (id, kind, receiver, subject)
    SELECT 'webhook:' || ?1 || ':' || id, 'webhook', id, ?1 FROM webhooks
    WHERE is_enabled = 1 AND (events IS NULL OR ?2 IN (SELECT value FROM json_each(events)))"
);

/// Notes how a call went. `?1` is the id of the webhook, `?2` the time and `?3` the status.
pub(crate) const NOTE_CALL: &str =
    sql!("UPDATE webhooks SET last_call_at = ?2, last_call_status = ?3 WHERE id = ?1");

/// Why a webhook could not be read, written or called.
///
/// # Examples
///
/// ```
/// use identity::change;
/// use identity::webhook;
///
/// let error = webhook::Error::from(change::InvalidError::new("name", "is empty"));
///
/// assert_eq!(error.to_string(), "`name` is empty");
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A field cannot have this value.
    #[error(transparent)]
    Invalid(#[from] change::InvalidError),

    /// The secret could not be made, sealed or opened.
    #[error(transparent)]
    Secret(#[from] secret::Error),

    /// The store refused a statement or could not be reached.
    #[error("reading or writing a webhook")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// What an administrator decides about a webhook, and can change.
///
/// # Examples
///
/// ```
/// let choices = identity::webhook::Choices::new("Chat", "https://chat.example.com/hook");
///
/// assert!(choices.is_enabled);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choices {
    /// What it is called in the console.
    pub name: String,

    /// Where the calls go.
    pub address: String,

    /// The kinds of events it hears of. `None` means all of them, also those of later versions.
    pub events: Option<Vec<String>>,

    /// Whether it is called at all.
    pub is_enabled: bool,
}

/// Provides the usual start and the check.
impl Choices {
    /// Starts with every event, turned on.
    ///
    /// # Examples
    ///
    /// ```
    /// let choices = identity::webhook::Choices::new("Chat", "https://chat.example.com/hook");
    ///
    /// assert!(choices.events.is_none());
    /// ```
    pub fn new(name: impl Into<String>, address: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            address: address.into(),
            events: None,
            is_enabled: true,
        }
    }

    /// Checks every choice and returns them as they are stored.
    fn checked(
        mut self,
        client: &outbound::Client,
    ) -> std::result::Result<Self, change::InvalidError> {
        self.name = change::check_text("name", &self.name, MAX_NAME)?;
        self.address = change::check_text("address", &self.address, MAX_ADDRESS)?;

        outbound::check(&self.address, client.allows_http())
            .map_err(|error| change::InvalidError::new("address", error.to_string()))?;

        self.events = self.events.map(check_events).transpose()?;

        Ok(self)
    }

    /// Returns the kinds as the column has them.
    fn stored_events(&self) -> Option<String> {
        self.events
            .as_ref()
            .map(|events| serde_json::json!(events).to_string())
    }
}

/// Checks that every kind exists, and sorts them without repeating one.
fn check_events(mut events: Vec<String>) -> std::result::Result<Vec<String>, change::InvalidError> {
    let invalid = |reason: String| change::InvalidError::new("events", reason);

    if events.is_empty() {
        return Err(invalid("must have one at least, or be null".to_owned()));
    }

    if let Some(unknown) = events.iter().find(|kind| !event::Kind::exists(kind)) {
        return Err(invalid(format!("has `{unknown}`, which is no kind")));
    }

    events.sort_unstable();
    events.dedup();

    Ok(events)
}

/// A webhook, as the store holds it.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::webhook::Error> {
/// for webhook in identity::webhook::all(store).await? {
///     println!("{} at {}", webhook.choices.name, webhook.choices.address);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Webhook {
    /// The id, a UUID version 7.
    pub id: String,

    /// What the administrator decided.
    pub choices: Choices,

    /// When it was called last, in Unix seconds.
    pub last_call_at: Option<i64>,

    /// The status it answered with then, or `None` when there was no answer.
    pub last_call_status: Option<i64>,

    /// When it was added, in Unix seconds.
    pub created_at: i64,

    /// When it changed last, in Unix seconds.
    pub updated_at: i64,

    /// What its calls are signed with, sealed.
    sealed_secret: Vec<u8>,

    /// The secret before that one, sealed.
    sealed_old_secret: Option<Vec<u8>>,

    /// When the old secret is not used any more, in Unix seconds.
    old_secret_expires_at: Option<i64>,
}

/// Reads a webhook from its columns.
impl From<&mut hiqlite::Row<'_>> for Webhook {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        let events: Option<String> = row.get("events");
        let is_enabled: i64 = row.get("is_enabled");

        Self {
            id: row.get("id"),
            choices: Choices {
                name: row.get("name"),
                address: row.get("address"),
                // Only this module writes the column, and it writes a list of names.
                events: events.map(|list| serde_json::from_str(&list).unwrap_or_default()),
                is_enabled: is_enabled != 0,
            },
            last_call_at: row.get("last_call_at"),
            last_call_status: row.get("last_call_status"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
            sealed_secret: row.get("sealed_secret"),
            sealed_old_secret: row.get("sealed_old_secret"),
            old_secret_expires_at: row.get("old_secret_expires_at"),
        }
    }
}

/// Provides signing a call.
impl Webhook {
    /// Returns the signatures of a call: one with the secret, and one more with the old one
    /// while it is still used.
    fn signatures(
        &self,
        settings: &config::Settings,
        id: &str,
        now: i64,
        body: &str,
    ) -> Result<String> {
        let old = self
            .sealed_old_secret
            .as_ref()
            .filter(|_| self.old_secret_expires_at.is_some_and(|end| end > now));
        let context = seal_context(&self.id);
        let mut signatures = Vec::new();

        for sealed in std::iter::once(&self.sealed_secret).chain(old) {
            let opened = secret::open(&settings.master_key, &context, sealed)?;

            signatures.push(secret::Hook::from_opened(&opened).sign(id, now, body)?);
        }

        Ok(signatures.join(" "))
    }

    /// Makes a call with a body that is signed.
    fn call(
        &self,
        settings: &config::Settings,
        id: &str,
        body: &serde_json::Value,
    ) -> Result<outbound::Request> {
        let now = store::now();
        let body = body.to_string();
        let signatures = self.signatures(settings, id, now, &body)?;

        let request = outbound::Request::post_json(self.choices.address.clone(), body)
            .header(http::HeaderName::from_static("webhook-id"), id)
            .header(
                http::HeaderName::from_static("webhook-timestamp"),
                now.to_string(),
            )
            .header(
                http::HeaderName::from_static("webhook-signature"),
                signatures,
            );

        Ok(request)
    }
}

/// Returns the context that both secrets of a webhook are sealed under.
pub(crate) fn seal_context(id: &str) -> String {
    format!("webhook:{id}")
}

/// A webhook that was just added, with its secret.
///
/// # Examples
///
/// ```no_run
/// # fn run(created: &identity::webhook::Created) {
/// println!("give the receiver {}", created.secret.expose());
/// # }
/// ```
#[derive(Debug)]
pub struct Created {
    /// The webhook.
    pub webhook: Webhook,

    /// The secret, which is not shown again.
    pub secret: secret::Hook,
}

/// Adds a webhook.
///
/// # Errors
///
/// Returns [`Error::Invalid`] for a field that cannot have its value, [`Error::Secret`] when
/// the system has no randomness, and [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(state: &identity::server::State) -> Result<(), identity::webhook::Error> {
/// use identity::webhook;
///
/// let choices = webhook::Choices::new("Chat", "https://chat.example.com/hook");
/// let created = webhook::create(state, choices, 0).await?;
///
/// println!("give the receiver {}", created.secret.expose());
/// # Ok(())
/// # }
/// ```
pub async fn create(state: &server::State, choices: Choices, now: i64) -> Result<Created> {
    let choices = choices.checked(state.outbound())?;
    let id = uuid::Uuid::now_v7().to_string();
    let secret = secret::Hook::generate()?;
    let master_key = &state.settings().master_key;

    let webhook = Webhook {
        sealed_secret: secret::seal(master_key, &seal_context(&id), secret.bytes())?,
        id,
        choices,
        last_call_at: None,
        last_call_status: None,
        created_at: now,
        updated_at: now,
        sealed_old_secret: None,
        old_secret_expires_at: None,
    };

    let insert = sql!(
        "INSERT INTO webhooks
            (id, name, address, events, is_enabled, sealed_secret, created_at, updated_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)"
    );

    let parameters = params!(
        webhook.id.clone(),
        webhook.choices.name.clone(),
        webhook.choices.address.clone(),
        webhook.choices.stored_events(),
        i64::from(webhook.choices.is_enabled),
        webhook.sealed_secret.clone(),
        now
    );

    state
        .store()
        .client()
        .execute(insert, parameters)
        .await
        .map_err(Error::Store)?;

    Ok(Created { webhook, secret })
}

/// Changes a webhook that was just read, and returns it as it is now, or `None` when it is
/// gone.
///
/// # Errors
///
/// Returns [`Error::Invalid`] for a field that cannot have its value, and [`Error::Store`] when
/// the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(
/// #     state: &identity::server::State,
/// #     webhook: identity::webhook::Webhook,
/// # ) -> Result<(), identity::webhook::Error> {
/// use identity::webhook;
///
/// let choices = webhook::Choices {
///     is_enabled: false,
///     ..webhook.choices.clone()
/// };
///
/// webhook::update(state, webhook, choices, 0).await?;
/// # Ok(())
/// # }
/// ```
pub async fn update(
    state: &server::State,
    mut webhook: Webhook,
    choices: Choices,
    now: i64,
) -> Result<Option<Webhook>> {
    let choices = choices.checked(state.outbound())?;

    let update = sql!(
        "UPDATE webhooks
        SET name = ?2, address = ?3, events = ?4, is_enabled = ?5, updated_at = ?6
        WHERE id = ?1"
    );

    let parameters = params!(
        webhook.id.clone(),
        choices.name.clone(),
        choices.address.clone(),
        choices.stored_events(),
        i64::from(choices.is_enabled),
        now
    );

    let updated = state
        .store()
        .client()
        .execute(update, parameters)
        .await
        .map_err(Error::Store)?;

    webhook.choices = choices;
    webhook.updated_at = now;

    Ok((updated == 1).then_some(webhook))
}

/// Gives a webhook a new secret and returns it, or `None` when there is no such webhook. Calls
/// are signed with the old one as well for a day.
///
/// # Errors
///
/// Returns [`Error::Secret`] when the system has no randomness, and [`Error::Store`] when the
/// write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(state: &identity::server::State, id: &str) -> Result<(), identity::webhook::Error> {
/// let secret = identity::webhook::rotate_secret(state, id, identity::store::now()).await?;
/// # let _ = secret;
/// # Ok(())
/// # }
/// ```
pub async fn rotate_secret(
    state: &server::State,
    id: &str,
    now: i64,
) -> Result<Option<secret::Hook>> {
    let secret = secret::Hook::generate()?;
    let master_key = &state.settings().master_key;
    let sealed = secret::seal(master_key, &seal_context(id), secret.bytes())?;

    let update = sql!(
        "UPDATE webhooks
        SET sealed_old_secret = sealed_secret, old_secret_expires_at = ?3, sealed_secret = ?2,
            updated_at = ?4
        WHERE id = ?1"
    );

    let parameters = params!(id.to_owned(), sealed, now + OLD_SECRET_LIFE, now);
    let updated = state.store().client().execute(update, parameters).await;

    Ok((updated.map_err(Error::Store)? == 1).then_some(secret))
}

/// Returns a webhook, or `None` when there is none with this id.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::webhook::Error> {
/// assert!(identity::webhook::find(store, "nothing").await?.is_none());
/// # Ok(())
/// # }
/// ```
pub async fn find(store: &store::Store, id: &str) -> Result<Option<Webhook>> {
    let query = sql!(
        "SELECT id, name, address, events, is_enabled, sealed_secret, sealed_old_secret,
            old_secret_expires_at, last_call_at, last_call_status, created_at, updated_at
        FROM webhooks WHERE id = ?1"
    );
    let found = store
        .client()
        .query_map_optional(query, params!(id.to_owned()));

    found.await.map_err(Error::Store)
}

/// Returns every webhook, in the order of their names. There are a few at most.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::webhook::Error> {
/// println!("{} webhooks", identity::webhook::all(store).await?.len());
/// # Ok(())
/// # }
/// ```
pub async fn all(store: &store::Store) -> Result<Vec<Webhook>> {
    let query = sql!(
        "SELECT id, name, address, events, is_enabled, sealed_secret, sealed_old_secret,
            old_secret_expires_at, last_call_at, last_call_status, created_at, updated_at
        FROM webhooks ORDER BY name COLLATE NOCASE, id"
    );
    let found = store.client().query_map(query, params!()).await;

    found.map_err(Error::Store)
}

/// Deletes a webhook, with the calls that it still had to get. Returns whether there was one.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::webhook::Error> {
/// assert!(!identity::webhook::delete(store, "nothing").await?);
/// # Ok(())
/// # }
/// ```
pub async fn delete(store: &store::Store, id: &str) -> Result<bool> {
    let delete = sql!("DELETE FROM webhooks WHERE id = ?1");
    let forget = sql!("DELETE FROM deliveries WHERE receiver = ?1 AND kind = 'webhook'");
    let statements = [
        (delete, params!(id.to_owned())),
        (forget, params!(id.to_owned())),
    ];
    let results = store.client().txn(statements).await.map_err(Error::Store)?;
    let deleted = results.into_iter().next().transpose();

    Ok(deleted.map_err(Error::Store)? == Some(1))
}

/// Makes the call that a delivery is about, or returns `None` when the webhook is gone or turned
/// off, or the event is so old that the cleanup removed it.
///
/// # Errors
///
/// Returns an error when the store cannot be read or the secret cannot be opened.
pub(crate) async fn request(
    state: &server::State,
    delivery: &deliver::Delivery,
) -> std::result::Result<Option<outbound::Request>, Box<dyn std::error::Error + Send + Sync>> {
    let store = state.store();
    let webhook = find(store, &delivery.receiver).await?;

    let Some(webhook) = webhook.filter(|webhook| webhook.choices.is_enabled) else {
        return Ok(None);
    };

    let Some(event) = event::find(store, &delivery.subject).await? else {
        return Ok(None);
    };

    let body = serde_json::json!({
        "type": event.kind,
        "timestamp": api::Time(event.created_at),
        "data": {
            "id": event.id,
            "kind": event.kind,
            "actor": event.actor,
            "subject": event.subject,
            "address": event.address,
            // Only `event::record` writes the column, and it writes an object.
            "details": serde_json::from_str::<serde_json::Value>(&event.details).unwrap_or_default(),
            "created_at": api::Time(event.created_at),
        },
    });

    Ok(Some(webhook.call(state.settings(), &event.id, &body)?))
}

/// Turns off a webhook whose receiver said that it is gone, and records that.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
pub(crate) async fn disable(state: &server::State, id: &str) -> Result<()> {
    let update = sql!(
        "UPDATE webhooks SET is_enabled = 0, updated_at = ?2 WHERE id = ?1 AND is_enabled = 1"
    );
    let parameters = params!(id.to_owned(), store::now());
    let updated = state.store().client().execute(update, parameters).await;

    if updated.map_err(Error::Store)? == 1 {
        let entry = event::Entry::new(event::Kind::WebhookDisabled).subject(id);

        event::record(state.store(), entry).await;
    }

    Ok(())
}

/// What came of a call that was made to try a webhook out.
///
/// # Examples
///
/// ```
/// let trial = identity::webhook::Trial { status: None, failure: Some("no answer".to_owned()) };
///
/// assert!(trial.status.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trial {
    /// The status of the answer, or `None` when there was none.
    pub status: Option<u16>,

    /// Why there was no answer.
    pub failure: Option<String>,
}

/// Calls a webhook at once, also one that is turned off, with a body of the type `test`.
///
/// # Errors
///
/// Returns [`Error::Secret`] when its secret cannot be opened, and [`Error::Store`] when the
/// result cannot be noted. A call that fails is no error.
///
/// # Examples
///
/// ```no_run
/// # async fn run(
/// #     state: &identity::server::State,
/// #     webhook: &identity::webhook::Webhook,
/// # ) -> Result<(), identity::webhook::Error> {
/// let trial = identity::webhook::test(state, webhook).await?;
///
/// println!("it answered with {:?}", trial.status);
/// # Ok(())
/// # }
/// ```
pub async fn test(state: &server::State, webhook: &Webhook) -> Result<Trial> {
    let now = store::now();
    let id = uuid::Uuid::now_v7().to_string();
    let body = serde_json::json!({ "type": "test", "timestamp": api::Time(now), "data": {} });
    let request = webhook.call(state.settings(), &id, &body)?;

    let trial = match state.outbound().send(request).await {
        Ok(answer) => Trial {
            status: Some(answer.status.as_u16()),
            failure: None,
        },
        Err(error) => Trial {
            status: None,
            failure: Some(error.to_string()),
        },
    };

    let parameters = params!(webhook.id.clone(), now, trial.status.map(i64::from));
    let noted = state.store().client().execute(NOTE_CALL, parameters).await;

    noted.map_err(Error::Store)?;

    Ok(trial)
}
