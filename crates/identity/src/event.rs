//! The audit log: who did what, and when.
//!
//! Whatever changes something, or decides who gets in, writes an [`Entry`] with
//! [`record`]. `GET /api/v1/events` reads them back.
//!
//! An event is written after the thing it is about, and a failure to write it is only
//! logged: a login must not fail because the log of logins did. So the log can miss an
//! event when an instance stops at the wrong moment, and it never tells of something that
//! did not happen.
//!
//! No event holds a secret, and none repeats what someone typed: people type their
//! password into the wrong field. A change says which fields changed and not to what.
//!
//! The cleanup removes events after [`crate::config::Settings::event_retention`].

use std::time::Duration;

use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::store;
use crate::webhook;

/// How often writing an event is tried again.
const RETRIES: usize = 10;

/// How long to wait before each of them. A new leader takes under half a second.
const RETRY_PAUSE: Duration = Duration::from_millis(200);

/// Why the events could not be read or written.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// The store refused a statement or could not be reached.
    #[error("reading or writing an event")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
type Result<T> = std::result::Result<T, Error>;

/// What happened. The names are part of the contract of the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A user signed in.
    LoginSucceeded,

    /// Someone tried to sign in and could not.
    LoginFailed,

    /// An account had too many failed logins in a row and has to wait.
    AccountLocked,

    /// A user signed out.
    LoggedOut,

    /// A client traded a code or its own secret for tokens. A refresh is not recorded: it
    /// goes on with a login that was, every few minutes.
    TokensGranted,

    /// A code or a refresh token was presented twice, so its login ended.
    RefreshReused,

    /// A user approved what a client asks for.
    ConsentGranted,

    /// A user approved the login of a device.
    DeviceApproved,

    /// A user refused the login of a device.
    DeviceRefused,

    /// A user was turned away from a client that is limited to groups they are not in.
    AccessDenied,

    /// A user was created.
    UserCreated,

    /// A user changed.
    UserUpdated,

    /// A user was deleted.
    UserDeleted,

    /// A one-time link was issued for a user.
    LinkIssued,

    /// A user set a password.
    PasswordSet,

    /// What a user had approved for a client was taken back.
    ConsentRevoked,

    /// A session of a user was ended by someone, or all of them were.
    SessionRevoked,

    /// A second factor was added to an account.
    FactorAdded,

    /// A second factor was removed from an account.
    FactorRemoved,

    /// A group was created.
    GroupCreated,

    /// A group was renamed.
    GroupUpdated,

    /// A group was deleted.
    GroupDeleted,

    /// A user joined a group.
    MemberAdded,

    /// A user left a group.
    MemberRemoved,

    /// A client was registered.
    ClientCreated,

    /// A client changed.
    ClientUpdated,

    /// A client was deleted.
    ClientDeleted,

    /// A client got a new secret.
    ClientSecretRotated,

    /// An API was registered.
    ApiCreated,

    /// An API or its scopes changed.
    ApiUpdated,

    /// An API was deleted.
    ApiDeleted,

    /// An attribute was defined.
    AttributeCreated,

    /// The description of an attribute changed.
    AttributeUpdated,

    /// An attribute was deleted, with every value.
    AttributeDeleted,

    /// A signing key was published to take over later.
    KeyPrepared,

    /// A signing key started to sign.
    KeyPromoted,

    /// A signing key was deleted.
    KeyDropped,

    /// A provider to sign in with was added.
    ProviderCreated,

    /// A provider changed.
    ProviderUpdated,

    /// A provider was deleted, with every connection to it.
    ProviderDeleted,

    /// An account at a provider signs a user in from now on.
    ConnectionAdded,

    /// An account at a provider does not sign its user in any more.
    ConnectionRemoved,

    /// Values were sealed again, because the master key is changed.
    SecretsResealed,

    /// The primary color or the logo changed.
    BrandUpdated,

    /// An administrator changed who can make an account.
    SignUpUpdated,

    /// A receiver of events was added.
    WebhookCreated,

    /// A receiver of events changed.
    WebhookUpdated,

    /// A receiver of events was deleted.
    WebhookDeleted,

    /// A receiver of events got a new secret.
    WebhookSecretRotated,

    /// A receiver said that it is gone, so it is called no more.
    WebhookDisabled,

    /// A message went out by email.
    EmailSent,

    /// The mail server did not take a message.
    EmailFailed,
}

/// Provides the name of each kind.
impl Kind {
    /// Every kind.
    pub(crate) const ALL: [Self; 52] = [
        Self::LoginSucceeded,
        Self::LoginFailed,
        Self::AccountLocked,
        Self::LoggedOut,
        Self::TokensGranted,
        Self::RefreshReused,
        Self::ConsentGranted,
        Self::AccessDenied,
        Self::DeviceApproved,
        Self::DeviceRefused,
        Self::UserCreated,
        Self::UserUpdated,
        Self::UserDeleted,
        Self::LinkIssued,
        Self::PasswordSet,
        Self::ConsentRevoked,
        Self::SessionRevoked,
        Self::FactorAdded,
        Self::FactorRemoved,
        Self::GroupCreated,
        Self::GroupUpdated,
        Self::GroupDeleted,
        Self::MemberAdded,
        Self::MemberRemoved,
        Self::ClientCreated,
        Self::ClientUpdated,
        Self::ClientDeleted,
        Self::ClientSecretRotated,
        Self::ApiCreated,
        Self::ApiUpdated,
        Self::ApiDeleted,
        Self::AttributeCreated,
        Self::AttributeUpdated,
        Self::AttributeDeleted,
        Self::KeyPrepared,
        Self::KeyPromoted,
        Self::KeyDropped,
        Self::ProviderCreated,
        Self::ProviderUpdated,
        Self::ProviderDeleted,
        Self::ConnectionAdded,
        Self::ConnectionRemoved,
        Self::SecretsResealed,
        Self::BrandUpdated,
        Self::SignUpUpdated,
        Self::WebhookCreated,
        Self::WebhookUpdated,
        Self::WebhookDeleted,
        Self::WebhookSecretRotated,
        Self::WebhookDisabled,
        Self::EmailSent,
        Self::EmailFailed,
    ];

    /// Tells whether an event can have this name.
    pub(crate) fn exists(name: &str) -> bool {
        Self::ALL.iter().any(|kind| kind.as_str() == name)
    }

    /// Returns the name in the store and in the API.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::LoginSucceeded => "login_succeeded",
            Self::LoginFailed => "login_failed",
            Self::AccountLocked => "account_locked",
            Self::LoggedOut => "logged_out",
            Self::TokensGranted => "tokens_granted",
            Self::RefreshReused => "refresh_reused",
            Self::ConsentGranted => "consent_granted",
            Self::DeviceApproved => "device_approved",
            Self::DeviceRefused => "device_refused",
            Self::AccessDenied => "access_denied",
            Self::UserCreated => "user_created",
            Self::UserUpdated => "user_updated",
            Self::UserDeleted => "user_deleted",
            Self::LinkIssued => "link_issued",
            Self::PasswordSet => "password_set",
            Self::ConsentRevoked => "consent_revoked",
            Self::SessionRevoked => "session_revoked",
            Self::FactorAdded => "factor_added",
            Self::FactorRemoved => "factor_removed",
            Self::GroupCreated => "group_created",
            Self::GroupUpdated => "group_updated",
            Self::GroupDeleted => "group_deleted",
            Self::MemberAdded => "member_added",
            Self::MemberRemoved => "member_removed",
            Self::ClientCreated => "client_created",
            Self::ClientUpdated => "client_updated",
            Self::ClientDeleted => "client_deleted",
            Self::ClientSecretRotated => "client_secret_rotated",
            Self::ApiCreated => "api_created",
            Self::ApiUpdated => "api_updated",
            Self::ApiDeleted => "api_deleted",
            Self::AttributeCreated => "attribute_created",
            Self::AttributeUpdated => "attribute_updated",
            Self::AttributeDeleted => "attribute_deleted",
            Self::KeyPrepared => "key_prepared",
            Self::KeyPromoted => "key_promoted",
            Self::KeyDropped => "key_dropped",
            Self::ProviderCreated => "provider_created",
            Self::ProviderUpdated => "provider_updated",
            Self::ProviderDeleted => "provider_deleted",
            Self::ConnectionAdded => "connection_added",
            Self::ConnectionRemoved => "connection_removed",
            Self::SecretsResealed => "secrets_resealed",
            Self::BrandUpdated => "brand_updated",
            Self::SignUpUpdated => "sign_up_updated",
            Self::WebhookCreated => "webhook_created",
            Self::WebhookUpdated => "webhook_updated",
            Self::WebhookDeleted => "webhook_deleted",
            Self::WebhookSecretRotated => "webhook_secret_rotated",
            Self::WebhookDisabled => "webhook_disabled",
            Self::EmailSent => "email_sent",
            Self::EmailFailed => "email_failed",
        }
    }
}

/// An event to write.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    /// What happened.
    kind: Kind,

    /// Who did it, when that is known.
    actor: Option<String>,

    /// Whom or what it was done to.
    subject: Option<String>,

    /// The address of the request, or an empty text.
    address: String,

    /// What else is known.
    details: serde_json::Map<String, serde_json::Value>,
}

/// Provides building an entry.
impl Entry {
    /// Starts an entry that says only what happened.
    pub(crate) fn new(kind: Kind) -> Self {
        Self {
            kind,
            actor: None,
            subject: None,
            address: String::new(),
            details: serde_json::Map::new(),
        }
    }

    /// Says which user or client did it.
    #[must_use]
    pub(crate) fn actor(mut self, id: impl Into<String>) -> Self {
        self.actor = Some(id.into());

        self
    }

    /// Says to which user, client, group or key it was done.
    #[must_use]
    pub(crate) fn subject(mut self, id: impl Into<String>) -> Self {
        self.subject = Some(id.into());

        self
    }

    /// Says where the request came from.
    #[must_use]
    pub(crate) fn address(mut self, address: impl Into<String>) -> Self {
        self.address = address.into();

        self
    }

    /// Adds a detail. Never a secret, and never text that someone typed.
    #[must_use]
    pub(crate) fn detail(mut self, name: &str, value: impl Into<serde_json::Value>) -> Self {
        self.details.insert(name.to_owned(), value.into());

        self
    }
}

/// Writes an event and a call to every webhook that asked for it, in one transaction. So an event
/// that is in the log is told, and one that the log missed is not.
///
/// Writes fail while the cluster elects a leader, so a failure is tried again for a moment. The
/// last one is logged and changes nothing for the caller.
pub(crate) async fn record(store: &store::Store, entry: Entry) {
    let id = uuid::Uuid::now_v7().to_string();
    let now = store::now();
    let mut outcome = write(store, &id, &entry, now).await;

    for _ in 0..RETRIES {
        if outcome.is_ok() {
            break;
        }

        tokio::time::sleep(RETRY_PAUSE).await;
        outcome = write(store, &id, &entry, now).await;
    }

    if let Err(error) = outcome {
        let kind = entry.kind.as_str();

        tracing::error!(error = %error, kind, "writing an event failed");
    }
}

/// Tries to write an event once. An id that is written already stays as it is, because the answer
/// to a write can get lost.
async fn write(
    store: &store::Store,
    id: &str,
    entry: &Entry,
    now: i64,
) -> std::result::Result<(), hiqlite::Error> {
    let kind = entry.kind.as_str();
    let insert = sql!(
        "INSERT OR IGNORE INTO events (id, kind, actor, subject, address, details, created_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
    );

    let parameters = params!(
        id.to_owned(),
        kind,
        entry.actor.clone(),
        entry.subject.clone(),
        entry.address.clone(),
        serde_json::Value::Object(entry.details.clone()).to_string(),
        now
    );

    let statements = [
        (insert, parameters),
        (webhook::QUEUE_EVENT, params!(id.to_owned(), kind)),
    ];
    let written = store.client().txn(statements).await?;

    for result in written {
        result?;
    }

    Ok(())
}

/// An event that was written.
#[derive(Debug, Clone)]
pub(crate) struct Event {
    /// The id of the event.
    pub(crate) id: String,

    /// The name of its kind.
    pub(crate) kind: String,

    /// Who did it.
    pub(crate) actor: Option<String>,

    /// The email address or the name of who did it, as it is now.
    pub(crate) actor_name: Option<String>,

    /// Whom or what it was done to.
    pub(crate) subject: Option<String>,

    /// The email address or the name of whom or what it was done to, as it is now.
    pub(crate) subject_name: Option<String>,

    /// The address of the request.
    pub(crate) address: String,

    /// What else is known, as a JSON object.
    pub(crate) details: String,

    /// When it happened, in Unix seconds.
    pub(crate) created_at: i64,
}

/// Reads an event from a row with every column of the table and the two names.
impl From<&mut hiqlite::Row<'_>> for Event {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            kind: row.get("kind"),
            actor: row.get("actor"),
            actor_name: row.get("actor_name"),
            subject: row.get("subject"),
            subject_name: row.get("subject_name"),
            address: row.get("address"),
            details: row.get("details"),
            created_at: row.get("created_at"),
        }
    }
}

/// Which events to read. A field that is `None` lets every event through.
#[derive(Debug, Clone, Default)]
pub(crate) struct Filter {
    /// The name of the kind.
    pub(crate) kind: Option<String>,

    /// The id of who did it.
    pub(crate) actor: Option<String>,

    /// The id of whom or what it was done to.
    pub(crate) subject: Option<String>,

    /// The first moment, in Unix seconds.
    pub(crate) since: Option<i64>,

    /// The moment after the last one, in Unix seconds.
    pub(crate) until: Option<i64>,
}

/// Returns a page of the events, the newest first.
///
/// The names are looked up now and not kept with the event, so the email address of someone
/// who was deleted does not stay in the log.
pub(crate) async fn list(
    store: &store::Store,
    filter: &Filter,
    page: &store::Page,
) -> Result<Vec<Event>> {
    let query = sql!(
        "SELECT id, kind, actor, subject, address, details, created_at,
            COALESCE(
                (SELECT email FROM users WHERE users.id = actor),
                (SELECT name FROM clients WHERE clients.id = actor)
            ) AS actor_name,
            COALESCE(
                (SELECT email FROM users WHERE users.id = subject),
                (SELECT name FROM clients WHERE clients.id = subject),
                (SELECT name FROM groups WHERE groups.id = subject),
                (SELECT name FROM providers WHERE providers.id = subject),
                (SELECT name FROM webhooks WHERE webhooks.id = subject)
            ) AS subject_name
        FROM events
        WHERE (?1 IS NULL OR id < ?1)
        AND (?2 IS NULL OR kind = ?2)
        AND (?3 IS NULL OR actor = ?3)
        AND (?4 IS NULL OR subject = ?4)
        AND (?5 IS NULL OR created_at >= ?5)
        AND (?6 IS NULL OR created_at < ?6)
        ORDER BY id DESC LIMIT ?7"
    );

    let parameters = params!(
        page.after.clone(),
        filter.kind.clone(),
        filter.actor.clone(),
        filter.subject.clone(),
        filter.since,
        filter.until,
        i64::from(page.limit)
    );
    let found = store.client().query_map(query, parameters).await;

    found.map_err(Error::Store)
}

/// Returns an event without the names, or `None` when the cleanup removed it.
pub(crate) async fn find(store: &store::Store, id: &str) -> Result<Option<Event>> {
    let query = sql!(
        "SELECT id, kind, actor, subject, address, details, created_at,
            NULL AS actor_name, NULL AS subject_name
        FROM events WHERE id = ?1"
    );
    let found = store
        .client()
        .query_map_optional(query, params!(id.to_owned()));

    found.await.map_err(Error::Store)
}
