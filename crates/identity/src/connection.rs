//! Which account at a provider belongs to which user.
//!
//! A connection is made in one of four ways: the user adds it to their account, an invite is
//! accepted with it, the provider is trusted with the address that both sides verified, or the
//! person is new and gets an account. Every one of them is a single batch, and an account at a
//! provider belongs to one user at most.

use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::federation;
use crate::provider;
use crate::secret;
use crate::store;
use crate::user;

/// Why a connection could not be read or written.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) {
/// if let Err(error) = identity::connection::list(store, "a-user-id").await {
///     eprintln!("{error}");
/// }
/// # }
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store refused a statement or could not be reached.
    #[error("reading or writing a connection to a provider")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// An account at a provider that signs a user in.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::connection::Error> {
/// for connection in identity::connection::list(store, "a-user-id").await? {
///     println!("{} at {}", connection.label, connection.provider_name);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Connection {
    /// The id, a UUID version 7.
    pub id: String,

    /// The provider.
    pub provider_id: String,

    /// The name of the provider.
    pub provider_name: String,

    /// The user it signs in.
    pub user_id: String,

    /// The address or the name of the account there, as it was when it was connected.
    pub label: String,

    /// When it was connected, in Unix seconds.
    pub created_at: i64,

    /// When it signed the user in last, in Unix seconds.
    pub last_used_at: Option<i64>,
}

/// Reads a connection from its columns.
impl From<&mut hiqlite::Row<'_>> for Connection {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            provider_id: row.get("provider_id"),
            provider_name: row.get("provider_name"),
            user_id: row.get("user_id"),
            label: row.get("label"),
            created_at: row.get("created_at"),
            last_used_at: row.get("last_used_at"),
        }
    }
}

/// Returns the connections of a user, the oldest first.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::connection::Error> {
/// assert_eq!(identity::connection::list(store, "nobody").await?.len(), 0);
/// # Ok(())
/// # }
/// ```
pub async fn list(store: &store::Store, user_id: &str) -> Result<Vec<Connection>> {
    let query = sql!(
        "SELECT connections.id, provider_id, providers.name AS provider_name, user_id, label,
            connections.created_at, last_used_at
        FROM connections JOIN providers ON providers.id = provider_id
        WHERE user_id = ?1 ORDER BY connections.id"
    );
    let found = store.client().query_map(query, params!(user_id.to_owned()));

    found.await.map_err(Error::Store)
}

/// Returns the connection of an account at a provider, or `None` when nobody here has it.
///
/// The leader is asked, because the connection may be a moment old, and a person who just
/// waited for the provider does not notice.
pub(crate) async fn find(
    store: &store::Store,
    provider_id: &str,
    subject: &str,
) -> Result<Option<Connection>> {
    let query = sql!(
        "SELECT connections.id, provider_id, providers.name AS provider_name, user_id, label,
            connections.created_at, last_used_at
        FROM connections JOIN providers ON providers.id = provider_id
        WHERE provider_id = ?1 AND subject = ?2"
    );
    let parameters = params!(provider_id.to_owned(), subject.to_owned());
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let found = store
        .client()
        .query_consistent_map(query, parameters, policy);
    let found: Vec<Connection> = found.await.map_err(Error::Store)?;

    Ok(found.into_iter().next())
}

/// Notes that a connection signed its user in.
pub(crate) async fn record_use(store: &store::Store, id: &str, now: i64) -> Result<()> {
    let update = sql!("UPDATE connections SET last_used_at = ?2 WHERE id = ?1");
    let updated = store.client().execute(update, params!(id.to_owned(), now));

    updated.await.map(|_| ()).map_err(Error::Store)
}

/// Runs a batch and returns how many rows the statement at `index` changed.
async fn run(
    store: &store::Store,
    batch: Vec<(&'static str, hiqlite::Params)>,
    index: usize,
) -> Result<usize> {
    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let counts = outcomes
        .into_iter()
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(Error::Store)?;

    Ok(counts.get(index).copied().unwrap_or_default())
}

/// Connects an account at a provider to a user. Returns whether the user has it now: not when
/// it belongs to somebody else.
pub(crate) async fn add(
    store: &store::Store,
    user_id: &str,
    provider: &provider::Provider,
    person: &federation::Person,
    now: i64,
) -> Result<bool> {
    let insert = sql!(
        "INSERT INTO connections (id, provider_id, subject, user_id, label, created_at)
        SELECT ?1, ?2, ?3, users.id, ?5, ?6 FROM users
        WHERE users.id = ?4 AND EXISTS (SELECT 1 FROM providers WHERE id = ?2)
            AND NOT EXISTS (
                SELECT 1 FROM connections WHERE provider_id = ?2 AND subject = ?3
            )"
    );
    let parameters = params!(
        uuid::Uuid::now_v7().to_string(),
        provider.id.clone(),
        person.subject.clone(),
        user_id.to_owned(),
        person.label.clone(),
        now
    );

    if run(store, vec![(insert, parameters)], 0).await? == 1 {
        return Ok(true);
    }

    let existing = find(store, &provider.id, &person.subject).await?;

    Ok(existing.is_some_and(|connection| connection.user_id == user_id))
}

/// Connects an account at a provider to the user who has its address, when both sides have
/// verified it. Returns whether there was one.
///
/// Never for an administrator: whoever controls the provider would control Identity. They
/// connect it from their account.
pub(crate) async fn add_by_email(
    store: &store::Store,
    provider: &provider::Provider,
    person: &federation::Person,
    email: &str,
    now: i64,
) -> Result<bool> {
    let insert = sql!(
        "INSERT INTO connections (id, provider_id, subject, user_id, label, created_at)
        SELECT ?1, ?2, ?3, users.id, ?5, ?6 FROM users
        WHERE users.email = ?4 AND users.email_verified = 1 AND users.disabled_at IS NULL
            AND NOT EXISTS (
                SELECT 1 FROM group_members JOIN groups ON groups.id = group_id
                WHERE user_id = users.id AND groups.name = ?7
            )
            AND EXISTS (SELECT 1 FROM providers WHERE id = ?2 AND trusts_email = 1)
            AND NOT EXISTS (
                SELECT 1 FROM connections WHERE provider_id = ?2 AND subject = ?3
            )"
    );
    let parameters = params!(
        uuid::Uuid::now_v7().to_string(),
        provider.id.clone(),
        person.subject.clone(),
        email.to_owned(),
        person.label.clone(),
        now,
        user::ADMINS
    );

    Ok(run(store, vec![(insert, parameters)], 0).await? == 1)
}

/// Makes a user for somebody new, with the connection. Returns their id, or `None` when
/// somebody has the address or the account at the provider by now.
///
/// The address counts as verified here only when the provider is trusted with that. Otherwise it
/// is claimed: what the user signs in with ends when somebody proves the address with a link.
pub(crate) async fn create_user(
    store: &store::Store,
    provider: &provider::Provider,
    person: &federation::Person,
    email: &str,
    now: i64,
) -> Result<Option<String>> {
    let user_id = uuid::Uuid::now_v7().to_string();

    let create = sql!(
        "INSERT INTO users (id, email, name, email_verified, created_at, updated_at, is_claimed)
        SELECT ?1, ?2, ?3, ?4, ?5, ?5, NOT ?4
        WHERE NOT EXISTS (SELECT 1 FROM users WHERE email = ?2)
            AND EXISTS (SELECT 1 FROM providers WHERE id = ?6 AND creates_users = 1)
            AND NOT EXISTS (
                SELECT 1 FROM connections WHERE provider_id = ?6 AND subject = ?7
            )"
    );

    let connect = sql!(
        "INSERT INTO connections (id, provider_id, subject, user_id, label, created_at)
        SELECT ?1, ?2, ?3, users.id, ?5, ?6 FROM users WHERE users.id = ?4"
    );

    let user = params!(
        user_id.clone(),
        email.to_owned(),
        person.name.clone(),
        i64::from(provider.choices.trusts_email),
        now,
        provider.id.clone(),
        person.subject.clone()
    );
    let connection = params!(
        uuid::Uuid::now_v7().to_string(),
        provider.id.clone(),
        person.subject.clone(),
        user_id.clone(),
        person.label.clone(),
        now
    );

    let created = run(store, vec![(create, user), (connect, connection)], 0).await?;

    Ok((created == 1).then_some(user_id))
}

/// Accepts an invite with an account at a provider in place of a password, and uses the invite
/// up. Returns whether this call was the one that did it: not when the invite is gone, nor when
/// the account belongs to somebody.
///
/// Like a password that is set with a link, it ends every session of the user, and proves the
/// address that the link was sent to. What a claimed account signed in with before ends, as in
/// [`crate::link::redeem`].
pub(crate) async fn accept_invite(
    store: &store::Store,
    token: &str,
    provider: &provider::Provider,
    person: &federation::Person,
    now: i64,
) -> Result<bool> {
    let id = uuid::Uuid::now_v7().to_string();
    let digest = secret::Digest::of(token).to_hex();

    let connect = sql!(
        "INSERT INTO connections (id, provider_id, subject, user_id, label, created_at)
        SELECT ?1, ?2, ?3, links.user_id, ?5, ?6 FROM links
        WHERE token_digest = ?4 AND purpose = 'invite' AND used_at IS NULL AND expires_at > ?6
            AND EXISTS (SELECT 1 FROM providers WHERE id = ?2)
            AND NOT EXISTS (
                SELECT 1 FROM connections WHERE provider_id = ?2 AND subject = ?3
            )"
    );
    let connection = params!(
        id.clone(),
        provider.id.clone(),
        person.subject.clone(),
        digest.clone(),
        person.label.clone(),
        now
    );

    // Each of these does nothing unless the first one made its row.
    let end_connections = sql!(
        "DELETE FROM connections
        WHERE id != ?1 AND user_id = (
            SELECT users.id FROM users JOIN connections AS own ON own.user_id = users.id
            WHERE own.id = ?1 AND is_claimed = 1 AND email_verified = 0
                AND email = (SELECT emailed_to FROM links WHERE token_digest = ?2)
        )"
    );
    let end_passkeys = sql!(
        "DELETE FROM passkeys
        WHERE user_id = (
            SELECT users.id FROM users JOIN connections AS own ON own.user_id = users.id
            WHERE own.id = ?1 AND is_claimed = 1 AND email_verified = 0
                AND email = (SELECT emailed_to FROM links WHERE token_digest = ?2)
        )"
    );
    let verify = sql!(
        "UPDATE users SET email_verified = 1, updated_at = ?3
        WHERE id = (SELECT user_id FROM connections WHERE id = ?1)
            AND email = (SELECT emailed_to FROM links WHERE token_digest = ?2)"
    );
    let end_sessions = sql!(
        "DELETE FROM sessions WHERE user_id = (SELECT user_id FROM connections WHERE id = ?1)"
    );
    let end_moves = sql!(
        "DELETE FROM mailbox_links WHERE user_id = (SELECT user_id FROM connections WHERE id = ?1)"
    );
    let use_up = sql!(
        "UPDATE links SET used_at = ?3
        WHERE token_digest = ?2 AND EXISTS (SELECT 1 FROM connections WHERE id = ?1)"
    );

    let batch = vec![
        (connect, connection),
        (end_connections, params!(id.clone(), digest.clone())),
        (end_passkeys, params!(id.clone(), digest.clone())),
        (verify, params!(id.clone(), digest.clone(), now)),
        (end_sessions, params!(id.clone())),
        (end_moves, params!(id.clone())),
        (use_up, params!(id, digest, now)),
    ];

    Ok(run(store, batch, 0).await? == 1)
}

/// What became of a connection that its user wants to remove.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::connection::Error> {
/// use identity::connection;
///
/// let removal = connection::remove(store, "a-user-id", "an-id").await?;
///
/// assert_eq!(removal, connection::Removal::NotFound);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    /// It does not sign in any more.
    Removed,

    /// The user has none with this id.
    NotFound,

    /// The user has no password, no passkey and no other connection, and could not sign in
    /// again.
    LastWayIn,
}

/// Removes a connection of a user, unless it is the last way they can sign in.
///
/// # Errors
///
/// Returns [`Error::Store`] when a statement fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::connection::Error> {
/// identity::connection::remove(store, "a-user-id", "an-id").await?;
/// # Ok(())
/// # }
/// ```
pub async fn remove(store: &store::Store, user_id: &str, id: &str) -> Result<Removal> {
    // The condition is in the statement, so two removals at once cannot both pass it.
    let delete = sql!(
        "DELETE FROM connections WHERE id = ?1 AND user_id = ?2 AND (
            (SELECT COUNT(*) FROM connections WHERE user_id = ?2) > 1
            OR EXISTS (SELECT 1 FROM passkeys WHERE user_id = ?2)
            OR EXISTS (SELECT 1 FROM users WHERE id = ?2 AND password_hash IS NOT NULL)
        )"
    );
    let parameters = params!(id.to_owned(), user_id.to_owned());

    if run(store, vec![(delete, parameters)], 0).await? == 1 {
        return Ok(Removal::Removed);
    }

    let known = list(store, user_id).await?;

    Ok(if known.iter().any(|connection| connection.id == id) {
        Removal::LastWayIn
    } else {
        Removal::NotFound
    })
}

/// Removes a connection for an administrator, also when it is the last way in: they can send
/// the user a link. Returns whether the user had it.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::connection::Error> {
/// assert!(!identity::connection::revoke(store, "a-user-id", "an-id").await?);
/// # Ok(())
/// # }
/// ```
pub async fn revoke(store: &store::Store, user_id: &str, id: &str) -> Result<bool> {
    let delete = sql!("DELETE FROM connections WHERE id = ?1 AND user_id = ?2");
    let parameters = params!(id.to_owned(), user_id.to_owned());

    Ok(run(store, vec![(delete, parameters)], 0).await? == 1)
}
