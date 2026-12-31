//! What an instance makes at its start, so that people can begin: the first administrator,
//! the first client of the management API, and the client of the console.
//!
//! Everything an administrator does goes through the API, and the API asks for an
//! administrator. So the first one comes from the settings: when
//! [`config::BOOTSTRAP_EMAIL`] is set and the `admins` group has no member, [`run`] makes
//! the user, puts them in the group and logs a one-time link that sets their password.
//!
//! It runs inside the server because only a running instance can open the store. Every
//! instance of a cluster runs it at its start, and one of them wins.
//!
//! An administrator still needs an application to call the API through, and registering one
//! takes the API. So [`register_client`] registers the first one, with the secret
//! [`config::BOOTSTRAP_CLIENT_SECRET`] names. A script or a tool can start from it, with no
//! person and no console.
//!
//! The management console is an ordinary client of Identity. When [`config::CONSOLE`] turns
//! it on, [`register_console`] registers that client, unless it is registered already.

use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::client;
use crate::config;
use crate::event;
use crate::link;
use crate::oauth;
use crate::secret;
use crate::store;
use crate::user;

/// The id of the first client of the management API.
pub const CLIENT_ID: &str = "identity-bootstrap";

/// The id of the client the management console signs in with.
pub const CONSOLE_CLIENT_ID: &str = "identity-console";

/// The path the console is served at, which is also where its logins return to.
pub const CONSOLE_PATH: &str = "/console/";

/// Why the first administrator or a client could not be made.
///
/// # Examples
///
/// ```
/// use identity::bootstrap;
/// use identity::secret;
///
/// let error = bootstrap::Error::from(secret::Error::Malformed);
///
/// assert!(matches!(error, bootstrap::Error::Secret(_)));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The system gave no random bytes for the token of the link.
    #[error(transparent)]
    Secret(#[from] secret::Error),

    /// The store refused a statement or could not be reached.
    #[error("creating the first administrator")]
    Store(#[source] hiqlite::Error),

    /// A client could not be read or registered.
    #[error("registering a client that an instance starts with")]
    Client(#[source] client::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// The first administrator, as [`run`] just made them.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, settings: &identity::config::Settings)
/// # -> Result<(), identity::bootstrap::Error> {
/// let made = identity::bootstrap::run(store, settings, identity::store::now()).await?;
///
/// if let Some(invite) = made {
///     println!("{} sets a password at {}", invite.email, invite.link);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    /// The address of the administrator.
    pub email: String,

    /// The address of the one-time link that sets their password. It is a secret.
    pub link: String,
}

/// One row with one number, for a count.
#[derive(serde::Deserialize)]
struct CountRow {
    /// The number the query counted.
    count: i64,
}

/// Makes the first administrator when the settings name one and there is none, and logs
/// the link that sets their password. Returns what it made, or `None` when it made
/// nothing.
///
/// The user, the link and the membership are one batch, and each statement carries the
/// condition that the `admins` group is empty. The membership comes last, so the
/// statements before it still see the group empty. Instances that start together each send
/// the batch, the leader applies them one after the other, and only the first one finds
/// the group empty: one administrator and one link, and the losers log nothing.
///
/// A user who already has the address is made the administrator, and keeps their password.
/// That is the way back in when the last administrator was removed.
///
/// # Errors
///
/// Returns [`Error::Secret`] when the system has no randomness, and [`Error::Store`] when
/// a read or the batch fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, settings: &identity::config::Settings)
/// # -> Result<(), identity::bootstrap::Error> {
/// let made = identity::bootstrap::run(store, settings, identity::store::now()).await?;
///
/// assert!(made.is_none(), "an administrator exists, or the setting is not set");
/// # Ok(())
/// # }
/// ```
pub async fn run(
    store: &store::Store,
    settings: &config::Settings,
    now: i64,
) -> Result<Option<Invite>> {
    let Some(email) = settings.bootstrap_email.as_deref() else {
        return Ok(None);
    };

    // The local copy answers. When it trails, the batch still decides.
    if has_administrator(store).await? {
        tracing::debug!("an administrator exists, so none is created");

        return Ok(None);
    }

    let token = secret::Token::generate()?;

    if !create(store, email, &token, now).await? {
        tracing::debug!("another instance created the first administrator");

        return Ok(None);
    }

    event::record(store, event::Entry::new(event::Kind::UserCreated)).await;

    let invite = Invite {
        email: email.to_owned(),
        link: link::url(settings, token.expose()),
    };

    tracing::info!(
        email = invite.email,
        link = invite.link,
        "created the first administrator, who sets a password at this link"
    );

    Ok(Some(invite))
}

/// Tells whether the `admins` group has a member, from the local copy.
async fn has_administrator(store: &store::Store) -> Result<bool> {
    let query = sql!(
        "SELECT COUNT(*) AS count FROM group_members
        JOIN groups ON groups.id = group_members.group_id
        WHERE groups.name = ?1"
    );

    let row = store
        .client()
        .query_as_one::<CountRow, _>(query, params!(user::ADMINS))
        .await
        .map_err(Error::Store)?;

    Ok(row.count > 0)
}

/// Returns the statements that end every way into a claimed account with this address, while there
/// is no administrator.
///
/// A provider that is not trusted with addresses can have made the account for somebody else,
/// who must not become the administrator with it.
fn end_claims(email: &str) -> Vec<(&'static str, hiqlite::Params)> {
    let end_connections = sql!(
        "DELETE FROM connections
        WHERE user_id = (
            SELECT id FROM users WHERE email = ?1 AND is_claimed = 1 AND email_verified = 0
        )
        AND NOT EXISTS (
            SELECT 1 FROM group_members
            JOIN groups ON groups.id = group_members.group_id
            WHERE groups.name = ?2
        )"
    );

    let end_passkeys = sql!(
        "DELETE FROM passkeys
        WHERE user_id = (
            SELECT id FROM users WHERE email = ?1 AND is_claimed = 1 AND email_verified = 0
        )
        AND NOT EXISTS (
            SELECT 1 FROM group_members
            JOIN groups ON groups.id = group_members.group_id
            WHERE groups.name = ?2
        )"
    );

    let end_sessions = sql!(
        "DELETE FROM sessions
        WHERE user_id = (
            SELECT id FROM users WHERE email = ?1 AND is_claimed = 1 AND email_verified = 0
        )
        AND NOT EXISTS (
            SELECT 1 FROM group_members
            JOIN groups ON groups.id = group_members.group_id
            WHERE groups.name = ?2
        )"
    );

    let clear_password = sql!(
        "UPDATE users SET password_hash = NULL
        WHERE email = ?1 AND is_claimed = 1 AND email_verified = 0
        AND NOT EXISTS (
            SELECT 1 FROM group_members
            JOIN groups ON groups.id = group_members.group_id
            WHERE groups.name = ?2
        )"
    );

    [end_connections, end_passkeys, end_sessions, clear_password]
        .map(|statement| (statement, params!(email.to_owned(), user::ADMINS)))
        .into()
}

/// Sends the batch that makes the administrator, and tells whether it was this one that
/// did.
async fn create(
    store: &store::Store,
    email: &str,
    token: &secret::Token,
    now: i64,
) -> Result<bool> {
    let lifetime = i64::try_from(link::INVITE_TTL.as_secs()).unwrap_or(i64::MAX);
    let expires_at = now.saturating_add(lifetime);

    let create_user = sql!(
        "INSERT INTO users (id, email, created_at, updated_at)
        SELECT ?1, ?2, ?3, ?3
        WHERE NOT EXISTS (
            SELECT 1 FROM group_members
            JOIN groups ON groups.id = group_members.group_id
            WHERE groups.name = ?4
        )
        ON CONFLICT (email) DO NOTHING"
    );

    // A user has one open link at most, as `link::issue` keeps it.
    let close_links = sql!(
        "DELETE FROM links
        WHERE used_at IS NULL
        AND user_id = (SELECT id FROM users WHERE email = ?1)
        AND NOT EXISTS (
            SELECT 1 FROM group_members
            JOIN groups ON groups.id = group_members.group_id
            WHERE groups.name = ?2
        )"
    );

    let create_link = sql!(
        "INSERT INTO links (token_digest, user_id, purpose, created_at, expires_at)
        SELECT ?1, users.id, ?2, ?3, ?4 FROM users
        WHERE users.email = ?5
        AND NOT EXISTS (
            SELECT 1 FROM group_members
            JOIN groups ON groups.id = group_members.group_id
            WHERE groups.name = ?6
        )"
    );

    let join_group = sql!(
        "INSERT INTO group_members (group_id, user_id, created_at)
        SELECT groups.id, users.id, ?1 FROM groups, users
        WHERE groups.name = ?2 AND users.email = ?3
        AND NOT EXISTS (
            SELECT 1 FROM group_members
            JOIN groups ON groups.id = group_members.group_id
            WHERE groups.name = ?2
        )"
    );

    let id = uuid::Uuid::now_v7().to_string();
    let digest = token.digest().to_hex();
    let purpose = link::Purpose::Invite.as_str();

    let mut batch = end_claims(email);

    batch.extend([
        (
            create_user,
            params!(id, email.to_owned(), now, user::ADMINS),
        ),
        (close_links, params!(email.to_owned(), user::ADMINS)),
        (
            create_link,
            params!(
                digest,
                purpose,
                now,
                expires_at,
                email.to_owned(),
                user::ADMINS
            ),
        ),
        (join_group, params!(now, user::ADMINS, email.to_owned())),
    ]);

    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let joined = outcomes
        .into_iter()
        .next_back()
        .transpose()
        .map_err(Error::Store)?;

    Ok(joined == Some(1))
}

/// Registers [`CLIENT_ID`] when the settings carry its secret and no client has that id.
/// Returns whether it registered one.
///
/// The client acts for itself and may manage everything. One that exists is left as it is,
/// so its secret is rotated through the API and not by changing the setting. One that was
/// deleted comes back at the next start, for as long as the setting is there.
///
/// # Errors
///
/// Returns [`Error::Client`] when the client cannot be read or registered.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, settings: &identity::config::Settings)
/// # -> Result<(), identity::bootstrap::Error> {
/// use identity::bootstrap;
///
/// let registered = bootstrap::register_client(store, settings, identity::store::now()).await?;
/// # let _ = registered;
/// # Ok(())
/// # }
/// ```
pub async fn register_client(
    store: &store::Store,
    settings: &config::Settings,
    now: i64,
) -> Result<bool> {
    let Some(secret) = settings.bootstrap_client_secret else {
        return Ok(false);
    };

    let draft = client::Draft::new("First client", client::Kind::Confidential)
        .id(CLIENT_ID)
        .secret(secret)
        .scope(oauth::MANAGE_SCOPE)
        .grant(client::Grant::ClientCredentials);

    register(store, CLIENT_ID, &draft, now).await
}

/// Registers the client the management console signs in with, when the settings turn the
/// console on and no client has [`CONSOLE_CLIENT_ID`]. Returns whether it registered one.
///
/// It is a public client: it runs in the browser, so it keeps no secret and relies on
/// PKCE. It is trusted, because it is a part of Identity and has nothing to ask consent
/// for. A client that exists is left as it is, so an administrator can change it.
///
/// # Errors
///
/// Returns [`Error::Client`] when the client cannot be read or registered.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, settings: &identity::config::Settings)
/// # -> Result<(), identity::bootstrap::Error> {
/// use identity::bootstrap;
///
/// let registered = bootstrap::register_console(store, settings, identity::store::now()).await?;
/// # let _ = registered;
/// # Ok(())
/// # }
/// ```
pub async fn register_console(
    store: &store::Store,
    settings: &config::Settings,
    now: i64,
) -> Result<bool> {
    if !settings.console {
        return Ok(false);
    }

    let address = format!("{}{CONSOLE_PATH}", settings.issuer);
    let draft = client::Draft::new("Identity console", client::Kind::Public)
        .id(CONSOLE_CLIENT_ID)
        .redirect_uri(address.clone())
        .post_logout_redirect_uri(address)
        .scope("openid")
        .scope("profile")
        .scope("email")
        .scope(oauth::ACCOUNT_SCOPE)
        .scope(oauth::MANAGE_SCOPE)
        .grant(client::Grant::AuthorizationCode)
        .grant(client::Grant::RefreshToken)
        .trusted(true);

    register(store, CONSOLE_CLIENT_ID, &draft, now).await
}

/// Registers a client unless one has its id. Returns whether it registered it.
async fn register(store: &store::Store, id: &str, draft: &client::Draft, now: i64) -> Result<bool> {
    let found = client::find(store, id).await;

    if found.map_err(Error::Client)?.is_some() {
        return Ok(false);
    }

    match client::create(store, draft, now).await {
        Ok(_) => {}
        // Another instance registered it between our read and our write.
        Err(client::Error::IdTaken) => return Ok(false),
        Err(error) => return Err(Error::Client(error)),
    }

    let entry = event::Entry::new(event::Kind::ClientCreated).subject(id);

    event::record(store, entry).await;
    tracing::info!(client_id = id, "registered a client");

    Ok(true)
}
