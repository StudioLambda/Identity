//! Browser sessions: what a login leaves behind, and what the next request shows.
//!
//! A session is a row of `sessions` and a cookie. The cookie carries a random
//! [`secret::Token`], the row holds its digest, and nothing else is kept in the browser.
//! Every instance reads the same table, so any of them recognizes the session, and
//! deleting the row ends it everywhere.
//!
//! - [`start`] creates a session at a login. When the same person signs in again in the same
//!   browser, their session goes on with a new cookie value: see [`Login::continues`].
//! - [`find`] turns the cookie of a request back into a [`Session`], and refuses one that
//!   has expired or has been idle too long.
//! - [`revoke`] and [`revoke_all`] end sessions before their time.

use std::time::Duration;

use axum::http;
use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::config;
use crate::secret;
use crate::store;

/// The name of the session cookie. The `__Host-` prefix makes a browser refuse it unless
/// it is `Secure`, has `Path=/` and no `Domain`, so no other host or subdomain can set it.
pub const COOKIE: &str = "__Host-identity";

/// The name of the session cookie on an issuer without TLS, which only a loopback address
/// may be. A browser accepts the `__Host-` prefix only over TLS.
pub const INSECURE_COOKIE: &str = "identity";

/// How often the last use of a session is written. Every write is replicated to every
/// instance, so a busy session costs one write a minute and not one per request.
pub const TOUCH_INTERVAL: Duration = Duration::from_mins(1);

/// The method of RFC 8176 that says that a login passed more than one factor.
pub const MFA: &str = "mfa";

/// The longest user agent kept with a session, in bytes. It is shown to the user to tell
/// sessions apart and has no other use.
const MAX_USER_AGENT_LENGTH: usize = 256;

/// The result of an operation on sessions.
pub type Result<T> = std::result::Result<T, Error>;

/// Why an operation on sessions failed.
///
/// # Examples
///
/// ```
/// use identity::session;
///
/// fn status(error: &session::Error) -> u16 {
///     match error {
///         session::Error::Token(_) => 500,
///         session::Error::Store(_) => 503,
///         session::Error::Outdated => 401,
///     }
/// }
/// # let _ = status;
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The system gave no random bytes for the cookie value.
    #[error("making a session id")]
    Token(#[from] secret::Error),

    /// The store refused a read or a write.
    #[error("querying the store for sessions")]
    Store(#[source] hiqlite::Error),

    /// The user was disabled, was deleted or got another password while they signed in.
    #[error("the account changed during the login")]
    Outdated,
}

/// A session of a signed-in user.
///
/// # Examples
///
/// ```no_run
/// # fn run(session: &identity::session::Session) {
/// println!("{} signed in at {} with {:?}", session.user_id, session.created_at, session.amr);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Session {
    /// The id of the session, a UUID version 7. It is the `sid` of tokens and is no secret.
    pub id: String,

    /// The user who signed in.
    pub user_id: String,

    /// When the user signed in, in Unix seconds.
    pub created_at: i64,

    /// How the user signed in, as RFC 8176 values: `pwd`, and `otp` and `mfa` with a
    /// second factor.
    pub amr: Vec<String>,

    /// When the session ends whatever its use, in Unix seconds.
    pub expires_at: i64,

    /// When the session was last used, to the minute.
    pub last_seen_at: i64,

    /// The user agent of the browser that signed in.
    pub user_agent: String,

    /// The address the login came from.
    pub address: String,

    /// The name of the app that the session is for, when it was opened for a device: see
    /// [`crate::device`]. `None` for the session of a browser.
    pub app: Option<String>,
}

/// Provides what the methods of the login prove.
impl Session {
    /// Returns whether the user proved a second factor, at the login or after it.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(session: &identity::session::Session) {
    /// if !session.has_second_factor() {
    ///     println!("a password alone opened this session");
    /// }
    /// # }
    /// ```
    pub fn has_second_factor(&self) -> bool {
        self.amr.iter().any(|method| method == MFA)
    }
}

/// Reads a session from its columns.
impl From<&mut hiqlite::Row<'_>> for Session {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        let amr: String = row.get("amr");

        Self {
            id: row.get("id"),
            user_id: row.get("user_id"),
            created_at: row.get("created_at"),
            amr: amr
                .split(' ')
                .filter(|method| !method.is_empty())
                .map(str::to_owned)
                .collect(),
            expires_at: row.get("expires_at"),
            last_seen_at: row.get("last_seen_at"),
            user_agent: row.get("user_agent"),
            address: row.get("address"),
            app: row.get("app"),
        }
    }
}

/// What a login knows when it starts a session.
///
/// # Examples
///
/// ```
/// use identity::session;
///
/// let login = session::Login::new("a-user-id", ["pwd"])
///     .user_agent("Mozilla/5.0")
///     .address("203.0.113.7");
/// # let _ = login;
/// ```
#[derive(Debug, Clone)]
pub struct Login {
    /// The user who signed in.
    user_id: String,

    /// How the user signed in.
    amr: Vec<String>,

    /// The user agent of the browser, empty when it sent none.
    user_agent: String,

    /// The address of the browser, empty when it is not known.
    address: String,

    /// The hash the password of this login matched, or `None` when it had none to match.
    password_hash: Option<String>,

    /// The id of the session that the browser has already, or `None`.
    previous: Option<String>,
}

/// Cuts what a browser says it is to the length that is kept.
pub(crate) fn shortened(user_agent: &str) -> String {
    let mut end = user_agent.len().min(MAX_USER_AGENT_LENGTH);

    // A cut in the middle of a character would panic, so move back to a boundary.
    while !user_agent.is_char_boundary(end) {
        end -= 1;
    }

    user_agent.get(..end).unwrap_or_default().to_owned()
}

/// Provides the constructor and the optional facts about the login and its browser.
impl Login {
    /// Describes a login of `user_id` with the given authentication methods.
    ///
    /// # Examples
    ///
    /// ```
    /// let login = identity::session::Login::new("a-user-id", ["pwd", "otp", "mfa"]);
    /// # let _ = login;
    /// ```
    pub fn new(
        user_id: impl Into<String>,
        amr: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            user_id: user_id.into(),
            amr: amr.into_iter().map(Into::into).collect(),
            user_agent: String::new(),
            address: String::new(),
            password_hash: None,
            previous: None,
        }
    }

    /// Goes on with a session that the browser already has, so that the other apps that were
    /// opened in it stay signed in. It only does when that session is of the same user.
    ///
    /// # Examples
    ///
    /// ```
    /// let login = identity::session::Login::new("a-user-id", ["pwd"]).continues("a-session-id");
    /// # let _ = login;
    /// ```
    #[must_use]
    pub fn continues(mut self, session_id: impl Into<String>) -> Self {
        self.previous = Some(session_id.into());

        self
    }

    /// Returns who signed in.
    pub(crate) fn user_id(&self) -> &str {
        &self.user_id
    }

    /// Sets the hash that the password of this login matched. The session starts only while
    /// the user still has it: see [`start`].
    ///
    /// # Examples
    ///
    /// ```
    /// let login = identity::session::Login::new("a-user-id", ["pwd"]).password_hash("$argon2id$...");
    /// # let _ = login;
    /// ```
    #[must_use]
    pub fn password_hash(mut self, hash: impl Into<String>) -> Self {
        self.password_hash = Some(hash.into());

        self
    }

    /// Sets the user agent of the browser. Only its first 256 bytes are kept.
    ///
    /// # Examples
    ///
    /// ```
    /// let login = identity::session::Login::new("a-user-id", ["pwd"]).user_agent("curl/8");
    /// # let _ = login;
    /// ```
    #[must_use]
    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = shortened(&user_agent.into());

        self
    }

    /// Sets the address the login came from.
    ///
    /// # Examples
    ///
    /// ```
    /// let login = identity::session::Login::new("a-user-id", ["pwd"]).address("203.0.113.7");
    /// # let _ = login;
    /// ```
    #[must_use]
    pub fn address(mut self, address: impl Into<String>) -> Self {
        self.address = address.into();

        self
    }
}

/// A session that was just created, with the one copy of its cookie value.
///
/// # Examples
///
/// ```no_run
/// # fn run(started: &identity::session::Started, settings: &identity::config::Settings) {
/// let header = identity::session::cookie(settings, &started.token);
/// # let _ = header;
/// # }
/// ```
#[derive(Debug)]
pub struct Started {
    /// The session as it was stored.
    pub session: Session,

    /// The value for the cookie. It exists only here and in the browser.
    pub token: secret::Token,
}

/// Returns the number of whole seconds in `duration`.
fn seconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

/// Creates a session for a login and returns it with its cookie value.
///
/// The cookie value is always a new one, so a value that was planted before the login is worth
/// nothing after it. With [`Login::continues`] the session keeps its id, and everything else
/// is that of the new login: its time, its end and its methods, also when they are fewer.
///
/// # Errors
///
/// Returns [`Error::Token`] when the system has no randomness, [`Error::Store`] when the
/// store refuses the write, and [`Error::Outdated`] when the user does not exist, is
/// disabled, or has another password than the one the login was checked with. A new password
/// ends every session, and a login that is on its way then must not slip through.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, settings: &identity::config::Settings)
/// # -> Result<(), identity::session::Error> {
/// use identity::session;
/// use identity::store;
///
/// let login = session::Login::new("a-user-id", ["pwd"]);
/// let started = session::start(store, settings, &login, store::now()).await?;
///
/// println!("session {}", started.session.id);
/// # Ok(())
/// # }
/// ```
pub async fn start(
    store: &store::Store,
    settings: &config::Settings,
    login: &Login,
    now: i64,
) -> Result<Started> {
    let token = secret::Token::generate()?;
    let new_id = uuid::Uuid::now_v7().to_string();

    let mut session = Session {
        id: login.previous.clone().unwrap_or_else(|| new_id.clone()),
        user_id: login.user_id.clone(),
        created_at: now,
        amr: login.amr.clone(),
        expires_at: now.saturating_add(seconds(settings.session_ttl)),
        last_seen_at: now,
        user_agent: login.user_agent.clone(),
        address: login.address.clone(),
        app: None,
    };

    let renewal = sql!(
        "UPDATE sessions
        SET token_digest = ?2, created_at = ?4, amr = ?5, expires_at = ?6, last_seen_at = ?4,
            user_agent = ?7, address = ?8
        WHERE id = ?1 AND user_id = ?3 AND EXISTS (
            SELECT 1 FROM users WHERE id = ?3 AND disabled_at IS NULL
                AND (?9 IS NULL OR password_hash = ?9)
        )"
    );

    if login.previous.is_some() && write(store, renewal, &session, &token, login).await? {
        return Ok(Started { session, token });
    }

    // There was none, or it ended in the meantime.
    session.id = new_id;

    let insert = sql!(
        "INSERT INTO sessions
            (id, token_digest, user_id, created_at, amr, expires_at, last_seen_at, user_agent, address)
        SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?4, ?7, ?8
        WHERE EXISTS (
            SELECT 1 FROM users WHERE id = ?3 AND disabled_at IS NULL
                AND (?9 IS NULL OR password_hash = ?9)
        )"
    );

    if !write(store, insert, &session, &token, login).await? {
        return Err(Error::Outdated);
    }

    Ok(Started { session, token })
}

/// Runs one of the two statements of [`start`], which take the same values, and tells whether
/// it wrote the session.
async fn write(
    store: &store::Store,
    statement: &'static str,
    session: &Session,
    token: &secret::Token,
    login: &Login,
) -> Result<bool> {
    let parameters = params!(
        session.id.clone(),
        token.digest().to_hex(),
        session.user_id.clone(),
        session.created_at,
        session.amr.join(" "),
        session.expires_at,
        session.user_agent.clone(),
        session.address.clone(),
        login.password_hash.clone()
    );

    let written = store.client().execute(statement, parameters).await;

    Ok(written.map_err(Error::Store)? > 0)
}

/// Returns the session a cookie value belongs to, if it is still good at `now`.
///
/// A session is good until its expiry and while it has been used within
/// [`config::Settings::session_idle_ttl`]. Using it here counts: when the last recorded
/// use is older than [`TOUCH_INTERVAL`], the new one is written.
///
/// The row is read from the local copy first. When it is not there, the read is repeated
/// through the leader before the answer is no, because the login may have happened on
/// another instance a moment ago.
///
/// # Errors
///
/// Returns [`Error::Store`] when a read or the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, settings: &identity::config::Settings, value: &str)
/// # -> Result<(), identity::session::Error> {
/// use identity::session;
/// use identity::store;
///
/// match session::find(store, settings, value, store::now()).await? {
///     Some(session) => println!("signed in as {}", session.user_id),
///     None => println!("not signed in"),
/// }
/// # Ok(())
/// # }
/// ```
pub async fn find(
    store: &store::Store,
    settings: &config::Settings,
    token: &str,
    now: i64,
) -> Result<Option<Session>> {
    // Every real value has this length. Anything else is not worth a read through the leader.
    if token.len() != secret::TOKEN_LENGTH {
        return Ok(None);
    }

    let digest = secret::Digest::of(token).to_hex();

    let query = sql!(
        "SELECT id, user_id, created_at, amr, expires_at, last_seen_at, user_agent, address,
            (SELECT name FROM clients WHERE clients.id = client_id) AS app
        FROM sessions WHERE token_digest = ?1"
    );

    let local = store
        .client()
        .query_map_optional(query, params!(digest.clone()))
        .await;

    let found = match local.map_err(Error::Store)? {
        Some(session) => Some(session),
        None => read_through_leader(store, digest).await?,
    };

    let Some(mut session) = found.filter(|session| is_alive(session, settings, now)) else {
        return Ok(None);
    };

    let idle = now.saturating_sub(session.last_seen_at);

    if idle >= seconds(TOUCH_INTERVAL) {
        touch(store, &session.id, now).await?;
        session.last_seen_at = now;
    }

    Ok(Some(session))
}

/// Tells whether a session is still good at `now`: before its absolute end, and used
/// within the idle limit.
fn is_alive(session: &Session, settings: &config::Settings, now: i64) -> bool {
    let idle = now.saturating_sub(session.last_seen_at);

    now < session.expires_at && idle < seconds(settings.session_idle_ttl)
}

/// Returns the session with the given id, if it is still good at `now`.
///
/// This is for the endpoints that hold a session id and no cookie: the token endpoint
/// and introspection. It reads like [`find`], the local copy and then the leader, and it
/// does not count as a use of the session.
///
/// # Errors
///
/// Returns [`Error::Store`] when a read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(state: &identity::server::State, id: &str) -> Result<(), identity::session::Error> {
/// use identity::session;
/// use identity::store;
///
/// let alive = session::get(state.store(), state.settings(), id, store::now()).await?;
///
/// if alive.is_none() {
///     println!("the session has ended, and so have its tokens");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn get(
    store: &store::Store,
    settings: &config::Settings,
    id: &str,
    now: i64,
) -> Result<Option<Session>> {
    let query = sql!(
        "SELECT id, user_id, created_at, amr, expires_at, last_seen_at, user_agent, address,
            (SELECT name FROM clients WHERE clients.id = client_id) AS app
        FROM sessions WHERE id = ?1"
    );

    let local: Option<Session> = store
        .client()
        .query_map_optional(query, params!(id.to_owned()))
        .await
        .map_err(Error::Store)?;

    let found = match local {
        Some(session) => Some(session),
        None => get_through_leader(store, id).await?,
    };

    Ok(found.filter(|session| is_alive(session, settings, now)))
}

/// Reads a session by its id through the leader, which has seen every write.
async fn get_through_leader(store: &store::Store, id: &str) -> Result<Option<Session>> {
    let query = sql!(
        "SELECT id, user_id, created_at, amr, expires_at, last_seen_at, user_agent, address,
            (SELECT name FROM clients WHERE clients.id = client_id) AS app
        FROM sessions WHERE id = ?1"
    );

    let policy = hiqlite::ReadPolicy::ReadIndex;
    let read = store
        .client()
        .query_consistent_map(query, params!(id.to_owned()), policy)
        .await;

    Ok(read.map_err(Error::Store)?.into_iter().next())
}

/// Returns the session of a request, read from its cookie, if it is still good at `now`.
///
/// # Errors
///
/// Returns what [`find`] returns.
///
/// # Examples
///
/// ```no_run
/// # async fn run(state: &identity::server::State, headers: &axum::http::HeaderMap)
/// # -> Result<(), identity::session::Error> {
/// use identity::session;
/// use identity::store;
///
/// let current = session::from_headers(state.store(), state.settings(), headers, store::now()).await?;
/// # let _ = current;
/// # Ok(())
/// # }
/// ```
pub async fn from_headers(
    store: &store::Store,
    settings: &config::Settings,
    headers: &http::HeaderMap,
    now: i64,
) -> Result<Option<Session>> {
    match read_cookie(headers, cookie_name(settings)) {
        Some(token) => find(store, settings, token, now).await,
        None => Ok(None),
    }
}

/// Reads a session by its digest through the leader, which sees every committed write.
async fn read_through_leader(store: &store::Store, digest: String) -> Result<Option<Session>> {
    let query = sql!(
        "SELECT id, user_id, created_at, amr, expires_at, last_seen_at, user_agent, address,
            (SELECT name FROM clients WHERE clients.id = client_id) AS app
        FROM sessions WHERE token_digest = ?1"
    );

    let policy = hiqlite::ReadPolicy::ReadIndex;
    let read = store
        .client()
        .query_consistent_map(query, params!(digest), policy)
        .await;

    Ok(read.map_err(Error::Store)?.into_iter().next())
}

/// Records that a session was used at `now`, unless a later use is already recorded.
async fn touch(store: &store::Store, id: &str, now: i64) -> Result<()> {
    let update = sql!("UPDATE sessions SET last_seen_at = ?2 WHERE id = ?1 AND last_seen_at < ?2");

    store
        .client()
        .execute(update, params!(id.to_owned(), now))
        .await
        .map_err(Error::Store)?;

    Ok(())
}

/// Ends one session. Returns whether it existed.
///
/// # Errors
///
/// Returns [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str) -> Result<(), identity::session::Error> {
/// identity::session::revoke(store, id).await?;
/// # Ok(())
/// # }
/// ```
pub async fn revoke(store: &store::Store, id: &str) -> Result<bool> {
    let delete = sql!("DELETE FROM sessions WHERE id = ?1");
    let deleted = store.client().execute(delete, params!(id.to_owned())).await;

    Ok(deleted.map_err(Error::Store)? > 0)
}

/// Ends every session of a user, and returns how many there were.
///
/// # Errors
///
/// Returns [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str) -> Result<(), identity::session::Error> {
/// let ended = identity::session::revoke_all(store, user_id).await?;
///
/// println!("{ended} sessions ended");
/// # Ok(())
/// # }
/// ```
pub async fn revoke_all(store: &store::Store, user_id: &str) -> Result<usize> {
    let delete = sql!("DELETE FROM sessions WHERE user_id = ?1");
    let deleted = store
        .client()
        .execute(delete, params!(user_id.to_owned()))
        .await;

    deleted.map_err(Error::Store)
}

/// Ends one session of a user. Returns whether the user had it, so that the id of a session
/// of someone else is as good as none.
pub(crate) async fn revoke_of(store: &store::Store, user_id: &str, id: &str) -> Result<bool> {
    let delete = sql!("DELETE FROM sessions WHERE id = ?1 AND user_id = ?2");
    let parameters = params!(id.to_owned(), user_id.to_owned());
    let deleted = store.client().execute(delete, parameters).await;

    Ok(deleted.map_err(Error::Store)? > 0)
}

/// Adds the methods of a second factor to a session, when its user just proved one that was
/// added after the login. A session that has a second factor already stays as it is.
pub(crate) async fn strengthen(store: &store::Store, id: &str, methods: &[&str]) -> Result<()> {
    let update = sql!(
        "UPDATE sessions SET amr = amr || ' ' || ?2
        WHERE id = ?1 AND ' ' || amr || ' ' NOT LIKE '% ' || ?3 || ' %'"
    );

    let parameters = params!(id.to_owned(), methods.join(" "), MFA);
    let updated = store.client().execute(update, parameters).await;

    updated.map(|_| ()).map_err(Error::Store)
}

/// Ends every session of a user but the one with the id `kept`.
pub(crate) async fn revoke_others(store: &store::Store, user_id: &str, kept: &str) -> Result<()> {
    let delete = sql!("DELETE FROM sessions WHERE user_id = ?1 AND id != ?2");
    let parameters = params!(user_id.to_owned(), kept.to_owned());
    let deleted = store.client().execute(delete, parameters).await;

    deleted.map(|_| ()).map_err(Error::Store)
}

/// Returns a page of the sessions of a user that are still good at `now`, the newest first.
/// The page goes on after the id in [`store::Page::after`].
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(state: &identity::server::State, user_id: &str) -> Result<(), identity::session::Error> {
/// use identity::session;
/// use identity::store;
///
/// let page = store::Page::first(50);
/// let settings = state.settings();
///
/// for session in session::list(state.store(), settings, user_id, &page, store::now()).await? {
///     println!("{} from {}", session.id, session.address);
/// }
/// # Ok(())
/// # }
/// ```
pub async fn list(
    store: &store::Store,
    settings: &config::Settings,
    user_id: &str,
    page: &store::Page,
    now: i64,
) -> Result<Vec<Session>> {
    let query = sql!(
        "SELECT id, user_id, created_at, amr, expires_at, last_seen_at, user_agent, address,
            (SELECT name FROM clients WHERE clients.id = client_id) AS app
        FROM sessions
        WHERE user_id = ?1 AND expires_at > ?2 AND last_seen_at > ?3 AND (?4 IS NULL OR id < ?4)
        ORDER BY id DESC LIMIT ?5"
    );

    let idle_since = now.saturating_sub(seconds(settings.session_idle_ttl));
    let parameters = params!(
        user_id.to_owned(),
        now,
        idle_since,
        page.after.clone(),
        i64::from(page.limit)
    );

    let rows = store.client().query_map(query, parameters).await;

    rows.map_err(Error::Store)
}

/// Returns the name of the session cookie for this deployment: [`COOKIE`], or
/// [`INSECURE_COOKIE`] when the issuer has no TLS.
///
/// # Examples
///
/// ```
/// use identity::config;
/// use identity::session;
///
/// let settings = config::Settings::builder("data", "https://id.example.com")
///     .master_key(config::MasterKey::new([7; 32]))
///     .build()?;
///
/// assert_eq!(session::cookie_name(&settings), "__Host-identity");
/// # Ok::<(), config::Error>(())
/// ```
pub fn cookie_name(settings: &config::Settings) -> &'static str {
    if is_secure(settings) {
        COOKIE
    } else {
        INSECURE_COOKIE
    }
}

/// Tells whether the issuer is served over TLS, which every issuer but a loopback one is.
pub(crate) fn is_secure(settings: &config::Settings) -> bool {
    settings.issuer.starts_with("https://")
}

/// Builds the `Set-Cookie` value that gives a browser its session.
///
/// The cookie is `HttpOnly`, so no script reads it. It is `SameSite=Lax`, so it is sent
/// when the user arrives from an app, which the authorization flow needs, and not with a
/// form another site posts. It is `Secure` and host-only over TLS, and it lasts as long as
/// the session may.
///
/// # Examples
///
/// ```
/// use identity::config;
/// use identity::secret;
/// use identity::session;
///
/// let settings = config::Settings::builder("data", "https://id.example.com")
///     .master_key(config::MasterKey::new([7; 32]))
///     .build()?;
/// let token = secret::Token::generate()?;
/// let cookie = session::cookie(&settings, &token);
///
/// assert!(cookie.starts_with("__Host-identity="));
/// assert!(cookie.ends_with("; Path=/; HttpOnly; SameSite=Lax; Max-Age=1209600; Secure"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn cookie(settings: &config::Settings, token: &secret::Token) -> String {
    let name = cookie_name(settings);
    let value = token.expose();
    let max_age = settings.session_ttl.as_secs();
    let secure = if is_secure(settings) { "; Secure" } else { "" };

    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
}

/// Builds the `Set-Cookie` value that makes a browser forget its session.
///
/// # Examples
///
/// ```
/// use identity::config;
/// use identity::session;
///
/// let settings = config::Settings::builder("data", "http://localhost:8080")
///     .master_key(config::MasterKey::new([7; 32]))
///     .build()?;
///
/// assert_eq!(
///     session::clear_cookie(&settings),
///     "identity=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
/// );
/// # Ok::<(), config::Error>(())
/// ```
pub fn clear_cookie(settings: &config::Settings) -> String {
    let name = cookie_name(settings);
    let secure = if is_secure(settings) { "; Secure" } else { "" };

    format!("{name}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}")
}

/// Returns the value of the cookie `name` in the headers of a request, if it is there.
///
/// # Examples
///
/// ```
/// use axum::http;
/// use identity::session;
///
/// let mut headers = http::HeaderMap::new();
///
/// headers.insert(http::header::COOKIE, http::HeaderValue::from_static("theme=dark; identity=abc"));
///
/// assert_eq!(session::read_cookie(&headers, "identity"), Some("abc"));
/// assert_eq!(session::read_cookie(&headers, "other"), None);
/// ```
pub fn read_cookie<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    let lines = headers.get_all(http::header::COOKIE).into_iter();
    let pairs = lines
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(';'));
    let mut values = pairs.filter_map(|pair| pair.trim().split_once('='));

    values
        .find(|(found, _)| *found == name)
        .map(|(_, value)| value)
}
