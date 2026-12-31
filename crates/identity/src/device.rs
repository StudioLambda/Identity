//! Logins on devices without a browser or a keyboard (RFC 8628), such as a television or a
//! command line on a server.
//!
//! The device asks for two codes. It shows the short one, and waits with the long one, while a
//! person types the short one on their phone or computer:
//!
//! - [`issue`] stores a request and returns both codes. `exchange::device` answers with them.
//! - [`page`] is where the person types the code, sees which app asks for what, and decides.
//! - [`approve`] opens a session for the device, which then has nothing to do with the browser
//!   that approved it. [`refuse`] ends the request.
//! - [`find`] and [`redeem`] are for the device that waits. Waiting never writes to the store,
//!   because every instance would repeat the write: [`Polls`] remembers in memory who asks too
//!   often.
//!
//! Only the digests of the codes are stored. The short one is easy to guess from its digest, but
//! it is good for minutes, once, and only for a person who is signed in.

pub mod page;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::time::Duration;

use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::config;
use crate::resource;
use crate::secret;
use crate::session;
use crate::store;

/// How long a device waits between two questions, in seconds. It waits this much longer each
/// time it is told to slow down.
pub(crate) const INTERVAL: i64 = 5;

/// The letters of the code that a person types: no vowels, so it never spells a word, and
/// nothing that looks like a digit (RFC 8628, section 6.1).
const LETTERS: [u8; 20] = *b"BCDFGHJKLMNPQRSTVWXZ";

/// How many letters the code has. That is 25 thousand million codes.
const USER_CODE_LENGTH: usize = 8;

/// The most waiting devices that an instance remembers.
pub const MAX_POLLS: usize = 10_000;

/// Why a request of a device could not be read or written.
///
/// # Examples
///
/// ```
/// use identity::device;
/// use identity::secret;
///
/// let error = device::Error::from(secret::Error::Random("empty".to_owned()));
///
/// assert!(matches!(error, device::Error::Secret(_)));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The random source failed.
    #[error(transparent)]
    Secret(#[from] secret::Error),

    /// The store refused a statement or could not be reached.
    #[error("reading or writing the login of a device")]
    Store(#[source] hiqlite::Error),

    /// Every code that was made is in use.
    #[error("finding a code that is not in use")]
    Crowded,
}

/// The result of a function of this module.
pub(crate) type Result<T> = std::result::Result<T, Error>;

/// What a device asks for.
pub(crate) struct Request {
    /// The id of the client.
    pub(crate) client_id: String,

    /// The scopes, separated by a space.
    pub(crate) scope: String,

    /// The id of the API the tokens are for, or `None` for Identity itself.
    pub(crate) api_id: Option<String>,

    /// The address the device asks from.
    pub(crate) address: String,

    /// What the device says it is.
    pub(crate) user_agent: String,
}

/// The two codes of a request.
pub(crate) struct Issued {
    /// The code the device waits with.
    pub(crate) device_code: secret::Token,

    /// The code the person types, as the device shows it.
    pub(crate) user_code: String,
}

/// A request of a device, as the store has it.
#[derive(Debug, Clone)]
pub(crate) struct Code {
    /// The id, which is the family of its refresh tokens.
    pub(crate) id: String,

    /// The id of the client.
    pub(crate) client_id: String,

    /// The scopes, separated by a space.
    pub(crate) scope: String,

    /// The API the tokens are for, or `None` for Identity itself.
    pub(crate) api: Option<resource::Audience>,

    /// The address the device asked from.
    pub(crate) address: String,

    /// When the codes stop working, in Unix seconds.
    pub(crate) expires_at: i64,

    /// The id of the person who approved it, or `None` until then.
    pub(crate) user_id: Option<String>,

    /// The id of the session of the device, or `None` until somebody approved.
    pub(crate) session_id: Option<String>,

    /// When somebody refused it, or `None`.
    pub(crate) refused_at: Option<i64>,

    /// When the device got its tokens, or `None`.
    pub(crate) used_at: Option<i64>,
}

/// Reads a request from a row with the columns of `device_codes`, and the identifier and the
/// name of its API.
impl From<&mut hiqlite::Row<'_>> for Code {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        let api_id: Option<String> = row.get("api_id");
        let api = api_id.map(|id| resource::Audience {
            id,
            identifier: row.get::<Option<String>>("audience").unwrap_or_default(),
            name: row.get::<Option<String>>("api_name").unwrap_or_default(),
        });

        Self {
            id: row.get("id"),
            client_id: row.get("client_id"),
            scope: row.get("scope"),
            api,
            address: row.get("address"),
            expires_at: row.get("expires_at"),
            user_id: row.get("user_id"),
            session_id: row.get("session_id"),
            refused_at: row.get("refused_at"),
            used_at: row.get("used_at"),
        }
    }
}

/// Provides the scopes as a list.
impl Code {
    /// Returns the scopes.
    pub(crate) fn scopes(&self) -> Vec<String> {
        let scopes = self.scope.split(' ').filter(|scope| !scope.is_empty());

        scopes.map(str::to_owned).collect()
    }
}

/// Makes a code for a person to type.
fn generate_user_code() -> Result<String> {
    let mut code = String::with_capacity(USER_CODE_LENGTH);
    // A byte is used only below a multiple of 20, or the first letters would come up more often.
    let is_fair = |byte: &u8| usize::from(*byte) < 256 - 256 % LETTERS.len();

    while code.len() < USER_CODE_LENGTH {
        let mut bytes = [0_u8; 16];

        secret::random(&mut bytes)?;

        let letters = bytes
            .iter()
            .filter(|byte| is_fair(byte))
            .filter_map(|byte| LETTERS.get(usize::from(*byte) % LETTERS.len()));

        for letter in letters.take(USER_CODE_LENGTH - code.len()) {
            code.push(char::from(*letter));
        }
    }

    Ok(code)
}

/// Returns a code the way a device shows it: `WDJB-MJHT`.
fn shown(code: &str) -> String {
    let (left, right) = code.split_at(USER_CODE_LENGTH / 2);

    format!("{left}-{right}")
}

/// Reads what a person typed, or returns `None` when it cannot be a code. Case, dashes and
/// spaces do not matter.
///
/// # Examples
///
/// ```
/// use identity::device;
///
/// assert_eq!(device::read_user_code("wdjb-mjht").as_deref(), Some("WDJBMJHT"));
/// ```
pub fn read_user_code(text: &str) -> Option<String> {
    let kept = text.chars().filter(|letter| !matches!(letter, '-' | ' '));
    // One more than a code has is enough to tell that it is none.
    let code: String = kept
        .take(USER_CODE_LENGTH + 1)
        .map(|letter| letter.to_ascii_uppercase())
        .collect();
    let is_code = code.len() == USER_CODE_LENGTH && code.bytes().all(|b| LETTERS.contains(&b));

    is_code.then_some(code)
}

/// Stores a request and returns its codes, which live as long as
/// [`config::Settings::device_code_ttl`].
pub(crate) async fn issue(
    store: &store::Store,
    settings: &config::Settings,
    request: &Request,
    now: i64,
) -> Result<Issued> {
    let ttl = i64::try_from(settings.device_code_ttl.as_secs()).unwrap_or(i64::MAX);

    // Two requests get the same letters once in a great while, and then one of them tries again.
    for _ in 0..3 {
        let device_code = secret::Token::generate()?;
        let user_code = generate_user_code()?;
        let insert = sql!(
            "INSERT INTO device_codes
                (device_digest, id, user_digest, client_id, scope, api_id, address, user_agent,
                created_at, expires_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT (user_digest) DO NOTHING"
        );
        let parameters = params!(
            device_code.digest().to_hex(),
            uuid::Uuid::now_v7().to_string(),
            secret::Digest::of(&user_code).to_hex(),
            request.client_id.clone(),
            request.scope.clone(),
            request.api_id.clone(),
            request.address.clone(),
            session::shortened(&request.user_agent),
            now,
            now.saturating_add(ttl)
        );
        let inserted = store.client().execute(insert, parameters).await;

        if inserted.map_err(Error::Store)? == 1 {
            return Ok(Issued {
                device_code,
                user_code: shown(&user_code),
            });
        }
    }

    Err(Error::Crowded)
}

/// Finds the request behind what a person typed, when it still waits for an answer. The leader
/// answers, because the device may have asked another instance a moment ago.
pub(crate) async fn find_waiting(
    store: &store::Store,
    typed: &str,
    now: i64,
) -> Result<Option<Code>> {
    let Some(code) = read_user_code(typed) else {
        return Ok(None);
    };

    let query = sql!(
        "SELECT device_codes.*, apis.identifier AS audience, apis.name AS api_name
        FROM device_codes LEFT JOIN apis ON apis.id = api_id
        WHERE user_digest = ?1 AND expires_at > ?2 AND session_id IS NULL AND refused_at IS NULL"
    );
    let parameters = params!(secret::Digest::of(&code).to_hex(), now);
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let found = store
        .client()
        .query_consistent_map(query, parameters, policy)
        .await;

    Ok(found.map_err(Error::Store)?.into_iter().next())
}

/// Finds the request a device waits with. The local copy answers, and trails an approval on
/// another instance by a moment. A code that it does not have is asked of the leader.
pub(crate) async fn find(
    store: &store::Store,
    device_code: &str,
    client_id: &str,
) -> Result<Option<Code>> {
    // Every real code has this length. Anything else is not worth a read through the leader.
    if device_code.len() != secret::TOKEN_LENGTH {
        return Ok(None);
    }

    let query = sql!(
        "SELECT device_codes.*, apis.identifier AS audience, apis.name AS api_name
        FROM device_codes LEFT JOIN apis ON apis.id = api_id
        WHERE device_digest = ?1 AND device_codes.client_id = ?2"
    );
    let digest = secret::Digest::of(device_code).to_hex();
    let parameters = || params!(digest.clone(), client_id.to_owned());
    let local = store.client().query_map_optional(query, parameters()).await;

    if let Some(code) = local.map_err(Error::Store)? {
        return Ok(Some(code));
    }

    let policy = hiqlite::ReadPolicy::ReadIndex;
    let read = store
        .client()
        .query_consistent_map(query, parameters(), policy)
        .await;

    Ok(read.map_err(Error::Store)?.into_iter().next())
}

/// Opens a session for the device, and tells whether the request still waited for an answer.
///
/// The session has the person, the sign-in time and the authentication methods of `approver`,
/// the session of the browser, and a life of its own. `scopes` are the ones the person may give.
pub(crate) async fn approve(
    store: &store::Store,
    settings: &config::Settings,
    code: &Code,
    approver: &session::Session,
    scopes: &[String],
    now: i64,
) -> Result<bool> {
    // Nobody ever holds this token: the session is only good for the tokens of the device.
    let token = secret::Token::generate()?;
    let session_id = uuid::Uuid::now_v7().to_string();
    let ttl = i64::try_from(settings.session_ttl.as_secs()).unwrap_or(i64::MAX);

    let open = sql!(
        "INSERT INTO sessions
            (id, token_digest, user_id, created_at, amr, expires_at, last_seen_at, user_agent,
            address, client_id)
        SELECT ?1, ?2, users.id, sessions.created_at, sessions.amr, ?3, ?4, device_codes.user_agent,
            device_codes.address, device_codes.client_id
        FROM device_codes, sessions JOIN users ON users.id = sessions.user_id
        WHERE device_codes.id = ?5 AND device_codes.session_id IS NULL AND refused_at IS NULL
            AND device_codes.expires_at > ?4 AND sessions.id = ?6 AND disabled_at IS NULL"
    );
    let approve = sql!(
        "UPDATE device_codes SET session_id = ?1, scope = ?3,
            user_id = (SELECT user_id FROM sessions WHERE id = ?1)
        WHERE id = ?2 AND EXISTS (SELECT 1 FROM sessions WHERE id = ?1)"
    );
    let batch = vec![
        (
            open,
            params!(
                session_id.clone(),
                token.digest().to_hex(),
                now.saturating_add(ttl),
                now,
                code.id.clone(),
                approver.id.clone()
            ),
        ),
        (
            approve,
            params!(session_id, code.id.clone(), scopes.join(" ")),
        ),
    ];
    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let updated = outcomes
        .into_iter()
        .nth(1)
        .transpose()
        .map_err(Error::Store)?;

    Ok(updated == Some(1))
}

/// Ends a request, and tells whether it still waited for an answer.
pub(crate) async fn refuse(store: &store::Store, code: &Code, now: i64) -> Result<bool> {
    let update = sql!(
        "UPDATE device_codes SET refused_at = ?2
        WHERE id = ?1 AND session_id IS NULL AND refused_at IS NULL AND expires_at > ?2"
    );
    let updated = store
        .client()
        .execute(update, params!(code.id.clone(), now))
        .await;

    Ok(updated.map_err(Error::Store)? == 1)
}

/// Uses up an approved request, and tells whether this call is the one that did. Of two at once
/// only one is.
pub(crate) async fn redeem(store: &store::Store, code: &Code, now: i64) -> Result<bool> {
    let update = sql!(
        "UPDATE device_codes SET used_at = ?2
        WHERE id = ?1 AND session_id IS NOT NULL AND used_at IS NULL AND expires_at > ?2"
    );
    let updated = store
        .client()
        .execute(update, params!(code.id.clone(), now))
        .await;

    Ok(updated.map_err(Error::Store)? == 1)
}

/// The last question of a device that waits.
#[derive(Debug, Clone, Copy)]
struct Poll {
    /// When it came, in Unix seconds.
    at: i64,

    /// How long the device has to wait for the next one, in seconds.
    interval: i64,
}

/// When each waiting device last asked, in the memory of this instance. Another instance does
/// not know, so a device that reaches several can ask a little more often, which harms nobody.
///
/// # Examples
///
/// ```
/// let polls = identity::device::Polls::default();
/// # let _ = polls;
/// ```
#[derive(Debug, Clone, Default)]
pub struct Polls {
    /// The last question by the id of the request.
    last: Arc<Mutex<HashMap<String, Poll>>>,
}

/// Provides telling who asks too often.
impl Polls {
    /// Counts a question about the request `id`, and tells whether it came too early.
    ///
    /// # Examples
    ///
    /// ```
    /// let polls = identity::device::Polls::default();
    ///
    /// assert!(!polls.is_early("request", 100));
    /// assert!(polls.is_early("request", 101));
    /// ```
    pub fn is_early(&self, id: &str, now: i64) -> bool {
        // Nothing in here panics while it holds the lock, and a time is good either way.
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);

        if last.len() >= MAX_POLLS {
            let forget = i64::try_from(Duration::from_mins(1).as_secs()).unwrap_or(i64::MAX);

            last.retain(|_, poll| now.saturating_sub(poll.at) < forget);
        }

        if last.len() >= MAX_POLLS {
            last.clear();
        }

        let Some(poll) = last.get_mut(id) else {
            let interval = INTERVAL;

            last.insert(id.to_owned(), Poll { at: now, interval });

            return false;
        };

        // Times are whole seconds, so five seconds apart can look like four.
        let is_early = now.saturating_sub(poll.at) + 1 < poll.interval;

        poll.at = now;

        if is_early {
            poll.interval = poll.interval.saturating_add(INTERVAL);
        }

        is_early
    }

    /// Returns how many requests it remembers.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::device::Polls::default().tracked(), 0);
    /// ```
    pub fn tracked(&self) -> usize {
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner);

        last.len()
    }

    /// Forgets a request that nobody waits for any more.
    ///
    /// # Examples
    ///
    /// ```
    /// let polls = identity::device::Polls::default();
    ///
    /// polls.is_early("request", 100);
    /// polls.forget("request");
    ///
    /// assert!(!polls.is_early("request", 101));
    /// ```
    pub fn forget(&self, id: &str) {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);

        last.remove(id);
    }
}
