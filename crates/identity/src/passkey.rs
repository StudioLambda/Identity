//! Passkeys: signing in with a key that a device or a password manager keeps (WebAuthn).
//!
//! A passkey counts as two factors: the device has the key, and it checks the person, with
//! a fingerprint or a PIN, before it signs. Identity asks for that check every time.
//!
//! Adding one and signing in with one are both a ceremony of two requests. The first makes
//! a challenge, and the browser has the authenticator sign it. The second checks the answer.
//!
//! - [`start_registration`] and [`finish_registration`] add a passkey to a user.
//! - [`start_login`] and [`finish_login`] find out who signs in. The passkey itself names
//!   the user, so nobody types an address and the challenge tells nothing about accounts.
//! - [`list`], [`rename`] and [`remove`] manage the passkeys of a user.
//!
//! The challenge waits in the store, so any instance can finish what another one started.
//! It is good for [`CEREMONY_TTL`], and the request that answers it takes it out, so an
//! answer works once.
//!
//! A passkey belongs to the host of the issuer. After a move to another host, every user has
//! to add new ones.

use std::time::Duration;

use hiqlite::macros::params;
use hiqlite::macros::sql;
use webauthn_rs::prelude;

use crate::config;
use crate::secret;
use crate::store;
use crate::user;

/// How long a user has to answer a challenge.
pub const CEREMONY_TTL: Duration = Duration::from_mins(5);

/// The longest name of a passkey, in characters.
pub const MAX_NAME_LENGTH: usize = 64;

/// The result of an operation on passkeys.
pub type Result<T> = std::result::Result<T, Error>;

/// Why an operation on passkeys failed.
///
/// An answer that is wrong is no error: [`finish_registration`] and [`finish_login`] have an
/// outcome for it.
///
/// # Examples
///
/// ```
/// use identity::passkey;
///
/// fn status(error: &passkey::Error) -> u16 {
///     match error {
///         passkey::Error::InvalidName => 422,
///         passkey::Error::Unavailable => 409,
///         _ => 500,
///     }
/// }
/// # let _ = status;
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The name is empty or longer than [`MAX_NAME_LENGTH`].
    #[error("the name is empty or too long")]
    InvalidName,

    /// The issuer is a bare IP address, and a passkey can only belong to a host name.
    #[error("passkeys need an issuer with a host name")]
    Unavailable,

    /// The challenge could not be made.
    #[error("making a challenge for a passkey")]
    Ceremony(#[source] prelude::WebauthnError),

    /// The id of the user is not a UUID.
    #[error("reading the id of a user")]
    User(#[from] uuid::Error),

    /// A ceremony or a passkey could not be written as JSON or read back.
    #[error("reading or writing the state of a passkey")]
    State(#[from] serde_json::Error),

    /// The store refused a read or a write.
    #[error("querying the store for passkeys")]
    Store(#[source] hiqlite::Error),
}

/// A passkey of a user, without its key.
///
/// # Examples
///
/// ```no_run
/// # fn run(passkey: &identity::passkey::Passkey) {
/// println!("{} was added at {}", passkey.name, passkey.created_at);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Passkey {
    /// A UUID version 7 that names the passkey in the API.
    pub id: String,

    /// What the user calls it.
    pub name: String,

    /// When it was added, in Unix seconds.
    pub created_at: i64,

    /// When it last signed the user in, in Unix seconds.
    pub last_used_at: Option<i64>,
}

/// Reads a passkey from its columns.
impl From<&mut hiqlite::Row<'_>> for Passkey {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            name: row.get("name"),
            created_at: row.get("created_at"),
            last_used_at: row.get("last_used_at"),
        }
    }
}

/// A challenge that waits for its answer.
///
/// # Examples
///
/// ```no_run
/// # fn run(ceremony: &identity::passkey::Ceremony) {
/// println!("answer {} before {}", ceremony.id, ceremony.expires_at);
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Ceremony {
    /// Names the ceremony in the request that brings the answer. It is no secret.
    pub id: String,

    /// The options for the browser, in the JSON form of WebAuthn Level 3.
    pub options: serde_json::Value,

    /// When the challenge stops working, in Unix seconds.
    pub expires_at: i64,
}

/// What became of the answer to a registration.
///
/// # Examples
///
/// ```
/// use identity::passkey;
///
/// fn status(outcome: &passkey::Registered) -> u16 {
///     match outcome {
///         passkey::Registered::Added(_) => 201,
///         passkey::Registered::Gone | passkey::Registered::Refused => 422,
///         passkey::Registered::Taken => 409,
///     }
/// }
/// # let _ = status;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Registered {
    /// The passkey signs the user in from now on.
    Added(Passkey),

    /// The challenge was answered already, has expired, or belongs to someone else.
    Gone,

    /// The answer does not fit the challenge.
    Refused,

    /// The passkey is registered already.
    Taken,
}

/// Who a passkey signed in.
///
/// # Examples
///
/// ```no_run
/// # fn run(login: &identity::passkey::Login) {
/// let methods = login.methods();
///
/// assert!(methods.contains(&"mfa"));
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Login {
    /// The user the passkey belongs to.
    pub user_id: String,

    /// Whether the key can leave the device, as one in a synchronized password manager can.
    pub is_synced: bool,
}

/// Provides how the user signed in, for the session.
impl Login {
    /// Returns the RFC 8176 values: a key in software (`swk`) when it can leave the device
    /// or in hardware (`hwk`) when it cannot, and `mfa`, because the device checked the
    /// person.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(login: &identity::passkey::Login) {
    /// if login.is_synced {
    ///     assert_eq!(login.methods(), ["swk", "mfa"]);
    /// }
    /// # }
    /// ```
    pub fn methods(&self) -> [&'static str; 2] {
        let key = if self.is_synced { "swk" } else { "hwk" };

        [key, "mfa"]
    }
}

/// What became of a request to remove a passkey.
///
/// # Examples
///
/// ```
/// use identity::passkey;
///
/// fn status(removal: passkey::Removal) -> u16 {
///     match removal {
///         passkey::Removal::Removed => 204,
///         passkey::Removal::NotFound => 404,
///         passkey::Removal::LastWayIn => 409,
///     }
/// }
/// # let _ = status;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    /// The passkey does not sign in any more.
    Removed,

    /// The user has no passkey with this id.
    NotFound,

    /// It is the last passkey of a user with no password and no account at a provider.
    LastWayIn,
}

/// The state of a ceremony, as the store holds it.
struct State(String);

/// Reads a state from its column.
impl From<&mut hiqlite::Row<'_>> for State {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self(row.get("state"))
    }
}

/// A passkey with its key, for checking an answer.
struct Stored {
    /// The id of the row.
    id: String,

    /// The user it belongs to.
    user_id: String,

    /// The key, the counter and the flags, in JSON.
    credential: String,
}

/// Reads a stored passkey from its columns.
impl From<&mut hiqlite::Row<'_>> for Stored {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            user_id: row.get("user_id"),
            credential: row.get("credential"),
        }
    }
}

/// Reads the issuer as the address passkeys belong to, or `None` when it has no host name.
fn origin(settings: &config::Settings) -> Option<url::Url> {
    url::Url::parse(&settings.issuer)
        .ok()
        .filter(|url| url.domain().is_some())
}

/// Tells whether this deployment can have passkeys: whether the issuer has a host name.
///
/// # Examples
///
/// ```
/// use identity::config;
/// use identity::passkey;
///
/// let settings = config::Settings::builder("data", "https://id.example.com")
///     .master_key(config::MasterKey::new([7; 32]))
///     .build()?;
///
/// assert!(passkey::is_available(&settings));
/// # Ok::<(), config::Error>(())
/// ```
pub fn is_available(settings: &config::Settings) -> bool {
    origin(settings).is_some()
}

/// Builds the verifier, which knows the host the passkeys belong to.
fn verifier(settings: &config::Settings) -> Result<prelude::Webauthn> {
    let origin = origin(settings).ok_or(Error::Unavailable)?;
    let host = origin.domain().ok_or(Error::Unavailable)?;

    prelude::WebauthnBuilder::new(host, &origin)
        .and_then(|builder| builder.rp_name(host).timeout(CEREMONY_TTL).build())
        .map_err(Error::Ceremony)
}

/// Checks a name and returns it trimmed.
fn normalize_name(text: &str) -> Result<String> {
    let name = text.trim();
    let is_long = name.chars().count() > MAX_NAME_LENGTH;

    if name.is_empty() || is_long || name.contains(char::is_control) {
        return Err(Error::InvalidName);
    }

    Ok(name.to_owned())
}

/// Stores a challenge until its answer comes.
async fn keep(
    store: &store::Store,
    user_id: Option<&str>,
    state: &impl serde::Serialize,
    options: serde_json::Value,
    now: i64,
) -> Result<Ceremony> {
    let id = uuid::Uuid::now_v7().to_string();
    let lifetime = i64::try_from(CEREMONY_TTL.as_secs()).unwrap_or(i64::MAX);
    let expires_at = now.saturating_add(lifetime);
    let state = serde_json::to_string(state)?;

    let insert = sql!(
        "INSERT INTO passkey_ceremonies (id, user_id, state, expires_at) VALUES (?1, ?2, ?3, ?4)"
    );

    let parameters = params!(id.clone(), user_id.map(str::to_owned), state, expires_at);

    store
        .client()
        .execute(insert, parameters)
        .await
        .map_err(Error::Store)?;

    Ok(Ceremony {
        id,
        options,
        expires_at,
    })
}

/// Takes a challenge out of the store. Of two requests with the same id, one gets it.
async fn take<T: serde::de::DeserializeOwned>(
    store: &store::Store,
    id: &str,
    user_id: Option<&str>,
    now: i64,
) -> Result<Option<T>> {
    let delete = sql!(
        "DELETE FROM passkey_ceremonies
        WHERE id = ?1 AND user_id IS ?2 AND expires_at > ?3 RETURNING state"
    );

    let parameters = params!(id.to_owned(), user_id.map(str::to_owned), now);
    let rows: Vec<std::result::Result<State, hiqlite::Error>> = store
        .client()
        .execute_returning_map(delete, parameters)
        .await
        .map_err(Error::Store)?;
    let taken = rows.into_iter().next().transpose().map_err(Error::Store)?;

    Ok(taken
        .map(|state| serde_json::from_str(&state.0))
        .transpose()?)
}

/// Starts to add a passkey to a user.
///
/// The browser gets the passkeys the user has, so an authenticator is not added twice.
///
/// # Errors
///
/// Returns [`Error::Unavailable`] when the issuer has no host name, and [`Error::Store`]
/// when the store refuses a read or the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(state: &identity::server::State, user: &identity::user::User)
/// # -> Result<(), identity::passkey::Error> {
/// use identity::passkey;
/// use identity::store;
///
/// let ceremony =
///     passkey::start_registration(state.store(), state.settings(), user, store::now()).await?;
///
/// println!("pass this to the browser: {}", ceremony.options);
/// # Ok(())
/// # }
/// ```
pub async fn start_registration(
    store: &store::Store,
    settings: &config::Settings,
    user: &user::User,
    now: i64,
) -> Result<Ceremony> {
    let verifier = verifier(settings)?;
    let user_id = uuid::Uuid::parse_str(&user.id)?;
    let known = credentials_of(store, &user.id).await?;
    let known = known.iter().map(|passkey| passkey.cred_id().clone());

    let display_name = if user.name.is_empty() {
        &user.email
    } else {
        &user.name
    };

    let (challenge, state) = verifier
        .start_passkey_registration(user_id, &user.email, display_name, Some(known.collect()))
        .map_err(Error::Ceremony)?;

    let mut options = serde_json::to_value(&challenge.public_key)?;

    // The login asks no address, so the authenticator has to remember whose passkey it is.
    // `webauthn-rs` leaves that open, for the sake of old security keys with little room.
    if let Some(selection) = options.get_mut("authenticatorSelection") {
        selection["residentKey"] = "required".into();
        selection["requireResidentKey"] = true.into();
    }

    keep(store, Some(&user.id), &state, options, now).await
}

/// Reads the keys of every passkey of a user.
async fn credentials_of(store: &store::Store, user_id: &str) -> Result<Vec<prelude::Passkey>> {
    let query = sql!("SELECT id, user_id, credential FROM passkeys WHERE user_id = ?1");

    let rows: Vec<Stored> = store
        .client()
        .query_map(query, params!(user_id.to_owned()))
        .await
        .map_err(Error::Store)?;

    rows.iter()
        .map(|stored| Ok(serde_json::from_str(&stored.credential)?))
        .collect()
}

/// Finishes adding a passkey with the answer of the browser.
///
/// `credential` is the `toJSON()` of what the browser made. `user_id` must be the user who
/// started the registration.
///
/// # Errors
///
/// Returns [`Error::InvalidName`] for a name that is empty or too long, which leaves the
/// challenge good, and [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(
/// #     state: &identity::server::State,
/// #     user_id: &str,
/// #     ceremony_id: &str,
/// #     credential: serde_json::Value,
/// # ) -> Result<(), identity::passkey::Error> {
/// use identity::passkey;
/// use identity::store;
///
/// let answer = passkey::Answer::new(ceremony_id, credential);
/// let outcome = passkey::finish_registration(
///     state.store(),
///     state.settings(),
///     user_id,
///     "Laptop",
///     answer,
///     store::now(),
/// )
/// .await?;
///
/// if let passkey::Registered::Added(passkey) = outcome {
///     println!("added {}", passkey.id);
/// }
/// # Ok(())
/// # }
/// ```
pub async fn finish_registration(
    store: &store::Store,
    settings: &config::Settings,
    user_id: &str,
    name: &str,
    answer: Answer,
    now: i64,
) -> Result<Registered> {
    let name = normalize_name(name)?;
    let verifier = verifier(settings)?;
    let state = take(store, &answer.ceremony_id, Some(user_id), now).await?;

    let Some(state) = state else {
        return Ok(Registered::Gone);
    };

    let Ok(credential) = serde_json::from_value(answer.credential) else {
        return Ok(Registered::Refused);
    };

    let credential = match verifier.finish_passkey_registration(&credential, &state) {
        Ok(credential) => credential,
        Err(error) => {
            tracing::info!(error = %error, "a new passkey was refused");

            return Ok(Registered::Refused);
        }
    };

    let passkey = Passkey {
        id: uuid::Uuid::now_v7().to_string(),
        name,
        created_at: now,
        last_used_at: None,
    };

    let added = insert(store, user_id, &passkey, &credential).await?;

    Ok(if added {
        Registered::Added(passkey)
    } else {
        Registered::Taken
    })
}

/// Stores a new passkey. Returns `false` when some user has it already.
async fn insert(
    store: &store::Store,
    user_id: &str,
    passkey: &Passkey,
    credential: &prelude::Passkey,
) -> Result<bool> {
    let insert = sql!(
        "INSERT INTO passkeys (id, user_id, credential_id, credential, name, created_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT (credential_id) DO NOTHING"
    );

    let parameters = params!(
        passkey.id.clone(),
        user_id.to_owned(),
        secret::encode(credential.cred_id()),
        serde_json::to_string(credential)?,
        passkey.name.clone(),
        passkey.created_at
    );

    let inserted = store.client().execute(insert, parameters).await;

    Ok(inserted.map_err(Error::Store)? == 1)
}

/// The answer of a browser to a challenge.
///
/// # Examples
///
/// ```
/// use identity::passkey;
///
/// let answer = passkey::Answer::new("the-id-of-the-ceremony", serde_json::json!({}));
/// # let _ = answer;
/// ```
#[derive(Debug, Clone)]
pub struct Answer {
    /// The ceremony it belongs to.
    ceremony_id: String,

    /// The credential, in the JSON form of WebAuthn Level 3.
    credential: serde_json::Value,
}

/// Provides the constructor.
impl Answer {
    /// Pairs the credential the browser returned with the id of the [`Ceremony`].
    ///
    /// # Examples
    ///
    /// ```
    /// let answer = identity::passkey::Answer::new("an-id", serde_json::json!({}));
    /// # let _ = answer;
    /// ```
    pub fn new(ceremony_id: impl Into<String>, credential: serde_json::Value) -> Self {
        Self {
            ceremony_id: ceremony_id.into(),
            credential,
        }
    }
}

/// Starts a login with a passkey, of a user nobody knows yet.
///
/// # Errors
///
/// Returns [`Error::Unavailable`] when the issuer has no host name, and [`Error::Store`]
/// when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(state: &identity::server::State) -> Result<(), identity::passkey::Error> {
/// use identity::passkey;
/// use identity::store;
///
/// let ceremony = passkey::start_login(state.store(), state.settings(), store::now()).await?;
///
/// println!("pass this to the browser: {}", ceremony.options);
/// # Ok(())
/// # }
/// ```
pub async fn start_login(
    store: &store::Store,
    settings: &config::Settings,
    now: i64,
) -> Result<Ceremony> {
    let (challenge, state) = verifier(settings)?
        .start_discoverable_authentication()
        .map_err(Error::Ceremony)?;

    let options = serde_json::to_value(&challenge.public_key)?;

    keep(store, None, &state, options, now).await
}

/// Finishes a login with the answer of the browser, and returns who signed in.
///
/// Returns `None` when the challenge is gone, the passkey is not known, or the signature is
/// not right. The caller still has to ask whether the user is disabled.
///
/// # Errors
///
/// Returns [`Error::Store`] when the store refuses a read or the write, and
/// [`Error::Unavailable`] when the issuer has no host name.
///
/// # Examples
///
/// ```no_run
/// # async fn run(state: &identity::server::State, answer: identity::passkey::Answer)
/// # -> Result<(), identity::passkey::Error> {
/// use identity::passkey;
/// use identity::store;
///
/// let login = passkey::finish_login(state.store(), state.settings(), answer, store::now()).await?;
///
/// if let Some(login) = login {
///     println!("{} signed in", login.user_id);
/// }
/// # Ok(())
/// # }
/// ```
pub async fn finish_login(
    store: &store::Store,
    settings: &config::Settings,
    answer: Answer,
    now: i64,
) -> Result<Option<Login>> {
    let verifier = verifier(settings)?;

    let Some(state) = take(store, &answer.ceremony_id, None, now).await? else {
        return Ok(None);
    };

    let parsed = serde_json::from_value::<prelude::PublicKeyCredential>(answer.credential);

    let Ok(credential) = parsed else {
        return Ok(None);
    };

    let Some(stored) = find_by_credential(store, credential.get_credential_id()).await? else {
        return Ok(None);
    };

    let mut passkey: prelude::Passkey = serde_json::from_str(&stored.credential)?;
    let checked = verifier.finish_discoverable_authentication_v2(&credential, state, &passkey);

    let result = match checked {
        Ok(result) => result,
        Err(error) => {
            tracing::info!(error = %error, "a login with a passkey was refused");

            return Ok(None);
        }
    };

    // The counter and the backup flags. A counter that goes backwards is refused above: it
    // means that a copy of the key is in use.
    passkey.update_credential(&result);

    let login = Login {
        user_id: stored.user_id,
        is_synced: result.backup_eligible(),
    };
    let is_there = record_use(store, &stored.id, &passkey, now).await?;

    Ok(is_there.then_some(login))
}

/// Reads the passkey an authenticator names, through the leader: another instance may have
/// added it a moment ago.
async fn find_by_credential(store: &store::Store, credential_id: &[u8]) -> Result<Option<Stored>> {
    let query = sql!("SELECT id, user_id, credential FROM passkeys WHERE credential_id = ?1");
    let policy = hiqlite::ReadPolicy::ReadIndex;

    let rows: Vec<Stored> = store
        .client()
        .query_consistent_map(query, params!(secret::encode(credential_id)), policy)
        .await
        .map_err(Error::Store)?;

    Ok(rows.into_iter().next())
}

/// Writes what a login changed in a passkey. Returns `false` when it was removed meanwhile.
async fn record_use(
    store: &store::Store,
    id: &str,
    passkey: &prelude::Passkey,
    now: i64,
) -> Result<bool> {
    let update = sql!("UPDATE passkeys SET credential = ?2, last_used_at = ?3 WHERE id = ?1");
    let credential = serde_json::to_string(passkey)?;
    let updated = store
        .client()
        .execute(update, params!(id.to_owned(), credential, now))
        .await;

    Ok(updated.map_err(Error::Store)? == 1)
}

/// Returns the passkeys of a user, in the order they were added.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str) -> Result<(), identity::passkey::Error> {
/// for passkey in identity::passkey::list(store, user_id).await? {
///     println!("{}", passkey.name);
/// }
/// # Ok(())
/// # }
/// ```
pub async fn list(store: &store::Store, user_id: &str) -> Result<Vec<Passkey>> {
    let query = sql!(
        "SELECT id, name, created_at, last_used_at FROM passkeys WHERE user_id = ?1 ORDER BY id"
    );

    let rows = store
        .client()
        .query_map(query, params!(user_id.to_owned()))
        .await;

    rows.map_err(Error::Store)
}

/// Gives a passkey of a user another name, and returns it as it is then, or `None` when the
/// user has no such passkey.
///
/// # Errors
///
/// Returns [`Error::InvalidName`] for a name that is empty or too long, and
/// [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str, id: &str)
/// # -> Result<(), identity::passkey::Error> {
/// identity::passkey::rename(store, user_id, id, "Old laptop").await?;
/// # Ok(())
/// # }
/// ```
pub async fn rename(
    store: &store::Store,
    user_id: &str,
    id: &str,
    name: &str,
) -> Result<Option<Passkey>> {
    let name = normalize_name(name)?;

    let update = sql!(
        "UPDATE passkeys SET name = ?3 WHERE id = ?1 AND user_id = ?2
        RETURNING id, name, created_at, last_used_at"
    );

    let parameters = params!(id.to_owned(), user_id.to_owned(), name);
    let rows: Vec<std::result::Result<Passkey, hiqlite::Error>> = store
        .client()
        .execute_returning_map(update, parameters)
        .await
        .map_err(Error::Store)?;

    rows.into_iter().next().transpose().map_err(Error::Store)
}

/// Removes a passkey of a user, unless the user could not sign in without it.
///
/// # Errors
///
/// Returns [`Error::Store`] when the store refuses the write or a read.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str, id: &str)
/// # -> Result<(), identity::passkey::Error> {
/// use identity::passkey;
///
/// if passkey::remove(store, user_id, id).await? == passkey::Removal::LastWayIn {
///     println!("set a password first");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn remove(store: &store::Store, user_id: &str, id: &str) -> Result<Removal> {
    // The condition is in the statement, so two removals at once cannot both pass it.
    let delete = sql!(
        "DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2 AND (
            (SELECT COUNT(*) FROM passkeys WHERE user_id = ?2) > 1
            OR EXISTS (SELECT 1 FROM connections WHERE user_id = ?2)
            OR EXISTS (SELECT 1 FROM users WHERE id = ?2 AND password_hash IS NOT NULL)
        )"
    );

    let deleted = store
        .client()
        .execute(delete, params!(id.to_owned(), user_id.to_owned()))
        .await;

    if deleted.map_err(Error::Store)? == 1 {
        return Ok(Removal::Removed);
    }

    let known = list(store, user_id).await?;

    Ok(if known.iter().any(|passkey| passkey.id == id) {
        Removal::LastWayIn
    } else {
        Removal::NotFound
    })
}

/// Removes a passkey of a user, also one the user cannot sign in without, and returns
/// whether there was one.
///
/// For an administrator, who can give the user another way in. Users go through [`remove`].
///
/// # Errors
///
/// Returns [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str, id: &str)
/// # -> Result<(), identity::passkey::Error> {
/// if identity::passkey::revoke(store, user_id, id).await? {
///     println!("the lost phone signs nobody in");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn revoke(store: &store::Store, user_id: &str, id: &str) -> Result<bool> {
    let delete = sql!("DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2");
    let deleted = store
        .client()
        .execute(delete, params!(id.to_owned(), user_id.to_owned()))
        .await;

    Ok(deleted.map_err(Error::Store)? == 1)
}
