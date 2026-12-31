//! The second factor: an authenticator app, and the recovery codes that replace a lost one.
//!
//! A factor is a key that Identity and the app of the user share. Both turn the key and the
//! time into a code of six digits that changes every [`STEP`] (RFC 6238).
//!
//! - [`enroll`] makes the key. The factor is pending, and no login asks for it yet.
//! - [`confirm`] takes the first code, which proves that the app works. From then on every
//!   login needs the factor. It hands out [`RECOVERY_CODES`] recovery codes, once.
//! - [`accept`] checks a code at a login: one of the app or a recovery code. Each works once.
//! - [`find`] tells which factor a user has, and [`remove`] takes it away.
//!
//! The key must be read back to check a code, so it is stored sealed under the master key. A
//! recovery code is only compared, so its digest is stored.
//!
//! Nothing here limits how often a code may be guessed. The login does, with
//! [`throttle`](crate::throttle).

use std::fmt;
use std::time::Duration;

use hiqlite::macros::params;
use hiqlite::macros::sql;
use zeroize::Zeroize;

use crate::config;
use crate::secret;
use crate::store;

/// How long one code of the app lasts. Every authenticator app assumes this value.
pub const STEP: Duration = Duration::from_secs(30);

/// How many recovery codes a user gets.
pub const RECOVERY_CODES: usize = 10;

/// The number of random bytes in the shared key: 160 bits, as RFC 4226 recommends.
const SECRET_BYTES: usize = 20;

/// The number of digits in a code of the app.
const DIGITS: usize = 6;

/// The number of characters in a recovery code, without its dashes. Each carries 5 bits, so
/// a code has 80, far too many to find from its digest.
const RECOVERY_LENGTH: usize = 16;

/// The characters of a recovery code: Crockford's base 32, which leaves out the letters that
/// look like a digit.
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// The result of an operation on second factors.
pub type Result<T> = std::result::Result<T, Error>;

/// Why an operation on second factors failed.
///
/// # Examples
///
/// ```
/// use identity::totp;
///
/// fn status(error: &totp::Error) -> u16 {
///     match error {
///         totp::Error::Secret(_) | totp::Error::Uri(_) => 500,
///         totp::Error::Store(_) => 503,
///     }
/// }
/// # let _ = status;
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The system gave no random bytes, or the stored key does not open with the master key.
    #[error("reading or making the key of a second factor")]
    Secret(#[from] secret::Error),

    /// The account has no name that an authenticator app can show.
    #[error("writing the address for an authenticator app")]
    Uri(#[from] totp_rs::TotpError),

    /// The store refused a read or a write.
    #[error("querying the store for second factors")]
    Store(#[source] hiqlite::Error),
}

/// The authenticator app of a user, without its key.
///
/// # Examples
///
/// ```no_run
/// # fn run(factor: &identity::totp::Factor) {
/// match factor.confirmed_at {
///     Some(time) => println!("in use since {time}"),
///     None => println!("waiting for its first code since {}", factor.created_at),
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Factor {
    /// A UUID version 7 that names the factor in the API.
    pub id: String,

    /// When the user started to add the app, in Unix seconds.
    pub created_at: i64,

    /// When the first code proved that the app works, or `None` while the factor is pending.
    pub confirmed_at: Option<i64>,

    /// When a code of the app last signed the user in, in Unix seconds.
    pub last_used_at: Option<i64>,

    /// How many recovery codes have not been used.
    pub recovery_codes_left: i64,
}

/// Provides what a login asks about a factor.
impl Factor {
    /// Tells whether logins ask for this factor.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(factor: &identity::totp::Factor) {
    /// if !factor.is_confirmed() {
    ///     println!("type the first code of the app to finish");
    /// }
    /// # }
    /// ```
    pub fn is_confirmed(&self) -> bool {
        self.confirmed_at.is_some()
    }
}

/// Reads a factor from its columns.
impl From<&mut hiqlite::Row<'_>> for Factor {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            created_at: row.get("created_at"),
            confirmed_at: row.get("confirmed_at"),
            last_used_at: row.get("last_used_at"),
            recovery_codes_left: row.get("recovery_codes_left"),
        }
    }
}

/// The key of a new factor, in the two forms an app takes it. It is shown once.
///
/// # Examples
///
/// ```no_run
/// # fn run(enrollment: &identity::totp::Enrollment) {
/// println!("scan {} or type {}", enrollment.uri, enrollment.secret);
/// # }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Enrollment {
    /// The key in base 32, for a person to type.
    pub secret: String,

    /// The `otpauth` address, which a QR code carries to the app.
    pub uri: String,
}

/// Hides the key, so it never reaches a log.
impl fmt::Debug for Enrollment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Enrollment(..)")
    }
}

/// Clears the key from memory.
impl Drop for Enrollment {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.uri.zeroize();
    }
}

/// A code that signs in once in place of the app, such as `7k2m-x9qd-04tz-hw3c`.
///
/// # Examples
///
/// ```no_run
/// # fn run(code: &identity::totp::RecoveryCode) {
/// println!("keep this somewhere safe: {}", code.expose());
/// # }
/// ```
#[derive(Clone)]
pub struct RecoveryCode(String);

/// Provides the constructor and the one way to read the code.
impl RecoveryCode {
    /// Makes a random code: four groups of four characters.
    fn generate() -> Result<Self> {
        let mut bytes = [0_u8; RECOVERY_LENGTH];

        secret::random(&mut bytes)?;

        // The alphabet has 32 characters, so 5 bits of each byte pick one without a bias.
        let characters: Vec<char> = bytes
            .iter()
            .map(|byte| char::from(ALPHABET[usize::from(byte & 31)]))
            .collect();
        let groups: Vec<String> = characters.chunks(4).map(String::from_iter).collect();

        bytes.zeroize();

        Ok(Self(groups.join("-")))
    }

    /// Returns the code, to show it to the user.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(code: &identity::totp::RecoveryCode) {
    /// assert_eq!(code.expose().len(), 19);
    /// # }
    /// ```
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Hides the code, so it never reaches a log.
impl fmt::Debug for RecoveryCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryCode(..)")
    }
}

/// Clears the code from memory.
impl Drop for RecoveryCode {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// What became of a try to confirm a factor.
///
/// # Examples
///
/// ```
/// use identity::totp;
///
/// fn status(confirmation: &totp::Confirmation) -> u16 {
///     match confirmation {
///         totp::Confirmation::Confirmed(_) => 200,
///         totp::Confirmation::WrongCode => 422,
///         totp::Confirmation::NotPending => 409,
///     }
/// }
/// # let _ = status;
/// ```
#[derive(Debug)]
pub enum Confirmation {
    /// Logins ask for the factor from now on. These recovery codes are shown once.
    Confirmed(Vec<RecoveryCode>),

    /// The code is not the one the app shows now.
    WrongCode,

    /// The user has no factor that waits to be confirmed.
    NotPending,
}

/// The stored key of a factor.
#[derive(Debug)]
struct Sealed {
    /// The id of the factor. Another enrollment has another one.
    id: String,

    /// The key, sealed under the master key.
    secret: Vec<u8>,

    /// Whether logins ask for the factor.
    is_confirmed: bool,
}

/// Reads a sealed key from its columns.
impl From<&mut hiqlite::Row<'_>> for Sealed {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        let confirmed_at: Option<i64> = row.get("confirmed_at");

        Self {
            id: row.get("id"),
            secret: row.get("sealed_secret"),
            is_confirmed: confirmed_at.is_some(),
        }
    }
}

/// Returns the context a key is sealed under, which ties it to the row of its user.
pub(crate) fn context(user_id: &str) -> String {
    format!("totp:{user_id}")
}

/// Returns the digest a recovery code is stored as. The id of the user is part of it, so one
/// guess cannot be compared with the codes of everybody.
fn recovery_digest(user_id: &str, normalized: &str) -> String {
    secret::Digest::of(&format!("{user_id}:{normalized}")).to_hex()
}

/// Returns a typed code without spaces, dashes and case. In a recovery code, the letters
/// people mistake for a digit become that digit.
fn normalize(typed: &str) -> String {
    typed
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| match character.to_ascii_lowercase() {
            'o' => '0',
            'i' | 'l' => '1',
            other => other,
        })
        .collect()
}

/// Returns the time step of `code` when the app shows it at `now`, or showed it one step
/// earlier, which leaves time to type it.
fn matching_step(key: &[u8], code: &str, now: i64) -> Option<i64> {
    // `now` is after 1970, so it fits. The step before the first is the first again.
    let time = u64::try_from(now).unwrap_or_default();
    let previous = time.saturating_sub(STEP.as_secs());

    let totp = totp_rs::Builder::new()
        .with_secret(key.to_vec())
        .with_skew(0)
        .build_noncompliant();

    [time, previous]
        .into_iter()
        .find_map(|time| totp.check(code, time))
        .and_then(|step| i64::try_from(step).ok())
}

/// Starts to add an authenticator app, and returns its new key.
///
/// The factor is pending until [`confirm`]. Starting again replaces a pending key, so a user
/// who lost the first one can. Returns `None` when the user already has a confirmed factor:
/// it must be removed first.
///
/// `email` is the name of the account in the app, next to the host of the issuer.
///
/// # Errors
///
/// Returns [`Error::Secret`] when the system has no randomness, [`Error::Uri`] when `email` is
/// empty, and [`Error::Store`] when the store refuses the write, which includes a user that
/// does not exist.
///
/// # Examples
///
/// ```no_run
/// # async fn run(state: &identity::server::State, user: &identity::user::User)
/// # -> Result<(), identity::totp::Error> {
/// use identity::store;
/// use identity::totp;
///
/// let started =
///     totp::enroll(state.store(), state.settings(), &user.id, &user.email, store::now()).await?;
///
/// match started {
///     Some(enrollment) => println!("scan {}", enrollment.uri),
///     None => println!("there is a second factor already"),
/// }
/// # Ok(())
/// # }
/// ```
pub async fn enroll(
    store: &store::Store,
    settings: &config::Settings,
    user_id: &str,
    email: &str,
    now: i64,
) -> Result<Option<Enrollment>> {
    let mut key = zeroize::Zeroizing::new([0_u8; SECRET_BYTES]);

    secret::random(key.as_mut())?;

    let sealed = secret::seal(&settings.master_key, &context(user_id), key.as_ref())?;

    let upsert = sql!(
        "INSERT INTO totp_factors (user_id, sealed_secret, created_at, id) VALUES (?1, ?2, ?3, ?4)
        ON CONFLICT (user_id) DO UPDATE SET id = ?4, sealed_secret = ?2, created_at = ?3
        WHERE confirmed_at IS NULL"
    );

    let id = uuid::Uuid::now_v7().to_string();
    let written = store
        .client()
        .execute(upsert, params!(user_id.to_owned(), sealed, now, id))
        .await
        .map_err(Error::Store)?;

    if written == 0 {
        return Ok(None);
    }

    enrollment(key.as_ref(), &settings.issuer, email).map(Some)
}

/// Writes a key in the two forms an app takes it.
fn enrollment(key: &[u8], issuer: &str, email: &str) -> Result<Enrollment> {
    // The app shows the host next to the account. The settings only accept an issuer that
    // is an address, so the fallback is never seen.
    let host = url::Url::parse(issuer)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| "Identity".to_owned());

    // A colon separates the host from the account, so neither may have one.
    let account = email.replace(':', "");

    let totp = totp_rs::Builder::new()
        .with_secret(key.to_vec())
        .with_issuer(Some(host))
        .with_account_name(account)
        .build_noncompliant();

    Ok(Enrollment {
        secret: totp.secret().to_base32(),
        uri: totp.to_url()?,
    })
}

/// Reads the sealed key of a user through the leader, which has seen every write: another
/// instance may have started the enrollment a moment ago.
async fn read_sealed(store: &store::Store, user_id: &str) -> Result<Option<Sealed>> {
    let query = sql!("SELECT id, sealed_secret, confirmed_at FROM totp_factors WHERE user_id = ?1");
    let policy = hiqlite::ReadPolicy::ReadIndex;

    let rows: Vec<Sealed> = store
        .client()
        .query_consistent_map(query, params!(user_id.to_owned()), policy)
        .await
        .map_err(Error::Store)?;

    Ok(rows.into_iter().next())
}

/// Returns the key of an app that waits for its first code, to show it once more after a wrong
/// one.
pub(crate) async fn pending(
    store: &store::Store,
    settings: &config::Settings,
    user_id: &str,
    email: &str,
) -> Result<Option<Enrollment>> {
    let sealed = read_sealed(store, user_id).await?;

    let Some(sealed) = sealed.filter(|sealed| !sealed.is_confirmed) else {
        return Ok(None);
    };

    let key = secret::open(&settings.master_key, &context(user_id), &sealed.secret)?;

    enrollment(key.expose(), &settings.issuer, email).map(Some)
}

/// Finishes adding an authenticator app with the first code it shows.
///
/// From then on every login asks for the factor. The code counts as used, so it cannot sign
/// in as well.
///
/// # Errors
///
/// Returns [`Error::Secret`] when the stored key does not open or the system has no
/// randomness, and [`Error::Store`] when the store refuses a read or the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(state: &identity::server::State, user_id: &str, code: &str)
/// # -> Result<(), identity::totp::Error> {
/// use identity::store;
/// use identity::totp;
///
/// let outcome = totp::confirm(state.store(), state.settings(), user_id, code, store::now()).await?;
///
/// if let totp::Confirmation::Confirmed(codes) = outcome {
///     codes.iter().for_each(|code| println!("{}", code.expose()));
/// }
/// # Ok(())
/// # }
/// ```
pub async fn confirm(
    store: &store::Store,
    settings: &config::Settings,
    user_id: &str,
    code: &str,
    now: i64,
) -> Result<Confirmation> {
    let pending = read_sealed(store, user_id)
        .await?
        .filter(|sealed| !sealed.is_confirmed);

    let Some(pending) = pending else {
        return Ok(Confirmation::NotPending);
    };

    let key = secret::open(&settings.master_key, &context(user_id), &pending.secret)?;

    let Some(step) = matching_step(key.expose(), &normalize(code), now) else {
        return Ok(Confirmation::WrongCode);
    };

    let codes = (0..RECOVERY_CODES)
        .map(|_| RecoveryCode::generate())
        .collect::<Result<Vec<_>>>()?;

    let confirmed = write_confirmation(store, user_id, pending.id, step, &codes, now).await?;

    Ok(if confirmed {
        Confirmation::Confirmed(codes)
    } else {
        Confirmation::NotPending
    })
}

/// Marks the pending factor with this id as confirmed and stores the digests of its
/// recovery codes, in one step. Returns `false`, with nothing written, when another request
/// confirmed the factor or replaced its key in the meantime.
async fn write_confirmation(
    store: &store::Store,
    user_id: &str,
    id: String,
    step: i64,
    codes: &[RecoveryCode],
    now: i64,
) -> Result<bool> {
    let mark = sql!(
        "UPDATE totp_factors SET confirmed_at = ?3, last_step = ?4
        WHERE user_id = ?1 AND id = ?2 AND confirmed_at IS NULL"
    );

    let insert = sql!(
        "INSERT INTO recovery_codes (user_id, code_digest, created_at)
        SELECT ?1, value, ?3 FROM json_each(?2) WHERE changes() = 1"
    );

    let digests: Vec<String> = codes
        .iter()
        .map(|code| recovery_digest(user_id, &normalize(code.expose())))
        .collect();
    let digests = serde_json::Value::from(digests).to_string();

    let batch = vec![
        (mark, params!(user_id.to_owned(), id, now, step)),
        (insert, params!(user_id.to_owned(), digests, now)),
    ];

    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let written = outcomes
        .into_iter()
        .collect::<std::result::Result<Vec<usize>, _>>()
        .map_err(Error::Store)?;

    Ok(written.first() == Some(&1))
}

/// Checks the code of a login, and uses it up. Returns whether it was right.
///
/// The code is the one the app shows now or showed one step ago, or a recovery code. Case,
/// spaces and dashes do not matter. Of two requests with the same code, exactly one gets
/// `true`. A user without a confirmed factor always gets `false`.
///
/// # Errors
///
/// Returns [`Error::Secret`] when the stored key does not open, and [`Error::Store`] when the
/// store refuses a read or the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(state: &identity::server::State, user_id: &str, code: &str)
/// # -> Result<(), identity::totp::Error> {
/// use identity::store;
/// use identity::totp;
///
/// if totp::accept(state.store(), state.settings(), user_id, code, store::now()).await? {
///     println!("both factors are right");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn accept(
    store: &store::Store,
    settings: &config::Settings,
    user_id: &str,
    code: &str,
    now: i64,
) -> Result<bool> {
    let code = normalize(code);

    match code.len() {
        DIGITS => accept_app(store, settings, user_id, &code, now).await,
        RECOVERY_LENGTH => accept_recovery(store, user_id, &code, now).await,
        _ => Ok(false),
    }
}

/// Checks a code of the app. The step it belongs to is stored, and only a later one is
/// accepted after it.
async fn accept_app(
    store: &store::Store,
    settings: &config::Settings,
    user_id: &str,
    code: &str,
    now: i64,
) -> Result<bool> {
    let Some(sealed) = read_sealed(store, user_id).await? else {
        return Ok(false);
    };

    let key = secret::open(&settings.master_key, &context(user_id), &sealed.secret)?;

    let Some(step) = matching_step(key.expose(), code, now) else {
        return Ok(false);
    };

    let advance = sql!(
        "UPDATE totp_factors SET last_step = ?3, last_used_at = ?4
        WHERE user_id = ?1 AND id = ?2 AND confirmed_at IS NOT NULL AND last_step < ?3"
    );

    let advanced = store
        .client()
        .execute(advance, params!(user_id.to_owned(), sealed.id, step, now))
        .await;

    Ok(advanced.map_err(Error::Store)? == 1)
}

/// Checks a recovery code by marking it as used.
async fn accept_recovery(
    store: &store::Store,
    user_id: &str,
    code: &str,
    now: i64,
) -> Result<bool> {
    let use_up = sql!(
        "UPDATE recovery_codes SET used_at = ?3
        WHERE user_id = ?1 AND code_digest = ?2 AND used_at IS NULL"
    );

    let digest = recovery_digest(user_id, code);
    let used = store
        .client()
        .execute(use_up, params!(user_id.to_owned(), digest, now))
        .await;

    Ok(used.map_err(Error::Store)? == 1)
}

/// Returns the authenticator app of a user, pending or confirmed.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str) -> Result<(), identity::totp::Error> {
/// let factor = identity::totp::find(store, user_id).await?;
/// let asked = factor.is_some_and(|factor| factor.is_confirmed());
///
/// println!("logins ask for a code: {asked}");
/// # Ok(())
/// # }
/// ```
pub async fn find(store: &store::Store, user_id: &str) -> Result<Option<Factor>> {
    let query = sql!(
        "SELECT id, created_at, confirmed_at, last_used_at,
            (SELECT COUNT(*) FROM recovery_codes
            WHERE user_id = ?1 AND used_at IS NULL) AS recovery_codes_left
        FROM totp_factors WHERE user_id = ?1"
    );

    let found = store
        .client()
        .query_map_optional(query, params!(user_id.to_owned()))
        .await;

    found.map_err(Error::Store)
}

/// Tells whether a login of the user needs a code: whether the factor is confirmed.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str) -> Result<(), identity::totp::Error> {
/// use identity::password;
/// use identity::totp;
///
/// let minimum = password::min_length(totp::is_required(store, user_id).await?);
/// # let _ = minimum;
/// # Ok(())
/// # }
/// ```
pub async fn is_required(store: &store::Store, user_id: &str) -> Result<bool> {
    let factor = find(store, user_id).await?;

    Ok(factor.is_some_and(|factor| factor.is_confirmed()))
}

/// Removes the factor of a user, pending or confirmed, with its recovery codes. Returns
/// whether there was one.
///
/// # Errors
///
/// Returns [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str) -> Result<(), identity::totp::Error> {
/// if identity::totp::remove(store, user_id).await? {
///     println!("the password alone signs in now");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn remove(store: &store::Store, user_id: &str) -> Result<bool> {
    let factor = sql!("DELETE FROM totp_factors WHERE user_id = ?1");
    let codes = sql!("DELETE FROM recovery_codes WHERE user_id = ?1");

    let batch = vec![
        (factor, params!(user_id.to_owned())),
        (codes, params!(user_id.to_owned())),
    ];

    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let deleted = outcomes
        .into_iter()
        .collect::<std::result::Result<Vec<usize>, _>>()
        .map_err(Error::Store)?;

    Ok(deleted.first() == Some(&1))
}
