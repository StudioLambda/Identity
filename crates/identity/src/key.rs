//! The keys that sign tokens: making them, storing them sealed, and reading them back.
//!
//! A key is a row of `signing_keys` that every instance reads. Its private part is sealed
//! with the master key before it leaves this module, and its id, the `kid` of the tokens
//! it signs, is the thumbprint of its public part, so the same key has the same id
//! everywhere.
//!
//! [`ensure`] creates the first key of each [`Algorithm`] on an empty store. Several
//! instances may try at once: each insert carries its own condition, so one wins and the
//! others change nothing. [`load`] reads every key into [`Signing`] values ready to sign
//! and verify.
//!
//! A key is replaced in three writes spaced in time, which [`rotate`] performs as they
//! fall due: [`prepare`] inserts the successor as `next`, so that every instance and every
//! client learns it before it signs. Then it becomes `active` and the old key `retired`.
//! Then the retired key is deleted, once no token it signed can still be valid. Any
//! instance may do any step, and each write checks the state it expects, so two instances
//! that do the same step leave the same rows as one.
//!
//! Requests never read the table. Each instance keeps a [`Cache`], the one cache Identity
//! has: any instance can rebuild it from the store, and a copy that is a minute old is
//! safe, because a key is published before it signs and long after it stops.

use std::fmt;
use std::sync::Arc;
use std::sync::PoisonError;
use std::sync::RwLock;
use std::time::Duration;

use hiqlite::macros::params;
use hiqlite::macros::sql;
use p256::pkcs8::EncodePrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;

use crate::config;
use crate::event;
use crate::secret;
use crate::store;

/// The size of a new RS256 key in bits. NIST accepts 2048 through 2030, and a larger key
/// would slow every signature of the clients that ask for RS256.
const RSA_BITS: usize = 2048;

/// The result of an operation on signing keys.
pub type Result<T> = std::result::Result<T, Error>;

/// Why a signing key could not be made, stored or read.
///
/// # Examples
///
/// ```
/// use identity::key;
///
/// fn describe(error: &key::Error) -> &'static str {
///     match error {
///         key::Error::Corrupt(_) => "a stored key is unreadable",
///         _ => "the keys are unavailable",
///     }
/// }
/// # let _ = describe;
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The key pair could not be generated or encoded.
    #[error("generating a signing key: {0}")]
    Generate(String),

    /// The task that generates a key pair off the async threads did not finish.
    #[error("the key generation task stopped")]
    Task(#[source] tokio::task::JoinError),

    /// Sealing or opening the private key failed, which on open means a wrong master key.
    #[error("protecting a signing key")]
    Secret(#[from] secret::Error),

    /// The store refused a read or a write.
    #[error("querying the store for signing keys")]
    Store(#[source] hiqlite::Error),

    /// A row of `signing_keys` holds something this binary cannot use.
    #[error(transparent)]
    Corrupt(#[from] CorruptError),
}

/// A stored signing key that cannot be used, and why.
///
/// # Examples
///
/// ```
/// use identity::key;
///
/// fn log(error: &key::CorruptError) {
///     eprintln!("key {}: {}", error.id, error.reason);
/// }
/// # let _ = log;
/// ```
#[derive(Debug, thiserror::Error)]
#[error("signing key `{id}` is unusable: {reason}")]
pub struct CorruptError {
    /// The id of the row.
    pub id: String,

    /// What is wrong with it, with no key material.
    pub reason: String,
}

/// A signature algorithm Identity signs tokens with.
///
/// `ES256` is the default. `RS256` is there for clients that ask for it, because OIDC
/// makes it the one algorithm every relying party must support.
///
/// # Examples
///
/// ```
/// use identity::key;
///
/// assert_eq!(key::Algorithm::Es256.as_str(), "ES256");
/// assert_eq!(key::Algorithm::parse("RS256"), Some(key::Algorithm::Rs256));
/// assert_eq!(key::Algorithm::parse("none"), None);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, utoipa::ToSchema)]
#[schema(
    as = SigningAlgorithm,
    rename_all = "UPPERCASE",
    description = "The JOSE name of an algorithm.",
)]
pub enum Algorithm {
    /// ECDSA with P-256 and SHA-256. The default: small keys and fast signing.
    #[default]
    Es256,

    /// RSASSA-PKCS1-v1_5 with SHA-256.
    Rs256,
}

/// Provides the names of the algorithms, as JOSE and the store spell them.
impl Algorithm {
    /// Every algorithm, the default first.
    pub const ALL: [Self; 2] = [Self::Es256, Self::Rs256];

    /// Returns the JOSE name, which is also the value in the store.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::key::Algorithm::Rs256.as_str(), "RS256");
    /// ```
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Rs256 => "RS256",
        }
    }

    /// Parses a JOSE name, or returns `None` for an algorithm Identity does not sign with.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::key::Algorithm::parse("HS256"), None);
    /// ```
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.as_str() == name)
    }
}

/// Prints the JOSE name.
impl fmt::Display for Algorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Where a key is in its life.
///
/// # Examples
///
/// ```
/// use identity::key;
///
/// assert_eq!(key::State::Active.as_str(), "active");
/// assert_eq!(key::State::parse("retired"), Some(key::State::Retired));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, utoipa::ToSchema)]
#[schema(
    as = KeyState,
    rename_all = "snake_case",
    description = "`next` is published and does not sign yet. `active` signs. `retired` only verifies, \
        until its last token has expired."
)]
pub enum State {
    /// Published so that clients learn it, and not signing yet.
    Next,

    /// The key new tokens are signed with.
    Active,

    /// No longer signing, and published until the last token it signed has expired.
    Retired,
}

/// Provides the names of the states, as the store spells them.
impl State {
    /// Returns the value in the store.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::key::State::Next.as_str(), "next");
    /// ```
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Next => "next",
            Self::Active => "active",
            Self::Retired => "retired",
        }
    }

    /// Parses a value from the store, or returns `None` for an unknown one.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::key::State::parse("gone"), None);
    /// ```
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Next, Self::Active, Self::Retired]
            .into_iter()
            .find(|state| state.as_str() == name)
    }
}

/// A new key pair that is not stored yet.
///
/// # Examples
///
/// ```
/// use identity::key;
///
/// let pair = key::Pair::generate(key::Algorithm::Es256)?;
///
/// assert_eq!(pair.public_jwk()["kid"], pair.id());
/// assert_eq!(format!("{pair:?}"), format!("Pair({})", pair.id()));
/// # Ok::<(), key::Error>(())
/// ```
pub struct Pair {
    /// The thumbprint of the public key, which becomes the `kid`.
    id: String,

    /// The algorithm the pair signs with.
    algorithm: Algorithm,

    /// The public key as a JWK with `use`, `alg` and `kid`.
    public_jwk: serde_json::Value,

    /// The private key in the DER form the JWT library reads: PKCS#8 for `ES256`, PKCS#1
    /// for `RS256`. It is cleared on drop.
    private_der: zeroize::Zeroizing<Vec<u8>>,
}

/// Provides generation of a pair and access to its public part.
impl Pair {
    /// Generates a key pair from the random source of the operating system.
    ///
    /// An `RS256` pair takes a noticeable fraction of a second of CPU, so async code calls
    /// this from a blocking task.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Generate`] when the system has no randomness or the key cannot be
    /// encoded.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::key;
    ///
    /// let pair = key::Pair::generate(key::Algorithm::Es256)?;
    ///
    /// assert_eq!(pair.algorithm(), key::Algorithm::Es256);
    /// assert_eq!(pair.public_jwk()["kty"], "EC");
    /// # Ok::<(), key::Error>(())
    /// ```
    pub fn generate(algorithm: Algorithm) -> Result<Self> {
        match algorithm {
            Algorithm::Es256 => Self::generate_es256(),
            Algorithm::Rs256 => Self::generate_rs256(),
        }
    }

    /// Returns the id the key will have in the store and in tokens.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::key;
    ///
    /// let pair = key::Pair::generate(key::Algorithm::Es256)?;
    ///
    /// assert_eq!(pair.id().len(), 43);
    /// # Ok::<(), key::Error>(())
    /// ```
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the algorithm the pair signs with.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::key;
    ///
    /// let pair = key::Pair::generate(key::Algorithm::Es256)?;
    ///
    /// assert_eq!(pair.algorithm().as_str(), "ES256");
    /// # Ok::<(), key::Error>(())
    /// ```
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Returns the private key sealed with `master_key` for the row of this pair, which is
    /// the only form in which it leaves the pair.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Secret`] when sealing fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    /// use identity::key;
    ///
    /// let master_key = config::MasterKey::new([7; 32]);
    /// let pair = key::Pair::generate(key::Algorithm::Es256)?;
    /// let sealed = pair.seal(&master_key)?;
    ///
    /// assert!(sealed.len() > 100);
    /// # Ok::<(), key::Error>(())
    /// ```
    pub fn seal(&self, master_key: &config::MasterKey) -> Result<Vec<u8>> {
        let sealed = secret::seal(master_key, &seal_context(&self.id), &self.private_der)?;

        Ok(sealed)
    }

    /// Returns the public key as the JWK that JWKS publishes.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::key;
    ///
    /// let pair = key::Pair::generate(key::Algorithm::Es256)?;
    ///
    /// assert_eq!(pair.public_jwk()["use"], "sig");
    /// assert!(pair.public_jwk().get("d").is_none());
    /// # Ok::<(), key::Error>(())
    /// ```
    pub fn public_jwk(&self) -> &serde_json::Value {
        &self.public_jwk
    }

    /// Generates a P-256 pair.
    fn generate_es256() -> Result<Self> {
        let mut scalar = zeroize::Zeroizing::new([0_u8; 32]);

        secret::random(scalar.as_mut_slice())?;

        // 32 random bytes are a valid P-256 scalar except with a chance of about 2^-32.
        let private =
            p256::ecdsa::SigningKey::from_slice(scalar.as_slice()).map_err(generate_error)?;
        let point = private.verifying_key().to_sec1_point(false);
        let missing = || Error::Generate("the public point has no coordinates".to_owned());
        let x = secret::encode(point.x().ok_or_else(missing)?);
        let y = secret::encode(point.y().ok_or_else(missing)?);

        // RFC 7638: the required members, in alphabetical order, with no white space.
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let id = thumbprint(&canonical);
        let document = private.to_pkcs8_der().map_err(generate_error)?;

        let public_jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": x, "y": y, "use": "sig", "alg": "ES256", "kid": id,
        });

        Ok(Self {
            id,
            algorithm: Algorithm::Es256,
            public_jwk,
            private_der: zeroize::Zeroizing::new(document.as_bytes().to_vec()),
        })
    }

    /// Generates an RSA pair of [`RSA_BITS`].
    fn generate_rs256() -> Result<Self> {
        let private =
            rsa::PrivateKey::new(&mut getrandom::SysRng, RSA_BITS).map_err(generate_error)?;
        let n = secret::encode(&private.n_bytes());
        let e = secret::encode(&private.e_bytes());

        // RFC 7638: the required members, in alphabetical order, with no white space.
        let canonical = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
        let id = thumbprint(&canonical);
        let document = private.to_pkcs1_der().map_err(generate_error)?;

        let public_jwk = serde_json::json!({
            "kty": "RSA", "n": n, "e": e, "use": "sig", "alg": "RS256", "kid": id,
        });

        Ok(Self {
            id,
            algorithm: Algorithm::Rs256,
            public_jwk,
            private_der: zeroize::Zeroizing::new(document.as_bytes().to_vec()),
        })
    }
}

/// Prints the id alone, never the private key.
impl fmt::Debug for Pair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Pair({})", self.id)
    }
}

/// Turns the error of a crypto crate into [`Error::Generate`]. Those errors name the step
/// that failed and carry no key material.
fn generate_error(error: impl fmt::Display) -> Error {
    Error::Generate(error.to_string())
}

/// Returns the RFC 7638 thumbprint of a canonical JWK: its SHA-256 in URL-safe base64.
fn thumbprint(canonical: &str) -> String {
    let digest = secret::Digest::of(canonical);

    secret::encode(digest.as_bytes())
}

/// A stored key, read and ready to sign and to verify.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, master_key: &identity::config::MasterKey)
/// # -> Result<(), identity::key::Error> {
/// use identity::key;
///
/// let keys = key::load(store, master_key).await?;
/// let signing = keys.iter().find(|key| key.state == key::State::Active);
/// # let _ = signing;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct Signing {
    /// The id of the key, the `kid` of the tokens it signs.
    pub id: String,

    /// The algorithm the key signs with.
    pub algorithm: Algorithm,

    /// Where the key is in its life.
    pub state: State,

    /// When the key was created, in Unix seconds.
    pub created_at: i64,

    /// When the key started to sign, in Unix seconds, if it ever did.
    pub activated_at: Option<i64>,

    /// When the key stopped signing, in Unix seconds, if it did.
    pub retired_at: Option<i64>,

    /// The public key as the JWK that JWKS publishes.
    pub public_jwk: serde_json::Value,

    /// The private key, as the JWT library signs with it.
    pub encoding: jsonwebtoken::EncodingKey,

    /// The public key, as the JWT library verifies with it.
    pub decoding: jsonwebtoken::DecodingKey,
}

/// Prints what identifies the key, never its private part.
impl fmt::Debug for Signing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Signing")
            .field("id", &self.id)
            .field("algorithm", &self.algorithm)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// A row of `signing_keys`, as the store returns it.
struct Row {
    /// The id of the key.
    id: String,

    /// The JOSE name of its algorithm.
    algorithm: String,

    /// The public JWK as JSON text.
    public_jwk: String,

    /// The private key, sealed.
    sealed_private_key: Vec<u8>,

    /// The name of its state.
    state: String,

    /// When it was created.
    created_at: i64,

    /// When it started to sign.
    activated_at: Option<i64>,

    /// When it stopped signing.
    retired_at: Option<i64>,
}

/// Reads the columns of a row by name.
impl From<&mut hiqlite::Row<'_>> for Row {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            algorithm: row.get("algorithm"),
            public_jwk: row.get("public_jwk"),
            sealed_private_key: row.get("sealed_private_key"),
            state: row.get("state"),
            created_at: row.get("created_at"),
            activated_at: row.get("activated_at"),
            retired_at: row.get("retired_at"),
        }
    }
}

/// Provides the conversion of a stored row into a usable key.
impl Row {
    /// Opens the private key and parses the rest of the row.
    fn open(self, master_key: &config::MasterKey) -> Result<Signing> {
        let corrupt = |reason: &str| CorruptError {
            id: self.id.clone(),
            reason: reason.to_owned(),
        };
        let algorithm =
            Algorithm::parse(&self.algorithm).ok_or_else(|| corrupt("unknown algorithm"))?;
        let state = State::parse(&self.state).ok_or_else(|| corrupt("unknown state"))?;
        let parsed = serde_json::from_str::<serde_json::Value>(&self.public_jwk);
        let public_jwk = parsed.map_err(|_| corrupt("the public key is not JSON"))?;
        let decoding = decoding_key(algorithm, &public_jwk)
            .ok_or_else(|| corrupt("the public key is incomplete"))?;
        let private_der = secret::open(
            master_key,
            &seal_context(&self.id),
            &self.sealed_private_key,
        )?;

        let encoding = match algorithm {
            Algorithm::Es256 => jsonwebtoken::EncodingKey::from_ec_der(private_der.expose()),
            Algorithm::Rs256 => jsonwebtoken::EncodingKey::from_rsa_der(private_der.expose()),
        };

        Ok(Signing {
            id: self.id,
            algorithm,
            state,
            created_at: self.created_at,
            activated_at: self.activated_at,
            retired_at: self.retired_at,
            public_jwk,
            encoding,
            decoding,
        })
    }
}

/// Builds the verification key from the members of a public JWK, or returns `None` when a
/// member is missing or is not base64.
fn decoding_key(
    algorithm: Algorithm,
    jwk: &serde_json::Value,
) -> Option<jsonwebtoken::DecodingKey> {
    let member = |name: &str| jwk.get(name).and_then(serde_json::Value::as_str);

    match algorithm {
        Algorithm::Es256 => {
            jsonwebtoken::DecodingKey::from_ec_components(member("x")?, member("y")?).ok()
        }
        Algorithm::Rs256 => {
            jsonwebtoken::DecodingKey::from_rsa_components(member("n")?, member("e")?).ok()
        }
    }
}

/// Returns the context a private key is sealed under. It names the row, so a sealed key
/// copied to another row does not open there.
pub(crate) fn seal_context(id: &str) -> String {
    format!("signing_key:{id}")
}

/// The one column of the query that counts the keys of an algorithm.
#[derive(serde::Deserialize)]
struct CountRow {
    /// How many keys the algorithm has, in any state.
    total: i64,
}

/// Creates the first key of each algorithm, already active, where the store has none.
///
/// Every instance calls this at start. The insert only happens while the algorithm has no
/// key at all, and it goes through the Raft log, which applies writes one after the other:
/// when several instances start on an empty store, one insert per algorithm wins and the
/// others change nothing.
///
/// # Errors
///
/// Returns [`Error::Generate`] or [`Error::Task`] when a pair cannot be made,
/// [`Error::Secret`] when it cannot be sealed, and [`Error::Store`] when the store refuses
/// the read or the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, master_key: &identity::config::MasterKey)
/// # -> Result<(), identity::key::Error> {
/// identity::key::ensure(store, master_key).await?;
/// # Ok(())
/// # }
/// ```
pub async fn ensure(store: &store::Store, master_key: &config::MasterKey) -> Result<()> {
    for algorithm in Algorithm::ALL {
        ensure_one(store, master_key, algorithm).await?;
    }

    Ok(())
}

/// Creates the first key of one algorithm when the store has none.
async fn ensure_one(
    store: &store::Store,
    master_key: &config::MasterKey,
    algorithm: Algorithm,
) -> Result<()> {
    let query = sql!("SELECT count(*) AS total FROM signing_keys WHERE algorithm = ?1");
    let counted = store
        .client()
        .query_as_one::<CountRow, _>(query, params!(algorithm.as_str()))
        .await;

    // This read is local and may be behind. It only saves the cost of making a pair that
    // the conditional insert below would throw away.
    if counted.map_err(Error::Store)?.total > 0 {
        return Ok(());
    }

    let inserted = insert_new(store, master_key, algorithm, State::Active, store::now()).await?;

    if let Some(id) = inserted {
        tracing::info!(key = %id, algorithm = %algorithm, "created the first signing key");
    }

    Ok(())
}

/// Makes a pair and inserts it in `state`, unless the algorithm already has a key that
/// rules it out. Returns the id of the new key, or `None` when nothing was inserted.
///
/// An `active` key is only inserted while the algorithm has no key at all, and a `next`
/// one while it has no `next` key. The condition is part of the statement, so it holds
/// against writes from other instances.
async fn insert_new(
    store: &store::Store,
    master_key: &config::MasterKey,
    algorithm: Algorithm,
    state: State,
    now: i64,
) -> Result<Option<String>> {
    let generated = tokio::task::spawn_blocking(move || Pair::generate(algorithm)).await;
    let pair = generated.map_err(Error::Task)??;
    let sealed = pair.seal(master_key)?;
    let activated = (state == State::Active).then_some(now);

    let insert = match state {
        State::Next => sql!(
            "INSERT INTO signing_keys (id, algorithm, public_jwk, sealed_private_key, state, created_at, activated_at)
            SELECT ?1, ?2, ?3, ?4, 'next', ?5, ?6
            WHERE NOT EXISTS (SELECT 1 FROM signing_keys WHERE algorithm = ?2 AND state = 'next')"
        ),
        _ => sql!(
            "INSERT INTO signing_keys (id, algorithm, public_jwk, sealed_private_key, state, created_at, activated_at)
            SELECT ?1, ?2, ?3, ?4, 'active', ?5, ?6
            WHERE NOT EXISTS (SELECT 1 FROM signing_keys WHERE algorithm = ?2)"
        ),
    };

    let public_jwk = pair.public_jwk.to_string();
    let parameters = params!(
        pair.id.clone(),
        algorithm.as_str(),
        public_jwk,
        sealed,
        now,
        activated
    );
    let inserted = store
        .client()
        .execute(insert, parameters)
        .await
        .map_err(Error::Store)?;

    Ok((inserted > 0).then(|| pair.id.clone()))
}

/// Reads every signing key from the local copy of the store.
///
/// The read does not go through the leader: a key that another instance just wrote may be
/// missing for a moment, which the rotation delays allow for.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails, [`Error::Corrupt`] when a row cannot be
/// parsed, and [`Error::Secret`] when a private key does not open, which means that this
/// instance runs with another master key than the one that sealed it.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, master_key: &identity::config::MasterKey)
/// # -> Result<(), identity::key::Error> {
/// let keys = identity::key::load(store, master_key).await?;
///
/// println!("{} signing keys", keys.len());
/// # Ok(())
/// # }
/// ```
pub async fn load(store: &store::Store, master_key: &config::MasterKey) -> Result<Vec<Signing>> {
    let query = sql!(
        "SELECT id, algorithm, public_jwk, sealed_private_key, state, created_at, activated_at, retired_at
        FROM signing_keys
        ORDER BY created_at, id"
    );

    let rows = store
        .client()
        .query_map::<Row, _>(query, params!())
        .await
        .map_err(Error::Store)?;

    rows.into_iter().map(|row| row.open(master_key)).collect()
}

/// The signing keys as one instance last read them, and the JWKS document made from them.
///
/// # Examples
///
/// ```
/// use identity::key;
///
/// let snapshot = key::Cache::new().snapshot();
///
/// assert!(snapshot.keys().is_empty());
/// assert_eq!(snapshot.jwks(), r#"{"keys":[]}"#);
/// assert!(!snapshot.is_complete());
/// ```
#[derive(Debug)]
pub struct Snapshot {
    /// Every key of the table, oldest first.
    keys: Vec<Signing>,

    /// The JWKS document, serialized once so that a request only copies it.
    jwks: String,
}

/// Provides the lookups that signing, verifying and publishing need.
impl Snapshot {
    /// Builds a snapshot, and its JWKS document, from loaded keys.
    fn new(keys: Vec<Signing>) -> Self {
        let published: Vec<&serde_json::Value> = keys.iter().map(|key| &key.public_jwk).collect();
        let jwks = serde_json::json!({ "keys": published }).to_string();

        Self { keys, jwks }
    }

    /// Returns every key, in any state, oldest first.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(identity::key::Cache::new().snapshot().keys().is_empty());
    /// ```
    pub fn keys(&self) -> &[Signing] {
        &self.keys
    }

    /// Returns the JWKS document: the public part of every key, whatever its state.
    ///
    /// A `next` key is in it so that clients learn it before it signs, and a `retired` one
    /// so that the tokens it signed still verify.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::key::Cache::new().snapshot().jwks(), r#"{"keys":[]}"#);
    /// ```
    pub fn jwks(&self) -> &str {
        &self.jwks
    }

    /// Returns the key that signs new tokens for `algorithm`, if the store has one.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::key;
    ///
    /// assert!(key::Cache::new().snapshot().active(key::Algorithm::Es256).is_none());
    /// ```
    pub fn active(&self, algorithm: Algorithm) -> Option<&Signing> {
        let wanted = |key: &&Signing| key.algorithm == algorithm && key.state == State::Active;

        self.keys.iter().find(wanted)
    }

    /// Returns the key with this id, in any state, to verify a token that names it.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(identity::key::Cache::new().snapshot().find("unknown").is_none());
    /// ```
    pub fn find(&self, id: &str) -> Option<&Signing> {
        self.keys.iter().find(|key| key.id == id)
    }

    /// Tells whether every algorithm has a key to sign with, which an instance needs
    /// before it is ready.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(!identity::key::Cache::new().snapshot().is_complete());
    /// ```
    pub fn is_complete(&self) -> bool {
        Algorithm::ALL
            .into_iter()
            .all(|algorithm| self.active(algorithm).is_some())
    }
}

/// The signing keys of one instance, in memory.
///
/// A clone shares the same keys. The cache starts empty, [`Cache::refresh`] fills it from
/// the store, and [`Cache::keep_fresh`] repeats that for as long as the instance runs.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, master_key: &identity::config::MasterKey)
/// # -> Result<(), identity::key::Error> {
/// use identity::key;
///
/// let cache = key::Cache::new();
///
/// cache.refresh(store, master_key).await?;
///
/// let snapshot = cache.snapshot();
/// let signing = snapshot.active(key::Algorithm::Es256);
/// # let _ = signing;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Cache {
    /// The current snapshot. The lock is held only to copy or to replace the pointer.
    current: Arc<RwLock<Arc<Snapshot>>>,
}

/// Provides the empty cache, which is the only way to start one.
impl Default for Cache {
    fn default() -> Self {
        Self::new()
    }
}

/// Provides reading the cache and filling it from the store.
impl Cache {
    /// Creates an empty cache.
    ///
    /// # Examples
    ///
    /// ```
    /// let cache = identity::key::Cache::new();
    ///
    /// assert!(cache.snapshot().keys().is_empty());
    /// ```
    pub fn new() -> Self {
        let empty = Arc::new(Snapshot::new(Vec::new()));

        Self {
            current: Arc::new(RwLock::new(empty)),
        }
    }

    /// Returns the keys as they were last read. A request takes one snapshot and uses it
    /// to the end, so a refresh in the middle changes nothing for it.
    ///
    /// # Examples
    ///
    /// ```
    /// let cache = identity::key::Cache::new();
    /// let snapshot = cache.snapshot();
    ///
    /// assert!(snapshot.find("unknown").is_none());
    /// ```
    pub fn snapshot(&self) -> Arc<Snapshot> {
        // A writer that panicked left a whole snapshot behind: it only swaps a pointer.
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);

        current.clone()
    }

    /// Reads the keys from the store and replaces the snapshot.
    ///
    /// # Errors
    ///
    /// Returns what [`load`] returns. The cache then keeps its previous snapshot.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(store: &identity::store::Store, master_key: &identity::config::MasterKey)
    /// # -> Result<(), identity::key::Error> {
    /// let cache = identity::key::Cache::new();
    ///
    /// cache.refresh(store, master_key).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn refresh(
        &self,
        store: &store::Store,
        master_key: &config::MasterKey,
    ) -> Result<()> {
        let keys = load(store, master_key).await?;
        let snapshot = Arc::new(Snapshot::new(keys));
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);

        *current = snapshot;

        Ok(())
    }

    /// Refreshes the cache every `interval`, forever. The instance runs it as a task and
    /// aborts it at shutdown.
    ///
    /// A refresh that fails is logged and the cache keeps what it had: an instance that
    /// cannot read its store for a moment still verifies and signs with the keys it knows.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(store: identity::store::Store, master_key: identity::config::MasterKey) {
    /// use std::time::Duration;
    ///
    /// let cache = identity::key::Cache::new();
    /// let refreshing = cache.clone();
    ///
    /// tokio::spawn(async move {
    ///     refreshing.keep_fresh(&store, &master_key, Duration::from_secs(60)).await;
    /// });
    /// # }
    /// ```
    pub async fn keep_fresh(
        &self,
        store: &store::Store,
        master_key: &config::MasterKey,
        interval: Duration,
    ) {
        loop {
            tokio::time::sleep(interval).await;

            if let Err(error) = self.refresh(store, master_key).await {
                tracing::warn!(error = %error, "reading the signing keys failed, keeping the ones in memory");
            }
        }
    }
}

/// One write of a key rotation that [`rotate`] performed.
///
/// # Examples
///
/// ```
/// use identity::key;
///
/// fn describe(step: &key::Step) -> String {
///     match step {
///         key::Step::Prepared(change) => format!("{} is published", change.id),
///         key::Step::Promoted(change) => format!("{} signs now", change.id),
///         key::Step::Dropped(change) => format!("{} is gone", change.id),
///     }
/// }
/// # let _ = describe;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A new key was inserted as `next`: published, not signing yet.
    Prepared(Change),

    /// The `next` key became `active`, and the key that was active became `retired`.
    Promoted(Change),

    /// A retired key was deleted, because no token it signed can still be valid.
    Dropped(Change),
}

/// Provides what the audit log says about a step.
impl Step {
    /// Returns the kind of the event.
    pub(crate) fn event_kind(&self) -> event::Kind {
        match self {
            Self::Prepared(_) => event::Kind::KeyPrepared,
            Self::Promoted(_) => event::Kind::KeyPromoted,
            Self::Dropped(_) => event::Kind::KeyDropped,
        }
    }

    /// Returns the key the step was about.
    pub(crate) fn change(&self) -> &Change {
        match self {
            Self::Prepared(change) | Self::Promoted(change) | Self::Dropped(change) => change,
        }
    }
}

/// The key a rotation [`Step`] acted on.
///
/// # Examples
///
/// ```
/// use identity::key;
///
/// let change = key::Change { algorithm: key::Algorithm::Es256, id: "a-key-id".to_owned() };
///
/// assert_eq!(change.algorithm.as_str(), "ES256");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The algorithm of the key.
    pub algorithm: Algorithm,

    /// The id of the key: the new one for a preparation and a promotion, the deleted one
    /// for a drop.
    pub id: String,
}

/// What a rotation needs to know of a key, read without opening its private part.
#[derive(serde::Deserialize)]
struct Outline {
    /// The id of the key.
    id: String,

    /// The JOSE name of its algorithm.
    algorithm: String,

    /// The name of its state.
    state: String,

    /// When it was created, in Unix seconds.
    created_at: i64,

    /// When it started to sign, if it did.
    activated_at: Option<i64>,

    /// When it stopped signing, if it did.
    retired_at: Option<i64>,
}

/// Provides the questions a rotation asks of a key.
impl Outline {
    /// Tells whether the key is in `state` and belongs to `algorithm`.
    fn is(&self, algorithm: Algorithm, state: State) -> bool {
        self.algorithm == algorithm.as_str() && self.state == state.as_str()
    }
}

/// Inserts a new key of `algorithm` as `next`, whatever the age of the active one, and
/// returns its id. Returns `None` when a `next` key already waits.
///
/// This starts a rotation at once. [`rotate`] promotes the key when its delay has passed.
///
/// # Errors
///
/// Returns [`Error::Generate`] or [`Error::Task`] when the pair cannot be made,
/// [`Error::Secret`] when it cannot be sealed, and [`Error::Store`] when the store refuses
/// the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, master_key: &identity::config::MasterKey)
/// # -> Result<(), identity::key::Error> {
/// use identity::key;
///
/// if let Some(id) = key::prepare(store, master_key, key::Algorithm::Es256).await? {
///     println!("{id} is published and will sign in ten minutes");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn prepare(
    store: &store::Store,
    master_key: &config::MasterKey,
    algorithm: Algorithm,
) -> Result<Option<String>> {
    insert_new(store, master_key, algorithm, State::Next, store::now()).await
}

/// Performs every rotation write that is due at `now`, in Unix seconds, and returns what
/// it did. An empty result means nothing was due.
///
/// For each algorithm, at most one of these happens per call:
///
/// 1. The `next` key has been published for [`config::Settings::key_promotion_delay`]: it
///    becomes `active` and the active key `retired`, in one batch.
/// 2. There is no `next` key and the active one has signed for
///    [`config::Settings::key_rotation_interval`]: a new key is inserted as `next`. An
///    interval of zero turns this step off.
///
/// Before that, every key retired for [`config::Settings::key_retirement_delay`] is
/// deleted.
///
/// What is due is decided on the local copy of the store, which may be behind. That is
/// safe: every write repeats the condition it depends on, so a step another instance
/// already did changes nothing and is not reported.
///
/// # Errors
///
/// Returns [`Error::Store`] when a read or a write fails, and what [`prepare`] returns
/// when a new key cannot be made.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, settings: &identity::config::Settings)
/// # -> Result<(), identity::key::Error> {
/// use identity::key;
/// use identity::store;
///
/// for step in key::rotate(store, settings, store::now()).await? {
///     println!("{step:?}");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn rotate(
    store: &store::Store,
    settings: &config::Settings,
    now: i64,
) -> Result<Vec<Step>> {
    let query =
        sql!("SELECT id, algorithm, state, created_at, activated_at, retired_at FROM signing_keys");
    let read = store
        .client()
        .query_as::<Outline, _>(query, params!())
        .await;
    let keys = read.map_err(Error::Store)?;
    let mut steps = Vec::new();

    for key in &keys {
        steps.extend(drop_retired(store, settings, key, now).await?);
    }

    for algorithm in Algorithm::ALL {
        steps.extend(advance(store, settings, &keys, algorithm, now).await?);
    }

    for step in &steps {
        tracing::info!(step = ?step, "rotated a signing key");
    }

    Ok(steps)
}

/// Rotates because someone asked: takes the steps that are due, and publishes a successor
/// of every active key that has none and was not promoted by this very call.
///
/// Asking twice does no more than asking once, because the successor is there already.
/// [`rotate`] promotes it when its delay has passed.
pub(crate) async fn rotate_now(
    store: &store::Store,
    settings: &config::Settings,
    now: i64,
) -> Result<Vec<Step>> {
    let mut steps = rotate(store, settings, now).await?;

    for algorithm in Algorithm::ALL {
        let is_promoted =
            |step: &Step| matches!(step, Step::Promoted(change) if change.algorithm == algorithm);

        if steps.iter().any(is_promoted) {
            continue;
        }

        let prepared = prepare(store, &settings.master_key, algorithm).await?;
        let step = prepared.map(|id| Step::Prepared(Change { algorithm, id }));

        steps.extend(step);
    }

    Ok(steps)
}

/// Performs the rotation writes that are due, once per
/// [`config::Settings::key_refresh_interval`], for as long as it is polled, on the
/// instance that leads the cluster. It never returns: the caller drops it at shutdown.
///
/// Every instance runs it and only the leader works, so the instances do not all make a
/// key at the same moment. Nothing breaks when two of them do: see [`rotate`]. When the
/// leader stops in the middle of a rotation, the next leader finds the same step due.
///
/// A failure is logged and the next turn tries again.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: identity::store::Store, settings: identity::config::Settings) {
/// tokio::spawn(async move { identity::key::keep_rotating(&store, &settings).await });
/// # }
/// ```
pub async fn keep_rotating(store: &store::Store, settings: &config::Settings) {
    loop {
        tokio::time::sleep(settings.key_refresh_interval).await;

        if !store.is_leader().await {
            continue;
        }

        let steps = match rotate(store, settings, store::now()).await {
            Ok(steps) => steps,
            Err(error) => {
                tracing::warn!(error = %error, cause = ?std::error::Error::source(&error), "rotating the signing keys failed, trying again later");

                continue;
            }
        };

        for step in &steps {
            let entry = event::Entry::new(step.event_kind())
                .subject(step.change().id.as_str())
                .detail("algorithm", step.change().algorithm.as_str());

            event::record(store, entry).await;
        }
    }
}

/// Returns `now` minus `delay`, in Unix seconds: what happened at or before the result is
/// at least `delay` old.
fn cutoff(now: i64, delay: Duration) -> i64 {
    now.saturating_sub(i64::try_from(delay.as_secs()).unwrap_or(i64::MAX))
}

/// Deletes `key` when it has been retired for the retirement delay.
async fn drop_retired(
    store: &store::Store,
    settings: &config::Settings,
    key: &Outline,
    now: i64,
) -> Result<Option<Step>> {
    let due = cutoff(now, settings.key_retirement_delay);

    if key.state != State::Retired.as_str()
        || key.retired_at.is_none_or(|retired_at| retired_at > due)
    {
        return Ok(None);
    }

    let Some(algorithm) = Algorithm::parse(&key.algorithm) else {
        return Ok(None);
    };

    let delete = sql!("DELETE FROM signing_keys WHERE id = ?1 AND state = 'retired'");
    let deleted = store
        .client()
        .execute(delete, params!(key.id.clone()))
        .await
        .map_err(Error::Store)?;
    let change = Change {
        algorithm,
        id: key.id.clone(),
    };

    Ok((deleted > 0).then_some(Step::Dropped(change)))
}

/// Performs the promotion or the preparation of `algorithm`, whichever is due.
async fn advance(
    store: &store::Store,
    settings: &config::Settings,
    keys: &[Outline],
    algorithm: Algorithm,
    now: i64,
) -> Result<Option<Step>> {
    if let Some(next) = keys.iter().find(|key| key.is(algorithm, State::Next)) {
        return promote(store, settings, algorithm, next, now).await;
    }

    // An interval of zero turns the schedule off. A rotation that someone started is
    // still finished above, and its retired key still dropped.
    if settings.key_rotation_interval.is_zero() {
        return Ok(None);
    }

    let active = keys.iter().find(|key| key.is(algorithm, State::Active));
    let since = active.and_then(|key| key.activated_at);

    // With no active key there is nothing to rotate: creating the first key is `ensure`.
    if since.is_none_or(|since| since > cutoff(now, settings.key_rotation_interval)) {
        return Ok(None);
    }

    let prepared = insert_new(store, &settings.master_key, algorithm, State::Next, now).await?;

    Ok(prepared.map(|id| Step::Prepared(Change { algorithm, id })))
}

/// Makes `next` the active key of `algorithm` when it has been published long enough.
///
/// The two statements commit as one entry of the Raft log, with no read in between, so
/// each carries its own condition. The first retires the active key only while `next` is
/// still waiting. The second promotes `next` only while it is still waiting. A second
/// instance that sends the same batch finds `next` already active, and both statements
/// change nothing.
async fn promote(
    store: &store::Store,
    settings: &config::Settings,
    algorithm: Algorithm,
    next: &Outline,
    now: i64,
) -> Result<Option<Step>> {
    if next.created_at > cutoff(now, settings.key_promotion_delay) {
        return Ok(None);
    }

    let retire = sql!(
        "UPDATE signing_keys SET state = 'retired', retired_at = ?1
        WHERE algorithm = ?2 AND state = 'active'
        AND EXISTS (SELECT 1 FROM signing_keys WHERE id = ?3 AND state = 'next')"
    );

    let activate = sql!(
        "UPDATE signing_keys SET state = 'active', activated_at = ?1
        WHERE id = ?2 AND state = 'next'"
    );

    let batch = vec![
        (retire, params!(now, algorithm.as_str(), next.id.clone())),
        (activate, params!(now, next.id.clone())),
    ];

    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let activated = outcomes
        .into_iter()
        .next_back()
        .transpose()
        .map_err(Error::Store)?;
    let change = Change {
        algorithm,
        id: next.id.clone(),
    };

    Ok((activated == Some(1)).then_some(Step::Promoted(change)))
}
