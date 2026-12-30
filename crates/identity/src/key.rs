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

use std::fmt;

use hiqlite::macros::params;
use hiqlite::macros::sql;
use p256::pkcs8::EncodePrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;

use crate::config;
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// ECDSA with P-256 and SHA-256.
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
fn seal_context(id: &str) -> String {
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
    let query = sql!("SELECT count(*) AS total FROM signing_keys WHERE algorithm = $1");
    let counted = store
        .client()
        .query_as_one::<CountRow, _>(query, params!(algorithm.as_str()))
        .await;

    // This read is local and may be behind. It only saves the cost of making a pair that
    // the conditional insert below would throw away.
    if counted.map_err(Error::Store)?.total > 0 {
        return Ok(());
    }

    let generated = tokio::task::spawn_blocking(move || Pair::generate(algorithm)).await;
    let pair = generated.map_err(Error::Task)??;
    let now = store::now();

    let insert = sql!(
        "INSERT INTO signing_keys (id, algorithm, public_jwk, sealed_private_key, state, created_at, activated_at)
        SELECT $1, $2, $3, $4, 'active', $5, $5
        WHERE NOT EXISTS (SELECT 1 FROM signing_keys WHERE algorithm = $2)"
    );

    let sealed = secret::seal(master_key, &seal_context(&pair.id), &pair.private_der)?;
    let parameters = params!(
        pair.id.clone(),
        algorithm.as_str(),
        pair.public_jwk.to_string(),
        sealed,
        now
    );
    let inserted = store
        .client()
        .execute(insert, parameters)
        .await
        .map_err(Error::Store)?;

    if inserted > 0 {
        tracing::info!(key = %pair.id, algorithm = %algorithm, "created the first signing key");
    }

    Ok(())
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
