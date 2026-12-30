//! What a login grants a client, and the authorization code that carries it.
//!
//! After a person signs in and approves a client, the browser takes a code back to it.
//! The client trades the code for tokens, away from the browser.
//!
//! - [`issue_code`] stores what was granted and returns the code.
//! - [`redeem_code`] uses the code up, in one statement that only one request can win,
//!   and tells a second use apart from a code that never worked.
//! - [`Grant::verifies`] checks the PKCE verifier of the token request against the
//!   challenge of the login, and [`is_challenge`] says what a challenge looks like.
//!
//! The code is a secret, so only its digest is stored.

use std::time::Duration;

use base64::Engine;
use hiqlite::macros::params;
use hiqlite::macros::sql;
use sha2::Digest;
use subtle::ConstantTimeEq;

use crate::config;
use crate::secret;
use crate::store;

/// The length of an S256 challenge: 32 bytes in base64url without padding.
pub const CHALLENGE_LENGTH: usize = 43;

/// Why a code could not be issued or redeemed.
///
/// # Examples
///
/// ```
/// use identity::grant;
/// use identity::secret;
///
/// let error = grant::Error::from(secret::Error::Malformed);
///
/// assert!(matches!(error, grant::Error::Secret(_)));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The system gave no random bytes for a code.
    #[error(transparent)]
    Secret(#[from] secret::Error),

    /// The store refused a statement or could not be reached.
    #[error("reading or writing an authorization code")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// What a person approved at one login, before it has an id: the input of [`issue_code`].
///
/// # Examples
///
/// ```
/// use identity::grant;
///
/// let approval = grant::Approval {
///     client_id: "wiki".to_owned(),
///     user_id: "018f".to_owned(),
///     session_id: "0190".to_owned(),
///     redirect_uri: "https://wiki.example.com/callback".to_owned(),
///     scope: "openid email".to_owned(),
///     nonce: None,
///     code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_owned(),
/// };
/// # let _ = approval;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// The client that asked.
    pub client_id: String,

    /// The user who signed in.
    pub user_id: String,

    /// The session the user signed in with.
    pub session_id: String,

    /// The address the code goes back to. The token request must repeat it.
    pub redirect_uri: String,

    /// The scopes that were granted, separated by a space.
    pub scope: String,

    /// The `nonce` of the request, which the ID token repeats, if there was one.
    pub nonce: Option<String>,

    /// The PKCE challenge of the request.
    pub code_challenge: String,
}

/// What a code stands for, as the store holds it.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, code: &str) -> Result<(), identity::grant::Error> {
/// use identity::grant;
///
/// let outcome = grant::redeem_code(store, code, "wiki", identity::store::now()).await?;
///
/// if let grant::Redemption::Redeemed(grant) = outcome {
///     println!("{} granted `{}`", grant.user_id, grant.scope);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The id of this grant, a UUID version 7. The refresh tokens that come from the code
    /// carry it as their family.
    pub id: String,

    /// See [`Approval::client_id`].
    pub client_id: String,

    /// See [`Approval::user_id`].
    pub user_id: String,

    /// See [`Approval::session_id`].
    pub session_id: String,

    /// See [`Approval::redirect_uri`].
    pub redirect_uri: String,

    /// See [`Approval::scope`].
    pub scope: String,

    /// See [`Approval::nonce`].
    pub nonce: Option<String>,

    /// See [`Approval::code_challenge`].
    pub code_challenge: String,

    /// When the code was issued, in Unix seconds.
    pub created_at: i64,

    /// When the code stops working, in Unix seconds.
    pub expires_at: i64,

    /// When the code was traded, or `None` while it can still be.
    pub used_at: Option<i64>,
}

/// Provides the PKCE check of a grant.
impl Grant {
    /// Tells whether `verifier` is the secret behind the challenge of this grant: its
    /// SHA-256, in base64url, is the challenge. The comparison takes constant time.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(grant: &identity::grant::Grant) {
    /// if !grant.verifies("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") {
    ///     println!("invalid_grant");
    /// }
    /// # }
    /// ```
    pub fn verifies(&self, verifier: &str) -> bool {
        // RFC 7636, section 4.1: 43 to 128 characters.
        if !(43..=128).contains(&verifier.len()) {
            return false;
        }

        let computed = challenge_of(verifier);

        computed
            .as_bytes()
            .ct_eq(self.code_challenge.as_bytes())
            .into()
    }
}

/// Reads a grant from a row with every column of `authorization_codes` but the digest.
impl From<&mut hiqlite::Row<'_>> for Grant {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("grant_id"),
            client_id: row.get("client_id"),
            user_id: row.get("user_id"),
            session_id: row.get("session_id"),
            redirect_uri: row.get("redirect_uri"),
            scope: row.get("scope"),
            nonce: row.get("nonce"),
            code_challenge: row.get("code_challenge"),
            created_at: row.get("created_at"),
            expires_at: row.get("expires_at"),
            used_at: row.get("used_at"),
        }
    }
}

/// What became of a code that a client presented.
///
/// # Examples
///
/// ```
/// use identity::grant;
///
/// fn answer(outcome: &grant::Redemption) -> &'static str {
///     match outcome {
///         grant::Redemption::Redeemed(_) => "issue the tokens",
///         grant::Redemption::Reused(_) => "end the tokens of the first trade, then refuse",
///         grant::Redemption::Refused => "refuse",
///     }
/// }
///
/// assert_eq!(answer(&grant::Redemption::Refused), "refuse");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Redemption {
    /// This request used the code up. The tokens are its to issue.
    Redeemed(Grant),

    /// The code was traded before. Whoever holds it now may have stolen it, so the caller
    /// ends the tokens that came from the first trade.
    Reused(Grant),

    /// The code never existed, has expired, or belongs to another client.
    Refused,
}

/// Returns the S256 challenge of a PKCE verifier: its SHA-256 in base64url, no padding.
///
/// # Examples
///
/// ```
/// // The pair from RFC 7636, appendix B.
/// let challenge = identity::grant::challenge_of("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
///
/// assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
/// ```
pub fn challenge_of(verifier: &str) -> String {
    let digest = sha2::Sha256::digest(verifier.as_bytes());

    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}

/// Tells whether `text` has the shape of an S256 challenge: 43 base64url characters.
///
/// # Examples
///
/// ```
/// use identity::grant;
///
/// assert!(grant::is_challenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
/// assert!(!grant::is_challenge("too-short"));
/// ```
pub fn is_challenge(text: &str) -> bool {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';

    text.len() == CHALLENGE_LENGTH && text.bytes().all(allowed)
}

/// Returns a duration as whole seconds for arithmetic on Unix times.
fn seconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

/// Stores what was granted and returns the code for it. The code lives for
/// [`config::Settings::authorization_code_ttl`].
///
/// # Errors
///
/// Returns [`Error::Secret`] when the system has no randomness, and [`Error::Store`] when
/// the write fails, which includes a client, a user or a session that does not exist.
///
/// # Examples
///
/// ```no_run
/// # async fn run(
/// #     store: &identity::store::Store,
/// #     settings: &identity::config::Settings,
/// #     approval: &identity::grant::Approval,
/// # ) -> Result<(), identity::grant::Error> {
/// let code = identity::grant::issue_code(store, settings, approval, identity::store::now()).await?;
///
/// println!("{}?code={}", approval.redirect_uri, code.expose());
/// # Ok(())
/// # }
/// ```
pub async fn issue_code(
    store: &store::Store,
    settings: &config::Settings,
    approval: &Approval,
    now: i64,
) -> Result<secret::Token> {
    let code = secret::Token::generate()?;
    let expires_at = now.saturating_add(seconds(settings.authorization_code_ttl));

    let insert = sql!(
        "INSERT INTO authorization_codes
            (code_digest, grant_id, client_id, user_id, session_id, redirect_uri, scope, nonce,
            code_challenge, created_at, expires_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
    );

    let parameters = params!(
        code.digest().to_hex(),
        uuid::Uuid::now_v7().to_string(),
        approval.client_id.clone(),
        approval.user_id.clone(),
        approval.session_id.clone(),
        approval.redirect_uri.clone(),
        approval.scope.clone(),
        approval.nonce.clone(),
        approval.code_challenge.clone(),
        now,
        expires_at
    );

    store
        .client()
        .execute(insert, parameters)
        .await
        .map_err(Error::Store)?;

    Ok(code)
}

/// Uses a code up for the client that presents it.
///
/// The code is marked used by one `UPDATE` with its own condition: unused, not expired,
/// and issued to this client. It goes through the Raft log, where statements apply one at
/// a time, so of any number of requests with one code, on any instances, exactly one is
/// [`Redemption::Redeemed`]. The others are [`Redemption::Reused`].
///
/// A code of another client is refused and stays usable by its own client.
///
/// # Errors
///
/// Returns [`Error::Store`] when a read or the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::grant::Error> {
/// use identity::grant;
///
/// let outcome = grant::redeem_code(store, "not a code", "wiki", identity::store::now()).await?;
///
/// assert_eq!(outcome, grant::Redemption::Refused);
/// # Ok(())
/// # }
/// ```
pub async fn redeem_code(
    store: &store::Store,
    code: &str,
    client_id: &str,
    now: i64,
) -> Result<Redemption> {
    // Every real code has this length. Anything else is not worth a write.
    if code.len() != secret::TOKEN_LENGTH {
        return Ok(Redemption::Refused);
    }

    let digest = secret::Digest::of(code).to_hex();

    let update = sql!(
        "UPDATE authorization_codes SET used_at = ?1
        WHERE code_digest = ?2 AND client_id = ?3 AND used_at IS NULL AND expires_at > ?1
        RETURNING grant_id, client_id, user_id, session_id, redirect_uri, scope, nonce,
            code_challenge, created_at, expires_at, used_at"
    );

    let parameters = params!(now, digest.clone(), client_id.to_owned());
    let rows: Vec<std::result::Result<Grant, hiqlite::Error>> = store
        .client()
        .execute_returning_map(update, parameters)
        .await
        .map_err(Error::Store)?;

    if let Some(grant) = rows.into_iter().next() {
        return Ok(Redemption::Redeemed(grant.map_err(Error::Store)?));
    }

    // No row changed. The leader says why: only a code that was used is a reuse.
    let query = sql!(
        "SELECT grant_id, client_id, user_id, session_id, redirect_uri, scope, nonce,
            code_challenge, created_at, expires_at, used_at
        FROM authorization_codes
        WHERE code_digest = ?1 AND client_id = ?2 AND used_at IS NOT NULL"
    );

    let policy = hiqlite::ReadPolicy::ReadIndex;
    let used: Vec<Grant> = store
        .client()
        .query_consistent_map(query, params!(digest, client_id.to_owned()), policy)
        .await
        .map_err(Error::Store)?;

    Ok(used
        .into_iter()
        .next()
        .map_or(Redemption::Refused, Redemption::Reused))
}
