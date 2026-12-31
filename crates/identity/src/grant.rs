//! What a login grants a client, and the code and the refresh tokens that carry it.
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
//! A client that may refresh also gets a refresh token, which stands for the same grant
//! for as long as the session lives:
//!
//! - [`issue_refresh`] makes the first token of a family, and [`rotate_refresh`] trades a
//!   token for its successor, in one batch that only one request can win.
//! - A token that is presented after it was used may be stolen. [`revoke_family`] then
//!   ends every token of that login.
//!
//! The code and the refresh tokens are secrets, so only their digests are stored.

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
///     api_id: None,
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

    /// The id of the API the tokens will be for, or `None` for Identity itself.
    pub api_id: Option<String>,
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

    /// See [`Approval::api_id`].
    pub api_id: Option<String>,

    /// The identifier of that API, which its tokens carry as their audience.
    pub audience: Option<String>,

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

    /// Returns what the refresh tokens of this grant stand for.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(granted: &identity::grant::Grant) {
    /// assert_eq!(granted.origin().family_id, granted.id);
    /// # }
    /// ```
    pub fn origin(&self) -> Origin {
        Origin {
            family_id: self.id.clone(),
            client_id: self.client_id.clone(),
            user_id: self.user_id.clone(),
            session_id: self.session_id.clone(),
            scope: self.scope.clone(),
            api_id: self.api_id.clone(),
        }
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
            api_id: row.get("api_id"),
            audience: row.get("audience"),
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
            code_challenge, created_at, expires_at, api_id)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)"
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
        expires_at,
        approval.api_id.clone()
    );

    let batch = vec![
        (insert, parameters),
        remember_client(&approval.session_id, &approval.client_id),
    ];

    for outcome in store.client().txn(batch).await.map_err(Error::Store)? {
        outcome.map_err(Error::Store)?;
    }

    Ok(code)
}

/// Returns the statement that notes that a client has a login in a session, so that it hears
/// when the session ends. It belongs in the transaction that gives the client its login.
pub(crate) fn remember_client(
    session_id: &str,
    client_id: &str,
) -> (&'static str, hiqlite::Params) {
    let insert = sql!(
        "INSERT INTO session_clients (session_id, client_id) VALUES (?1, ?2)
        ON CONFLICT DO NOTHING"
    );

    (insert, params!(session_id.to_owned(), client_id.to_owned()))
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
            code_challenge, created_at, expires_at, used_at, api_id,
            (SELECT identifier FROM apis WHERE id = api_id) AS audience"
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
            code_challenge, created_at, expires_at, used_at, api_id,
            (SELECT identifier FROM apis WHERE id = api_id) AS audience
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

/// A refresh token as the store holds it: the grant it stands for, and its life.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, token: &str) -> Result<(), identity::grant::Error> {
/// let found = identity::grant::find_refresh(store, token, "wiki").await?;
///
/// if let Some(refresh) = found {
///     println!("family {} until {}", refresh.family_id, refresh.expires_at);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refresh {
    /// The id of the grant every token of this login descends from.
    pub family_id: String,

    /// The client the token was issued to.
    pub client_id: String,

    /// The user who signed in.
    pub user_id: String,

    /// The session the login belongs to.
    pub session_id: String,

    /// The scopes of the login, separated by a space.
    pub scope: String,

    /// The identifier of the API its access tokens are for, or `None` for Identity itself.
    pub audience: Option<String>,

    /// When the token was issued, in Unix seconds.
    pub created_at: i64,

    /// When the token stops working, in Unix seconds.
    pub expires_at: i64,

    /// When the token was used, or `None` while it can still be.
    pub rotated_at: Option<i64>,
}

/// Reads a refresh token from a row with every column of `refresh_tokens` but the digests.
impl From<&mut hiqlite::Row<'_>> for Refresh {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            family_id: row.get("family_id"),
            client_id: row.get("client_id"),
            user_id: row.get("user_id"),
            session_id: row.get("session_id"),
            scope: row.get("scope"),
            audience: row.get("audience"),
            created_at: row.get("created_at"),
            expires_at: row.get("expires_at"),
            rotated_at: row.get("rotated_at"),
        }
    }
}

/// What a family of refresh tokens stands for: the grant of a code, or the login of a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The id of the code that was traded, which every token of the family carries.
    pub family_id: String,

    /// The client that may use the tokens.
    pub client_id: String,

    /// The person who signed in.
    pub user_id: String,

    /// The session the tokens end with.
    pub session_id: String,

    /// The scopes, separated by a space.
    pub scope: String,

    /// The id of the API the tokens are for, or `None` for Identity itself.
    pub api_id: Option<String>,
}

/// Makes the first refresh token of a family, for a code that was just redeemed. It works until `expires_at`.
///
/// Returns `None` when [`revoke_family`] ended the login in the meantime, because the code
/// was presented a second time.
///
/// # Errors
///
/// Returns [`Error::Secret`] when the system has no randomness, and [`Error::Store`] when
/// the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, granted: &identity::grant::Grant)
/// # -> Result<(), identity::grant::Error> {
/// let now = identity::store::now();
/// let token = identity::grant::issue_refresh(store, &granted.origin(), now + 86_400, now).await?;
///
/// println!("{}", token.is_some());
/// # Ok(())
/// # }
/// ```
pub async fn issue_refresh(
    store: &store::Store,
    origin: &Origin,
    expires_at: i64,
    now: i64,
) -> Result<Option<secret::Token>> {
    let token = secret::Token::generate()?;

    let insert = sql!(
        "INSERT INTO refresh_tokens
            (token_digest, family_id, client_id, user_id, session_id, scope, created_at, expires_at,
            api_id)
        SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
        WHERE EXISTS (SELECT 1 FROM authorization_codes WHERE grant_id = ?2)
            OR EXISTS (SELECT 1 FROM device_codes WHERE id = ?2)"
    );

    let parameters = params!(
        token.digest().to_hex(),
        origin.family_id.clone(),
        origin.client_id.clone(),
        origin.user_id.clone(),
        origin.session_id.clone(),
        origin.scope.clone(),
        now,
        expires_at,
        origin.api_id.clone()
    );

    let inserted = store
        .client()
        .execute(insert, parameters)
        .await
        .map_err(Error::Store)?;

    Ok((inserted == 1).then_some(token))
}

/// Returns the refresh token a client presented, used or not, when it was issued to that
/// client.
///
/// The local copy answers first. It can trail a token that another instance just issued,
/// so a miss is asked again through the leader before the answer is no.
///
/// # Errors
///
/// Returns [`Error::Store`] when a read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::grant::Error> {
/// let found = identity::grant::find_refresh(store, "not a token", "wiki").await?;
///
/// assert_eq!(found, None);
/// # Ok(())
/// # }
/// ```
pub async fn find_refresh(
    store: &store::Store,
    token: &str,
    client_id: &str,
) -> Result<Option<Refresh>> {
    // Every real token has this length. Anything else is not worth a read through the leader.
    if token.len() != secret::TOKEN_LENGTH {
        return Ok(None);
    }

    let digest = secret::Digest::of(token).to_hex();

    let query = sql!(
        "SELECT family_id, client_id, user_id, session_id, scope, created_at, expires_at, rotated_at,
            (SELECT identifier FROM apis WHERE id = api_id) AS audience
        FROM refresh_tokens WHERE token_digest = ?1 AND client_id = ?2"
    );

    let local: Option<Refresh> = store
        .client()
        .query_map_optional(query, params!(digest.clone(), client_id.to_owned()))
        .await
        .map_err(Error::Store)?;

    if local.is_some() {
        return Ok(local);
    }

    let query = sql!(
        "SELECT family_id, client_id, user_id, session_id, scope, created_at, expires_at, rotated_at,
            (SELECT identifier FROM apis WHERE id = api_id) AS audience
        FROM refresh_tokens WHERE token_digest = ?1 AND client_id = ?2"
    );

    let policy = hiqlite::ReadPolicy::ReadIndex;
    let read: Vec<Refresh> = store
        .client()
        .query_consistent_map(query, params!(digest, client_id.to_owned()), policy)
        .await
        .map_err(Error::Store)?;

    Ok(read.into_iter().next())
}

/// Trades a refresh token for its successor, which works until `expires_at`. Returns the
/// successor, or `None` when this request did not win: the token was used already, has
/// expired, or is gone.
///
/// It is one batch in the Raft log. The first statement marks the token rotated, if it
/// is not yet, and writes the digest of the successor into the mark. The second inserts
/// the successor only if the mark carries that digest, so only if the mark is ours. The
/// third counts the trade as a use of the session, which keeps a person signed in while
/// their app is in use. Of any number of requests with one token, on any instances,
/// exactly one gets a successor.
///
/// # Errors
///
/// Returns [`Error::Secret`] when the system has no randomness, and [`Error::Store`] when
/// the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, presented: &str) -> Result<(), identity::grant::Error> {
/// let now = identity::store::now();
/// let successor = identity::grant::rotate_refresh(store, presented, now + 86_400, now).await?;
///
/// if successor.is_none() {
///     println!("the token was used before: end its family");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn rotate_refresh(
    store: &store::Store,
    presented: &str,
    expires_at: i64,
    now: i64,
) -> Result<Option<secret::Token>> {
    let successor = secret::Token::generate()?;
    let old = secret::Digest::of(presented).to_hex();
    let new = successor.digest().to_hex();

    let mark = sql!(
        "UPDATE refresh_tokens SET rotated_at = ?1, successor = ?2
        WHERE token_digest = ?3 AND rotated_at IS NULL AND expires_at > ?1"
    );

    let insert = sql!(
        "INSERT INTO refresh_tokens
            (token_digest, family_id, client_id, user_id, session_id, scope, created_at, expires_at,
            api_id)
        SELECT ?1, family_id, client_id, user_id, session_id, scope, ?2, ?3, api_id
        FROM refresh_tokens WHERE token_digest = ?4 AND successor = ?1"
    );

    let touch = sql!(
        "UPDATE sessions SET last_seen_at = ?1
        WHERE id = (SELECT session_id FROM refresh_tokens WHERE token_digest = ?2)"
    );

    let batch = vec![
        (mark, params!(now, new.clone(), old.clone())),
        (insert, params!(new.clone(), now, expires_at, old)),
        (touch, params!(now, new)),
    ];

    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let inserted = outcomes
        .into_iter()
        .nth(1)
        .transpose()
        .map_err(Error::Store)?;

    Ok((inserted == Some(1)).then_some(successor))
}

/// Ends every refresh token of one login, and returns how many there were.
///
/// The code goes too, so that a request that redeemed it and has not made its refresh token
/// yet does not make one after this.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, family_id: &str) -> Result<(), identity::grant::Error> {
/// let ended = identity::grant::revoke_family(store, family_id).await?;
/// # let _ = ended;
/// # Ok(())
/// # }
/// ```
pub async fn revoke_family(store: &store::Store, family_id: &str) -> Result<usize> {
    let tokens = sql!("DELETE FROM refresh_tokens WHERE family_id = ?1");
    let code = sql!("DELETE FROM authorization_codes WHERE grant_id = ?1");
    let device = sql!("DELETE FROM device_codes WHERE id = ?1");
    let batch = vec![
        (tokens, params!(family_id.to_owned())),
        (code, params!(family_id.to_owned())),
        (device, params!(family_id.to_owned())),
    ];
    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let deleted = outcomes
        .into_iter()
        .collect::<std::result::Result<Vec<usize>, _>>()
        .map_err(Error::Store)?;

    Ok(deleted.first().copied().unwrap_or_default())
}
