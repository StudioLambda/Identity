//! The tokens Identity signs: their claims, signing them, and verifying its own.
//!
//! Everything here is a plain function of its inputs: the keys come as a
//! [`key::Snapshot`], the time as a parameter, and nothing reads the store or waits.
//!
//! - [`AccessClaims`] is an access token as RFC 9068 defines it, a JWT with the header
//!   type `at+jwt`. Resource servers verify it against JWKS with no call to Identity.
//! - [`IdClaims`] is an OIDC ID token, which tells a client who signed in and how.
//! - [`verify_access`] checks an access token that comes back to Identity, at `UserInfo`,
//!   at introspection and at the management API.

use std::fmt;

use crate::attribute;
use crate::key;
use crate::secret;

/// The header type of an access token, from RFC 9068. A verifier that requires it cannot
/// be handed an ID token in place of an access token.
pub const ACCESS_TOKEN_TYPE: &str = "at+jwt";

/// The header type of an ID token.
pub const ID_TOKEN_TYPE: &str = "JWT";

/// The `typ` of a token that tells a client about a logout.
pub const LOGOUT_TOKEN_TYPE: &str = "logout+jwt";

/// The name of the event in such a token.
const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// How long such a token is good for, in seconds: what the specification recommends at most.
const LOGOUT_TOKEN_LIFE: i64 = 120;

/// The result of signing or verifying a token.
pub type Result<T> = std::result::Result<T, Error>;

/// Why a token could not be signed or was not accepted.
///
/// # Examples
///
/// ```
/// use identity::token;
///
/// fn status(error: &token::Error) -> u16 {
///     match error {
///         token::Error::Rejected(_) => 401,
///         _ => 500,
///     }
/// }
/// # let _ = status;
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The instance holds no active key of the algorithm the client asked for.
    #[error("no active signing key for {0}")]
    NoActiveKey(key::Algorithm),

    /// The JWT library could not serialize or sign the claims.
    #[error("signing a token")]
    Sign(#[source] jsonwebtoken::errors::Error),

    /// A presented token is not one Identity accepts.
    #[error("the token was rejected: {0}")]
    Rejected(Rejection),
}

/// The check a presented token failed.
///
/// A client only learns that its token is invalid. The reason is for the logs and the
/// tests.
///
/// # Examples
///
/// ```
/// use identity::token;
///
/// assert_eq!(token::Rejection::Expired.to_string(), "it has expired");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// The text is not a JWT, or its header or claims are not what an access token holds.
    Malformed,

    /// The header names an algorithm outside the allowlist, or another one than the
    /// algorithm of the key it names.
    Algorithm,

    /// The header type is not `at+jwt`: the token is not an access token.
    Type,

    /// The header names no key, or one this instance does not hold.
    UnknownKey,

    /// The signature does not match.
    Signature,

    /// The token was issued by someone else.
    Issuer,

    /// The token is meant for another audience.
    Audience,

    /// The token has expired.
    Expired,
}

/// Says which check failed, to follow "the token was rejected: ".
impl fmt::Display for Rejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Malformed => "it is malformed",
            Self::Algorithm => "its algorithm is not allowed",
            Self::Type => "it is not an access token",
            Self::UnknownKey => "its key is unknown",
            Self::Signature => "its signature does not match",
            Self::Issuer => "it has another issuer",
            Self::Audience => "it has another audience",
            Self::Expired => "it has expired",
        })
    }
}

/// The claims of an access token, as RFC 9068 section 2.2 lists them.
///
/// # Examples
///
/// ```
/// use identity::token;
///
/// let claims = token::AccessClaims {
///     iss: "https://id.example.com".to_owned(),
///     sub: "a-user-id".to_owned(),
///     aud: "https://id.example.com".to_owned(),
///     client_id: "an-app".to_owned(),
///     scope: "openid profile".to_owned(),
///     iat: 1_800_000_000,
///     exp: 1_800_000_300,
///     jti: "a-unique-id".to_owned(),
///     sid: None,
///     groups: None,
///     act: None,
/// };
///
/// assert!(claims.has_scope("profile"));
/// assert!(!claims.has_scope("pro"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccessClaims {
    /// The issuer: the address of this deployment.
    pub iss: String,

    /// The subject: the id of the user, or the client id for a client that acts for
    /// itself.
    pub sub: String,

    /// The audience: the resource the token is for. Tokens for `UserInfo` and the
    /// management API carry the issuer.
    pub aud: String,

    /// The client the token was issued to.
    pub client_id: String,

    /// The granted scopes, separated by one space.
    pub scope: String,

    /// When the token was issued, in Unix seconds.
    pub iat: i64,

    /// When the token expires, in Unix seconds.
    pub exp: i64,

    /// An id of the token that no other token has.
    pub jti: String,

    /// The session of the user the token was issued in. A token of a client that acts for
    /// itself has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,

    /// The names of the groups of the user, in a token for an API of the deployment, with the
    /// `groups` scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<String>>,

    /// The service that acts for the user, in a token that comes from an exchange (RFC 8693).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Actor>,
}

/// A service that acts for a user, and the one before it.
///
/// # Examples
///
/// ```
/// use identity::token;
///
/// let orders = token::Actor { sub: "orders".to_owned(), act: None };
/// let billing = token::Actor { sub: "billing".to_owned(), act: Some(Box::new(orders)) };
/// # let _ = billing;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Actor {
    /// The id of the client of the service.
    pub sub: String,

    /// The service that called this one, when the token went through more than one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<Self>>,
}

/// Provides the question a route asks of an access token.
impl AccessClaims {
    /// Tells whether `scope` is one of the granted scopes.
    ///
    /// # Examples
    ///
    /// ```
    /// # let claims = identity::token::AccessClaims {
    /// #     iss: String::new(), sub: String::new(), aud: String::new(), client_id: String::new(),
    /// #     scope: "openid identity:manage".to_owned(), iat: 0, exp: 0, jti: String::new(), sid: None,
    /// #     groups: None, act: None,
    /// # };
    /// assert!(claims.has_scope("identity:manage"));
    /// assert!(!claims.has_scope("identity:account"));
    /// ```
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope.split(' ').any(|granted| granted == scope)
    }
}

/// The claims of an ID token, from OIDC Core sections 2 and 5.1.
///
/// The claims without a value are left out of the token. Which of the claims about the
/// user are filled depends on the scopes the client was granted.
///
/// # Examples
///
/// ```
/// use identity::token;
///
/// let claims = token::IdClaims {
///     iss: "https://id.example.com".to_owned(),
///     sub: "a-user-id".to_owned(),
///     aud: "an-app".to_owned(),
///     iat: 1_800_000_000,
///     exp: 1_800_000_300,
///     auth_time: 1_799_999_000,
///     amr: vec!["pwd".to_owned()],
///     ..token::IdClaims::default()
/// };
///
/// assert_eq!(claims.nonce, None);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IdClaims {
    /// The issuer: the address of this deployment.
    pub iss: String,

    /// The subject: the id of the user.
    pub sub: String,

    /// The audience: the client id.
    pub aud: String,

    /// When the token was issued, in Unix seconds.
    pub iat: i64,

    /// When the token expires, in Unix seconds.
    pub exp: i64,

    /// When the user last signed in, in Unix seconds.
    pub auth_time: i64,

    /// The value the client sent with its request, returned as it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,

    /// How the user signed in: `pwd` for a password, `otp` for a one-time code, `mfa` when
    /// two factors were used (RFC 8176).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,

    /// The session of the user, which a logout names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,

    /// The hash that binds the access token issued with this ID token, from
    /// [`access_token_hash`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>,

    /// The display name of the user, with the `profile` scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// When the user was last changed, in Unix seconds, with the `profile` scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<i64>,

    /// The email address of the user, with the `email` scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,

    /// Whether the user has proven that the address is theirs, with the `email` scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,

    /// The names of the groups of the user, with the `groups` scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<String>>,

    /// The attributes of the user whose scope was granted, each one a claim of its own. They
    /// are not read back.
    #[serde(flatten, skip_deserializing)]
    pub attributes: attribute::Values,
}

/// The claims of a token that tells a client that a session has ended (`OpenID` Connect
/// Back-Channel Logout 1.0, section 2.4). It has no `nonce`, so nobody can take it for an ID
/// token.
///
/// # Examples
///
/// ```
/// use identity::token;
///
/// let claims = token::LogoutClaims::new("https://id.example.com", "wiki", 1_800_000_000)
///     .about("a-user-id", "a-session-id");
/// let json = serde_json::to_value(&claims).unwrap();
///
/// assert_eq!(json["sid"], "a-session-id");
/// assert_eq!(json["exp"], 1_800_000_120);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LogoutClaims {
    /// Who tells it.
    iss: String,

    /// The client that is told.
    aud: String,

    /// When it was signed.
    iat: i64,

    /// Its end, two minutes later.
    exp: i64,

    /// Its id. Each try has another one.
    jti: String,

    /// The one event that the specification defines, with an empty object.
    events: serde_json::Value,

    /// The user whose session ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    sub: Option<String>,

    /// The session that ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    sid: Option<String>,
}

/// Provides building the claims.
impl LogoutClaims {
    /// Starts the claims of a token for `client_id` that is signed at `now`.
    ///
    /// # Examples
    ///
    /// ```
    /// let claims = identity::token::LogoutClaims::new("https://id.example.com", "wiki", 0);
    /// # let _ = claims;
    /// ```
    pub fn new(issuer: impl Into<String>, client_id: impl Into<String>, now: i64) -> Self {
        Self {
            iss: issuer.into(),
            aud: client_id.into(),
            iat: now,
            exp: now.saturating_add(LOGOUT_TOKEN_LIFE),
            jti: uuid::Uuid::now_v7().to_string(),
            events: serde_json::json!({ LOGOUT_EVENT: {} }),
            sub: None,
            sid: None,
        }
    }

    /// Says whose session ended, and which one.
    ///
    /// # Examples
    ///
    /// ```
    /// let claims = identity::token::LogoutClaims::new("https://id.example.com", "wiki", 0)
    ///     .about("a-user-id", "a-session-id");
    /// # let _ = claims;
    /// ```
    #[must_use]
    pub fn about(mut self, user_id: impl Into<String>, session_id: impl Into<String>) -> Self {
        self.sub = Some(user_id.into());
        self.sid = Some(session_id.into());

        self
    }
}

/// Returns the `at_hash` of an access token: the left half of its SHA-256, in URL-safe
/// base64. Both signing algorithms hash with SHA-256, so the value is the same for both.
///
/// # Examples
///
/// ```
/// let hash = identity::token::access_token_hash("an.access.token");
///
/// assert_eq!(hash.len(), 22);
/// ```
pub fn access_token_hash(access_token: &str) -> String {
    let digest = secret::Digest::of(access_token);

    secret::encode(&digest.as_bytes()[..16])
}

/// Signs an access token with the active key of `algorithm`.
///
/// # Errors
///
/// Returns [`Error::NoActiveKey`] when `keys` holds no active key of the algorithm, and
/// [`Error::Sign`] when the library fails to sign.
///
/// # Examples
///
/// ```no_run
/// # fn run(keys: &identity::key::Snapshot, claims: &identity::token::AccessClaims)
/// # -> Result<(), identity::token::Error> {
/// use identity::key;
/// use identity::token;
///
/// let access_token = token::sign_access(keys, key::Algorithm::Es256, claims)?;
/// # let _ = access_token;
/// # Ok(())
/// # }
/// ```
pub fn sign_access(
    keys: &key::Snapshot,
    algorithm: key::Algorithm,
    claims: &AccessClaims,
) -> Result<String> {
    sign(keys, algorithm, ACCESS_TOKEN_TYPE, claims)
}

/// Signs an ID token with the active key of `algorithm`, the one the client registered.
///
/// # Errors
///
/// Returns [`Error::NoActiveKey`] when `keys` holds no active key of the algorithm, and
/// [`Error::Sign`] when the library fails to sign.
///
/// # Examples
///
/// ```no_run
/// # fn run(keys: &identity::key::Snapshot, claims: &identity::token::IdClaims)
/// # -> Result<(), identity::token::Error> {
/// use identity::key;
/// use identity::token;
///
/// let id_token = token::sign_id(keys, key::Algorithm::Rs256, claims)?;
/// # let _ = id_token;
/// # Ok(())
/// # }
/// ```
pub fn sign_id(
    keys: &key::Snapshot,
    algorithm: key::Algorithm,
    claims: &IdClaims,
) -> Result<String> {
    sign(keys, algorithm, ID_TOKEN_TYPE, claims)
}

/// Signs the token that tells a client about a logout, with the active key of its algorithm.
///
/// # Errors
///
/// Returns [`Error::NoActiveKey`] when there is no key for the algorithm, and [`Error::Sign`]
/// when signing fails.
///
/// # Examples
///
/// ```no_run
/// # fn run(keys: &identity::key::Snapshot) -> Result<(), identity::token::Error> {
/// use identity::key;
/// use identity::token;
///
/// let claims = token::LogoutClaims::new("https://id.example.com", "wiki", 1_800_000_000);
/// let signed = token::sign_logout(keys, key::Algorithm::Es256, &claims)?;
/// # let _ = signed;
/// # Ok(())
/// # }
/// ```
pub fn sign_logout(
    keys: &key::Snapshot,
    algorithm: key::Algorithm,
    claims: &LogoutClaims,
) -> Result<String> {
    sign(keys, algorithm, LOGOUT_TOKEN_TYPE, claims)
}

/// Signs `claims` with the active key of `algorithm`, naming the key and the type in the
/// header.
fn sign(
    keys: &key::Snapshot,
    algorithm: key::Algorithm,
    token_type: &str,
    claims: &impl serde::Serialize,
) -> Result<String> {
    let signing = keys
        .active(algorithm)
        .ok_or(Error::NoActiveKey(algorithm))?;
    let mut header = jsonwebtoken::Header::new(jose(algorithm));

    header.typ = Some(token_type.to_owned());
    header.kid = Some(signing.id.clone());

    jsonwebtoken::encode(&header, claims, &signing.encoding).map_err(Error::Sign)
}

/// Returns the algorithm of the JWT library for one of ours. There is no way back from a
/// library algorithm that is not on this list, which is what makes it an allowlist.
fn jose(algorithm: key::Algorithm) -> jsonwebtoken::Algorithm {
    match algorithm {
        key::Algorithm::Es256 => jsonwebtoken::Algorithm::ES256,
        key::Algorithm::Rs256 => jsonwebtoken::Algorithm::RS256,
    }
}

/// What [`verify_access`] expects of a token: who issued it, whom it is for, and the time.
///
/// # Examples
///
/// ```
/// use identity::token;
///
/// let expected = token::Expected {
///     issuer: "https://id.example.com",
///     audience: Some("https://id.example.com"),
///     now: 1_800_000_000,
/// };
/// # let _ = expected;
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    /// The issuer the token must name: the issuer of this deployment.
    pub issuer: &'a str,

    /// The audience the token must name, or `None` for any API of the deployment.
    pub audience: Option<&'a str>,

    /// The current time in Unix seconds. A token whose `exp` is not after it has expired.
    pub now: i64,
}

/// Verifies an access token that Identity issued and returns its claims.
///
/// The checks run in this order, and the first that fails names the [`Rejection`]:
///
/// 1. The header parses, and its algorithm is `ES256` or `RS256`. `none` and the
///    symmetric algorithms are not on the list, so no key is ever used with them.
/// 2. The header type is `at+jwt`.
/// 3. The header names a key that `keys` holds, in any state, and the algorithm of the
///    header is the algorithm of that key.
/// 4. The signature matches.
/// 5. The issuer is the expected one, and so is the audience when one is, and the token has not expired.
///
/// # Errors
///
/// Returns [`Error::Rejected`] with the check that failed.
///
/// # Examples
///
/// ```no_run
/// # fn run(keys: &identity::key::Snapshot, presented: &str) -> Result<(), identity::token::Error> {
/// use identity::store;
/// use identity::token;
///
/// let expected = token::Expected {
///     issuer: "https://id.example.com",
///     audience: Some("https://id.example.com"),
///     now: store::now(),
/// };
///
/// let claims = token::verify_access(keys, &expected, presented)?;
///
/// println!("a token of {}", claims.sub);
/// # Ok(())
/// # }
/// ```
pub fn verify_access(
    keys: &key::Snapshot,
    expected: &Expected<'_>,
    token: &str,
) -> Result<AccessClaims> {
    let signing = signing_key(keys, token, ACCESS_TOKEN_TYPE)?;
    let mut validation = jsonwebtoken::Validation::new(jose(signing.algorithm));

    // The library reads the clock itself. The expiry is checked below against `now`.
    validation.validate_exp = false;
    validation.set_required_spec_claims(&["iss", "aud", "exp", "sub"]);
    validation.set_issuer(&[expected.issuer]);

    match expected.audience {
        Some(audience) => validation.set_audience(&[audience]),
        None => validation.validate_aud = false,
    }

    let decoded = jsonwebtoken::decode::<AccessClaims>(token, &signing.decoding, &validation);
    let claims = decoded
        .map_err(|error| Error::Rejected(rejection(&error)))?
        .claims;

    if claims.exp <= expected.now {
        return Err(Error::Rejected(Rejection::Expired));
    }

    Ok(claims)
}

/// Returns the key that the header of a token names, after the checks that need no
/// signature: the algorithm is on our list, the type is `token_type`, the key is one that
/// `keys` holds, and the algorithm of the header is the algorithm of that key.
fn signing_key<'a>(
    keys: &'a key::Snapshot,
    token: &str,
    token_type: &str,
) -> Result<&'a key::Signing> {
    let header = jsonwebtoken::decode_header(token).map_err(|_| header_rejection(token))?;
    let allowed = key::Algorithm::ALL
        .into_iter()
        .find(|algorithm| jose(*algorithm) == header.alg);
    let algorithm = allowed.ok_or(Error::Rejected(Rejection::Algorithm))?;

    if header.typ.as_deref() != Some(token_type) {
        return Err(Error::Rejected(Rejection::Type));
    }

    let named = header.kid.as_deref().and_then(|id| keys.find(id));
    let signing = named.ok_or(Error::Rejected(Rejection::UnknownKey))?;

    if signing.algorithm != algorithm {
        return Err(Error::Rejected(Rejection::Algorithm));
    }

    Ok(signing)
}

/// Verifies an ID token that a client hands back as a hint, and returns its claims.
///
/// A logout names its login with the ID token of that login (`id_token_hint`). The token
/// has usually expired by then, and it is not a credential: it only says which login is
/// meant. So the checks of [`verify_access`] run without the expiry and the audience,
/// and with the type of an ID token. The caller decides what the audience may be.
///
/// # Errors
///
/// Returns [`Error::Rejected`] with the check that failed.
///
/// # Examples
///
/// ```no_run
/// # fn run(keys: &identity::key::Snapshot, hint: &str) -> Result<(), identity::token::Error> {
/// let claims = identity::token::verify_id_hint(keys, "https://id.example.com", hint)?;
///
/// println!("the login of {} at {}", claims.sub, claims.aud);
/// # Ok(())
/// # }
/// ```
pub fn verify_id_hint(keys: &key::Snapshot, issuer: &str, token: &str) -> Result<IdClaims> {
    let signing = signing_key(keys, token, ID_TOKEN_TYPE)?;
    let mut validation = jsonwebtoken::Validation::new(jose(signing.algorithm));

    validation.validate_exp = false;
    validation.validate_aud = false;
    validation.set_required_spec_claims(&["iss", "aud", "sub"]);
    validation.set_issuer(&[issuer]);

    let decoded = jsonwebtoken::decode::<IdClaims>(token, &signing.decoding, &validation);

    Ok(decoded
        .map_err(|error| Error::Rejected(rejection(&error)))?
        .claims)
}

/// Names the rejection of a token whose header the library refused to parse.
///
/// The library refuses a header with an algorithm it does not know, such as `none`. That
/// is a forbidden algorithm, not a malformed token, and the logs should say so.
fn header_rejection(token: &str) -> Error {
    let header = token.split('.').next().and_then(secret::decode);
    let parsed = header.and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
    let names_algorithm = parsed.is_some_and(|header| header.get("alg").is_some());

    Error::Rejected(if names_algorithm {
        Rejection::Algorithm
    } else {
        Rejection::Malformed
    })
}

/// Names the check a library error stands for.
fn rejection(error: &jsonwebtoken::errors::Error) -> Rejection {
    use jsonwebtoken::errors::ErrorKind;

    match error.kind() {
        ErrorKind::InvalidSignature => Rejection::Signature,
        ErrorKind::InvalidIssuer => Rejection::Issuer,
        ErrorKind::InvalidAudience => Rejection::Audience,
        ErrorKind::InvalidAlgorithm => Rejection::Algorithm,
        _ => Rejection::Malformed,
    }
}
