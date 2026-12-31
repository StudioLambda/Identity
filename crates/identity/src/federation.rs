//! Speaking to a provider: where to send somebody, and who came back.
//!
//! - [`Directory::discover`] reads what an `OpenID` Connect provider says about itself, and
//!   keeps it for an hour.
//! - [`authorize_url`] is where the browser goes, with the secrets of one [`Attempt`].
//! - [`finish`] turns the code that comes back into a [`Person`].
//!
//! The ID token comes from the token endpoint over a connection that Identity opened, so its
//! signature proves nothing more: `OpenID` Connect Core allows that in section 3.1.3.7. There
//! are no foreign keys to read and to keep. Every claim is still checked.
//!
//! GitHub does not speak `OpenID` Connect. Its API says who somebody is.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::PoisonError;
use std::sync::RwLock;
use std::time::Duration;
use std::time::Instant;

use axum::http::header;
use base64::Engine;

use crate::outbound;
use crate::provider;
use crate::secret;
use crate::user;

/// How long the document of a provider is used before it is read again.
const DOCUMENT_TTL: Duration = Duration::from_hours(1);

/// How far the clock of a provider may be from ours, in seconds.
const LEEWAY: i64 = 60;

/// The issuer of Google, which knows no `prompt=login` and asks for the account instead.
const GOOGLE: &str = "https://accounts.google.com";

/// The most characters of a subject. `OpenID` Connect allows 255.
const MAX_SUBJECT: usize = 255;

/// Why a provider did not say who somebody is.
///
/// # Examples
///
/// ```
/// use identity::federation;
/// use identity::outbound;
///
/// let error = federation::Error::from(outbound::Error::Timeout);
///
/// assert_eq!(error.to_string(), "the server took too long");
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A call to it failed.
    #[error(transparent)]
    Call(#[from] outbound::Error),

    /// It answered with something that cannot be accepted.
    #[error("the provider {0}")]
    Refused(&'static str),

    /// It refused the code or the client, in its own words.
    #[error("the provider refused: {0}")]
    Declined(String),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// What an `OpenID` Connect provider says about itself, as far as it matters here.
///
/// # Examples
///
/// ```
/// use identity::federation;
///
/// let document: federation::Document = serde_json::from_str(
///     r#"{
///         "issuer": "https://id.example.com",
///         "authorization_endpoint": "https://id.example.com/authorize",
///         "token_endpoint": "https://id.example.com/token"
///     }"#,
/// )?;
///
/// assert_eq!(document.issuer, "https://id.example.com");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Debug, Clone, serde::Deserialize)]
#[non_exhaustive]
pub struct Document {
    /// Its name, which its tokens carry.
    pub issuer: String,

    /// Where people sign in.
    pub authorization_endpoint: String,

    /// Where a code is worth tokens.
    pub token_endpoint: String,

    /// Where more is known about somebody.
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,

    /// How a client can prove itself. Nothing means `client_secret_basic`.
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,

    /// Whether every answer names its issuer (RFC 9207), so that one without is refused.
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

/// A document that was read.
#[derive(Debug, Clone)]
struct Kept {
    /// When.
    read_at: Instant,

    /// What it says.
    document: Arc<Document>,
}

/// The documents that were read, by issuer. Any instance reads its own.
///
/// # Examples
///
/// ```
/// let directory = identity::federation::Directory::default();
/// # let _ = directory;
/// ```
#[derive(Debug, Clone, Default)]
pub struct Directory {
    /// The documents that were read.
    documents: Arc<RwLock<HashMap<String, Kept>>>,
}

/// Provides reading a document.
impl Directory {
    /// Returns what a provider says about itself: what was read in the last hour, or else what
    /// it answers now.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Call`] when it does not answer, and [`Error::Refused`] when the document
    /// belongs to another issuer or names an address that may not be called.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(calls: &identity::outbound::Client) -> Result<(), identity::federation::Error> {
    /// let directory = identity::federation::Directory::default();
    /// let document = directory.discover(calls, "https://accounts.google.com").await?;
    ///
    /// println!("{}", document.token_endpoint);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn discover(&self, calls: &outbound::Client, issuer: &str) -> Result<Arc<Document>> {
        if let Some(document) = self.kept(issuer) {
            return Ok(document);
        }

        let document = Arc::new(read_document(calls, issuer).await?);
        let kept = Kept {
            read_at: Instant::now(),
            document: document.clone(),
        };

        self.documents
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(issuer.to_owned(), kept);

        Ok(document)
    }

    /// Returns a document that was read in the last hour.
    fn kept(&self, issuer: &str) -> Option<Arc<Document>> {
        let documents = self
            .documents
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let kept = documents.get(issuer)?;

        (kept.read_at.elapsed() < DOCUMENT_TTL).then(|| kept.document.clone())
    }
}

/// Reads the document of an issuer and checks that it is its own.
async fn read_document(calls: &outbound::Client, issuer: &str) -> Result<Document> {
    let address = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let answer = calls.send(outbound::Request::get(address)).await?;
    let document: Document = answer.success()?.json()?;

    // A document that names another issuer would let that one speak for this one. Only the
    // slash at the end is forgiven: people leave it out, and Auth0 has it.
    if document.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
        return Err(Error::Refused("says that its issuer is another one"));
    }

    outbound::check(&document.authorization_endpoint, calls.allows_http())?;
    outbound::check(&document.token_endpoint, calls.allows_http())?;

    Ok(document)
}

/// The secrets of one try to sign in at a provider. The browser keeps them, sealed, until it
/// comes back.
///
/// # Examples
///
/// ```
/// let attempt = identity::federation::Attempt::new(0, false)?;
///
/// assert_ne!(attempt.state, attempt.nonce);
/// # Ok::<(), identity::secret::Error>(())
/// ```
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Attempt {
    /// What ties the answer to this browser.
    pub state: String,

    /// What ties the ID token to this try.
    pub nonce: String,

    /// The secret of PKCE.
    verifier: String,

    /// When it started, in Unix seconds.
    pub started_at: i64,

    /// Whether the provider has to ask the person again, even if they are signed in there.
    asks_again: bool,
}

/// Provides starting one.
impl Attempt {
    /// Makes the secrets of a new try.
    ///
    /// # Errors
    ///
    /// Returns [`secret::Error`] when the system has no randomness.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(identity::federation::Attempt::new(0, true).is_ok());
    /// ```
    pub fn new(now: i64, asks_again: bool) -> secret::Result<Self> {
        Ok(Self {
            state: secret::Token::generate()?.expose().to_owned(),
            nonce: secret::Token::generate()?.expose().to_owned(),
            verifier: secret::Token::generate()?.expose().to_owned(),
            started_at: now,
            asks_again,
        })
    }
}

/// What every step with a provider needs.
#[derive(Clone, Copy)]
pub(crate) struct Line<'a> {
    /// The way out.
    pub(crate) calls: &'a outbound::Client,

    /// The documents that were read.
    pub(crate) directory: &'a Directory,

    /// The provider.
    pub(crate) provider: &'a provider::Provider,

    /// The address it sends people back to.
    pub(crate) callback: &'a str,
}

/// Returns where the browser goes to sign in.
pub(crate) async fn authorize_url(line: Line<'_>, attempt: &Attempt) -> Result<String> {
    let provider = line.provider;
    let challenge = secret::encode(secret::Digest::of(&attempt.verifier).as_bytes());

    let endpoint = match provider.kind {
        provider::Kind::Openid => {
            let found = line.directory.discover(line.calls, &provider.issuer);

            found.await?.authorization_endpoint.clone()
        }
        provider::Kind::Github => format!("{}/login/oauth/authorize", provider.issuer),
    };

    let mut address = outbound::check(&endpoint, line.calls.allows_http())?;

    address
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &provider.client_id)
        .append_pair("redirect_uri", line.callback)
        .append_pair("scope", &provider.choices.scopes.join(" "))
        .append_pair("state", &attempt.state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");

    if provider.kind == provider::Kind::Openid {
        address
            .query_pairs_mut()
            .append_pair("nonce", &attempt.nonce);
    }

    if attempt.asks_again {
        ask_again(&mut address, provider);
    }

    Ok(address.into())
}

/// Has the provider ask the person again, as far as it can.
fn ask_again(address: &mut url::Url, provider: &provider::Provider) {
    let mut query = address.query_pairs_mut();

    if provider.kind == provider::Kind::Github || provider.issuer == GOOGLE {
        query.append_pair("prompt", "select_account");
    } else {
        query
            .append_pair("prompt", "login")
            .append_pair("max_age", "0");
    }
}

/// What a provider sends the browser back with.
#[derive(Debug, Default, serde::Deserialize)]
pub(crate) struct Callback {
    /// The code, when the person signed in.
    #[serde(default)]
    pub(crate) code: String,

    /// The state of the try.
    #[serde(default)]
    pub(crate) state: String,

    /// The issuer, when the provider follows RFC 9207.
    #[serde(default)]
    iss: Option<String>,

    /// Why there is no code.
    #[serde(default)]
    pub(crate) error: String,
}

/// Who somebody is at a provider.
///
/// # Examples
///
/// ```
/// use identity::federation;
///
/// let person = federation::Person {
///     subject: "248289761001".to_owned(),
///     email: Some("ada@example.com".to_owned()),
///     name: "Ada".to_owned(),
///     label: "ada@example.com".to_owned(),
/// };
///
/// assert_eq!(person.name, "Ada");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// What the provider calls them, forever.
    pub subject: String,

    /// Their address, normalized, when the provider says that it has verified it.
    pub email: Option<String>,

    /// Their name, or an empty text.
    pub name: String,

    /// What people recognize the account by: its address, or else its name.
    pub label: String,
}

/// Turns the answer of a provider into the person who signed in there.
pub(crate) async fn finish(
    line: Line<'_>,
    client_secret: &str,
    attempt: &Attempt,
    callback: &Callback,
    now: i64,
) -> Result<Person> {
    match line.provider.kind {
        provider::Kind::Openid => finish_openid(line, client_secret, attempt, callback, now).await,
        provider::Kind::Github => finish_github(line, client_secret, attempt, callback).await,
    }
}

/// The answer of a token endpoint. GitHub answers a refusal with a status of 200.
#[derive(Default, serde::Deserialize)]
struct Tokens {
    /// The ID token of `OpenID` Connect.
    #[serde(default)]
    id_token: Option<String>,

    /// What the other calls are made with.
    #[serde(default)]
    access_token: Option<String>,

    /// Why there are none.
    #[serde(default)]
    error: Option<String>,
}

/// Exchanges a code at a token endpoint.
async fn exchange(
    line: Line<'_>,
    client_secret: &str,
    attempt: &Attempt,
    code: &str,
    endpoint: &str,
    uses_basic: bool,
) -> Result<Tokens> {
    let client_id = line.provider.client_id.as_str();
    let mut fields = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", line.callback),
        ("code_verifier", attempt.verifier.as_str()),
    ];

    if !uses_basic {
        fields.extend([("client_id", client_id), ("client_secret", client_secret)]);
    }

    let mut request =
        outbound::Request::post_form(endpoint, &fields).header(header::ACCEPT, "application/json");

    if uses_basic {
        request = request.header(header::AUTHORIZATION, basic(client_id, client_secret));
    }

    let answer = line.calls.send(request).await?;
    let is_success = answer.status.is_success();
    let status = answer.status;

    // A refusal says more in its body than in its status, if it has one that can be read.
    let tokens: Tokens = match answer.json() {
        Ok(tokens) => tokens,
        Err(error) if is_success => return Err(error.into()),
        Err(_) => return Err(outbound::Error::Status(status).into()),
    };

    if let Some(error) = tokens.error {
        return Err(Error::Declined(error.chars().take(100).collect()));
    }

    if !is_success {
        return Err(outbound::Error::Status(status).into());
    }

    Ok(tokens)
}

/// Builds the `Authorization` header of a client, whose two parts are encoded as in a form
/// first (RFC 6749, section 2.3.1).
fn basic(client_id: &str, client_secret: &str) -> String {
    let encode =
        |text: &str| -> String { url::form_urlencoded::byte_serialize(text.as_bytes()).collect() };
    let pair = format!("{}:{}", encode(client_id), encode(client_secret));

    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(pair)
    )
}

/// What an ID token and the userinfo endpoint say about somebody.
#[derive(Default, serde::Deserialize)]
struct Claims {
    /// Who signed it.
    #[serde(default)]
    iss: String,

    /// What the provider calls the person.
    #[serde(default)]
    sub: String,

    /// Whom it is for.
    #[serde(default)]
    aud: Audience,

    /// Which client asked for it.
    #[serde(default)]
    azp: Option<String>,

    /// When it ends.
    #[serde(default)]
    exp: i64,

    /// When it was made.
    #[serde(default)]
    iat: i64,

    /// When the person signed in there.
    #[serde(default)]
    auth_time: Option<i64>,

    /// The secret of the try.
    #[serde(default)]
    nonce: String,

    /// Their address.
    #[serde(default)]
    email: Option<String>,

    /// Whether the address is proven to be theirs. Some providers send it as a text.
    #[serde(default)]
    email_verified: serde_json::Value,

    /// Their name.
    #[serde(default)]
    name: Option<String>,

    /// The name they go by.
    #[serde(default)]
    preferred_username: Option<String>,
}

/// The `aud` of a token: a text, or a list of them.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Audience {
    /// One.
    One(String),

    /// Any number.
    Many(Vec<String>),
}

/// A token without an audience is for nobody.
impl Default for Audience {
    fn default() -> Self {
        Self::Many(Vec::new())
    }
}

/// Provides asking for a client.
impl Audience {
    /// Tells whether a token is for a client, and whether for it alone.
    fn has(&self, client_id: &str) -> (bool, bool) {
        match self {
            Self::One(one) => (one == client_id, true),
            Self::Many(many) => (many.iter().any(|one| one == client_id), many.len() == 1),
        }
    }
}

/// Signs somebody in at an `OpenID` Connect provider.
async fn finish_openid(
    line: Line<'_>,
    client_secret: &str,
    attempt: &Attempt,
    callback: &Callback,
    now: i64,
) -> Result<Person> {
    let provider = line.provider;
    let document = line
        .directory
        .discover(line.calls, &provider.issuer)
        .await?;

    check_issuer(&document, callback)?;

    let methods = document.token_endpoint_auth_methods_supported.as_ref();
    let uses_basic =
        methods.is_none_or(|methods| methods.iter().any(|method| method == "client_secret_basic"));
    let tokens = exchange(
        line,
        client_secret,
        attempt,
        &callback.code,
        &document.token_endpoint,
        uses_basic,
    )
    .await?;

    let id_token = tokens.id_token.as_deref();
    let id_token = id_token.ok_or(Error::Refused("sent no ID token"))?;
    let mut claims = read_id_token(id_token).ok_or(Error::Refused("sent no readable ID token"))?;

    check_claims(&claims, &document.issuer, &provider.client_id, attempt, now)?;

    if let (None, Some(endpoint), Some(token)) = (
        &claims.email,
        &document.userinfo_endpoint,
        &tokens.access_token,
    ) {
        let more = user_info(line.calls, endpoint, token).await?;

        // The specification asks for this check: another subject would be another person.
        if more.sub != claims.sub {
            return Err(Error::Refused("sent the profile of somebody else"));
        }

        claims.email = more.email;
        claims.email_verified = more.email_verified;
        claims.name = claims.name.or(more.name);
        claims.preferred_username = claims.preferred_username.or(more.preferred_username);
    }

    person_of(claims)
}

/// Checks that an answer comes from the provider the browser was sent to (RFC 9207).
fn check_issuer(document: &Document, callback: &Callback) -> Result<()> {
    match &callback.iss {
        Some(issuer) if *issuer == document.issuer => Ok(()),
        None if !document.authorization_response_iss_parameter_supported => Ok(()),
        _ => Err(Error::Refused("is not the one the answer comes from")),
    }
}

/// Reads the claims of an ID token, without its signature: see the module.
fn read_id_token(token: &str) -> Option<Claims> {
    let mut parts = token.split('.');
    let (_, claims, _) = (parts.next()?, parts.next()?, parts.next()?);
    let claims = secret::decode(claims)?;

    serde_json::from_slice(&claims).ok()
}

/// Checks every claim that says whether an ID token is for this client, this try and now.
fn check_claims(
    claims: &Claims,
    issuer: &str,
    client_id: &str,
    attempt: &Attempt,
    now: i64,
) -> Result<()> {
    let (is_for_us, is_for_us_alone) = claims.aud.has(client_id);
    let asked_by_us = claims
        .azp
        .as_ref()
        .map_or(is_for_us_alone, |azp| azp == client_id);

    // The person signed in there before they were sent, although they had to do it again.
    let is_stale = claims
        .auth_time
        .is_some_and(|moment| moment < attempt.started_at - LEEWAY);

    let refusal = [
        (claims.iss != issuer, "sent the ID token of another issuer"),
        (!is_for_us, "sent an ID token for another client"),
        (
            !asked_by_us,
            "sent an ID token that another client asked for",
        ),
        (
            claims.exp <= now - LEEWAY,
            "sent an ID token that has expired",
        ),
        (
            claims.iat > now + LEEWAY,
            "sent an ID token from the future",
        ),
        (
            claims.nonce != attempt.nonce,
            "sent the ID token of another login",
        ),
        (
            attempt.asks_again && is_stale,
            "did not ask the person to sign in again",
        ),
    ];

    match refusal.iter().find(|(is_wrong, _)| *is_wrong) {
        Some((_, reason)) => Err(Error::Refused(reason)),
        None => Ok(()),
    }
}

/// Asks the userinfo endpoint about the person of a token.
async fn user_info(calls: &outbound::Client, endpoint: &str, token: &str) -> Result<Claims> {
    let request =
        outbound::Request::get(endpoint).header(header::AUTHORIZATION, format!("Bearer {token}"));

    Ok(calls.send(request).await?.success()?.json()?)
}

/// Turns checked claims into a person.
fn person_of(claims: Claims) -> Result<Person> {
    if claims.sub.is_empty() || claims.sub.chars().count() > MAX_SUBJECT {
        return Err(Error::Refused("did not say who the person is"));
    }

    let is_verified = match &claims.email_verified {
        serde_json::Value::Bool(is_verified) => *is_verified,
        serde_json::Value::String(text) => text == "true",
        _ => false,
    };
    let name = claims.name.or(claims.preferred_username);

    Ok(describe(claims.sub, claims.email, is_verified, name))
}

/// Puts a person together from what a provider said, and leaves out what makes no sense.
fn describe(
    subject: String,
    email: Option<String>,
    is_verified: bool,
    name: Option<String>,
) -> Person {
    let email = email.and_then(|email| user::normalize_email(&email).ok());
    let name = name.and_then(|name| user::normalize_name(&name, true).ok());
    let name = name.unwrap_or_default();
    let label = email.clone().unwrap_or_else(|| {
        if name.is_empty() {
            subject.clone()
        } else {
            name.clone()
        }
    });

    Person {
        subject,
        email: email.filter(|_| is_verified),
        name,
        label,
    }
}

/// A user of GitHub.
#[derive(serde::Deserialize)]
struct GithubUser {
    /// The number of the account. The name of one can change hands, the number cannot.
    id: u64,

    /// The name of the account.
    login: String,

    /// The name of the person.
    #[serde(default)]
    name: Option<String>,
}

/// An address of a user of GitHub.
#[derive(serde::Deserialize)]
struct GithubEmail {
    /// The address.
    email: String,

    /// Whether it is the one GitHub writes to.
    primary: bool,

    /// Whether it is proven to be theirs.
    verified: bool,
}

/// Signs somebody in at GitHub.
async fn finish_github(
    line: Line<'_>,
    client_secret: &str,
    attempt: &Attempt,
    callback: &Callback,
) -> Result<Person> {
    let site = line.provider.issuer.as_str();
    let api = if site == provider::GITHUB {
        "https://api.github.com".to_owned()
    } else {
        format!("{site}/api/v3")
    };

    let endpoint = format!("{site}/login/oauth/access_token");
    let tokens = exchange(
        line,
        client_secret,
        attempt,
        &callback.code,
        &endpoint,
        false,
    )
    .await?;
    let token = tokens.access_token;
    let token = token.ok_or(Error::Refused("sent no access token"))?;
    let ask = |path: &str| {
        outbound::Request::get(format!("{api}{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::ACCEPT, "application/vnd.github+json")
    };

    let user: GithubUser = line.calls.send(ask("/user")).await?.success()?.json()?;
    let answer = line.calls.send(ask("/user/emails")).await?;

    // Without the scope for them there are no addresses, and the account still signs in.
    let emails: Vec<GithubEmail> = if answer.status.is_success() {
        answer.json()?
    } else {
        Vec::new()
    };
    let primary = emails.into_iter().find(|email| email.primary);
    let is_verified = primary.as_ref().is_some_and(|email| email.verified);
    let name = user.name.filter(|name| !name.trim().is_empty());

    Ok(describe(
        user.id.to_string(),
        primary.map(|email| email.email),
        is_verified,
        name.or(Some(user.login)),
    ))
}
