//! People who make an account on their own, where the deployment lets them.
//!
//! - [`Policy`] says who can: nobody, whoever has an address at one of some domains, or
//!   everyone. It is in the settings, which fixes it, or administrators choose it.
//!   [`current`] reads it and [`change`] writes it.
//! - `GET, POST /sign-up` asks for an address and has a link sent to it. The answer is the
//!   same whether or not the address has an account, and goes out before any work that depends
//!   on it.
//! - `GET, POST /sign-up/{token}` is the page behind the link. It asks for a name and a
//!   password, and only then is there a user, so nobody fills the store with made-up people.
//!
//! It needs a mail server, because only a message proves whose address it is.

use std::str::FromStr;
use std::time::Duration;

use axum::extract;
use axum::http;
use axum::response::IntoResponse;
use axum::routing;
use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::config;
use crate::event;
use crate::limiter;
use crate::login;
use crate::mail;
use crate::page;
use crate::password;
use crate::quota;
use crate::secret;
use crate::server;
use crate::store;
use crate::user;

/// The path of the page that asks for an address.
pub const PATH: &str = "/sign-up";

/// What the path of every link starts with. The token follows.
pub(crate) const LINK_PREFIX: &str = "/sign-up/";

/// How long a link can be used: one hour, because the person is waiting for it.
pub const TTL: Duration = Duration::from_hours(1);

/// How many domains a policy can name.
const MAX_DOMAINS: usize = 100;

/// How many messages an address can get, by whoever asks.
const MESSAGES: quota::Quota = quota::Quota {
    most: 3,
    window: Duration::from_hours(1),
};

/// Why a policy or a sign-up could not be read or written.
///
/// # Examples
///
/// ```
/// use identity::secret;
/// use identity::sign_up;
///
/// let error = sign_up::Error::from(secret::Error::Malformed);
///
/// assert!(matches!(error, sign_up::Error::Secret(_)));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The system gave no random bytes for a token.
    #[error(transparent)]
    Secret(#[from] secret::Error),

    /// The store refused a statement or could not be reached.
    #[error("reading or writing a sign-up")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// Who can make an account.
///
/// # Examples
///
/// ```
/// use identity::sign_up;
///
/// assert_eq!(sign_up::Mode::Closed.as_str(), "closed");
/// ```
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = SignUpMode)]
pub enum Mode {
    /// Only people who are invited.
    Closed,

    /// Anyone with an address at one of the domains.
    Domains,

    /// Anyone with an address.
    Open,
}

/// Provides the name of each mode.
impl Mode {
    /// Returns the name in the store and in the API.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::sign_up::Mode::Open.as_str(), "open");
    /// ```
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Domains => "domains",
            Self::Open => "open",
        }
    }

    /// Reads the name in the store. The table accepts no other, and what cannot be read opens
    /// nothing.
    fn parse(text: &str) -> Self {
        match text {
            "domains" => Self::Domains,
            "open" => Self::Open,
            _ => Self::Closed,
        }
    }
}

/// What is wrong with the domains of a policy.
///
/// # Examples
///
/// ```
/// use identity::sign_up;
///
/// let error = sign_up::Policy::domains(["@example.com"]).unwrap_err();
///
/// assert!(error.to_string().contains("@example.com"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidDomains {
    /// This is no domain.
    #[error("`{0}` is not a domain, such as `example.com`")]
    Domain(String),

    /// There is none, so nobody could make an account.
    #[error("needs at least one domain")]
    Missing,

    /// There are more than a policy can name.
    #[error("takes at most 100 domains")]
    TooMany,
}

/// Who can make an account in a deployment. The default is nobody.
///
/// # Examples
///
/// ```
/// use identity::sign_up;
///
/// let policy: sign_up::Policy = "example.com, example.org".parse()?;
///
/// assert!(policy.admits("ada@example.org"));
/// assert!(!policy.admits("ada@mail.example.org"));
/// # Ok::<(), sign_up::InvalidDomains>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Who can.
    mode: Mode,

    /// The domains, in lowercase. They stay when the mode is another one, so that turning the
    /// mode back finds them.
    domains: Vec<String>,
}

/// Nobody can make an account until somebody decides otherwise.
impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: Mode::Closed,
            domains: Vec::new(),
        }
    }
}

/// Provides building a policy and asking it.
impl Policy {
    /// Creates a policy of a mode, which keeps the domains whatever the mode is.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidDomains`] for a text that is no domain, for too many of them, and for
    /// none when the mode needs one.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::sign_up;
    ///
    /// let policy = sign_up::Policy::new(sign_up::Mode::Open, ["example.com"])?;
    ///
    /// assert!(policy.admits("ada@anywhere.example"));
    /// # Ok::<(), sign_up::InvalidDomains>(())
    /// ```
    pub fn new(
        mode: Mode,
        domains: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> std::result::Result<Self, InvalidDomains> {
        let mut domains = domains
            .into_iter()
            .map(|domain| normalize_domain(domain.as_ref()))
            .collect::<std::result::Result<Vec<_>, _>>()?;

        domains.sort();
        domains.dedup();

        if domains.is_empty() && mode == Mode::Domains {
            return Err(InvalidDomains::Missing);
        }

        if domains.len() > MAX_DOMAINS {
            return Err(InvalidDomains::TooMany);
        }

        Ok(Self { mode, domains })
    }

    /// Lets everyone with an address at one of these domains in.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidDomains`] as [`Policy::new`] does.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(identity::sign_up::Policy::domains(["example.com"]).is_ok());
    /// ```
    pub fn domains(
        domains: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> std::result::Result<Self, InvalidDomains> {
        Self::new(Mode::Domains, domains)
    }

    /// Lets everyone in.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(identity::sign_up::Policy::open().admits("ada@example.com"));
    /// ```
    pub fn open() -> Self {
        Self {
            mode: Mode::Open,
            domains: Vec::new(),
        }
    }

    /// Returns who can make an account.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::sign_up;
    ///
    /// assert_eq!(sign_up::Policy::default().mode(), sign_up::Mode::Closed);
    /// ```
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Returns the domains, also when the mode does not ask for them.
    ///
    /// # Examples
    ///
    /// ```
    /// let policy = identity::sign_up::Policy::domains(["Example.com"])?;
    ///
    /// assert_eq!(policy.listed(), ["example.com"]);
    /// # Ok::<(), identity::sign_up::InvalidDomains>(())
    /// ```
    pub fn listed(&self) -> &[String] {
        &self.domains
    }

    /// Tells whether someone with this address can make an account. The address must be
    /// normalized, see [`user::normalize_email`].
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(!identity::sign_up::Policy::default().admits("ada@example.com"));
    /// ```
    pub fn admits(&self, email: &str) -> bool {
        let domain = email.split_once('@').map(|(_, domain)| domain);

        match self.mode {
            Mode::Closed => false,
            Mode::Domains => self
                .domains
                .iter()
                .any(|listed| Some(listed.as_str()) == domain),
            Mode::Open => true,
        }
    }
}

/// Reads the setting: `closed`, `open`, or domains with commas or spaces in between.
impl FromStr for Policy {
    type Err = InvalidDomains;

    fn from_str(text: &str) -> std::result::Result<Self, InvalidDomains> {
        match text.trim() {
            "closed" => Ok(Self::default()),
            "open" => Ok(Self::open()),
            text => {
                let domains = text.split([',', ' ', '\n']).filter(|part| !part.is_empty());

                Self::domains(domains)
            }
        }
    }
}

/// Checks a domain, and returns it as it is in an address.
fn normalize_domain(text: &str) -> std::result::Result<String, InvalidDomains> {
    let domain = text.trim().to_lowercase();
    let is_part = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|character| character.is_alphanumeric() || character == '-')
    };

    if domain.len() <= 253 && domain.contains('.') && domain.split('.').all(is_part) {
        Ok(domain)
    } else {
        Err(InvalidDomains::Domain(text.trim().to_owned()))
    }
}

/// Reads a policy from a row of `mode, domains`.
impl From<&mut hiqlite::Row<'_>> for Policy {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        let mode: String = row.get("mode");
        let domains: String = row.get("domains");

        Self {
            mode: Mode::parse(&mode),
            domains: domains.lines().map(str::to_owned).collect(),
        }
    }
}

/// Returns the policy of a deployment: the one in the settings, or the one that
/// administrators chose.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, settings: &identity::config::Settings)
/// # -> Result<(), identity::sign_up::Error> {
/// let policy = identity::sign_up::current(store, settings).await?;
///
/// println!("sign-up is {}", policy.mode().as_str());
/// # Ok(())
/// # }
/// ```
pub async fn current(store: &store::Store, settings: &config::Settings) -> Result<Policy> {
    if let Some(policy) = &settings.sign_up {
        return Ok(policy.clone());
    }

    let query = sql!("SELECT mode, domains FROM sign_up_policy WHERE id = 1");
    let stored = store
        .client()
        .query_map_optional(query, params!())
        .await
        .map_err(Error::Store)?;

    Ok(stored.unwrap_or_default())
}

/// Stores the policy that an administrator chose. Every page has it from its next request on.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::sign_up::Error> {
/// use identity::sign_up;
///
/// sign_up::change(store, &sign_up::Policy::open()).await?;
/// # Ok(())
/// # }
/// ```
pub async fn change(store: &store::Store, policy: &Policy) -> Result<()> {
    let update = sql!("UPDATE sign_up_policy SET mode = ?1, domains = ?2 WHERE id = 1");
    let parameters = params!(policy.mode.as_str(), policy.domains.join("\n"));
    let updated = store.client().execute(update, parameters).await;

    updated.map(|_| ()).map_err(Error::Store)
}

/// Returns the policy as it works now. Without a mail server nobody can prove an address, so
/// nobody can make an account.
async fn in_force(state: &server::State) -> Result<Policy> {
    if !state.mailer().is_on() {
        return Ok(Policy::default());
    }

    current(state.store(), state.settings()).await
}

/// Tells whether anyone at all can make an account now.
pub(crate) async fn is_possible(state: &server::State) -> Result<bool> {
    Ok(in_force(state).await?.mode != Mode::Closed)
}

/// Someone who asked for an account.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, token: &str) -> Result<(), identity::sign_up::Error> {
/// let found = identity::sign_up::find(store, token, identity::store::now()).await?;
///
/// if let Some(request) = found {
///     println!("{} is waiting", request.email);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The address that the link went to.
    pub email: String,

    /// Where the browser goes with the new account, or an empty text.
    pub return_to: String,

    /// The moment the link stops working, in Unix seconds.
    pub expires_at: i64,
}

/// Reads a request from a row of `email, return_to, expires_at`.
impl From<&mut hiqlite::Row<'_>> for Request {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            email: row.get("email"),
            return_to: row.get("return_to"),
            expires_at: row.get("expires_at"),
        }
    }
}

/// Makes a link for an address, and closes the one before it. The address must be normalized,
/// see [`user::normalize_email`].
///
/// # Errors
///
/// Returns [`Error::Secret`] when the system has no randomness, and [`Error::Store`] when the
/// write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::sign_up::Error> {
/// use identity::sign_up;
///
/// let token = sign_up::issue(store, "ada@example.com", "", identity::store::now()).await?;
/// # let _ = token;
/// # Ok(())
/// # }
/// ```
pub async fn issue(
    store: &store::Store,
    email: &str,
    return_to: &str,
    now: i64,
) -> Result<secret::Token> {
    let token = secret::Token::generate()?;
    let lifetime = i64::try_from(TTL.as_secs()).unwrap_or(i64::MAX);
    let close = sql!("DELETE FROM sign_ups WHERE email = ?1");

    let insert = sql!(
        "INSERT INTO sign_ups (token_digest, email, return_to, expires_at)
        VALUES (?1, ?2, ?3, ?4)"
    );

    let parameters = params!(
        token.digest().to_hex(),
        email.to_owned(),
        return_to.to_owned(),
        now.saturating_add(lifetime)
    );

    let batch = vec![(close, params!(email.to_owned())), (insert, parameters)];
    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;

    for outcome in outcomes {
        outcome.map_err(Error::Store)?;
    }

    Ok(token)
}

/// Returns who asked for the link with this token, when it can still be used.
///
/// The local copy answers first, and a miss is asked again through the leader.
///
/// # Errors
///
/// Returns [`Error::Store`] when a read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::sign_up::Error> {
/// let found = identity::sign_up::find(store, "not a token", identity::store::now()).await?;
///
/// assert_eq!(found, None);
/// # Ok(())
/// # }
/// ```
pub async fn find(store: &store::Store, token: &str, now: i64) -> Result<Option<Request>> {
    if token.len() != secret::TOKEN_LENGTH {
        return Ok(None);
    }

    let digest = secret::Digest::of(token).to_hex();
    let query = sql!("SELECT email, return_to, expires_at FROM sign_ups WHERE token_digest = ?1");
    let local = store
        .client()
        .query_map_optional(query, params!(digest.clone()))
        .await;

    let found: Option<Request> = match local.map_err(Error::Store)? {
        Some(request) => Some(request),
        None => store
            .client()
            .query_consistent_map(query, params!(digest), hiqlite::ReadPolicy::ReadIndex)
            .await
            .map_err(Error::Store)?
            .into_iter()
            .next(),
    };

    Ok(found.filter(|request| now < request.expires_at))
}

/// Makes the user of a link and uses the link up. Returns the id of the user, or `None` when
/// the link was used, has expired, or somebody has the address by now.
///
/// The user is in no group, and their address is verified. The name must be normalized, see
/// [`user::normalize_name`].
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, token: &str, hash: &str)
/// # -> Result<(), identity::sign_up::Error> {
/// use identity::sign_up;
///
/// let id = sign_up::complete(store, token, "Ada", hash, identity::store::now()).await?;
///
/// println!("the new user is {id:?}");
/// # Ok(())
/// # }
/// ```
pub async fn complete(
    store: &store::Store,
    token: &str,
    name: &str,
    password_hash: &str,
    now: i64,
) -> Result<Option<String>> {
    let digest = secret::Digest::of(token).to_hex();
    let id = uuid::Uuid::now_v7().to_string();

    let create = sql!(
        "INSERT INTO users
            (id, email, name, email_verified, password_hash, created_at, updated_at)
        SELECT ?1, email, ?3, 1, ?4, ?5, ?5 FROM sign_ups
        WHERE token_digest = ?2 AND expires_at > ?5
            AND NOT EXISTS (SELECT 1 FROM users WHERE users.email = sign_ups.email)"
    );

    let use_up = sql!("DELETE FROM sign_ups WHERE token_digest = ?1");

    let parameters = params!(
        id.clone(),
        digest.clone(),
        name.to_owned(),
        password_hash.to_owned(),
        now
    );

    let batch = vec![(create, parameters), (use_up, params!(digest))];
    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let created = outcomes
        .into_iter()
        .next()
        .transpose()
        .map_err(Error::Store)?;

    Ok((created == Some(1)).then_some(id))
}

/// The page that asks for an address.
#[derive(serde::Serialize)]
struct SignUpPage<'a> {
    /// What is wrong with the address of the last try, if anything.
    error: Option<&'a str>,

    /// The CSRF field.
    csrf: &'a str,

    /// The address of the last try.
    email: &'a str,

    /// Where the browser goes with the new account.
    return_to: &'a str,

    /// The domains of the addresses that can, or nothing when all can.
    domains: &'a [String],
}

/// The page behind the link.
#[derive(serde::Serialize)]
struct CreateAccountPage<'a> {
    /// What is wrong with the last try, if anything.
    error: Option<&'a str>,

    /// The CSRF field.
    csrf: &'a str,

    /// The address of the link itself, which the form posts back to.
    action: &'a str,

    /// The address of the new account.
    email: &'a str,

    /// The name of the last try.
    name: &'a str,

    /// The fewest characters the password may have.
    minimum: usize,
}

/// The query of `GET /sign-up`.
#[derive(serde::Deserialize)]
struct Query {
    /// Where the browser goes with the new account.
    #[serde(default)]
    return_to: String,
}

/// The fields of the form with the address.
#[derive(serde::Deserialize)]
struct AddressForm {
    /// The CSRF field.
    #[serde(default)]
    csrf: String,

    /// The address.
    #[serde(default)]
    email: String,

    /// Where the browser goes with the new account.
    #[serde(default)]
    return_to: String,
}

/// The fields of the form behind the link.
#[derive(serde::Deserialize)]
struct AccountForm {
    /// The CSRF field.
    #[serde(default)]
    csrf: String,

    /// The name of the person.
    #[serde(default)]
    name: String,

    /// The password they chose.
    #[serde(default)]
    password: String,
}

/// Returns the routes of the pages.
///
/// # Examples
///
/// ```
/// let routes = identity::sign_up::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route(PATH, routing::get(show).post(submit))
        .route("/sign-up/{token}", routing::get(open).post(create))
}

/// The page of a deployment where nobody can make an account.
fn closed() -> axum::response::Response {
    page::notice(
        http::StatusCode::NOT_FOUND,
        "Ask for an invitation",
        "Only an administrator makes accounts here.",
    )
}

/// The page for a link that cannot be used, whatever the reason.
fn gone() -> axum::response::Response {
    page::notice(
        http::StatusCode::NOT_FOUND,
        "This link does not work",
        "It was used or has expired. Sign up again to get a new one.",
    )
}

/// Answers `GET /sign-up`: the form for the address.
async fn show(
    extract::State(state): extract::State<server::State>,
    extract::Query(query): extract::Query<Query>,
    headers: http::HeaderMap,
) -> std::result::Result<axum::response::Response, page::Error> {
    let policy = in_force(&state).await?;

    if policy.mode == Mode::Closed {
        return Ok(closed());
    }

    let csrf = page::Csrf::issue(state.settings(), &headers)?;
    let form = SignUpPage {
        error: None,
        csrf: csrf.field(),
        email: "",
        return_to: page::local_destination(&query.return_to).unwrap_or_default(),
        domains: domains_to_show(&policy),
    };

    Ok(csrf.attach(page::show(http::StatusCode::OK, "sign-up", &form)?))
}

/// Returns the domains that a person has to know of.
fn domains_to_show(policy: &Policy) -> &[String] {
    match policy.mode {
        Mode::Domains => &policy.domains,
        Mode::Closed | Mode::Open => &[],
    }
}

/// Answers `POST /sign-up`: the same for every address that can have an account.
async fn submit(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<AddressForm>,
) -> std::result::Result<axum::response::Response, page::Error> {
    let policy = in_force(&state).await?;

    if policy.mode == Mode::Closed {
        return Ok(closed());
    }

    if let Err(refusal) = page::check_post(state.settings(), &headers, &form.csrf) {
        return Ok(refusal.into_response());
    }

    let return_to = page::local_destination(&form.return_to).unwrap_or_default();
    let email = user::normalize_email(&form.email).ok();

    let Some(email) = email.filter(|email| policy.admits(email)) else {
        let page = SignUpPage {
            error: Some("This address cannot have an account here."),
            csrf: &form.csrf,
            email: &form.email,
            return_to,
            domains: domains_to_show(&policy),
        };

        return page::show(http::StatusCode::UNPROCESSABLE_ENTITY, "sign-up", &page);
    };

    if !mail::may_ask(&state, &address, store::now()).await? {
        return Ok(mail::asked_too_often());
    }

    // The answer does not wait for this, so how long it takes says nothing.
    tokio::spawn(invite(state, email, return_to.to_owned()));

    Ok(page::notice(
        http::StatusCode::OK,
        "Look at your email",
        "Open the link we sent you to finish your account.",
    ))
}

/// Sends the message for an address, and logs what went wrong.
async fn invite(state: server::State, email: String, return_to: String) {
    if let Err(error) = try_invite(state, email, &return_to).await {
        let cause = std::error::Error::source(&error);

        tracing::error!(error = %error, cause = ?cause, "sending a sign-up link failed");
    }
}

/// Sends a link, or tells the person that they have an account already. An address that had
/// enough messages, and one of a disabled user, get none.
async fn try_invite(
    state: server::State,
    email: String,
    return_to: &str,
) -> std::result::Result<(), page::Error> {
    let now = store::now();

    if !quota::take(state.store(), &format!("sign-up:{email}"), MESSAGES, now).await? {
        return Ok(());
    }

    let found = user::find_by_email(state.store(), &email).await?;

    if found.as_ref().is_some_and(user::User::is_disabled) {
        return Ok(());
    }

    let message = if found.is_some() {
        mail::Message::HasAccount(format!("{}{}", state.settings().issuer, login::PATH))
    } else {
        let token = issue(state.store(), &email, return_to, now).await?;
        let link = format!("{}{PATH}/{}", state.settings().issuer, token.expose());

        mail::Message::SignUp(link)
    };

    let letter = mail::Letter {
        user_id: found.map(|user| user.id),
        to: email,
        message,
    };

    mail::send_later(state, letter).await;

    Ok(())
}

/// Returns who asked for a link, when it can be used and the policy still admits them.
async fn request_of(state: &server::State, token: &str) -> Result<Option<Request>> {
    let policy = in_force(state).await?;
    let found = find(state.store(), token, store::now()).await?;

    Ok(found.filter(|request| policy.admits(&request.email)))
}

/// Answers `GET /sign-up/{token}`: the form for the name and the password.
async fn open(
    extract::State(state): extract::State<server::State>,
    extract::Path(token): extract::Path<String>,
    headers: http::HeaderMap,
) -> std::result::Result<axum::response::Response, page::Error> {
    let Some(request) = request_of(&state, &token).await? else {
        return Ok(gone());
    };

    let csrf = page::Csrf::issue(state.settings(), &headers)?;
    let action = format!("{PATH}/{token}");
    let form = CreateAccountPage {
        error: None,
        csrf: csrf.field(),
        action: &action,
        email: &request.email,
        name: "",
        minimum: password::min_length(false),
    };

    Ok(csrf.attach(page::show(http::StatusCode::OK, "create-account", &form)?))
}

/// Answers `POST /sign-up/{token}`: makes the user, signs them in and sends them on.
async fn create(
    extract::State(state): extract::State<server::State>,
    extract::Path(token): extract::Path<String>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<AccountForm>,
) -> std::result::Result<axum::response::Response, page::Error> {
    if let Err(refusal) = page::check_post(state.settings(), &headers, &form.csrf) {
        return Ok(refusal.into_response());
    }

    let Some(request) = request_of(&state, &token).await? else {
        return Ok(gone());
    };

    let name = match check(&form) {
        Ok(name) => name,
        Err(error) => {
            let action = format!("{PATH}/{token}");
            let page = CreateAccountPage {
                error: Some(&error),
                csrf: &form.csrf,
                action: &action,
                email: &request.email,
                name: &form.name,
                minimum: password::min_length(false),
            };

            return page::show(
                http::StatusCode::UNPROCESSABLE_ENTITY,
                "create-account",
                &page,
            );
        }
    };

    let hash = state.passwords().hash(&form.password).await?;
    let created = complete(state.store(), &token, &name, &hash, store::now()).await?;

    let Some(user_id) = created else {
        return Ok(gone());
    };

    let entry = event::Entry::new(event::Kind::UserCreated)
        .actor(user_id.as_str())
        .subject(user_id.as_str())
        .address(address.as_str())
        .detail("sign_up", true);

    event::record(state.store(), entry).await;

    let newcomer = login::Newcomer {
        user_id,
        password_hash: hash,
    };

    login::welcome(&state, &headers, &address, newcomer, &request.return_to).await
}

/// Checks what the person typed. Returns their name, or what is wrong as a sentence.
fn check(form: &AccountForm) -> std::result::Result<String, String> {
    let name = user::normalize_name(&form.name, false)
        .map_err(|_| "Tell us your name, in at most 200 characters.".to_owned())?;

    password::check(&form.password, false)
        .map_err(|weakness| page::sentence(&weakness.to_string()))?;

    Ok(name)
}
