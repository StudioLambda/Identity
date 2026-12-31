//! Signing in with an email address and a password, or with a passkey.
//!
//! `GET /login` shows the form, and `POST /login` checks it and starts a session. The
//! page works without JavaScript: it is a plain form.
//!
//! [`federated`] is the login with an account at a provider.
//!
//! A passkey is the exception, because a browser hands one only to a script. The script asks
//! `POST /login/passkey/options` for a challenge and posts the answer to `POST /login/passkey`
//! in a form that stays hidden without it. A passkey is two factors, the device and what
//! unlocks it, so this login has no second page.
//!
//! An unknown address, a wrong password and a disabled user all get the same answer after
//! the same work, so the page tells nobody which addresses have an account.
//!
//! A user with a second factor gets no session for the password. The browser gets a
//! [`Pending`] login in a sealed cookie and goes on to `/login/totp`, which asks for a code
//! and only then starts the session. The cookie opens nothing else, so half a login is
//! worth nothing. It is not a row, because the store would replicate and clean up one for
//! every password.

use std::time::Duration;

use axum::extract;
use axum::http;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing;

use crate::config;
use crate::connection;
use crate::event;
use crate::limiter;
use crate::metric;
use crate::page;
use crate::passkey;
use crate::password;
use crate::secret;
use crate::server;
use crate::session;
use crate::sign_up;
use crate::store;
use crate::throttle;
use crate::totp;
use crate::user;

pub mod federated;

/// The path of the login page.
pub const PATH: &str = "/login";

/// What the page says when the login failed, whatever the reason.
pub const FAILED: &str = "The email address or the password is not right.";

/// The path of the page that asks for the second factor.
pub const TOTP_PATH: &str = "/login/totp";

/// What the second page says when the code was refused, whatever the reason.
pub const CODE_FAILED: &str =
    "That code did not work. Each code works once, and after several wrong ones you have to wait.";

/// The path the answer of a passkey is posted to.
pub const PASSKEY_PATH: &str = "/login/passkey";

/// The path that hands out the challenge for a passkey.
pub const PASSKEY_OPTIONS_PATH: &str = "/login/passkey/options";

/// What the page says when a passkey was refused, whatever the reason.
pub const PASSKEY_FAILED: &str = "That passkey did not work. Try again, or use your password.";

/// How long a user has to enter the code after the password.
pub const PENDING_TTL: Duration = Duration::from_mins(5);

/// The name of the cookie of a login that waits for its second factor.
pub const PENDING_COOKIE: &str = "__Host-identity-login";

/// The name of that cookie on an issuer without TLS.
pub const INSECURE_PENDING_COOKIE: &str = "identity-login";

/// The context the cookie is sealed under, so nothing else that is sealed passes for one.
const PENDING_CONTEXT: &str = "login:pending";

/// How the user of a password alone signed in, in the values of RFC 8176.
const PASSWORD_ONLY: &[&str] = &["pwd"];

/// How the user of a password and a code signed in.
const PASSWORD_AND_CODE: &[&str] = &["pwd", "otp", "mfa"];

/// How somebody signed in whom a provider vouches for. RFC 8176 has no value for it, and `fed`
/// is what others say.
const PROVIDER_ONLY: &[&str] = &["fed"];

/// How the user of a provider and a code signed in. What the provider says about its own second
/// factor does not count.
const PROVIDER_AND_CODE: &[&str] = &["fed", "otp", "mfa"];

/// The login form.
#[derive(serde::Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one shows a part of the page, and none excludes another"
)]
struct LoginPage<'a> {
    /// The message above the form, when the last try failed.
    error: Option<&'a str>,

    /// The value of the hidden CSRF field.
    csrf: &'a str,

    /// The address typed at the last try, so it does not have to be typed again.
    email: &'a str,

    /// Where to send the browser after the login, or empty.
    return_to: &'a str,

    /// Whether this deployment can have passkeys, so the page offers them.
    has_passkeys: bool,

    /// Whether a link to set a new password can be sent by email.
    can_recover: bool,

    /// Whether people make accounts on their own here.
    can_sign_up: bool,

    /// Whether somebody who is signed in has to do it again.
    reauth: bool,

    /// The other ways in.
    providers: Vec<federated::Button>,
}

/// The form that asks for a code of the authenticator app.
#[derive(serde::Serialize)]
struct TotpPage<'a> {
    /// The name of the person, or nothing.
    name: &'a str,

    /// The address of the person.
    email: &'a str,

    /// The message above the form, when the last code failed.
    error: Option<&'a str>,

    /// The value of the hidden CSRF field.
    csrf: &'a str,

    /// Where to send the browser after the login, or empty.
    return_to: &'a str,
}

/// What a signed-in user sees when there is nowhere to send them.
#[derive(serde::Serialize)]
struct SignedInPage<'a> {
    /// The name of the person, or nothing.
    name: &'a str,

    /// The address of the user.
    email: &'a str,
}

/// The query of `GET /login`.
#[derive(Debug, serde::Deserialize)]
struct Query {
    /// Where to send the browser after the login: a path on this server.
    #[serde(default)]
    return_to: String,

    /// Set by a request that needs a new login: the form shows even to a browser that is
    /// signed in.
    #[serde(default)]
    reauth: String,
}

/// The fields of the login form.
#[derive(serde::Deserialize)]
struct Form {
    /// The hidden CSRF field.
    #[serde(default)]
    csrf: String,

    /// The address the person typed.
    #[serde(default)]
    email: String,

    /// The password the person typed.
    #[serde(default)]
    password: String,

    /// Set when the page asked for a new login, so that it still does after a mistake.
    #[serde(default)]
    reauth: String,

    /// Where to send the browser after the login.
    #[serde(default)]
    return_to: String,
}

/// The fields of the form that asks for a code.
#[derive(serde::Deserialize)]
struct CodeForm {
    /// The hidden CSRF field.
    #[serde(default)]
    csrf: String,

    /// The code the person typed: of the app, or a recovery code.
    #[serde(default)]
    code: String,

    /// Where to send the browser after the login.
    #[serde(default)]
    return_to: String,
}

/// The form the script asks for a challenge with.
#[derive(serde::Deserialize)]
struct ChallengeForm {
    /// The CSRF field of the page.
    #[serde(default)]
    csrf: String,
}

/// The fields of the form that answers with a passkey.
#[derive(serde::Deserialize)]
struct PasskeyForm {
    /// The hidden CSRF field.
    #[serde(default)]
    csrf: String,

    /// The id of the challenge.
    #[serde(default)]
    ceremony: String,

    /// What the browser answered, in JSON.
    #[serde(default)]
    credential: String,

    /// Set when the page asked for a new login, so that it still does after a mistake.
    #[serde(default)]
    reauth: String,

    /// Where to send the browser after the login.
    #[serde(default)]
    return_to: String,
}

/// A challenge for a passkey, for the script of the page.
#[derive(serde::Serialize)]
struct Challenge {
    /// The id to send back with the answer.
    id: String,

    /// The options for `navigator.credentials.get`.
    options: serde_json::Value,
}

/// A login whose first step was right and whose second factor is missing.
#[derive(Debug, PartialEq, Eq)]
struct Pending {
    /// The user who signs in.
    user_id: String,

    /// When the first step was checked, in Unix seconds.
    checked_at: i64,

    /// What the first step was, as [`Proof::mark`] writes it.
    mark: String,
}

/// Turns a pending login into its cookie and back.
impl Pending {
    /// Returns the name of the cookie for this deployment.
    fn cookie_name(settings: &config::Settings) -> &'static str {
        if session::is_secure(settings) {
            PENDING_COOKIE
        } else {
            INSECURE_PENDING_COOKIE
        }
    }

    /// Builds the `Set-Cookie` value that carries this login, sealed under the master key,
    /// so the browser can neither read nor change it and any instance can finish it.
    fn cookie(&self, settings: &config::Settings) -> secret::Result<String> {
        let plain = format!("{} {} {}", self.checked_at, self.user_id, self.mark);
        let sealed = secret::seal(&settings.master_key, PENDING_CONTEXT, plain.as_bytes())?;
        let value = secret::encode(&sealed);

        Ok(set_cookie(settings, &value, PENDING_TTL.as_secs()))
    }

    /// Reads the login of a request, if it has one that is not older than [`PENDING_TTL`].
    fn from_headers(
        settings: &config::Settings,
        headers: &http::HeaderMap,
        now: i64,
    ) -> Option<Self> {
        let value = session::read_cookie(headers, Self::cookie_name(settings))?;
        let sealed = secret::decode(value)?;
        let opened = secret::open(&settings.master_key, PENDING_CONTEXT, &sealed).ok()?;
        let plain = std::str::from_utf8(opened.expose()).ok()?;
        let (checked_at, rest) = plain.split_once(' ')?;
        let (user_id, mark) = rest.split_once(' ')?;
        let checked_at: i64 = checked_at.parse().ok()?;
        let age = u64::try_from(now.saturating_sub(checked_at)).unwrap_or_default();

        (age < PENDING_TTL.as_secs()).then(|| Self {
            user_id: user_id.to_owned(),
            checked_at,
            mark: mark.to_owned(),
        })
    }

    /// Returns the account of this login, or `None` when it was disabled, or when what the
    /// first step proved is worth nothing by now: a password that was just replaced, or an
    /// account at a provider that was just disconnected.
    async fn account(&self, store: &store::Store) -> Result<Option<Account>, page::Error> {
        let Some(credentials) = user::find_credentials_by_id(store, &self.user_id).await? else {
            return Ok(None);
        };

        let connections = connection::list(store, &self.user_id).await?;
        let connected = connections.into_iter().map(Proof::Connection);
        let password = credentials.password_hash.map(Proof::Password);
        let proof = password
            .into_iter()
            .chain(connected)
            .find(|proof| proof.mark() == self.mark);
        let user = credentials.user;

        Ok(proof
            .filter(|_| !user.is_disabled())
            .map(|proof| Account { user, proof }))
    }
}

/// What the first step of a login proved.
enum Proof {
    /// The password that has this hash. The session starts only while the user still has it.
    Password(String),

    /// An account at a provider.
    Connection(connection::Connection),
}

/// Provides what the rest of the login makes of the first step.
impl Proof {
    /// Returns what the pending login keeps of it. It says nothing about the password.
    fn mark(&self) -> String {
        match self {
            Self::Password(hash) => secret::Digest::of(hash).to_hex(),
            Self::Connection(connection) => format!("connection:{}", connection.id),
        }
    }

    /// Describes the login that this proof starts, with a second factor or without.
    fn login(self, user_id: String, has_code: bool) -> session::Login {
        match (self, has_code) {
            (Self::Password(hash), false) => {
                session::Login::new(user_id, PASSWORD_ONLY.iter().copied()).password_hash(hash)
            }
            (Self::Password(hash), true) => {
                session::Login::new(user_id, PASSWORD_AND_CODE.iter().copied()).password_hash(hash)
            }
            (Self::Connection(_), false) => {
                session::Login::new(user_id, PROVIDER_ONLY.iter().copied())
            }
            (Self::Connection(_), true) => {
                session::Login::new(user_id, PROVIDER_AND_CODE.iter().copied())
            }
        }
    }

    /// Returns the id of the provider, for the audit log.
    fn provider_id(&self) -> Option<String> {
        match self {
            Self::Password(_) => None,
            Self::Connection(connection) => Some(connection.provider_id.clone()),
        }
    }
}

/// An account that passed the first step.
pub(crate) struct Account {
    /// Whose account it is.
    user: user::User,

    /// What the first step proved.
    proof: Proof,
}

/// Provides the way in with a password.
impl Account {
    /// Takes the account of these credentials, or `None` when it is disabled or has no
    /// password.
    fn of(credentials: user::Credentials) -> Option<Self> {
        let user = credentials.user;
        let proof = Proof::Password(credentials.password_hash?);

        (!user.is_disabled()).then_some(Self { user, proof })
    }
}

/// Builds the `Set-Cookie` value of the pending login. With a `max_age` of zero the browser
/// forgets it.
fn set_cookie(settings: &config::Settings, value: &str, max_age: u64) -> String {
    let name = Pending::cookie_name(settings);
    let secure = if session::is_secure(settings) {
        "; Secure"
    } else {
        ""
    };

    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
}

/// Adds a cookie to a response.
fn append_cookie(response: &mut axum::response::Response, cookie: &str) {
    // Every cookie here is made of a name, base 64 and attributes, so it is a valid value.
    if let Ok(cookie) = http::HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
}

/// Returns the address of `path` that keeps the destination of the login, when it has one.
pub(crate) fn with_destination(path: &str, return_to: &str) -> String {
    let Some(destination) = page::local_destination(return_to) else {
        return path.to_owned();
    };

    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", destination)
        .finish();

    format!("{path}?{query}")
}

/// Returns the login routes, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::login::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route(PATH, routing::get(show).post(submit))
        .route(TOTP_PATH, routing::get(show_totp).post(submit_totp))
        .route(PASSKEY_OPTIONS_PATH, routing::post(passkey_options))
        .route(PASSKEY_PATH, routing::post(submit_passkey))
        .merge(federated::routes())
}

/// What the login page shows again after a try that failed.
#[derive(Default)]
struct Retry<'a> {
    /// The message above the form.
    error: Option<&'a str>,

    /// The address typed at the last try.
    email: &'a str,

    /// Where the browser goes after the login, checked by [`page::local_destination`].
    return_to: &'a str,

    /// Whether somebody who is signed in has to do it again.
    reauth: bool,
}

/// Builds the login page.
async fn login_page(
    state: &server::State,
    status: http::StatusCode,
    csrf: &str,
    retry: Retry<'_>,
) -> Result<axum::response::Response, page::Error> {
    let after = federated::After {
        return_to: retry.return_to,
        reauth: retry.reauth,
    };
    let page = LoginPage {
        error: retry.error,
        csrf,
        email: retry.email,
        return_to: retry.return_to,
        has_passkeys: passkey::is_available(state.settings()),
        can_recover: state.mailer().is_on(),
        can_sign_up: sign_up::is_possible(state).await?,
        reauth: retry.reauth,
        providers: federated::buttons(state.store(), &after).await?,
    };

    page::show(status, "login", &page)
}

/// Answers `GET /login`: the form, or for a browser that is signed in already, the place
/// it was going to.
async fn show(
    extract::State(state): extract::State<server::State>,
    extract::Query(query): extract::Query<Query>,
    headers: http::HeaderMap,
) -> Result<axum::response::Response, page::Error> {
    let settings = state.settings();
    let current = session::from_headers(state.store(), settings, &headers, store::now()).await?;

    if let Some(current) = current.filter(|_| query.reauth.is_empty()) {
        return signed_in(&state, &current, &query.return_to).await;
    }

    let csrf = page::Csrf::issue(settings, &headers)?;
    let return_to = page::local_destination(&query.return_to).unwrap_or_default();
    let retry = Retry {
        return_to,
        reauth: !query.reauth.is_empty(),
        ..Retry::default()
    };
    let page = login_page(&state, http::StatusCode::OK, csrf.field(), retry).await?;

    Ok(csrf.attach(page))
}

/// Sends a signed-in browser on to its destination, or shows who is signed in.
async fn signed_in(
    state: &server::State,
    current: &session::Session,
    return_to: &str,
) -> Result<axum::response::Response, page::Error> {
    if let Some(destination) = page::local_destination(return_to) {
        return Ok(page::see_other(destination));
    }

    let found = user::find(state.store(), &current.user_id).await?;
    let (name, email) = found.map_or_default(|user| (user.name, user.email));

    let page = SignedInPage {
        name: &name,
        email: &email,
    };

    page::show(http::StatusCode::OK, "signed-in", &page)
}

/// Answers `POST /login`: checks the form, the address and the password, and starts a
/// session.
async fn submit(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<Form>,
) -> Result<axum::response::Response, page::Error> {
    let settings = state.settings();

    if let Err(refusal) = page::check_post(settings, &headers, &form.csrf) {
        return Ok(refusal.into_response());
    }

    let Some(passed) = attempt(&state, &form.email, &form.password, &address).await? else {
        let return_to = page::local_destination(&form.return_to).unwrap_or_default();
        let retry = Retry {
            error: Some(FAILED),
            email: &form.email,
            return_to,
            reauth: !form.reauth.is_empty(),
        };

        return login_page(&state, http::StatusCode::UNAUTHORIZED, &form.csrf, retry).await;
    };

    let Passed { account, ticket } = passed;
    let email = &account.user.email;

    // The failures before this try stay counted until the whole login is done. Otherwise
    // someone who knows the password could sign in with it between two guesses of the code,
    // and never wait.
    if totp::is_required(state.store(), &account.user.id).await? {
        throttle::release(state.store(), email, &ticket).await?;

        return ask_for_code(settings, &account, &form.return_to);
    }

    throttle::clear(state.store(), email).await?;

    let browser = Browser::new(&headers, &address);
    let login = account.proof.login(account.user.id, false);

    finish(&state, &browser, login, &form.return_to).await
}

/// Sends the browser on to the second page, with the pending login in a cookie.
fn ask_for_code(
    settings: &config::Settings,
    account: &Account,
    return_to: &str,
) -> Result<axum::response::Response, page::Error> {
    let pending = Pending {
        user_id: account.user.id.clone(),
        checked_at: store::now(),
        mark: account.proof.mark(),
    };
    let cookie = pending.cookie(settings)?;
    let mut response = page::see_other(&with_destination(TOTP_PATH, return_to));

    append_cookie(&mut response, &cookie);

    Ok(response)
}

/// The browser that signs in.
struct Browser<'a> {
    /// The headers of its request, with its cookies.
    headers: &'a http::HeaderMap,

    /// The address it came from, empty when it is not known.
    address: &'a str,

    /// The provider that vouches for the person, for the audit log.
    provider_id: Option<String>,
}

/// Provides the constructor.
impl<'a> Browser<'a> {
    /// Describes the browser of a request.
    fn new(headers: &'a http::HeaderMap, address: &'a str) -> Self {
        Self {
            headers,
            address,
            provider_id: None,
        }
    }

    /// Names the provider that vouches for the person, when one does.
    fn vouched_for_by(mut self, provider_id: Option<String>) -> Self {
        self.provider_id = provider_id;

        self
    }
}

/// Someone who made an account a moment ago, in this request.
pub(crate) struct Newcomer {
    /// The id of the user.
    pub(crate) user_id: String,

    /// The hash of the password they just chose.
    pub(crate) password_hash: String,
}

/// Signs in someone who just chose their password, and sends the browser on. They would only
/// type it again.
pub(crate) async fn welcome(
    state: &server::State,
    headers: &http::HeaderMap,
    address: &str,
    newcomer: Newcomer,
    return_to: &str,
) -> Result<axum::response::Response, page::Error> {
    let browser = Browser::new(headers, address);
    let login = session::Login::new(newcomer.user_id, PASSWORD_ONLY.iter().copied())
        .password_hash(newcomer.password_hash);

    finish(state, &browser, login, return_to).await
}

/// Starts the session of a login that passed every check, and sends the browser on.
///
/// When the account was disabled or got another password during the login, there is no
/// session, and the browser goes back to the first page.
async fn finish(
    state: &server::State,
    browser: &Browser<'_>,
    login: session::Login,
    return_to: &str,
) -> Result<axum::response::Response, page::Error> {
    let settings = state.settings();
    let headers = browser.headers;
    let now = store::now();

    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok());
    let mut login = login
        .user_agent(user_agent.unwrap_or_default())
        .address(browser.address);

    // The other apps of the same person stay signed in. Those of somebody else do not.
    if let Some(previous) = session::from_headers(state.store(), settings, headers, now).await? {
        if previous.user_id == login.user_id() {
            login = login.continues(previous.id);
        } else {
            session::revoke(state.store(), &previous.id).await?;
        }
    }

    let started = match session::start(state.store(), settings, &login, now).await {
        Ok(started) => started,
        Err(session::Error::Outdated) => {
            state.metrics().count_login(metric::Login::Failed);

            return Ok(page::see_other(&with_destination(PATH, return_to)));
        }
        Err(error) => return Err(error.into()),
    };

    let user_id = started.session.user_id.as_str();
    let mut entry = event::Entry::new(event::Kind::LoginSucceeded)
        .actor(user_id)
        .subject(user_id)
        .address(browser.address)
        .detail("session_id", started.session.id.as_str());

    if let Some(provider_id) = &browser.provider_id {
        entry = entry.detail("provider_id", provider_id.as_str());
    }

    event::record(state.store(), entry).await;

    state.metrics().count_login(metric::Login::Succeeded);

    // On the way back to a client the answer is a page that sends the browser on, not a
    // redirect: see `page::forward`.
    let mut response = match page::local_destination(return_to) {
        Some(destination) => page::forward(destination)?,
        None => page::see_other(PATH),
    };

    append_cookie(&mut response, &session::cookie(settings, &started.token));

    Ok(response)
}

/// Answers `GET /login/totp`: the form for the code, or for a browser with no pending login,
/// the first page.
async fn show_totp(
    extract::State(state): extract::State<server::State>,
    extract::Query(query): extract::Query<Query>,
    headers: http::HeaderMap,
) -> Result<axum::response::Response, page::Error> {
    let settings = state.settings();

    let Some(pending) = Pending::from_headers(settings, &headers, store::now()) else {
        return Ok(page::see_other(&with_destination(PATH, &query.return_to)));
    };

    let account = pending.account(state.store()).await?;
    let (name, email) = account.map_or_default(|account| (account.user.name, account.user.email));

    let csrf = page::Csrf::issue(settings, &headers)?;
    let form = TotpPage {
        name: &name,
        email: &email,
        error: None,
        csrf: csrf.field(),
        return_to: page::local_destination(&query.return_to).unwrap_or_default(),
    };

    Ok(csrf.attach(page::show(http::StatusCode::OK, "totp", &form)?))
}

/// Answers `POST /login/totp`: checks the form, the pending login and the code, and starts a
/// session.
async fn submit_totp(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<CodeForm>,
) -> Result<axum::response::Response, page::Error> {
    let settings = state.settings();

    if let Err(refusal) = page::check_post(settings, &headers, &form.csrf) {
        return Ok(refusal.into_response());
    }

    let account = match Pending::from_headers(settings, &headers, store::now()) {
        Some(pending) => pending.account(state.store()).await?,
        None => None,
    };

    let Some(Account { user, proof }) = account else {
        return Ok(page::see_other(&with_destination(PATH, &form.return_to)));
    };

    if !attempt_code(&state, &user, &form.code, &address).await? {
        let page = TotpPage {
            name: &user.name,
            email: &user.email,
            error: Some(CODE_FAILED),
            csrf: &form.csrf,
            return_to: page::local_destination(&form.return_to).unwrap_or_default(),
        };

        return page::show(http::StatusCode::UNAUTHORIZED, "totp", &page);
    }

    let browser = Browser::new(&headers, &address).vouched_for_by(proof.provider_id());
    let login = proof.login(user.id, true);
    let mut response = finish(&state, &browser, login, &form.return_to).await?;

    append_cookie(&mut response, &set_cookie(settings, "", 0));

    Ok(response)
}

/// Answers `POST /login/passkey/options`: a new challenge, for a form this browser was shown.
async fn passkey_options(
    extract::State(state): extract::State<server::State>,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<ChallengeForm>,
) -> Result<axum::response::Response, page::Error> {
    let settings = state.settings();

    if let Err(refusal) = page::check_post(settings, &headers, &form.csrf) {
        return Ok(refusal.into_response());
    }

    if !passkey::is_available(settings) {
        return Ok(no_passkeys());
    }

    let ceremony = passkey::start_login(state.store(), settings, store::now()).await?;
    let challenge = Challenge {
        id: ceremony.id,
        options: ceremony.options,
    };

    Ok(axum::Json(challenge).into_response())
}

/// Builds the answer of a deployment that cannot have passkeys.
fn no_passkeys() -> axum::response::Response {
    let message = "This server does not sign anyone in with a passkey.";

    page::notice(http::StatusCode::NOT_FOUND, "No passkeys here", message)
}

/// Answers `POST /login/passkey`: checks the form and the answer, and starts a session.
///
/// Failures are not counted against an account: there is no signature to guess, and until it
/// is right nobody knows whose account it would be.
async fn submit_passkey(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<PasskeyForm>,
) -> Result<axum::response::Response, page::Error> {
    let settings = state.settings();

    if let Err(refusal) = page::check_post(settings, &headers, &form.csrf) {
        return Ok(refusal.into_response());
    }

    if !passkey::is_available(settings) {
        return Ok(no_passkeys());
    }

    let Some(login) = check_passkey(&state, &form).await? else {
        let entry = event::Entry::new(event::Kind::LoginFailed).address(address);
        let retry = Retry {
            error: Some(PASSKEY_FAILED),
            email: "",
            return_to: page::local_destination(&form.return_to).unwrap_or_default(),
            reauth: !form.reauth.is_empty(),
        };

        state.metrics().count_login(metric::Login::Failed);
        event::record(state.store(), entry).await;

        return login_page(&state, http::StatusCode::UNAUTHORIZED, &form.csrf, retry).await;
    };

    let browser = Browser::new(&headers, &address);
    let methods = login.methods();
    let login = session::Login::new(login.user_id, methods);

    finish(&state, &browser, login, &form.return_to).await
}

/// Returns who the answer of a passkey signs in, or `None` when it is not right or the user
/// is disabled.
async fn check_passkey(
    state: &server::State,
    form: &PasskeyForm,
) -> Result<Option<passkey::Login>, page::Error> {
    // The form is empty when the script got no challenge.
    let Ok(credential) = serde_json::from_str(&form.credential) else {
        return Ok(None);
    };

    let (store, settings) = (state.store(), state.settings());
    let answer = passkey::Answer::new(form.ceremony.as_str(), credential);

    let Some(login) = passkey::finish_login(store, settings, answer, store::now()).await? else {
        return Ok(None);
    };

    let user = user::find(store, &login.user_id).await?;

    Ok(user.filter(|user| !user.is_disabled()).map(|_| login))
}

/// Makes one try at the code, under the same limit as the password, and returns whether it
/// was right.
///
/// A code has only a million values, so the try is counted before it is made. Requests that
/// arrive together see different counts, and all but the first are refused: a burst gets one
/// guess, not one for each request.
async fn attempt_code(
    state: &server::State,
    user: &user::User,
    code: &str,
    address: &str,
) -> Result<bool, page::Error> {
    let gate = throttle::check(state.store(), &user.email, store::now()).await?;

    let throttle::Gate::Open(before) = gate else {
        state.metrics().count_login(metric::Login::Locked);

        return Ok(false);
    };

    let count = throttle::fail(state.store(), &user.email, store::now()).await?;

    let is_alone = count.failures == before.failures + 1;
    let (store, settings) = (state.store(), state.settings());

    if is_alone && totp::accept(store, settings, &user.id, code, store::now()).await? {
        throttle::clear(store, &user.email).await?;

        return Ok(true);
    }

    state.metrics().count_login(metric::Login::Failed);
    record_failure(store, &user.email, Some(&user.id), address, count).await;

    Ok(false)
}

/// A try whose password was right.
struct Passed {
    /// The account the password belongs to.
    account: Account,

    /// The try, which is counted as failed until the caller says otherwise.
    ticket: throttle::Ticket,
}

/// Makes one try to sign in, under the limit on failed logins of the account, and
/// returns the account, or `None`. The try is counted before the password is looked at, and
/// the caller takes it back or forgets every failure: see [`throttle::claim`].
///
/// An account that has to wait is refused like a wrong password, with the same work and
/// the same words. Every failure is counted, also for an address nobody has, so the limit
/// tells nothing about who has an account.
async fn attempt(
    state: &server::State,
    email: &str,
    password: &str,
    address: &str,
) -> Result<Option<Passed>, page::Error> {
    // An address that is none belongs to no account, and there is nothing to count.
    let Ok(account) = user::normalize_email(email) else {
        state.metrics().count_login(metric::Login::Failed);
        authenticate(state, email, password).await?;

        return Ok(None);
    };

    let claim = throttle::claim(state.store(), &account, store::now()).await?;

    let throttle::Claim::Granted(ticket) = claim else {
        state.passwords().verify(password, None).await?;
        state.metrics().count_login(metric::Login::Locked);

        if let throttle::Claim::Crowded(count) = claim {
            record_failure_of(state.store(), &account, address, count).await?;
        }

        return Ok(None);
    };

    let Some(account) = authenticate(state, email, password).await? else {
        state.metrics().count_login(metric::Login::Failed);
        record_failure_of(state.store(), &account, address, ticket.count).await?;

        return Ok(None);
    };

    Ok(Some(Passed { account, ticket }))
}

/// Records a failed login that was counted, for an account that is known by its address. The
/// event names the user, if the account has one, and not the address: it may be a password
/// in the wrong field.
pub(crate) async fn record_failure_of(
    store: &store::Store,
    account: &str,
    address: &str,
    count: throttle::Count,
) -> Result<(), page::Error> {
    let user = user::find_by_email(store, account).await?;
    let user_id = user.as_ref().map(|user| user.id.as_str());

    record_failure(store, account, user_id, address, count).await;

    Ok(())
}

/// Records a failed login that was counted, and the lock of the account when it is the one
/// that locks it.
async fn record_failure(
    store: &store::Store,
    account: &str,
    user_id: Option<&str>,
    address: &str,
    count: throttle::Count,
) {
    let about = |kind| {
        let entry = event::Entry::new(kind).address(address);

        match user_id {
            Some(id) => entry.subject(id),
            None => entry,
        }
    };

    event::record(store, about(event::Kind::LoginFailed)).await;

    if count.failures == throttle::LOCK_AFTER {
        tracing::warn!(account, "an account is locked after too many failed logins");
        event::record(store, about(event::Kind::AccountLocked)).await;
    }
}

/// Returns the account an address and a password belong to, or `None`.
///
/// Whatever the outcome, one password hash is computed: against the hash of the user, or
/// against a decoy when there is no such user or no password. A disabled user is refused
/// after that work, not before it.
pub(crate) async fn authenticate(
    state: &server::State,
    email: &str,
    password: &str,
) -> Result<Option<Account>, page::Error> {
    let found = user::find_credentials(state.store(), email).await?;
    let stored = found
        .as_ref()
        .and_then(|credentials| credentials.password_hash.as_deref());
    let verdict = state.passwords().verify(password, stored).await?;
    let account = found.and_then(Account::of);

    let Some(account) = account.filter(|_| verdict.is_match()) else {
        return Ok(None);
    };

    if verdict == password::Verdict::MatchNeedsRehash {
        return Ok(Some(upgrade_hash(state, account, password).await));
    }

    Ok(Some(account))
}

/// Stores the password again, hashed at the current cost, and returns the account with the
/// hash it has now. A failure only delays the upgrade to the next login, so it is logged and
/// the login goes on.
async fn upgrade_hash(state: &server::State, account: Account, password: &str) -> Account {
    let hash = match state.passwords().hash(password).await {
        Ok(hash) => hash,
        Err(error) => {
            tracing::warn!(error = %error, "hashing a password again failed");

            return account;
        }
    };

    // Only a password brings somebody here.
    let Proof::Password(old) = &account.proof else {
        return account;
    };

    let id = &account.user.id;
    let stored = user::upgrade_password_hash(state.store(), id, old, &hash, store::now()).await;

    match stored {
        Ok(true) => Account {
            proof: Proof::Password(hash),
            ..account
        },
        Ok(false) => account,
        Err(error) => {
            tracing::warn!(error = %error, "storing an upgraded password hash failed");

            account
        }
    }
}
