//! Signing in with an account at a provider, such as Google or GitHub.
//!
//! - `GET /login/with/{provider}` sends the browser to the provider. It is a link and not a
//!   form, because the policy of our pages lets no form end at another origin.
//! - `GET /login/with/{provider}/callback` is where the provider sends it back. Each provider
//!   has a callback of its own, so an answer of one cannot pass for another.
//!
//! What has to be remembered in between is a [`Trip`] in a sealed cookie, as the pending login
//! is, so nothing is stored for a login that never comes back.
//!
//! A trip has a [`Goal`]. Usually it is a login. It can also accept an invite, or connect the
//! account to somebody who is signed in, which [`connect_url`] starts for the management API.

use axum::extract;
use axum::http;
use axum::response::IntoResponse;
use axum::routing;

use super::Account;
use super::Browser;
use super::Proof;
use crate::config;
use crate::connection;
use crate::event;
use crate::federation;
use crate::limiter;
use crate::link;
use crate::metric;
use crate::page;
use crate::provider;
use crate::secret;
use crate::server;
use crate::session;
use crate::store;
use crate::totp;
use crate::user;

/// How long somebody may take at the provider, in seconds. They may have to find a phone there.
const TRIP_TTL: i64 = 15 * 60;

/// How long the address that starts a connection works, in seconds.
const TICKET_TTL: i64 = 5 * 60;

/// The name of the cookie of a trip.
pub const COOKIE: &str = "__Host-identity-trip";

/// The name of that cookie on an issuer without TLS.
pub const INSECURE_COOKIE: &str = "identity-trip";

/// The context the cookie is sealed under.
const TRIP_CONTEXT: &str = "login:trip";

/// The context the ticket of a connection is sealed under.
const TICKET_CONTEXT: &str = "login:connect";

/// The longest destination that fits in the cookie next to the rest. A browser keeps 4096 bytes
/// for one.
const MAX_DESTINATION: usize = 2048;

/// What happens with the person who comes back.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
enum Goal {
    /// They sign in.
    Login,

    /// They accept the invite with this token.
    Invite(String),

    /// The account is connected to the user of this session.
    Connect(Ticket),
}

/// The right to connect an account, which the management API gives after it asked for the
/// password.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Ticket {
    /// The provider it is for.
    provider_id: String,

    /// The user who gets the connection.
    user_id: String,

    /// The session they asked from. Only its browser can use the ticket.
    session_id: String,

    /// Where the browser goes afterwards.
    return_to: String,

    /// When it was given, in Unix seconds.
    issued_at: i64,
}

/// A browser on its way to a provider and back.
#[derive(serde::Serialize, serde::Deserialize)]
struct Trip {
    /// The provider it was sent to.
    provider_id: String,

    /// The secrets of the try.
    attempt: federation::Attempt,

    /// What for.
    goal: Goal,

    /// Where the browser goes in the end, or an empty text.
    return_to: String,
}

/// Provides the cookie of a trip.
impl Trip {
    /// Returns the name of the cookie for this deployment.
    fn cookie_name(settings: &config::Settings) -> &'static str {
        if session::is_secure(settings) {
            COOKIE
        } else {
            INSECURE_COOKIE
        }
    }

    /// Reads the trip of a browser, unless it took too long.
    fn from_headers(
        settings: &config::Settings,
        headers: &http::HeaderMap,
        now: i64,
    ) -> Option<Self> {
        let value = session::read_cookie(headers, Self::cookie_name(settings))?;
        let trip: Self = open(settings, TRIP_CONTEXT, value)?;

        (now < trip.attempt.started_at + TRIP_TTL).then_some(trip)
    }
}

/// Seals a value as text that only this deployment can read.
fn seal(
    settings: &config::Settings,
    context: &str,
    value: &impl serde::Serialize,
) -> Result<String, page::Error> {
    let plain = serde_json::to_vec(value)?;
    let sealed = secret::seal(&settings.master_key, context, &plain)?;

    Ok(secret::encode(&sealed))
}

/// Opens what [`seal`] made, or returns `None` for anything else.
fn open<T: serde::de::DeserializeOwned>(
    settings: &config::Settings,
    context: &str,
    text: &str,
) -> Option<T> {
    let sealed = secret::decode(text)?;
    let opened = secret::open(&settings.master_key, context, &sealed).ok()?;

    serde_json::from_slice(opened.expose()).ok()
}

/// A button that leads to a provider.
#[derive(serde::Serialize)]
pub(crate) struct Button {
    /// The name of the provider.
    name: String,

    /// Where it leads.
    href: String,
}

/// What a button remembers for the login behind it.
pub(super) struct After<'a> {
    /// Where the browser goes after the login, or an empty text.
    pub(super) return_to: &'a str,

    /// Whether the provider has to ask the person again.
    pub(super) reauth: bool,
}

/// Returns the buttons of the login page.
pub(super) async fn buttons(
    store: &store::Store,
    after: &After<'_>,
) -> provider::Result<Vec<Button>> {
    let mut query = Vec::new();

    if !after.return_to.is_empty() {
        query.push(("return_to", after.return_to));
    }

    if after.reauth {
        query.push(("reauth", "1"));
    }

    buttons_with(store, &query).await
}

/// Returns the buttons of the page behind an invite.
pub(crate) async fn invite_buttons(
    store: &store::Store,
    token: &str,
) -> provider::Result<Vec<Button>> {
    buttons_with(store, &[("invite", token)]).await
}

/// Returns a button for every provider, with a query.
async fn buttons_with(
    store: &store::Store,
    query: &[(&str, &str)],
) -> provider::Result<Vec<Button>> {
    let providers = provider::all(store).await?;

    Ok(providers
        .into_iter()
        .map(|provider| Button {
            href: start_path(&provider.id, query),
            name: provider.choices.name,
        })
        .collect())
}

/// Returns the path that sends a browser to a provider.
fn start_path(provider_id: &str, query: &[(&str, &str)]) -> String {
    let path = format!("{}/with/{provider_id}", super::PATH);

    if query.is_empty() {
        return path;
    }

    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(query)
        .finish();

    format!("{path}?{query}")
}

/// Returns the address where the browser of a session connects an account at a provider. It
/// works for five minutes, in that browser alone.
pub(crate) fn connect_url(
    settings: &config::Settings,
    provider: &provider::Provider,
    session: &session::Session,
    return_to: &str,
) -> Result<String, page::Error> {
    let ticket = Ticket {
        provider_id: provider.id.clone(),
        user_id: session.user_id.clone(),
        session_id: session.id.clone(),
        return_to: return_to.to_owned(),
        issued_at: store::now(),
    };
    let ticket = seal(settings, TICKET_CONTEXT, &ticket)?;
    let path = start_path(&provider.id, &[("ticket", ticket.as_str())]);

    Ok(format!("{}{path}", settings.issuer))
}

/// Returns the routes of the login with a provider.
pub(super) fn routes() -> axum::Router<server::State> {
    axum::Router::new()
        .route("/login/with/{provider}", routing::get(start))
        .route("/login/with/{provider}/callback", routing::get(come_back))
}

/// The query of the start.
#[derive(serde::Deserialize)]
struct StartQuery {
    /// Where the browser goes after the login.
    #[serde(default)]
    return_to: String,

    /// Whether the provider has to ask the person again.
    #[serde(default)]
    reauth: String,

    /// The token of an invite to accept.
    #[serde(default)]
    invite: String,

    /// The right to connect the account, see [`connect_url`].
    #[serde(default)]
    ticket: String,
}

/// Builds the page for something that does not work any more.
fn start_again() -> axum::response::Response {
    page::notice(
        http::StatusCode::BAD_REQUEST,
        "This did not work",
        "It took too long, or another tab did the same. Start again.",
    )
}

/// Builds the page for a provider that nobody added, or that was deleted.
fn no_provider() -> axum::response::Response {
    page::notice(
        http::StatusCode::NOT_FOUND,
        "Nobody signs in here with that",
        "The provider was removed. Go back and choose another way.",
    )
}

/// Builds the page for a provider that did not do its part.
fn provider_failed(name: &str) -> axum::response::Response {
    page::notice(
        http::StatusCode::BAD_GATEWAY,
        &format!("{name} did not sign you in"),
        "Try again in a moment, or choose another way. If it goes on, tell your administrator.",
    )
}

/// Builds the page for somebody whom the provider knows and nobody here does.
fn no_account(name: &str) -> axum::response::Response {
    let message = format!(
        "Nobody here uses that {name} account. If you have an account here, sign in the way you \
        did before and connect it on your account page. If not, ask your administrator."
    );

    page::notice(
        http::StatusCode::FORBIDDEN,
        "You have no account here",
        &message,
    )
}

/// Builds the page for an account at a provider that belongs to another user. It does not say
/// to whom.
fn taken(name: &str) -> axum::response::Response {
    let message = format!("Sign out at {name} and use another account there.");

    page::notice(
        http::StatusCode::CONFLICT,
        "That account cannot be connected",
        &message,
    )
}

/// Decides what a trip is for, or returns `None` for an invite or a ticket that does not work.
async fn goal_of(
    state: &server::State,
    provider: &provider::Provider,
    query: &StartQuery,
    headers: &http::HeaderMap,
) -> Result<Option<Goal>, page::Error> {
    if !query.invite.is_empty() {
        let found = link::find(state.store(), &query.invite, store::now()).await?;
        let invite = found.filter(|link| link.purpose == link::Purpose::Invite);

        return Ok(invite.map(|_| Goal::Invite(query.invite.clone())));
    }

    if query.ticket.is_empty() {
        return Ok(Some(Goal::Login));
    }

    let now = store::now();
    let ticket: Option<Ticket> = open(state.settings(), TICKET_CONTEXT, &query.ticket);
    let ticket = ticket
        .filter(|ticket| ticket.provider_id == provider.id && now < ticket.issued_at + TICKET_TTL);

    let Some(ticket) = ticket else {
        return Ok(None);
    };

    Ok(is_own(state, &ticket, headers)
        .await?
        .then_some(Goal::Connect(ticket)))
}

/// Tells whether a browser is signed in with the session that a ticket was given to. Otherwise
/// somebody could have another person connect an account that is not theirs.
async fn is_own(
    state: &server::State,
    ticket: &Ticket,
    headers: &http::HeaderMap,
) -> Result<bool, page::Error> {
    let (store, settings) = (state.store(), state.settings());
    let current = session::from_headers(store, settings, headers, store::now()).await?;

    Ok(current.is_some_and(|session| {
        session.id == ticket.session_id && session.user_id == ticket.user_id
    }))
}

/// Answers `GET /login/with/{provider}`: sends the browser there.
async fn start(
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
    extract::Query(query): extract::Query<StartQuery>,
    headers: http::HeaderMap,
) -> Result<axum::response::Response, page::Error> {
    let settings = state.settings();

    let Some(provider) = provider::find(state.store(), &id).await? else {
        return Ok(no_provider());
    };

    let Some(goal) = goal_of(&state, &provider, &query, &headers).await? else {
        return Ok(start_again());
    };

    let return_to = page::local_destination(&query.return_to).unwrap_or_default();

    if return_to.len() > MAX_DESTINATION {
        return Ok(page::notice(
            http::StatusCode::BAD_REQUEST,
            "This app asks for too much",
            "Its request is too long to take along. Go back and sign in another way.",
        ));
    }

    let attempt = federation::Attempt::new(store::now(), !query.reauth.is_empty())?;
    let callback = provider.callback_url(settings);
    let line = federation::Line {
        calls: state.outbound(),
        directory: state.providers(),
        provider: &provider,
        callback: &callback,
    };

    let location = match federation::authorize_url(line, &attempt).await {
        Ok(location) => location,
        Err(error) => {
            log_failure(&provider, &error);

            return Ok(provider_failed(&provider.choices.name));
        }
    };

    let trip = Trip {
        provider_id: provider.id,
        attempt,
        goal,
        return_to: return_to.to_owned(),
    };
    let value = seal(settings, TRIP_CONTEXT, &trip)?;
    let mut response = page::see_other(&location);

    super::append_cookie(&mut response, &cookie(settings, &value, TRIP_TTL));

    Ok(response)
}

/// Builds the `Set-Cookie` value of a trip. With a `max_age` of zero the browser forgets it.
fn cookie(settings: &config::Settings, value: &str, max_age: i64) -> String {
    let name = Trip::cookie_name(settings);
    let secure = if session::is_secure(settings) {
        "; Secure"
    } else {
        ""
    };

    format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
}

/// Tells the operator why a provider did not work. The person only learns that it did not.
fn log_failure(provider: &provider::Provider, error: &federation::Error) {
    let cause = std::error::Error::source(error);

    tracing::warn!(
        error = %error,
        cause = ?cause,
        provider_id = %provider.id,
        "signing in with a provider failed",
    );
}

/// Answers `GET /login/with/{provider}/callback`: finds out who came back, and does what the
/// trip was for. The trip ends here, whatever comes of it.
async fn come_back(
    extract::State(state): extract::State<server::State>,
    extract::Path(id): extract::Path<String>,
    extract::Query(callback): extract::Query<federation::Callback>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
) -> Result<axum::response::Response, page::Error> {
    let settings = state.settings();
    let trip = Trip::from_headers(settings, &headers, store::now())
        .filter(|trip| trip.provider_id == id && trip.attempt.state == callback.state);

    // The cookie stays: an address that somebody else made must not end a trip that goes on.
    let Some(trip) = trip else {
        return Ok(start_again());
    };

    let browser = Browser::new(&headers, &address).vouched_for_by(Some(id.clone()));
    let mut response = match provider::find(state.store(), &id).await? {
        Some(provider) => arrive(&state, &browser, &provider, trip, &callback).await?,
        None => no_provider(),
    };

    super::append_cookie(&mut response, &cookie(settings, "", 0));

    Ok(response)
}

/// Asks the provider who came back, and goes on with the goal of the trip.
async fn arrive(
    state: &server::State,
    browser: &Browser<'_>,
    provider: &provider::Provider,
    trip: Trip,
    callback: &federation::Callback,
) -> Result<axum::response::Response, page::Error> {
    let settings = state.settings();

    // They changed their mind, so they are back where they chose.
    if callback.error == "access_denied" {
        return Ok(page::see_other(&origin_of(&trip)));
    }

    let own_callback = provider.callback_url(settings);
    let line = federation::Line {
        calls: state.outbound(),
        directory: state.providers(),
        provider,
        callback: &own_callback,
    };
    let opened = provider.client_secret(settings)?;
    let client_secret = String::from_utf8_lossy(opened.expose());
    let now = store::now();

    let finished = if callback.code.is_empty() {
        let reason = callback.error.chars().take(100).collect();

        Err(federation::Error::Declined(reason))
    } else {
        federation::finish(line, &client_secret, &trip.attempt, callback, now).await
    };

    let person = match finished {
        Ok(person) => person,
        Err(error) => {
            log_failure(provider, &error);
            state.metrics().count_login(metric::Login::Failed);

            return Ok(provider_failed(&provider.choices.name));
        }
    };

    match &trip.goal {
        Goal::Login => sign_in(state, browser, provider, &person, &trip.return_to).await,
        Goal::Invite(token) => accept_invite(state, browser, provider, &person, token).await,
        Goal::Connect(ticket) => connect(state, browser, provider, &person, ticket).await,
    }
}

/// Returns the page that a trip started from.
fn origin_of(trip: &Trip) -> String {
    match &trip.goal {
        Goal::Login => super::with_destination(super::PATH, &trip.return_to),
        Goal::Invite(token) => format!("{}{token}", link::PATH_PREFIX),
        Goal::Connect(ticket) => page::local_destination(&ticket.return_to)
            .unwrap_or(super::PATH)
            .to_owned(),
    }
}

/// Signs in the user who has this account at the provider, or finds or makes one if the
/// provider may.
async fn sign_in(
    state: &server::State,
    browser: &Browser<'_>,
    provider: &provider::Provider,
    person: &federation::Person,
    return_to: &str,
) -> Result<axum::response::Response, page::Error> {
    let store = state.store();
    let known = connection::find(store, &provider.id, &person.subject).await?;

    if known.is_none() {
        introduce(state, browser, provider, person).await?;
    }

    // Asked again, because two answers at once can introduce one person, and one of them did.
    let connection = match known {
        Some(connection) => Some(connection),
        None => connection::find(store, &provider.id, &person.subject).await?,
    };

    enter(state, browser, provider, connection, return_to).await
}

/// Gives somebody whom the provider knows and nobody here does a user, when the provider may:
/// the one with their address, or a new one.
async fn introduce(
    state: &server::State,
    browser: &Browser<'_>,
    provider: &provider::Provider,
    person: &federation::Person,
) -> Result<(), page::Error> {
    let (store, now) = (state.store(), store::now());

    // Without an address that the provider has verified there is nothing to go by.
    let Some(email) = &person.email else {
        return Ok(());
    };

    if provider.choices.trusts_email
        && connection::add_by_email(store, provider, person, email, now).await?
    {
        let added = connection::find(store, &provider.id, &person.subject).await?;
        if let Some(connection) = added {
            record_connection(state, browser, provider, &connection.user_id).await;
        }

        return Ok(());
    }

    if !provider.admits(email) {
        return Ok(());
    }

    if let Some(user_id) = connection::create_user(store, provider, person, email, now).await? {
        let entry = event::Entry::new(event::Kind::UserCreated)
            .actor(user_id.as_str())
            .subject(user_id.as_str())
            .address(browser.address)
            .detail("provider_id", provider.id.as_str());

        event::record(store, entry).await;
    }

    Ok(())
}

/// Notes in the audit log that an account was connected to a user.
async fn record_connection(
    state: &server::State,
    browser: &Browser<'_>,
    provider: &provider::Provider,
    user_id: &str,
) {
    let entry = event::Entry::new(event::Kind::ConnectionAdded)
        .actor(user_id)
        .subject(user_id)
        .address(browser.address)
        .detail("provider_id", provider.id.as_str());

    event::record(state.store(), entry).await;
}

/// Lets the user of a connection in. A second factor that they have here is still asked for.
async fn enter(
    state: &server::State,
    browser: &Browser<'_>,
    provider: &provider::Provider,
    connection: Option<connection::Connection>,
    return_to: &str,
) -> Result<axum::response::Response, page::Error> {
    let store = state.store();

    let Some(connection) = connection else {
        let entry = event::Entry::new(event::Kind::LoginFailed)
            .address(browser.address)
            .detail("provider_id", provider.id.as_str());

        state.metrics().count_login(metric::Login::Failed);
        event::record(store, entry).await;

        return Ok(no_account(&provider.choices.name));
    };

    // Through the leader when it is not here yet, because it may be a moment old.
    let found = user::find_fresh(store, &connection.user_id).await?;

    let Some(user) = found.filter(|user| !user.is_disabled()) else {
        let entry = event::Entry::new(event::Kind::LoginFailed)
            .subject(connection.user_id.as_str())
            .address(browser.address)
            .detail("provider_id", provider.id.as_str());

        state.metrics().count_login(metric::Login::Failed);
        event::record(store, entry).await;

        return Ok(no_account(&provider.choices.name));
    };

    connection::record_use(store, &connection.id, store::now()).await?;

    let account = Account {
        user,
        proof: Proof::Connection(connection),
    };

    if totp::is_required(store, &account.user.id).await? {
        return super::ask_for_code(state.settings(), &account, return_to);
    }

    let browser =
        Browser::new(browser.headers, browser.address).vouched_for_by(account.proof.provider_id());
    let login = account.proof.login(account.user.id, false);

    super::finish(state, &browser, login, return_to).await
}

/// Accepts an invite with the account in place of a password, and signs the person in.
async fn accept_invite(
    state: &server::State,
    browser: &Browser<'_>,
    provider: &provider::Provider,
    person: &federation::Person,
    token: &str,
) -> Result<axum::response::Response, page::Error> {
    let (store, now) = (state.store(), store::now());

    if !connection::accept_invite(store, token, provider, person, now).await? {
        let is_open = link::find(store, token, now).await?.is_some();

        // The invite still works, so it is the account that belongs to somebody.
        return Ok(if is_open {
            taken(&provider.choices.name)
        } else {
            link::gone()
        });
    }

    let connection = connection::find(store, &provider.id, &person.subject).await?;

    if let Some(connection) = &connection {
        record_connection(state, browser, provider, &connection.user_id).await;
    }

    enter(state, browser, provider, connection, "").await
}

/// Connects the account to somebody who is signed in, and sends the browser back.
async fn connect(
    state: &server::State,
    browser: &Browser<'_>,
    provider: &provider::Provider,
    person: &federation::Person,
    ticket: &Ticket,
) -> Result<axum::response::Response, page::Error> {
    if !is_own(state, ticket, browser.headers).await? {
        return Ok(start_again());
    }

    let (store, now) = (state.store(), store::now());

    if !connection::add(store, &ticket.user_id, provider, person, now).await? {
        return Ok(taken(&provider.choices.name));
    }

    record_connection(state, browser, provider, &ticket.user_id).await;

    let destination = page::local_destination(&ticket.return_to).unwrap_or(super::PATH);

    Ok(page::forward(destination)?.into_response())
}
