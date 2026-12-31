//! Clients that nobody registered (draft-ietf-oauth-client-id-metadata-document).
//!
//! The `client_id` of such a client is an address, and the document there says what the client
//! is called and where its logins return to. It is off until [`config::Settings::client_hosts`]
//! names a host, or `*` for every one. This is how the tools that people connect to their AI
//! assistants sign in.
//!
//! - [`resolve`] is what the authorization endpoint asks. It reads the document when it has to,
//!   and keeps the client as a row of `clients`, so everything after it is like for any other.
//! - [`read`] holds a document against the rules.
//! - [`touch`] remembers that a client is in use, for the cleanup.
//!
//! What such a client may do is little: sign people in with their consent, for the name, the
//! address, and the APIs that an administrator opened. It is public and never trusted. What an
//! administrator chose about it, its groups and the second factor, stays when the document changes.

use std::num::NonZeroU32;
use std::time::Duration;

use axum::http;
use axum::http::header;
use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::client;
use crate::config;
use crate::limiter;
use crate::outbound;
use crate::page;
use crate::server;
use crate::store;

/// The largest document that is read, in bytes.
pub const LARGEST: usize = 5 * 1024;

/// The longest address of a document, in bytes. It is stored with every login.
const LONGEST_ADDRESS: usize = 1024;

/// How often one address may have a document read, in a minute.
pub(crate) const READS_PER_MINUTE: NonZeroU32 = NonZeroU32::new(20).unwrap();

/// How long a document is kept when its server says nothing about it.
const USUAL_LIFE: Duration = Duration::from_hours(1);

/// The shortest a document is kept, whatever its server says.
const SHORTEST_LIFE: Duration = Duration::from_mins(5);

/// The longest a document is kept, whatever its server says.
const LONGEST_LIFE: Duration = Duration::from_hours(24);

/// How many clients that nobody agreed to are kept, the newest ones. One beyond it is read again
/// when somebody comes back with it, so a stranger who makes up clients cannot fill the store.
pub const MOST_UNUSED: i64 = 500;

/// How long a client that nobody uses is remembered. It comes back with its next login, but
/// people are asked for their consent again.
pub const FORGET_AFTER: Duration = Duration::from_hours(90 * 24);

/// The scopes that such a client may ask for, besides those of the APIs that are open to it.
const SCOPES: &str = "openid profile email offline_access";

/// Why a client that nobody registered cannot be used.
///
/// # Examples
///
/// ```
/// use identity::document;
///
/// let error = document::read(b"{}", "https://tool.example.com/client.json").unwrap_err();
///
/// assert!(matches!(error, document::Error::Invalid(_)));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The document breaks a rule, which the text names.
    #[error("the document of the client {0}")]
    Invalid(&'static str),

    /// The document could not be read.
    #[error("reading the document of the client")]
    Unreachable(#[source] outbound::Error),

    /// The address that asks had too many documents read.
    #[error("too many documents were read for this address")]
    Limited,

    /// The client could not be read or written.
    #[error(transparent)]
    Client(#[from] client::Error),

    /// The store refused a statement or could not be reached.
    #[error("writing a client that nobody registered")]
    Store(#[source] hiqlite::Error),
}

/// Provides telling a person about it.
impl Error {
    /// Returns our own page that says why the client cannot be used, or the error itself when
    /// the store failed. Nobody is sent to an address of such a client.
    pub(crate) fn explain(self) -> std::result::Result<axum::response::Response, page::Error> {
        let (status, message) = match &self {
            Self::Invalid(problem) => (
                http::StatusCode::BAD_REQUEST,
                format!(
                    "It describes itself at the address of its client_id, but the description {problem}. Only the makers of the app can change that."
                ),
            ),
            Self::Unreachable(cause) => {
                tracing::info!(error = %cause, "the document of a client cannot be read");

                (
                    http::StatusCode::BAD_GATEWAY,
                    "What the app says about itself could not be read from its address. Go back to it and try again in a while.".to_owned(),
                )
            }
            Self::Limited => (
                http::StatusCode::TOO_MANY_REQUESTS,
                "Too many apps were tried from your network. Try again in a minute.".to_owned(),
            ),
            Self::Client(_) | Self::Store(_) => return Err(self.into()),
        };

        Ok(page::notice(
            status,
            "This app cannot be used yet",
            &message,
        ))
    }
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// Tells whether a `client_id` is the address of a document. An id that an administrator chose
/// or that Identity made never has this form.
///
/// # Examples
///
/// ```
/// use identity::document;
///
/// assert!(document::is_address("https://tool.example.com/client.json"));
/// assert!(!document::is_address("wiki"));
/// ```
pub fn is_address(client_id: &str) -> bool {
    client_id.contains("://")
}

/// Who chose the host of an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Host {
    /// An administrator, by its name in the settings.
    Named,

    /// Whoever sent the request: the settings accept every host.
    Any,
}

/// Returns why the host of an address is accepted, or `None` when the address is none that a
/// client can have here.
fn host_of(settings: &config::Settings, address: &str) -> Option<Host> {
    let parsed = outbound::check(address, true).ok()?;
    let host = parsed.host_str()?;
    let hosts = &settings.client_hosts;
    let is_named = hosts.iter().any(|named| named == host);
    // An address with dots in its path or in another spelling is a second name for the same
    // document, and the parser writes it differently.
    let is_plain = parsed.as_str() == address && parsed.path() != "/";
    let is_ours = parsed.origin().ascii_serialization() == settings.issuer;

    if !is_plain || is_ours || address.len() > LONGEST_ADDRESS {
        return None;
    }

    if is_named {
        return Some(Host::Named);
    }

    let accepts_any = hosts.iter().any(|named| named == "*");

    (accepts_any && parsed.scheme() == "https").then_some(Host::Any)
}

/// Tells whether the settings accept a client: a registered one always, and one with an address
/// when its host is accepted. So taking a host out of the settings ends its clients.
pub(crate) fn is_accepted(settings: &config::Settings, client_id: &str) -> bool {
    !is_address(client_id) || host_of(settings, client_id).is_some()
}

/// The document of a client, with what is used of it (RFC 7591, section 2).
#[derive(serde::Deserialize)]
struct Metadata {
    /// The address of the document itself.
    client_id: String,

    /// What the client says it is called.
    client_name: Option<String>,

    /// Where its logins return to.
    #[serde(default)]
    redirect_uris: Vec<String>,

    /// How it proves itself. Only `none` is accepted.
    token_endpoint_auth_method: Option<String>,

    /// How it gets tokens.
    grant_types: Option<Vec<String>>,

    /// What it asks the authorization endpoint for.
    response_types: Option<Vec<String>>,

    /// A secret, which a public document cannot have.
    client_secret: Option<serde_json::Value>,
}

/// What a document says about a client, after every rule.
///
/// # Examples
///
/// ```
/// use identity::document;
///
/// let id = "https://tool.example.com/client.json";
/// let body = format!(r#"{{
///     "client_id": "{id}",
///     "client_name": "Tool",
///     "redirect_uris": ["http://127.0.0.1/callback"]
/// }}"#);
/// let described = document::read(body.as_bytes(), id)?;
///
/// assert_eq!(described.name, "Tool");
/// # Ok::<(), identity::document::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Described {
    /// What it says it is called, or its host when it says nothing that can be shown.
    pub name: String,

    /// The addresses its logins may return to, in order.
    pub redirect_uris: Vec<String>,

    /// Whether it may refresh its tokens.
    pub can_refresh: bool,
}

/// Holds the document of the client `address` against the rules, and returns what it says.
///
/// Redirect addresses that no client may have here are left out, such as those of an app with a
/// scheme of its own. A client with none left is refused.
///
/// # Errors
///
/// Returns [`Error::Invalid`] with the first rule that the document breaks.
///
/// # Examples
///
/// ```
/// use identity::document;
///
/// let body = br#"{ "client_id": "https://other.example.com/client.json" }"#;
///
/// assert!(document::read(body, "https://tool.example.com/client.json").is_err());
/// ```
pub fn read(body: &[u8], address: &str) -> Result<Described> {
    let invalid = |problem| Err(Error::Invalid(problem));

    let Ok(document) = serde_json::from_slice::<Metadata>(body) else {
        return invalid("is not JSON with the metadata of a client");
    };

    if document.client_id != address {
        return invalid("names another client_id than its own address");
    }

    let method = document.token_endpoint_auth_method.as_deref();

    if document.client_secret.is_some() || method.is_some_and(|method| method != "none") {
        return invalid("asks for a secret or a key: token_endpoint_auth_method must be none");
    }

    let responses = document.response_types.as_deref();

    if responses.is_some_and(|types| !types.iter().any(|name| name == "code")) {
        return invalid("does not use the code flow");
    }

    // RFC 7591 gives this one to a client that names none.
    let grants = document
        .grant_types
        .unwrap_or_else(|| vec!["authorization_code".to_owned()]);
    let has = |grant: client::Grant| grants.iter().any(|name| name == grant.as_str());

    if !has(client::Grant::AuthorizationCode) {
        return invalid("does not use the grant authorization_code");
    }

    let mut redirect_uris = document.redirect_uris;

    redirect_uris.retain(|uri| client::check_redirect_uri(uri).is_ok());
    redirect_uris.sort_unstable();
    redirect_uris.dedup();

    if redirect_uris.is_empty() {
        return invalid("has no redirect address with https or on this computer");
    }

    let host = url::Url::parse(address)
        .ok()
        .and_then(|url| url.host_str().map(client::shortened));
    let name = document.client_name.as_deref();
    let shown = name.and_then(|name| client::normalize_name(&client::shortened(name)).ok());

    Ok(Described {
        name: shown.or(host).unwrap_or_default(),
        redirect_uris,
        can_refresh: has(client::Grant::RefreshToken),
    })
}

/// Returns how long an answer may be kept, as its server says and within our limits.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use axum::http;
/// use identity::document;
///
/// let mut headers = http::HeaderMap::new();
///
/// assert_eq!(document::life_of(&headers), Duration::from_hours(1));
///
/// headers.insert("cache-control", "public, max-age=60".parse()?);
///
/// assert_eq!(document::life_of(&headers), Duration::from_mins(5));
/// # Ok::<(), http::header::InvalidHeaderValue>(())
/// ```
pub fn life_of(headers: &http::HeaderMap) -> Duration {
    let lines = headers.get_all(header::CACHE_CONTROL).into_iter();
    let directives: Vec<String> = lines
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(','))
        .map(|directive| directive.trim().to_ascii_lowercase())
        .collect();
    let is_unkept = |directive: &String| directive == "no-store" || directive == "no-cache";

    if directives.iter().any(is_unkept) {
        return SHORTEST_LIFE;
    }

    let seconds = directives
        .iter()
        .find_map(|directive| directive.strip_prefix("max-age="))
        .and_then(|seconds| seconds.trim_matches('"').parse().ok());

    seconds
        .map_or(USUAL_LIFE, Duration::from_secs)
        .clamp(SHORTEST_LIFE, LONGEST_LIFE)
}

/// Returns a duration in seconds, as the store counts them.
fn seconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

/// Returns the client whose id is `address`, or `None` when the settings do not accept it.
///
/// A document that was read a while ago is read again. When its server cannot be reached then,
/// the client stays as it was for some minutes more. `caller` is the address of the request.
///
/// # Errors
///
/// Returns [`Error::Invalid`] when the document breaks a rule, [`Error::Unreachable`] when it
/// cannot be read, [`Error::Limited`] when the caller asks for too many, and [`Error::Client`]
/// or [`Error::Store`] when the store fails.
pub(crate) async fn resolve(
    state: &server::State,
    address: &str,
    caller: &str,
    now: i64,
) -> Result<Option<client::Client>> {
    let Some(host) = host_of(state.settings(), address) else {
        return Ok(None);
    };

    let known = client::find(state.store(), address).await?;
    let is_fresh = |client: &client::Client| client.document_expires_at.is_some_and(|at| now < at);

    if known.as_ref().is_some_and(is_fresh) {
        return Ok(known);
    }

    if !may_read(state.documents(), caller) {
        return known.map(Some).ok_or(Error::Limited);
    }

    let answer = match fetch(state, address, host).await {
        Ok(answer) => answer,
        Err(error) if known.is_some() && is_passing(&error) => {
            tracing::warn!(client = address, error = %error, "keeping a client whose document cannot be read");
            postpone(state.store(), address, now).await?;

            return Ok(known);
        }
        Err(error) => return Err(Error::Unreachable(error)),
    };
    let described = read(&answer.body, address)?;
    let expires_at = now.saturating_add(seconds(life_of(&answer.headers)));

    write(state.store(), address, &described, expires_at, now).await?;

    Ok(client::find_fresh(state.store(), address).await?)
}

/// Tells whether the caller may have another document read. A caller with no address is a test.
fn may_read(documents: &limiter::Limiter, caller: &str) -> bool {
    caller
        .parse()
        .map_or(true, |caller| documents.check(caller).is_ok())
}

/// Reads the document. Only a server that an administrator named may be in a private network, and
/// only when the settings allow that network too.
async fn fetch(
    state: &server::State,
    address: &str,
    host: Host,
) -> outbound::Result<outbound::Answer> {
    let request = outbound::Request::get(address)
        .header(header::ACCEPT, "application/json")
        .largest(LARGEST);
    let request = match host {
        Host::Named => request,
        Host::Any => request.chosen_by_stranger(),
    };
    let answer = state.outbound().send(request).await?;

    if answer.status != http::StatusCode::OK {
        return Err(outbound::Error::Status(answer.status));
    }

    Ok(answer)
}

/// Tells whether a failure says nothing about the client: its server is down or slow. A server
/// that answers that there is no document takes the client back.
fn is_passing(error: &outbound::Error) -> bool {
    match error {
        outbound::Error::Status(status) => {
            status.is_server_error() || *status == http::StatusCode::TOO_MANY_REQUESTS
        }
        outbound::Error::Connect(_)
        | outbound::Error::Timeout
        | outbound::Error::Broken(_)
        | outbound::Error::Setup(_) => true,
        _ => false,
    }
}

/// Keeps a client as it is for some minutes, so that a server that is down does not slow down
/// every login.
async fn postpone(store: &store::Store, address: &str, now: i64) -> Result<()> {
    let update = sql!("UPDATE clients SET document_expires_at = ?2 WHERE id = ?1");
    let until = now.saturating_add(seconds(SHORTEST_LIFE));
    let updated = store
        .client()
        .execute(update, params!(address.to_owned(), until))
        .await;

    updated.map(|_| ()).map_err(Error::Store)
}

/// Writes what a document says, and forgets the oldest clients beyond [`MOST_UNUSED`]. When its redirect addresses are others than before, everybody is
/// asked for their consent again, because the client may be in other hands.
async fn write(
    store: &store::Store,
    address: &str,
    described: &Described,
    expires_at: i64,
    now: i64,
) -> Result<()> {
    let addresses = described.redirect_uris.join("\n");
    let grants = if described.can_refresh {
        "authorization_code refresh_token"
    } else {
        "authorization_code"
    };

    let ask_again = sql!(
        "DELETE FROM consents WHERE client_id = ?1
            AND EXISTS (SELECT 1 FROM clients WHERE id = ?1 AND redirect_uris != ?2)"
    );
    let upsert = sql!(
        "INSERT INTO clients
            (id, name, kind, redirect_uris, scopes, grant_types, created_at, updated_at,
            document_expires_at, last_used_at)
        VALUES (?1, ?2, 'public', ?3, ?4, ?5, ?6, ?6, ?7, ?6)
        ON CONFLICT (id) DO UPDATE SET
            updated_at = CASE
                WHEN name = ?2 AND redirect_uris = ?3 AND grant_types = ?5 THEN updated_at ELSE ?6
            END,
            name = ?2, redirect_uris = ?3, grant_types = ?5, document_expires_at = ?7,
            last_used_at = ?6"
    );
    // Anybody can have a document read, before they sign in. One that somebody uses has a consent,
    // and one that an administrator changed is theirs to delete.
    let forget = sql!(
        "DELETE FROM clients WHERE id IN (
            SELECT id FROM clients
            WHERE document_expires_at IS NOT NULL AND restricted = 0
                AND requires_second_factor = 0 AND backchannel_logout_uri IS NULL
                AND NOT EXISTS (SELECT 1 FROM consents WHERE client_id = clients.id)
                AND NOT EXISTS (SELECT 1 FROM refresh_tokens WHERE client_id = clients.id)
            ORDER BY last_used_at DESC, id DESC LIMIT -1 OFFSET ?1
        )"
    );
    let batch = vec![
        (ask_again, params!(address.to_owned(), addresses.clone())),
        (
            upsert,
            params!(
                address.to_owned(),
                described.name.clone(),
                addresses,
                SCOPES,
                grants,
                now,
                expires_at
            ),
        ),
        (forget, params!(MOST_UNUSED)),
    ];
    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;

    outcomes
        .into_iter()
        .collect::<std::result::Result<Vec<usize>, _>>()
        .map(|_| ())
        .map_err(Error::Store)
}

/// Remembers that a client that nobody registered is in use. It writes once a day at most,
/// because every instance repeats a write.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
pub(crate) async fn touch(store: &store::Store, client: &client::Client, now: i64) -> Result<()> {
    let day = seconds(Duration::from_hours(24));

    if client
        .last_used_at
        .is_none_or(|at| now < at.saturating_add(day))
    {
        return Ok(());
    }

    let update = sql!("UPDATE clients SET last_used_at = ?2 WHERE id = ?1");
    let updated = store
        .client()
        .execute(update, params!(client.id.clone(), now))
        .await;

    updated.map(|_| ()).map_err(Error::Store)
}
