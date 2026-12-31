//! What each user allowed each client to see, and the page that asks.
//!
//! A client that is not trusted gets only what the person approved. The authorization
//! endpoint sends the browser here when a request asks for more than that:
//!
//! - `GET /consent` names the client and says, in plain words, what each scope lets it do.
//! - `POST /consent` records an approval and sends the browser back to the request, or
//!   sends a refusal to the client as `access_denied`.
//! - [`covers`] tells whether a stored approval covers a request, and [`record`] adds to
//!   it. A user is asked once per client, and again only when the client wants more.
//!
//! The form has the CSRF protection of the login form: a page of another site cannot
//! approve for the person.

use axum::extract;
use axum::http;
use axum::routing;
use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::attribute;
use crate::authorize;
use crate::client;
use crate::event;
use crate::limiter;
use crate::oauth;
use crate::page;
use crate::resource;
use crate::server;
use crate::store;
use crate::user;

/// The path of the consent page.
pub const PATH: &str = "/consent";

/// Why a consent could not be read or written.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) {
/// use identity::consent;
///
/// let scopes = ["openid".to_owned()];
///
/// if let Err(consent::Error::Store(cause)) = consent::covers(store, "user", "client", &scopes, None).await {
///     println!("the store failed: {cause}");
/// }
/// # }
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store refused a statement or could not be reached.
    #[error("reading or writing a consent")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// What a user approved for a client.
#[derive(Default)]
struct Approval {
    /// The scopes, separated by a space.
    scopes: String,

    /// The ids of the APIs that its tokens can be for, separated by a space.
    api_ids: String,
}

/// Reads an approval from a row with the columns `scopes` and `api_ids`.
impl From<&mut hiqlite::Row<'_>> for Approval {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            scopes: row.get("scopes"),
            api_ids: row.get("api_ids"),
        }
    }
}

/// How an approval answers a request.
impl Approval {
    /// Returns whether it has every one of `scopes`, and the API when there is one.
    fn covers(&self, scopes: &[String], api_id: Option<&str>) -> bool {
        let has = |list: &str, name: &str| list.split(' ').any(|held| held == name);
        let has_scopes = scopes.iter().all(|scope| has(&self.scopes, scope));

        has_scopes && api_id.is_none_or(|id| has(&self.api_ids, id))
    }
}

/// Returns a list that is separated by a space with the names that it lacks at its end.
fn joined<'a>(list: String, names: impl Iterator<Item = &'a str>) -> String {
    names.fold(list, |list, name| {
        if list.split(' ').any(|held| held == name) {
            return list;
        }

        format!("{list} {name}").trim_start().to_owned()
    })
}

/// Returns what one scope lets a client do, in words for the person who decides.
///
/// # Examples
///
/// ```
/// use identity::consent;
///
/// assert_eq!(consent::describe("email"), "See your email address");
/// ```
pub fn describe(scope: &str) -> &'static str {
    match scope {
        "openid" => "Know that it is you",
        "profile" => "See your name",
        "email" => "See your email address",
        "groups" => "See which groups you are in",
        "offline_access" => "Stay signed in while you are away",
        oauth::MANAGE_SCOPE => "Manage the users, applications and keys of this server",
        oauth::ACCOUNT_SCOPE => "Manage your account here",
        _ => "Use a permission this page cannot describe",
    }
}

/// Tells whether the user has approved every one of `scopes` for the client, and tokens for the
/// API with the id `api_id`.
///
/// The scopes do not answer for the API: a token can be for an API and have none of its scopes.
///
/// The local copy answers first. It can trail an approval that another instance just
/// recorded, so a no is asked again through the leader.
///
/// # Errors
///
/// Returns [`Error::Store`] when a read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::consent::Error> {
/// let scopes = ["openid".to_owned(), "email".to_owned()];
///
/// if !identity::consent::covers(store, "user", "client", &scopes, None).await? {
///     println!("ask the person");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn covers(
    store: &store::Store,
    user_id: &str,
    client_id: &str,
    scopes: &[String],
    api_id: Option<&str>,
) -> Result<bool> {
    let query = sql!("SELECT scopes, api_ids FROM consents WHERE user_id = ?1 AND client_id = ?2");
    let parameters = params!(user_id.to_owned(), client_id.to_owned());
    let local: Option<Approval> = store
        .client()
        .query_map_optional(query, parameters)
        .await
        .map_err(Error::Store)?;

    if local.is_some_and(|approval| approval.covers(scopes, api_id)) {
        return Ok(true);
    }

    let approved = approved(store, user_id, client_id).await?;

    Ok(approved.is_some_and(|approval| approval.covers(scopes, api_id)))
}

/// Splits stored scopes into a list.
fn split(scopes: &str) -> Vec<String> {
    let items = scopes.split(' ').filter(|scope| !scope.is_empty());

    items.map(str::to_owned).collect()
}

/// Returns the scopes the user approved for the client, as the leader holds them, or `None`
/// when the user was never asked. An approval can hold no scope: the person may hold none of
/// the ones the client wants, and still lets it know who they are.
async fn approved(
    store: &store::Store,
    user_id: &str,
    client_id: &str,
) -> Result<Option<Approval>> {
    let query = sql!("SELECT scopes, api_ids FROM consents WHERE user_id = ?1 AND client_id = ?2");
    let parameters = params!(user_id.to_owned(), client_id.to_owned());
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let rows: Vec<Approval> = store
        .client()
        .query_consistent_map(query, parameters, policy)
        .await
        .map_err(Error::Store)?;

    Ok(rows.into_iter().next())
}

/// Records that the user approved `scopes` for the client, on top of what they approved
/// before.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read or the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::consent::Error> {
/// let scopes = ["openid".to_owned()];
///
/// identity::consent::record(store, "user", "client", &scopes, None, identity::store::now()).await?;
/// # Ok(())
/// # }
/// ```
pub async fn record(
    store: &store::Store,
    user_id: &str,
    client_id: &str,
    scopes: &[String],
    api_id: Option<&str>,
    now: i64,
) -> Result<()> {
    let before = approved(store, user_id, client_id)
        .await?
        .unwrap_or_default();
    let scopes = joined(before.scopes, scopes.iter().map(String::as_str));
    let api_ids = joined(before.api_ids, api_id.into_iter());

    let upsert = sql!(
        "INSERT INTO consents (user_id, client_id, scopes, granted_at, api_ids)
        VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT (user_id, client_id) DO UPDATE SET scopes = ?3, granted_at = ?4, api_ids = ?5"
    );

    let parameters = params!(
        user_id.to_owned(),
        client_id.to_owned(),
        scopes,
        now,
        api_ids
    );

    store
        .client()
        .execute(upsert, parameters)
        .await
        .map_err(Error::Store)?;

    Ok(())
}

/// What a user approved for a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consent {
    /// The id of the client.
    pub client_id: String,

    /// The name of the client.
    pub client_name: String,

    /// Every scope that was approved, with what it means.
    pub scopes: Vec<Approved>,

    /// When the user last approved, in Unix seconds.
    pub granted_at: i64,
}

/// A scope that a user approved.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct Approved {
    /// The name of the scope.
    pub name: String,

    /// What it lets the client do, in words for people.
    pub description: String,
}

/// Reads an approval from a row, with the scopes of APIs and their descriptions as JSON.
impl From<&mut hiqlite::Row<'_>> for Consent {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        let described: String = row.get("described");
        let described: Vec<Approved> = serde_json::from_str(&described).unwrap_or_default();
        let explain = |name: String| {
            let of_api = described.iter().find(|scope| scope.name == name);
            let description = of_api.map_or_else(
                || describe(&name).to_owned(),
                |scope| scope.description.clone(),
            );

            Approved { name, description }
        };
        let scopes = split(&row.get::<String>("scopes"));

        Self {
            client_id: row.get("client_id"),
            client_name: row.get("client_name"),
            scopes: scopes.into_iter().map(explain).collect(),
            granted_at: row.get("granted_at"),
        }
    }
}

/// Returns a page of what a user approved, in the order of the ids of the clients. The page
/// goes on after the id in [`store::Page::after`].
///
/// Clients that are trusted are not in it: they never ask.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str) -> Result<(), identity::consent::Error> {
/// let page = identity::store::Page::first(50);
///
/// for consent in identity::consent::list(store, user_id, &page).await? {
///     println!("{} has {} scopes", consent.client_name, consent.scopes.len());
/// }
/// # Ok(())
/// # }
/// ```
pub async fn list(store: &store::Store, user_id: &str, page: &store::Page) -> Result<Vec<Consent>> {
    let query = sql!(
        "SELECT client_id, clients.name AS client_name, consents.scopes, granted_at, (
            SELECT json_group_array(json_object('name', name, 'description', description))
            FROM (
                SELECT name, description FROM api_scopes
                UNION ALL SELECT name, description FROM attributes
            ) AS known
            WHERE instr(' ' || consents.scopes || ' ', ' ' || known.name || ' ') > 0
        ) AS described
        FROM consents JOIN clients ON clients.id = client_id
        WHERE user_id = ?1 AND client_id > ?2 AND trusted = 0
        ORDER BY client_id LIMIT ?3"
    );
    let after = page.after.clone().unwrap_or_default();
    let parameters = params!(user_id.to_owned(), after, i64::from(page.limit));
    let found = store.client().query_map(query, parameters).await;

    found.map_err(Error::Store)
}

/// Takes back what a user approved for a client, and tells whether there was anything.
///
/// The refresh tokens and the codes the client has for the user go in the same write. A used
/// code goes too, so that a request that redeemed it and has not made its refresh token yet
/// does not make one after this. The next login asks again.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str) -> Result<(), identity::consent::Error> {
/// if !identity::consent::revoke(store, user_id, "wiki").await? {
///     println!("nothing was approved");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn revoke(store: &store::Store, user_id: &str, client_id: &str) -> Result<bool> {
    let consent = sql!("DELETE FROM consents WHERE user_id = ?1 AND client_id = ?2");
    let tokens = sql!("DELETE FROM refresh_tokens WHERE user_id = ?1 AND client_id = ?2");
    let codes = sql!("DELETE FROM authorization_codes WHERE user_id = ?1 AND client_id = ?2");
    let devices = sql!("DELETE FROM device_codes WHERE user_id = ?1 AND client_id = ?2");
    let of = || params!(user_id.to_owned(), client_id.to_owned());
    let batch = vec![
        (consent, of()),
        (tokens, of()),
        (codes, of()),
        (devices, of()),
    ];
    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let deleted = outcomes
        .into_iter()
        .collect::<std::result::Result<Vec<usize>, _>>()
        .map_err(Error::Store)?;

    Ok(deleted.first() == Some(&1))
}

/// What a client asks for, in words for the person who decides.
pub(crate) struct Asks {
    /// What it will be able to do here, one line per scope.
    pub(crate) here: Vec<String>,

    /// What it will be able to do in the API it asks for.
    pub(crate) there: Vec<String>,
}

/// Provides putting scopes into words.
impl Asks {
    /// Describes scopes: the built-in ones, attributes, and those of `api`.
    pub(crate) async fn of(
        store: &store::Store,
        client: &client::Client,
        scopes: &[String],
        api: Option<&resource::Audience>,
    ) -> std::result::Result<Self, page::Error> {
        let built_in = scopes.iter().filter(|scope| oauth::is_scope(scope));
        let mut here: Vec<String> = built_in.map(|scope| describe(scope).to_owned()).collect();

        // A client that nobody registered gets no attribute, also not with `profile`.
        if client.is_registered() {
            here.extend(attribute::describe(store, scopes).await?);
        }

        let there = match api {
            Some(api) => resource::describe(store, &api.id, scopes).await?,
            None => Vec::new(),
        };

        Ok(Self { here, there })
    }
}

/// What tells a person who a client is that nobody registered. Its name is only what it says.
#[derive(serde::Serialize)]
struct Unknown {
    /// The host that vouches for the client.
    host: String,

    /// The host that the answer goes to, or `None` for a program on this computer.
    goes_to: Option<String>,
}

/// Provides reading it from a request.
impl Unknown {
    /// Returns who a client is, or `None` when an administrator registered it.
    fn of(client: &client::Client, redirect_uri: &str) -> Option<Self> {
        if client.is_registered() {
            return None;
        }

        let host_of = |address: &str| {
            let parsed = url::Url::parse(address).ok()?;

            parsed.host_str().map(str::to_owned)
        };
        let is_here = client::is_loopback_uri(redirect_uri);

        Some(Self {
            host: host_of(&client.id)?,
            goes_to: if is_here { None } else { host_of(redirect_uri) },
        })
    }
}

/// The page that asks.
#[derive(serde::Serialize)]
struct ConsentPage<'a> {
    /// The name of the person, or nothing.
    name: &'a str,

    /// The name of the client.
    client: &'a str,

    /// What to look at when nobody registered the client, or `None` for one that is registered.
    unknown: Option<Unknown>,

    /// The address of the person who is signed in.
    email: &'a str,

    /// What the client will be able to do here, one line per scope.
    scopes: Vec<String>,

    /// The name of the API the client wants to use for the person, if there is one.
    api: Option<&'a str>,

    /// What the client will be able to do there, one line per scope.
    api_scopes: Vec<String>,

    /// The value of the hidden CSRF field.
    csrf: &'a str,

    /// The request to go back to.
    return_to: &'a str,
}

/// The query of `GET /consent`.
#[derive(serde::Deserialize)]
struct Query {
    /// The request of the client that waits for an answer: its address on this server.
    #[serde(default)]
    return_to: String,
}

/// The fields of the consent form.
#[derive(serde::Deserialize)]
struct Form {
    /// The hidden CSRF field.
    #[serde(default)]
    csrf: String,

    /// The request to go back to.
    #[serde(default)]
    return_to: String,

    /// `approve`, or anything else for no.
    #[serde(default)]
    decision: String,
}

/// Returns the routes of the consent page, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::consent::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new().route(PATH, routing::get(show).post(submit))
}

/// A request that waits for the answer of a person: who is asked, and about what.
struct Question {
    /// The person who is signed in.
    user: user::User,

    /// The request, checked again as the authorization endpoint checks it.
    pending: authorize::Pending,
}

/// What became of the request a consent page was opened for.
enum Asked {
    /// The request is not one we would ask about: our own error page answers.
    Invalid,

    /// Nobody is signed in any more, or the client does not let the person in: the
    /// authorization endpoint takes over again.
    Elsewhere,

    /// There is a question to ask.
    Ready(Box<Question>),
}

/// Reads the request behind `return_to` and the person who is signed in.
///
/// `return_to` comes from the browser, so nothing in it is trusted: it must be the
/// address of the authorization endpoint, and its parameters go through every check
/// again.
async fn asked(
    state: &server::State,
    headers: &http::HeaderMap,
    return_to: &str,
    caller: &str,
) -> std::result::Result<Asked, page::Error> {
    let prefix = format!("{}?", oauth::AUTHORIZE_PATH);
    let local = page::local_destination(return_to);

    let Some(query) = local.and_then(|path| path.strip_prefix(&prefix)) else {
        return Ok(Asked::Invalid);
    };

    let parameters = oauth::Parameters::parse(query.as_bytes());

    let checked = authorize::check(state, &parameters, caller).await?;

    let authorize::Checked::Valid(mut pending) = checked else {
        return Ok(Asked::Invalid);
    };

    let Some(current) = authorize::signed_in(state, headers, store::now()).await? else {
        return Ok(Asked::Elsewhere);
    };

    let Some(user) = user::find(state.store(), &current.user_id).await? else {
        return Ok(Asked::Elsewhere);
    };

    if !client::admits(state.store(), pending.client(), &user.id).await? {
        return Ok(Asked::Elsewhere);
    }

    pending.limit_scopes(state, &user.id).await?;

    Ok(Asked::Ready(Box::new(Question {
        user,
        pending: *pending,
    })))
}

/// Answers `GET /consent`: the question, for a request that has one.
async fn show(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    extract::Query(query): extract::Query<Query>,
    headers: http::HeaderMap,
) -> std::result::Result<axum::response::Response, page::Error> {
    let question = match asked(&state, &headers, &query.return_to, &address).await? {
        Asked::Invalid => return Ok(authorize::invalid()),
        Asked::Elsewhere => return Ok(page::see_other(&query.return_to)),
        Asked::Ready(question) => question,
    };

    let csrf = page::Csrf::issue(state.settings(), &headers)?;
    let api = question.pending.api();
    let client = question.pending.client();
    let asks = Asks::of(state.store(), client, question.pending.scopes(), api).await?;

    let form = ConsentPage {
        name: &question.user.name,
        client: &client.name,
        unknown: Unknown::of(client, question.pending.redirect_uri()),
        email: &question.user.email,
        scopes: asks.here,
        api: api.map(|api| api.name.as_str()),
        api_scopes: asks.there,
        csrf: csrf.field(),
        return_to: &query.return_to,
    };

    Ok(csrf.attach(page::show(http::StatusCode::OK, "consent", &form)?))
}

/// Answers `POST /consent`: records a yes and goes back to the request, or tells the
/// client that the person said no.
async fn submit(
    extract::State(state): extract::State<server::State>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<Form>,
) -> std::result::Result<axum::response::Response, page::Error> {
    if let Err(refusal) = page::check_post(state.settings(), &headers, &form.csrf) {
        return Ok(axum::response::IntoResponse::into_response(refusal));
    }

    let question = match asked(&state, &headers, &form.return_to, &address).await? {
        Asked::Invalid => return Ok(authorize::invalid()),
        Asked::Elsewhere => return page::forward(&form.return_to),
        Asked::Ready(question) => question,
    };

    let pending = &question.pending;

    if form.decision != "approve" {
        let denied = pending.denied(&state.settings().issuer);

        return denied.map_or_else(
            || Ok(authorize::invalid()),
            |location| page::forward(&location),
        );
    }

    let client_id = &pending.client().id;
    let scopes = pending.scopes();

    record(
        state.store(),
        &question.user.id,
        client_id,
        scopes,
        pending.api().map(|api| api.id.as_str()),
        store::now(),
    )
    .await?;

    let entry = event::Entry::new(event::Kind::ConsentGranted)
        .actor(question.user.id.as_str())
        .subject(client_id.as_str())
        .address(address)
        .detail("scopes", scopes);

    event::record(state.store(), entry).await;

    // The answer to a form cannot be a redirect that ends at the client: see `page::forward`.
    page::forward(&form.return_to)
}
