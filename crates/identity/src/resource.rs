//! The APIs of the deployment, the scopes they define, and which of them a request is for.
//!
//! An API is a service of yours that accepts the access tokens Identity signs. It is known by
//! its identifier, an address such as `https://orders.example.com`, which its tokens carry as
//! their audience. No other API accepts them, and neither does Identity.
//!
//! - [`create`], [`find`], [`list`], [`update`] and [`delete`] manage the APIs.
//! - A [`Scope`] belongs to one API. It can be limited to the members of some groups, which
//!   [`crate::user`] looks at for every token.
//! - [`resolve`] decides which API a request is for: the one it names with `resource`
//!   (RFC 8707), or the one its scopes belong to.

use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::attribute;
use crate::change;
use crate::client;
use crate::oauth;
use crate::store;

/// The longest name of an API or a scope, in characters.
pub const MAX_NAME_LENGTH: usize = 64;

/// The longest identifier of an API and the longest description of a scope, in characters.
pub const MAX_TEXT_LENGTH: usize = 256;

/// Why an API could not be created, read or changed.
///
/// # Examples
///
/// ```
/// use identity::resource;
///
/// let error = resource::check_identifier("https://orders.example.com/#top").unwrap_err();
///
/// assert_eq!(error.to_string(), "must not have a fragment");
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The identifier breaks a rule. The text says which.
    #[error("{0}")]
    InvalidIdentifier(&'static str),

    /// Another API has the identifier.
    #[error("an API with this identifier exists")]
    IdentifierTaken,

    /// The name is empty, too long, or has a control character.
    #[error("the name of an API is 1 to 64 characters")]
    InvalidName,

    /// A scope breaks a rule.
    #[error("{problem}")]
    InvalidScope {
        /// The place of the scope in the list, from 0.
        index: usize,

        /// The field of the scope that is at fault.
        field: &'static str,

        /// The rule it breaks.
        problem: &'static str,
    },

    /// The client that calls other APIs for the API does not exist.
    #[error("no client has this id")]
    UnknownClient,

    /// A group that a scope is limited to does not exist.
    #[error(transparent)]
    Group(#[from] client::Error),

    /// The attributes, whose names no scope can have, could not be read.
    #[error(transparent)]
    Attribute(#[from] attribute::Error),

    /// The store refused a statement or could not be reached.
    #[error("reading or writing an API")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// A scope that an API defines.
///
/// # Examples
///
/// ```
/// use identity::resource;
///
/// let scope = resource::Scope {
///     name: "orders:read".to_owned(),
///     description: "See your orders".to_owned(),
///     groups: None,
/// };
/// # let _ = scope;
/// ```
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Scope {
    /// The name, which is unique in the deployment.
    pub name: String,

    /// What it lets an app do, in words for the person who is asked.
    pub description: String,

    /// The ids of the groups whose members may hold it, in order, or `None` when everyone
    /// may. An empty list lets nobody hold it.
    pub groups: Option<Vec<String>>,
}

/// A registered API.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str) -> Result<(), identity::resource::Error> {
/// if let Some(api) = identity::resource::find(store, id).await? {
///     println!("{} defines {} scopes", api.identifier, api.scopes.len());
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Api {
    /// The id, a UUID version 7.
    pub id: String,

    /// The audience of its tokens, an absolute URI.
    pub identifier: String,

    /// The name people see on the consent page.
    pub name: String,

    /// The scopes it defines, in the order of their names.
    pub scopes: Vec<Scope>,

    /// The id of the client that the API calls other APIs with, or `None` when it calls none.
    /// It alone can trade a token for this API.
    pub client_id: Option<String>,

    /// Whether clients that nobody registered may ask for its tokens: see [`crate::document`].
    pub allows_unregistered: bool,

    /// When the API was registered, in Unix seconds.
    pub created_at: i64,

    /// When the API last changed, in Unix seconds.
    pub updated_at: i64,
}

/// A scope as the query of an API writes it.
#[derive(serde::Deserialize)]
struct ScopeRow {
    /// See [`Scope::name`].
    name: String,

    /// See [`Scope::description`].
    description: String,

    /// Whether only the members of `groups` may hold it.
    restricted: i64,

    /// The ids of its groups.
    groups: Vec<String>,
}

/// Describes a scope from its row.
impl From<ScopeRow> for Scope {
    fn from(row: ScopeRow) -> Self {
        Self {
            name: row.name,
            description: row.description,
            groups: (row.restricted != 0).then_some(row.groups),
        }
    }
}

/// Reads an API from a row with every column of `apis`, and the scopes as JSON.
impl From<&mut hiqlite::Row<'_>> for Api {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        let scopes: String = row.get("scopes");
        // The query wrote it, so it has this shape.
        let rows: Vec<ScopeRow> = serde_json::from_str(&scopes).unwrap_or_default();

        Self {
            id: row.get("id"),
            identifier: row.get("identifier"),
            name: row.get("name"),
            scopes: rows.into_iter().map(Scope::from).collect(),
            client_id: row.get("client_id"),
            allows_unregistered: row.get::<i64>("allows_unregistered") != 0,
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        }
    }
}

/// An API to register.
///
/// # Examples
///
/// ```
/// use identity::resource;
///
/// let draft = resource::Draft {
///     identifier: "https://orders.example.com".to_owned(),
///     name: "Orders".to_owned(),
///     scopes: Vec::new(),
///     client_id: None,
///     allows_unregistered: false,
/// };
/// # let _ = draft;
/// ```
#[derive(Debug, Clone)]
pub struct Draft {
    /// See [`Api::identifier`].
    pub identifier: String,

    /// See [`Api::name`].
    pub name: String,

    /// See [`Api::scopes`].
    pub scopes: Vec<Scope>,

    /// See [`Api::client_id`].
    pub client_id: Option<String>,

    /// Whether clients that nobody registered may ask for its tokens: see [`crate::document`].
    pub allows_unregistered: bool,
}

/// What to change about an API. What is `None` stays, and the scopes replace all of them.
///
/// # Examples
///
/// ```
/// use identity::resource;
///
/// let changes = resource::Changes {
///     name: Some("Orders".to_owned()),
///     ..resource::Changes::default()
/// };
/// # let _ = changes;
/// ```
#[derive(Debug, Clone, Default)]
pub struct Changes {
    /// The new name.
    pub name: Option<String>,

    /// The new list of scopes. One that is not in it any more is deleted, and with it every
    /// client loses it.
    pub scopes: Option<Vec<Scope>>,

    /// The client that calls other APIs for it from now on.
    pub client_id: change::Field<String>,

    /// Whether clients that nobody registered may ask for its tokens. Closing the API ends the
    /// logins they have for it.
    pub allows_unregistered: Option<bool>,
}

/// Checks that a text may be the identifier of an API: an absolute URI with no fragment.
///
/// # Errors
///
/// Returns [`Error::InvalidIdentifier`] with the rule it breaks.
///
/// # Examples
///
/// ```
/// use identity::resource;
///
/// assert!(resource::check_identifier("https://orders.example.com").is_ok());
/// assert!(resource::check_identifier("urn:example:orders").is_ok());
/// assert!(resource::check_identifier("orders").is_err());
/// ```
pub fn check_identifier(identifier: &str) -> Result<()> {
    let blank = |character: char| character.is_whitespace() || character.is_control();

    if identifier.contains(blank) || url::Url::parse(identifier).is_err() {
        return Err(Error::InvalidIdentifier(
            "must be an absolute address, such as https://orders.example.com",
        ));
    }

    if identifier.contains('#') {
        return Err(Error::InvalidIdentifier("must not have a fragment"));
    }

    if identifier.len() > MAX_TEXT_LENGTH {
        return Err(Error::InvalidIdentifier(
            "must not have more than 256 characters",
        ));
    }

    Ok(())
}

/// Returns a name trimmed, when it is one an API may have.
fn normalize_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    let length = trimmed.chars().count();

    if length == 0 || length > MAX_NAME_LENGTH || trimmed.contains(char::is_control) {
        return Err(Error::InvalidName);
    }

    Ok(trimmed.to_owned())
}

/// Tells which rule the name of a scope breaks, if any.
fn name_problem(name: &str) -> Option<&'static str> {
    // RFC 6749, section 3.3.
    let allowed = |byte: u8| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\';

    if name.is_empty() || name.len() > MAX_NAME_LENGTH || !name.bytes().all(allowed) {
        return Some("must be 1 to 64 characters, with no space, quote or backslash");
    }

    if oauth::is_reserved(name) {
        return Some("is reserved for Identity and OpenID Connect");
    }

    None
}

/// Checks the scopes of an API on their own, and returns them tidy: with their descriptions
/// trimmed, their groups in order, and themselves in the order of their names.
fn tidy(scopes: &[Scope]) -> Result<Vec<Scope>> {
    let mut kept: Vec<Scope> = Vec::with_capacity(scopes.len());

    for (index, scope) in scopes.iter().enumerate() {
        let refuse = |field, problem| Error::InvalidScope {
            index,
            field,
            problem,
        };
        let description = scope.description.trim();
        let length = description.chars().count();

        if let Some(problem) = name_problem(&scope.name) {
            return Err(refuse("name", problem));
        }

        if kept.iter().any(|other| other.name == scope.name) {
            return Err(refuse("name", "is in the list twice"));
        }

        if length == 0 || length > MAX_TEXT_LENGTH || description.contains(char::is_control) {
            return Err(refuse("description", "must be 1 to 256 characters"));
        }

        kept.push(Scope {
            name: scope.name.clone(),
            description: description.to_owned(),
            groups: scope.groups.as_deref().map(client::in_order),
        });
    }

    kept.sort_unstable_by(|one, other| one.name.cmp(&other.name));

    Ok(kept)
}

/// A row with a name.
struct NameRow {
    /// The name.
    name: String,
}

/// Reads the name from a row with the column `name`.
impl From<&mut hiqlite::Row<'_>> for NameRow {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            name: row.get("name"),
        }
    }
}

/// Checks the scopes of an API against the store, as the leader holds it: no other API has
/// one of them, and their groups exist. `given` is the list in the order of the caller, to
/// say which entry is at fault.
async fn check_scopes(
    store: &store::Store,
    api_id: &str,
    given: &[Scope],
    scopes: &[Scope],
) -> Result<()> {
    if scopes.is_empty() {
        return Ok(());
    }

    let query = sql!(
        "SELECT name FROM api_scopes
        WHERE api_id != ?1 AND name IN (
            SELECT json_extract(value, '$.name') FROM json_each(?2)
        )
        LIMIT 1"
    );
    let parameters = params!(api_id.to_owned(), to_json(scopes));
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let taken: Vec<NameRow> = store
        .client()
        .query_consistent_map(query, parameters, policy)
        .await
        .map_err(Error::Store)?;

    if let Some(taken) = taken.first() {
        let index = given.iter().position(|scope| scope.name == taken.name);

        return Err(Error::InvalidScope {
            index: index.unwrap_or_default(),
            field: "name",
            problem: "is a scope of another API",
        });
    }

    let names: Vec<&str> = scopes.iter().map(|scope| scope.name.as_str()).collect();

    if let Some(taken) = attribute::first_of(store, &names).await? {
        let index = given.iter().position(|scope| scope.name == taken);

        return Err(Error::InvalidScope {
            index: index.unwrap_or_default(),
            field: "name",
            problem: "is the name of an attribute",
        });
    }

    let groups: Vec<String> = scopes
        .iter()
        .filter_map(|scope| scope.groups.clone())
        .flatten()
        .collect();

    client::check_groups(store, Some(&groups)).await?;

    Ok(())
}

/// Writes scopes as the statements read them.
fn to_json(scopes: &[Scope]) -> String {
    // Its keys are text and its values are plain data, which always can be written.
    serde_json::to_string(scopes).unwrap_or_default()
}

/// Returns the statements that make the scopes of an API these ones. They do nothing when
/// the API does not exist.
fn scope_statements(
    api_id: &str,
    scopes: &[Scope],
) -> [(std::borrow::Cow<'static, str>, hiqlite::Params); 4] {
    let list = to_json(scopes);

    let drop = sql!(
        "DELETE FROM api_scopes WHERE api_id = ?1 AND name NOT IN (
            SELECT json_extract(value, '$.name') FROM json_each(?2)
        )"
    );

    let write = sql!(
        "INSERT INTO api_scopes (name, api_id, description, restricted)
        SELECT json_extract(entry.value, '$.name'), apis.id,
            json_extract(entry.value, '$.description'),
            json_type(entry.value, '$.groups') != 'null'
        FROM json_each(?2) AS entry, apis WHERE apis.id = ?1
        ON CONFLICT (name) DO UPDATE
        SET description = excluded.description, restricted = excluded.restricted
        WHERE api_id = excluded.api_id"
    );

    let open = sql!(
        "DELETE FROM api_scope_groups
        WHERE scope IN (SELECT name FROM api_scopes WHERE api_id = ?1)"
    );

    let limit = sql!(
        "INSERT INTO api_scope_groups (scope, group_id)
        SELECT api_scopes.name, groups.id
        FROM json_each(?2) AS entry, json_each(entry.value, '$.groups') AS member, api_scopes, groups
        WHERE api_scopes.name = json_extract(entry.value, '$.name') AND api_scopes.api_id = ?1
            AND groups.id = member.value"
    );

    [
        (drop.into(), params!(api_id.to_owned(), list.clone())),
        (write.into(), params!(api_id.to_owned(), list.clone())),
        (open.into(), params!(api_id.to_owned())),
        (limit.into(), params!(api_id.to_owned(), list)),
    ]
}

/// Runs statements in one transaction, and returns how many rows the first one wrote.
async fn write(
    store: &store::Store,
    batch: Vec<(std::borrow::Cow<'static, str>, hiqlite::Params)>,
) -> Result<usize> {
    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let written = outcomes
        .into_iter()
        .collect::<std::result::Result<Vec<usize>, _>>()
        .map_err(Error::Store)?;

    Ok(written.first().copied().unwrap_or_default())
}

/// Checks that a client exists, as the leader knows it.
async fn check_client(store: &store::Store, id: Option<&str>) -> Result<()> {
    let Some(id) = id else {
        return Ok(());
    };

    let query = sql!("SELECT name FROM clients WHERE id = ?1");
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let read = store
        .client()
        .query_consistent_map(query, params!(id.to_owned()), policy)
        .await;
    let found: Vec<NameRow> = read.map_err(Error::Store)?;

    if found.is_empty() {
        return Err(Error::UnknownClient);
    }

    Ok(())
}

/// Registers an API with its scopes. `issuer` is the identifier of Identity itself, which no
/// other API can have.
///
/// # Errors
///
/// Returns [`Error::InvalidIdentifier`], [`Error::InvalidName`], [`Error::InvalidScope`] or
/// [`Error::Group`] when the draft breaks a rule, [`Error::IdentifierTaken`] when an API has
/// the identifier, and [`Error::Store`] when a read or the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, draft: &identity::resource::Draft)
/// # -> Result<(), identity::resource::Error> {
/// use identity::resource;
/// use identity::store;
///
/// let api = resource::create(store, "https://id.example.com", draft, store::now()).await?;
///
/// println!("{}", api.id);
/// # Ok(())
/// # }
/// ```
pub async fn create(store: &store::Store, issuer: &str, draft: &Draft, now: i64) -> Result<Api> {
    check_identifier(&draft.identifier)?;

    if draft.identifier.trim_end_matches('/') == issuer.trim_end_matches('/') {
        return Err(Error::InvalidIdentifier(
            "is the address of Identity, which is an API of its own",
        ));
    }

    let name = normalize_name(&draft.name)?;
    let scopes = tidy(&draft.scopes)?;
    let id = uuid::Uuid::now_v7().to_string();

    check_scopes(store, &id, &draft.scopes, &scopes).await?;
    check_client(store, draft.client_id.as_deref()).await?;

    let insert = sql!(
        "INSERT INTO apis (id, identifier, name, created_at, updated_at, client_id, allows_unregistered)
        SELECT ?1, ?2, ?3, ?4, ?4, ?5, ?6
        WHERE NOT EXISTS (SELECT 1 FROM apis WHERE identifier = ?2)"
    );
    let parameters = params!(
        id.clone(),
        draft.identifier.clone(),
        name.clone(),
        now,
        draft.client_id.clone(),
        i64::from(draft.allows_unregistered)
    );
    let mut batch = vec![(insert.into(), parameters)];

    batch.extend(scope_statements(&id, &scopes));

    if write(store, batch).await? == 0 {
        return Err(Error::IdentifierTaken);
    }

    Ok(Api {
        id,
        identifier: draft.identifier.clone(),
        name,
        scopes,
        client_id: draft.client_id.clone(),
        allows_unregistered: draft.allows_unregistered,
        created_at: now,
        updated_at: now,
    })
}

/// Returns the API with the given id, from the local copy.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::resource::Error> {
/// let found = identity::resource::find(store, "no-such-api").await?;
///
/// assert_eq!(found, None);
/// # Ok(())
/// # }
/// ```
pub async fn find(store: &store::Store, id: &str) -> Result<Option<Api>> {
    let query = sql!(
        "SELECT apis.*, (
            SELECT json_group_array(json_object(
                'name', name, 'description', description, 'restricted', restricted,
                'groups', json((
                    SELECT json_group_array(group_id) FROM api_scope_groups WHERE scope = name
                ))
            ) ORDER BY name)
            FROM api_scopes WHERE api_id = apis.id
        ) AS scopes
        FROM apis WHERE id = ?1"
    );
    let found = store
        .client()
        .query_map_optional(query, params!(id.to_owned()))
        .await;

    found.map_err(Error::Store)
}

/// Returns a page of the APIs, in the order they were registered.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::resource::Error> {
/// use identity::resource;
/// use identity::store;
///
/// let first = resource::list(store, &store::Page::first(50)).await?;
/// # let _ = first;
/// # Ok(())
/// # }
/// ```
pub async fn list(store: &store::Store, page: &store::Page) -> Result<Vec<Api>> {
    let query = sql!(
        "SELECT apis.*, (
            SELECT json_group_array(json_object(
                'name', name, 'description', description, 'restricted', restricted,
                'groups', json((
                    SELECT json_group_array(group_id) FROM api_scope_groups WHERE scope = name
                ))
            ) ORDER BY name)
            FROM api_scopes WHERE api_id = apis.id
        ) AS scopes
        FROM apis WHERE id > ?1 ORDER BY id LIMIT ?2"
    );
    let after = page.after.clone().unwrap_or_default();
    let parameters = params!(after, i64::from(page.limit));
    let found = store.client().query_map(query, parameters).await;

    found.map_err(Error::Store)
}

/// Returns the statements that end the logins of clients that nobody registered for an API.
fn closing_statements(api_id: &str) -> [(std::borrow::Cow<'static, str>, hiqlite::Params); 2] {
    let tokens = sql!(
        "DELETE FROM refresh_tokens WHERE api_id = ?1
            AND client_id IN (SELECT id FROM clients WHERE document_expires_at IS NOT NULL)"
    );
    let codes = sql!(
        "DELETE FROM authorization_codes WHERE api_id = ?1
            AND client_id IN (SELECT id FROM clients WHERE document_expires_at IS NOT NULL)"
    );

    [
        (tokens.into(), params!(api_id.to_owned())),
        (codes.into(), params!(api_id.to_owned())),
    ]
}

/// Changes an API and returns it as it is now, or `None` when there is no such API.
///
/// # Errors
///
/// Returns the errors of [`create`] for a rule the change would break, and [`Error::Store`]
/// when a read or the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str) -> Result<(), identity::resource::Error> {
/// use identity::resource;
///
/// let changes = resource::Changes { scopes: Some(Vec::new()), ..resource::Changes::default() };
/// let changed = resource::update(store, id, &changes, identity::store::now()).await?;
/// # let _ = changed;
/// # Ok(())
/// # }
/// ```
pub async fn update(
    store: &store::Store,
    id: &str,
    changes: &Changes,
    now: i64,
) -> Result<Option<Api>> {
    let name = changes.name.as_deref().map(normalize_name).transpose()?;
    let speaker = changes.client_id.clone();
    let is_new_speaker = i64::from(speaker.is_change());
    let speaker = speaker.into_value();

    check_client(store, speaker.as_deref()).await?;

    let update = sql!(
        "UPDATE apis SET name = coalesce(?2, name), updated_at = ?3,
            client_id = CASE WHEN ?4 = 1 THEN ?5 ELSE client_id END,
            allows_unregistered = coalesce(?6, allows_unregistered)
        WHERE id = ?1"
    );
    let allows = changes.allows_unregistered;
    let parameters = params!(
        id.to_owned(),
        name,
        now,
        is_new_speaker,
        speaker,
        allows.map(i64::from)
    );
    let mut batch = vec![(update.into(), parameters)];

    if allows == Some(false) {
        batch.extend(closing_statements(id));
    }

    if let Some(given) = &changes.scopes {
        let scopes = tidy(given)?;

        check_scopes(store, id, given, &scopes).await?;
        batch.extend(scope_statements(id, &scopes));
    }

    if write(store, batch).await? == 0 {
        return Ok(None);
    }

    find(store, id).await
}

/// Removes an API and its scopes, and tells whether there was one. Every client loses the
/// scopes, and every login for the API ends.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str) -> Result<(), identity::resource::Error> {
/// let deleted = identity::resource::delete(store, id).await?;
/// # let _ = deleted;
/// # Ok(())
/// # }
/// ```
pub async fn delete(store: &store::Store, id: &str) -> Result<bool> {
    let delete = sql!("DELETE FROM apis WHERE id = ?1");
    let deleted = store.client().execute(delete, params!(id.to_owned())).await;

    Ok(deleted.map_err(Error::Store)? > 0)
}

/// The API a request is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Audience {
    /// The id of the API.
    pub(crate) id: String,

    /// The identifier, which the tokens carry as `aud`.
    pub(crate) identifier: String,

    /// The name people see.
    pub(crate) name: String,
}

/// Reads the API from a row with these columns of `apis`.
impl From<&mut hiqlite::Row<'_>> for Audience {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            identifier: row.get("identifier"),
            name: row.get("name"),
        }
    }
}

/// Why a request is for no API, or for more than one: the description of `invalid_target`.
pub(crate) type TargetError = &'static str;

/// Returns the registered scopes that a request without any means: all of them, or those of
/// the API it names with `resource`.
pub(crate) async fn implied(
    store: &store::Store,
    issuer: &str,
    resource: Option<&str>,
    registered: &[String],
) -> Result<Vec<String>> {
    let Some(resource) = resource else {
        return Ok(registered.to_vec());
    };

    if resource == issuer {
        let own = registered.iter().filter(|scope| oauth::is_scope(scope));

        return Ok(own.cloned().collect());
    }

    let query = sql!(
        "SELECT api_scopes.name FROM json_each(?2) AS held
        JOIN api_scopes ON api_scopes.name = held.value
        JOIN apis ON apis.id = api_scopes.api_id
        WHERE apis.identifier = ?1 ORDER BY held.key"
    );
    let list = serde_json::json!(registered).to_string();
    let parameters = params!(resource.to_owned(), list);
    let rows: Vec<NameRow> = store
        .client()
        .query_map(query, parameters)
        .await
        .map_err(Error::Store)?;

    Ok(rows.into_iter().map(|row| row.name).collect())
}

/// Decides which API a request is for, or `None` for Identity itself.
///
/// It is the API that `resource` names, or else the one that the scopes belong to. Scopes of
/// two APIs are refused, because a token has one audience, and so are the ones of an API
/// beside those of the API of Identity. `client` has to be registered for
/// the API that it names. One that nobody registered may only name an API that is open to it.
pub(crate) async fn resolve(
    store: &store::Store,
    issuer: &str,
    resource: Option<&str>,
    asked: &[String],
    client: &client::Client,
) -> Result<std::result::Result<Option<Audience>, TargetError>> {
    let owners = owners_of(store, asked).await?;
    let is_for_identity = asked.iter().any(|scope| oauth::is_own_api(scope));
    let named = resource.filter(|resource| *resource != issuer);

    if owners.len() > 1 || (is_for_identity && (!owners.is_empty() || named.is_some())) {
        return Ok(Err("the scopes belong to more than one API"));
    }

    let owner = owners.into_iter().next();

    let Some(resource) = resource else {
        return Ok(Ok(owner));
    };

    if named.is_none() {
        return Ok(match owner {
            Some(_) => Err("the scopes belong to another API than resource"),
            None => Ok(None),
        });
    }

    if let Some(owner) = owner {
        return Ok(if owner.identifier == resource {
            Ok(Some(owner))
        } else {
            Err("the scopes belong to another API than resource")
        });
    }

    Ok(named_api(store, resource, client)
        .await?
        .map(Some)
        .ok_or("the client is not registered for a scope of an API with this resource"))
}

/// Returns the APIs that define one of the scopes. The built-in scopes belong to none.
async fn owners_of(store: &store::Store, scopes: &[String]) -> Result<Vec<Audience>> {
    let defined: Vec<&String> = scopes
        .iter()
        .filter(|scope| !oauth::is_scope(scope))
        .collect();

    if defined.is_empty() {
        return Ok(Vec::new());
    }

    let query = sql!(
        "SELECT id, identifier, name FROM apis WHERE id IN (
            SELECT api_id FROM api_scopes WHERE name IN (SELECT value FROM json_each(?1))
        )"
    );
    let list = serde_json::json!(defined).to_string();
    let found = store.client().query_map(query, params!(list)).await;

    found.map_err(Error::Store)
}

/// Returns the API with an identifier, when it defines one of the registered scopes or none
/// at all.
async fn named_api(
    store: &store::Store,
    identifier: &str,
    client: &client::Client,
) -> Result<Option<Audience>> {
    let query = sql!(
        "SELECT id, identifier, name FROM apis WHERE identifier = ?1
            AND (?3 = 1 OR allows_unregistered = 1) AND (
            NOT EXISTS (SELECT 1 FROM api_scopes WHERE api_id = apis.id)
            OR EXISTS (
                SELECT 1 FROM api_scopes
                WHERE api_id = apis.id AND name IN (SELECT value FROM json_each(?2))
            )
        )"
    );
    let list = serde_json::json!(client.scopes).to_string();
    let is_registered = i64::from(client.is_registered());
    let parameters = params!(identifier.to_owned(), list, is_registered);
    let found = store.client().query_map_optional(query, parameters).await;

    found.map_err(Error::Store)
}

/// Returns the scopes of an API among `scopes`, with their descriptions, in their order.
pub(crate) async fn describe(
    store: &store::Store,
    api_id: &str,
    scopes: &[String],
) -> Result<Vec<String>> {
    let query = sql!(
        "SELECT description AS name FROM json_each(?2) AS asked
        JOIN api_scopes ON api_scopes.name = asked.value
        WHERE api_id = ?1 ORDER BY asked.key"
    );
    let list = serde_json::json!(scopes).to_string();
    let parameters = params!(api_id.to_owned(), list);
    let rows: Vec<NameRow> = store
        .client()
        .query_map(query, parameters)
        .await
        .map_err(Error::Store)?;

    Ok(rows.into_iter().map(|row| row.name).collect())
}

/// Tells whether a client is the one that calls other APIs for the API with this identifier.
pub(crate) async fn is_spoken_for(
    store: &store::Store,
    identifier: &str,
    client_id: &str,
) -> Result<bool> {
    let query = sql!("SELECT name FROM apis WHERE identifier = ?1 AND client_id = ?2");
    let parameters = params!(identifier.to_owned(), client_id.to_owned());
    let found: Option<NameRow> = store
        .client()
        .query_map_optional(query, parameters)
        .await
        .map_err(Error::Store)?;

    Ok(found.is_some())
}

/// Tells whether an API has this identifier.
pub(crate) async fn exists(store: &store::Store, identifier: &str) -> Result<bool> {
    let query = sql!("SELECT name FROM apis WHERE identifier = ?1");
    let found: Option<NameRow> = store
        .client()
        .query_map_optional(query, params!(identifier.to_owned()))
        .await
        .map_err(Error::Store)?;

    Ok(found.is_some())
}
