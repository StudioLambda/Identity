//! What a deployment keeps about its users besides a name and an address, such as a department.
//!
//! An administrator defines an [`Attribute`] once, and gives each user a value for it. An app
//! gets the value as a claim, when it is registered for the scope with the name of the
//! attribute and the person agrees. An attribute can go with the scope `profile` instead, and
//! then it has no scope of its own.
//!
//! - [`create`], [`find`], [`list`], [`update`] and [`delete`] manage the attributes.
//! - [`set`] and [`of_users`] write and read the values. A user without a value has none, and no
//!   claim either.
//! - `released` says which ones a scope lets an app see, in the only place that decides it.

use std::collections::BTreeMap;
use std::collections::HashMap;

use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::oauth;
use crate::store;

/// How many attributes a deployment can have.
pub const MAX_ATTRIBUTES: usize = 50;

/// The longest name of an attribute, in characters.
pub const MAX_NAME_LENGTH: usize = 64;

/// The longest description of an attribute, in characters.
pub const MAX_DESCRIPTION_LENGTH: usize = 256;

/// The longest value, in bytes. Every token of a login carries it.
pub const MAX_VALUE_LENGTH: usize = 1024;

/// The claims that mean something in a token or in an answer about one. No attribute can take
/// their place.
const CLAIMS: [&str; 34] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "typ",
    "cnf",
    "act",
    "may_act",
    "auth_time",
    "nonce",
    "acr",
    "amr",
    "azp",
    "at_hash",
    "c_hash",
    "s_hash",
    "sid",
    "events",
    "active",
    "client_id",
    "scope",
    "token_type",
    "username",
    "name",
    "updated_at",
    "email_verified",
    "phone_number_verified",
    "sub_jwk",
    // A later version of Identity may say what a person can do.
    "roles",
    "permissions",
    "entitlements",
];

/// Why an attribute or a value could not be read or written.
///
/// # Examples
///
/// ```
/// use identity::attribute;
///
/// let error = attribute::check_name("email").unwrap_err();
///
/// assert!(matches!(error, attribute::Error::InvalidName(_)));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The name breaks a rule. The text says which.
    #[error("{0}")]
    InvalidName(&'static str),

    /// The description is empty, too long, or has a control character.
    #[error("the description is 1 to 256 characters")]
    InvalidDescription,

    /// An attribute or a scope has the name.
    #[error("an attribute or a scope has this name")]
    NameTaken,

    /// There are as many as there can be.
    #[error("there can be no more than 50 attributes")]
    TooMany,

    /// No attribute has this name.
    #[error("no attribute has this name")]
    Unknown(String),

    /// The value of the attribute with this name is empty, too long, or has a control
    /// character.
    #[error("a value is 1 to 1024 bytes, with no control character")]
    InvalidValue(String),

    /// The store refused a statement or could not be reached.
    #[error("reading or writing an attribute")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// The values of one user, by the names of their attributes.
pub type Values = BTreeMap<String, String>;

/// Something a deployment keeps about its users.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::attribute::Error> {
/// for attribute in identity::attribute::list(store).await? {
///     println!("{}: {}", attribute.name, attribute.description);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    /// The claim that carries it, and its scope when it does not go with `profile`.
    pub name: String,

    /// What an app learns, in words for the person who is asked.
    pub description: String,

    /// Whether an app gets it with the scope `profile`, instead of one of its own.
    pub with_profile: bool,

    /// When it was defined, in Unix seconds.
    pub created_at: i64,

    /// When it last changed, in Unix seconds.
    pub updated_at: i64,
}

/// Reads an attribute from a row with every column of `attributes`.
impl From<&mut hiqlite::Row<'_>> for Attribute {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            name: row.get("name"),
            description: row.get("description"),
            with_profile: row.get::<i64>("with_profile") != 0,
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        }
    }
}

/// An attribute to define.
///
/// # Examples
///
/// ```
/// use identity::attribute;
///
/// let draft = attribute::Draft {
///     name: "department".to_owned(),
///     description: "See your department".to_owned(),
///     with_profile: false,
/// };
/// # let _ = draft;
/// ```
#[derive(Debug, Clone)]
pub struct Draft {
    /// See [`Attribute::name`].
    pub name: String,

    /// See [`Attribute::description`].
    pub description: String,

    /// See [`Attribute::with_profile`].
    pub with_profile: bool,
}

/// Checks that a text may be the name of an attribute: letters, digits, `_`, `-`, `.` and `:`
/// after a letter, and no claim or scope that means something already.
///
/// # Errors
///
/// Returns [`Error::InvalidName`] with the rule it breaks.
///
/// # Examples
///
/// ```
/// use identity::attribute;
///
/// assert!(attribute::check_name("department").is_ok());
/// assert!(attribute::check_name("preferred_username").is_ok());
/// assert!(attribute::check_name("roles").is_err());
/// ```
pub fn check_name(name: &str) -> Result<()> {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"_-.:".contains(&byte);
    let starts_well = name.starts_with(|first: char| first.is_ascii_alphabetic());

    if !starts_well || name.len() > MAX_NAME_LENGTH || !name.bytes().all(allowed) {
        return Err(Error::InvalidName(
            "must be a letter, and then up to 63 letters, digits, `_`, `-`, `.` or `:`",
        ));
    }

    if CLAIMS.contains(&name) || oauth::is_reserved(name) {
        return Err(Error::InvalidName(
            "is reserved for Identity and OpenID Connect",
        ));
    }

    Ok(())
}

/// Returns a description trimmed, when it is one an attribute may have.
fn normalize_description(description: &str) -> Result<String> {
    let trimmed = description.trim();
    let length = trimmed.chars().count();

    if length == 0 || length > MAX_DESCRIPTION_LENGTH || trimmed.contains(char::is_control) {
        return Err(Error::InvalidDescription);
    }

    Ok(trimmed.to_owned())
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

/// Defines an attribute.
///
/// # Errors
///
/// Returns [`Error::InvalidName`] or [`Error::InvalidDescription`] when the draft breaks a rule,
/// [`Error::NameTaken`] when an attribute or the scope of an API has the name,
/// [`Error::TooMany`] when there are [`MAX_ATTRIBUTES`], and [`Error::Store`] when a read or the
/// write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, draft: &identity::attribute::Draft)
/// # -> Result<(), identity::attribute::Error> {
/// let attribute = identity::attribute::create(store, draft, identity::store::now()).await?;
///
/// println!("{}", attribute.name);
/// # Ok(())
/// # }
/// ```
pub async fn create(store: &store::Store, draft: &Draft, now: i64) -> Result<Attribute> {
    check_name(&draft.name)?;

    let description = normalize_description(&draft.description)?;
    let insert = sql!(
        "INSERT INTO attributes (name, description, with_profile, created_at, updated_at)
        SELECT ?1, ?2, ?3, ?4, ?4
        WHERE NOT EXISTS (
            SELECT 1 FROM attributes WHERE name = ?1
            UNION ALL SELECT 1 FROM api_scopes WHERE name = ?1
        ) AND (SELECT count(*) FROM attributes) < ?5"
    );
    let parameters = params!(
        draft.name.clone(),
        description.clone(),
        i64::from(draft.with_profile),
        now,
        i64::try_from(MAX_ATTRIBUTES).unwrap_or(i64::MAX)
    );
    let written = store.client().execute(insert, parameters).await;

    if written.map_err(Error::Store)? == 0 {
        return Err(if is_name_taken(store, &draft.name).await? {
            Error::NameTaken
        } else {
            Error::TooMany
        });
    }

    Ok(Attribute {
        name: draft.name.clone(),
        description,
        with_profile: draft.with_profile,
        created_at: now,
        updated_at: now,
    })
}

/// Tells whether an attribute or the scope of an API has a name, as the leader knows them.
async fn is_name_taken(store: &store::Store, name: &str) -> Result<bool> {
    let query = sql!(
        "SELECT name FROM attributes WHERE name = ?1
        UNION ALL SELECT name FROM api_scopes WHERE name = ?1"
    );
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let found: Vec<NameRow> = store
        .client()
        .query_consistent_map(query, params!(name.to_owned()), policy)
        .await
        .map_err(Error::Store)?;

    Ok(!found.is_empty())
}

/// Returns the first of these names that an attribute has, as the leader knows them. The
/// scopes of an API cannot have it.
pub(crate) async fn first_of(store: &store::Store, names: &[&str]) -> Result<Option<String>> {
    let query = sql!("SELECT name FROM attributes WHERE name IN (SELECT value FROM json_each(?1))");
    let list = serde_json::json!(names).to_string();
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let found: Vec<NameRow> = store
        .client()
        .query_consistent_map(query, params!(list), policy)
        .await
        .map_err(Error::Store)?;

    Ok(found.into_iter().next().map(|row| row.name))
}

/// Finds an attribute by its name.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::attribute::Error> {
/// let department = identity::attribute::find(store, "department").await?;
/// # let _ = department;
/// # Ok(())
/// # }
/// ```
pub async fn find(store: &store::Store, name: &str) -> Result<Option<Attribute>> {
    let query = sql!("SELECT * FROM attributes WHERE name = ?1");
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let found: Vec<Attribute> = store
        .client()
        .query_consistent_map(query, params!(name.to_owned()), policy)
        .await
        .map_err(Error::Store)?;

    Ok(found.into_iter().next())
}

/// Returns every attribute, in the order of their names.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::attribute::Error> {
/// println!("{} attributes", identity::attribute::list(store).await?.len());
/// # Ok(())
/// # }
/// ```
pub async fn list(store: &store::Store) -> Result<Vec<Attribute>> {
    let query = sql!("SELECT * FROM attributes ORDER BY name");
    let found = store.client().query_map(query, params!()).await;

    found.map_err(Error::Store)
}

/// Changes the description of an attribute and returns it as it is now, or `None` when there
/// is no such attribute.
///
/// # Errors
///
/// Returns [`Error::InvalidDescription`] for one that is empty or too long, and
/// [`Error::Store`] when a read or the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::attribute::Error> {
/// use identity::attribute;
/// use identity::store;
///
/// attribute::update(store, "department", Some("See where you work"), store::now()).await?;
/// # Ok(())
/// # }
/// ```
pub async fn update(
    store: &store::Store,
    name: &str,
    description: Option<&str>,
    now: i64,
) -> Result<Option<Attribute>> {
    let description = description.map(normalize_description).transpose()?;
    let update = sql!(
        "UPDATE attributes SET description = coalesce(?2, description), updated_at = ?3
        WHERE name = ?1"
    );
    let parameters = params!(name.to_owned(), description, now);
    let written = store.client().execute(update, parameters).await;

    if written.map_err(Error::Store)? == 0 {
        return Ok(None);
    }

    find(store, name).await
}

/// Removes an attribute with every value of it, and tells whether there was one. Every client
/// loses its scope.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::attribute::Error> {
/// let deleted = identity::attribute::delete(store, "department").await?;
/// # let _ = deleted;
/// # Ok(())
/// # }
/// ```
pub async fn delete(store: &store::Store, name: &str) -> Result<bool> {
    let delete = sql!("DELETE FROM attributes WHERE name = ?1");
    let parameters = params!(name.to_owned());
    let deleted = store.client().execute(delete, parameters).await;

    Ok(deleted.map_err(Error::Store)? > 0)
}

/// What to change about the values of a user: a new value, or `None` to remove the one there
/// is. An attribute that is not named stays as it is.
pub type Changes = BTreeMap<String, Option<String>>;

/// Checks changes before anything is written: each attribute exists, and each value is one it
/// may have.
///
/// # Errors
///
/// Returns [`Error::Unknown`] or [`Error::InvalidValue`] with the name at fault, and
/// [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::attribute::Error> {
/// use identity::attribute;
///
/// let changes = attribute::Changes::from([("department".to_owned(), Some("Sales".to_owned()))]);
///
/// attribute::check(store, &changes).await?;
/// # Ok(())
/// # }
/// ```
pub async fn check(store: &store::Store, changes: &Changes) -> Result<()> {
    if changes.is_empty() {
        return Ok(());
    }

    for (name, value) in changes {
        let is_good = value.as_ref().is_none_or(|value| {
            let length = value.len();

            length > 0 && length <= MAX_VALUE_LENGTH && !value.contains(char::is_control)
        });

        if !is_good {
            return Err(Error::InvalidValue(name.clone()));
        }
    }

    let names: Vec<&String> = changes.keys().collect();
    let query = sql!(
        "SELECT value AS name FROM json_each(?1)
        WHERE value NOT IN (SELECT name FROM attributes) ORDER BY key LIMIT 1"
    );
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let list = serde_json::json!(names).to_string();
    let unknown: Vec<NameRow> = store
        .client()
        .query_consistent_map(query, params!(list), policy)
        .await
        .map_err(Error::Store)?;

    match unknown.into_iter().next() {
        Some(row) => Err(Error::Unknown(row.name)),
        None => Ok(()),
    }
}

/// Changes the values of a user and returns all of them as they are now.
///
/// # Errors
///
/// Returns the errors of [`check`] for a change that breaks a rule, and [`Error::Store`] when a
/// read or the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str)
/// # -> Result<(), identity::attribute::Error> {
/// use identity::attribute;
///
/// let changes = attribute::Changes::from([
///     ("department".to_owned(), Some("Sales".to_owned())),
///     ("employee_id".to_owned(), None),
/// ]);
/// let values = attribute::set(store, user_id, &changes).await?;
///
/// assert_eq!(values["department"], "Sales");
/// # Ok(())
/// # }
/// ```
pub async fn set(store: &store::Store, user_id: &str, changes: &Changes) -> Result<Values> {
    check(store, changes).await?;

    let remove = sql!(
        "DELETE FROM user_attributes WHERE user_id = ?1 AND attribute IN (
            SELECT key FROM json_each(?2) WHERE type = 'null'
        )"
    );
    // An attribute or a user that was deleted since the check gets nothing.
    let write = sql!(
        "INSERT INTO user_attributes (user_id, attribute, value)
        SELECT users.id, attributes.name, entry.value
        FROM json_each(?2) AS entry, attributes, users
        WHERE entry.type != 'null' AND attributes.name = entry.key AND users.id = ?1
        ON CONFLICT (user_id, attribute) DO UPDATE SET value = excluded.value"
    );
    let list = serde_json::json!(changes).to_string();
    let batch = vec![
        (remove, params!(user_id.to_owned(), list.clone())),
        (write, params!(user_id.to_owned(), list)),
    ];
    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;

    outcomes
        .into_iter()
        .collect::<std::result::Result<Vec<usize>, _>>()
        .map_err(Error::Store)?;

    let query = sql!("SELECT user_id, attribute, value FROM user_attributes WHERE user_id = ?1");
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let rows: Vec<ValueRow> = store
        .client()
        .query_consistent_map(query, params!(user_id.to_owned()), policy)
        .await
        .map_err(Error::Store)?;

    Ok(rows
        .into_iter()
        .map(|row| (row.attribute, row.value))
        .collect())
}

/// A value of a user.
struct ValueRow {
    /// Whose value it is.
    user_id: String,

    /// The name of the attribute.
    attribute: String,

    /// The value.
    value: String,
}

/// Reads a value from a row of `user_attributes`.
impl From<&mut hiqlite::Row<'_>> for ValueRow {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            user_id: row.get("user_id"),
            attribute: row.get("attribute"),
            value: row.get("value"),
        }
    }
}

/// Returns the values of these users, by the ids of the ones who have any.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str) -> Result<(), identity::attribute::Error> {
/// let values = identity::attribute::of_users(store, &[id]).await?;
/// let department = values.get(id).and_then(|values| values.get("department"));
/// # let _ = department;
/// # Ok(())
/// # }
/// ```
pub async fn of_users(store: &store::Store, ids: &[&str]) -> Result<HashMap<String, Values>> {
    let query = sql!(
        "SELECT user_id, attribute, value FROM user_attributes
        WHERE user_id IN (SELECT value FROM json_each(?1))"
    );
    let list = serde_json::json!(ids).to_string();
    let rows: Vec<ValueRow> = store
        .client()
        .query_map(query, params!(list))
        .await
        .map_err(Error::Store)?;
    let mut values: HashMap<String, Values> = HashMap::new();

    for row in rows {
        let of_user = values.entry(row.user_id).or_default();

        of_user.insert(row.attribute, row.value);
    }

    Ok(values)
}

/// Returns the values that granted scopes release about a user: those of the attributes that
/// have one of them, and with `profile` those that go with it.
pub(crate) async fn released(store: &store::Store, user_id: &str, scopes: &str) -> Result<Values> {
    let asked: Vec<&str> = scopes
        .split(' ')
        .filter(|scope| *scope == "profile" || !(scope.is_empty() || oauth::is_scope(scope)))
        .collect();

    if asked.is_empty() {
        return Ok(Values::new());
    }

    let query = sql!(
        "SELECT user_id, attribute, value FROM user_attributes
        JOIN attributes ON attributes.name = attribute
        WHERE user_id = ?1 AND iif(with_profile, 'profile', name) IN (
            SELECT value FROM json_each(?2)
        )"
    );
    let parameters = params!(user_id.to_owned(), serde_json::json!(asked).to_string());
    let rows: Vec<ValueRow> = store
        .client()
        .query_map(query, parameters)
        .await
        .map_err(Error::Store)?;

    Ok(rows
        .into_iter()
        .map(|row| (row.attribute, row.value))
        .collect())
}

/// Returns the descriptions of the attributes that these scopes ask for, in the order of their
/// names.
pub(crate) async fn describe(store: &store::Store, scopes: &[String]) -> Result<Vec<String>> {
    let query = sql!(
        "SELECT description AS name FROM attributes
        WHERE iif(with_profile, 'profile', name) IN (SELECT value FROM json_each(?1))
        ORDER BY attributes.name"
    );
    let list = serde_json::json!(scopes).to_string();
    let rows: Vec<NameRow> = store
        .client()
        .query_map(query, params!(list))
        .await
        .map_err(Error::Store)?;

    Ok(rows.into_iter().map(|row| row.name).collect())
}
