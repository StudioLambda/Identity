//! The people who sign in, and the groups they belong to.
//!
//! A [`User`] is a row of `users`. Its email address is the name it signs in with, kept
//! trimmed and lowercased so that two spellings of one address are one user. Its password
//! hash never leaves this module inside a `User`: only [`find_credentials`] returns it,
//! for the login to verify.
//!
//! A [`Group`] is a name and its members. Group names become the `groups` claim, and
//! membership of [`ADMINS`] is what the management API asks for.

use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::oauth;
use crate::store;

/// The name of the built-in group whose members may manage Identity. A migration creates
/// it, and it cannot be deleted.
pub const ADMINS: &str = "admins";

/// The longest email address accepted, from RFC 5321.
pub const MAX_EMAIL_LENGTH: usize = 254;

/// The longest display or group name accepted, in characters.
pub const MAX_NAME_LENGTH: usize = 200;

/// The result of an operation on users or groups.
pub type Result<T> = std::result::Result<T, Error>;

/// Why an operation on users or groups failed.
///
/// # Examples
///
/// ```
/// use identity::user;
///
/// fn status(error: &user::Error) -> u16 {
///     match error {
///         user::Error::InvalidEmail | user::Error::InvalidName => 422,
///         user::Error::Store(_) => 503,
///         _ => 409,
///     }
/// }
/// # let _ = status;
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The text is not an email address Identity accepts.
    #[error("the email address is not valid")]
    InvalidEmail,

    /// A name is empty where it must not be, or longer than [`MAX_NAME_LENGTH`].
    #[error("the name is empty or too long")]
    InvalidName,

    /// Another user already has this email address.
    #[error("the email address belongs to another user")]
    EmailTaken,

    /// A group with this name already exists.
    #[error("a group with this name exists")]
    GroupExists,

    /// The change would leave nobody who may manage Identity.
    #[error("this is the last administrator who can sign in")]
    LastAdministrator,

    /// The group [`ADMINS`] can be neither renamed nor deleted.
    #[error("the group {ADMINS} is built in")]
    BuiltInGroup,

    /// The store refused a read or a write.
    #[error("querying the store for users")]
    Store(#[source] hiqlite::Error),
}

/// A person who can sign in.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::user::Error> {
/// use identity::store;
/// use identity::user;
///
/// let draft = user::Draft::new("Ada@Example.com").with_name("Ada");
/// let created = user::create(store, &draft, store::now()).await?;
///
/// assert_eq!(created.email, "ada@example.com");
/// assert!(!created.is_disabled());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct User {
    /// The id of the user, a UUID version 7. It is the `sub` of the user's tokens and
    /// never changes.
    pub id: String,

    /// The email address the user signs in with, trimmed and lowercased.
    pub email: String,

    /// Whether the user has proven that the address is theirs.
    pub email_verified: bool,

    /// The display name, which may be empty.
    pub name: String,

    /// Whether the user has a password. A user without one signs in for the first time
    /// through an invite link.
    pub has_password: bool,

    /// When the user was disabled, in Unix seconds, or `None` while the user may sign in.
    pub disabled_at: Option<i64>,

    /// When the user was created, in Unix seconds.
    pub created_at: i64,

    /// When the user was last changed, in Unix seconds.
    pub updated_at: i64,
}

/// Provides the question every login asks of a user.
impl User {
    /// Tells whether the user is disabled: still readable, and refused at every login.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(user: &identity::user::User) {
    /// if user.is_disabled() {
    ///     println!("{} may not sign in", user.email);
    /// }
    /// # }
    /// ```
    pub fn is_disabled(&self) -> bool {
        self.disabled_at.is_some()
    }
}

/// Reads a user from the columns [`USER_COLUMNS`] names.
impl From<&mut hiqlite::Row<'_>> for User {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            email: row.get("email"),
            email_verified: row.get::<i64>("email_verified") != 0,
            name: row.get("name"),
            has_password: row.get::<i64>("has_password") != 0,
            disabled_at: row.get("disabled_at"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        }
    }
}

/// A user and the password hash to verify a login against.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::user::Error> {
/// let found = identity::user::find_credentials(store, "ada@example.com").await?;
/// let hash = found.and_then(|credentials| credentials.password_hash);
/// # let _ = hash;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Credentials {
    /// The user the address belongs to.
    pub user: User,

    /// The PHC string of the user's password, or `None` when no password is set.
    pub password_hash: Option<String>,
}

/// Reads credentials from the user columns plus `password_hash`.
impl From<&mut hiqlite::Row<'_>> for Credentials {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            password_hash: row.get("password_hash"),
            user: User::from(row),
        }
    }
}

/// What is needed to create a user: an email address, and a display name if there is one.
///
/// # Examples
///
/// ```
/// use identity::user;
///
/// let draft = user::Draft::new("ada@example.com").with_name("Ada Lovelace");
/// # let _ = draft;
/// ```
#[derive(Debug, Clone)]
pub struct Draft {
    /// The email address, as it was typed.
    email: String,

    /// The display name, empty when none was given.
    name: String,

    /// Whether the address is known to be theirs.
    email_verified: bool,
}

/// Provides the constructor and the one optional setting.
impl Draft {
    /// Starts a new user with an email address and no display name.
    ///
    /// # Examples
    ///
    /// ```
    /// let draft = identity::user::Draft::new("ada@example.com");
    /// # let _ = draft;
    /// ```
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            name: String::new(),
            email_verified: false,
        }
    }

    /// Sets the display name.
    ///
    /// # Examples
    ///
    /// ```
    /// let draft = identity::user::Draft::new("ada@example.com").with_name("Ada");
    /// # let _ = draft;
    /// ```
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();

        self
    }

    /// Says that the address is known to be theirs.
    ///
    /// # Examples
    ///
    /// ```
    /// let draft = identity::user::Draft::new("ada@example.com").email_verified(true);
    /// # let _ = draft;
    /// ```
    #[must_use]
    pub fn email_verified(mut self, verified: bool) -> Self {
        self.email_verified = verified;

        self
    }
}

/// The fields of a user to change. A field left `None` keeps its value.
///
/// # Examples
///
/// ```
/// use identity::user;
///
/// let changes = user::Changes { name: Some("Ada".to_owned()), ..user::Changes::default() };
///
/// assert_eq!(changes.email, None);
/// ```
#[derive(Debug, Clone, Default)]
pub struct Changes {
    /// A new email address.
    pub email: Option<String>,

    /// Whether the address is proven. Changing the address does not reset it: the caller
    /// decides.
    pub email_verified: Option<bool>,

    /// A new display name.
    pub name: Option<String>,

    /// Whether the user is kept from signing in. Disabling twice keeps the first time.
    pub disabled: Option<bool>,
}

/// Returns an email address in the one form Identity stores and compares: trimmed and
/// lowercased.
///
/// The check is deliberately loose, because only a delivered message proves an address:
/// one `@` with text on both sides, no white space or control character, and at most
/// [`MAX_EMAIL_LENGTH`] bytes.
///
/// # Errors
///
/// Returns [`Error::InvalidEmail`] when the text fails that check.
///
/// # Examples
///
/// ```
/// use identity::user;
///
/// assert_eq!(user::normalize_email("  Ada@Example.COM ")?, "ada@example.com");
/// assert!(user::normalize_email("ada.example.com").is_err());
/// # Ok::<(), user::Error>(())
/// ```
pub fn normalize_email(text: &str) -> Result<String> {
    let email = text.trim().to_lowercase();
    let forbidden = |character: char| character.is_whitespace() || character.is_control();

    let well_formed = match email.split_once('@') {
        Some((local, domain)) => !local.is_empty() && !domain.is_empty() && !domain.contains('@'),
        None => false,
    };

    if !well_formed || email.len() > MAX_EMAIL_LENGTH || email.contains(forbidden) {
        return Err(Error::InvalidEmail);
    }

    Ok(email)
}

/// Checks a display or group name and returns it trimmed.
///
/// # Errors
///
/// Returns [`Error::InvalidName`] for a name longer than [`MAX_NAME_LENGTH`], one with control
/// characters, and an empty one where that is not allowed.
///
/// # Examples
///
/// ```
/// use identity::user;
///
/// assert_eq!(user::normalize_name(" Ada ", false)?, "Ada");
/// assert!(user::normalize_name(" ", false).is_err());
/// # Ok::<(), user::Error>(())
/// ```
pub fn normalize_name(text: &str, may_be_empty: bool) -> Result<String> {
    let name = text.trim();
    let too_long = name.chars().count() > MAX_NAME_LENGTH;

    if too_long || name.contains(char::is_control) || (name.is_empty() && !may_be_empty) {
        return Err(Error::InvalidName);
    }

    Ok(name.to_owned())
}

/// Creates a user with no password, and returns it.
///
/// # Errors
///
/// Returns [`Error::InvalidEmail`] or [`Error::InvalidName`] for input that fails its
/// check, [`Error::EmailTaken`] when another user has the address, whatever its case, and
/// [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::user::Error> {
/// use identity::store;
/// use identity::user;
///
/// let ada = user::create(store, &user::Draft::new("ada@example.com"), store::now()).await?;
///
/// println!("created {}", ada.id);
/// # Ok(())
/// # }
/// ```
pub async fn create(store: &store::Store, draft: &Draft, now: i64) -> Result<User> {
    let email = normalize_email(&draft.email)?;
    let name = normalize_name(&draft.name, true)?;
    let id = uuid::Uuid::now_v7().to_string();

    // The condition keeps the outcome a row count. A unique violation would be an error
    // with only a message to tell it from a broken store.
    let insert = sql!(
        "INSERT INTO users (id, email, name, email_verified, created_at, updated_at)
        SELECT ?1, ?2, ?3, ?5, ?4, ?4
        WHERE NOT EXISTS (SELECT 1 FROM users WHERE email = ?2)"
    );

    let parameters = params!(
        id.clone(),
        email.clone(),
        name.clone(),
        now,
        i64::from(draft.email_verified)
    );
    let inserted = store
        .client()
        .execute(insert, parameters)
        .await
        .map_err(Error::Store)?;

    if inserted == 0 {
        return Err(Error::EmailTaken);
    }

    Ok(User {
        id,
        email,
        email_verified: draft.email_verified,
        name,
        has_password: false,
        disabled_at: None,
        created_at: now,
        updated_at: now,
    })
}

/// Returns the user with this id, disabled or not, or `None`.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str) -> Result<(), identity::user::Error> {
/// if let Some(found) = identity::user::find(store, id).await? {
///     println!("{}", found.email);
/// }
/// # Ok(())
/// # }
/// ```
pub async fn find(store: &store::Store, id: &str) -> Result<Option<User>> {
    let query = sql!(
        "SELECT id, email, email_verified, name, password_hash IS NOT NULL AS has_password,
            disabled_at, created_at, updated_at
        FROM users WHERE id = ?1"
    );

    let found = store
        .client()
        .query_map_optional(query, params!(id.to_owned()))
        .await;

    found.map_err(Error::Store)
}

/// Returns the user with this email address, in any case, or `None`. An address that is
/// not valid belongs to nobody.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::user::Error> {
/// let found = identity::user::find_by_email(store, "Ada@Example.com").await?;
/// # let _ = found;
/// # Ok(())
/// # }
/// ```
pub async fn find_by_email(store: &store::Store, email: &str) -> Result<Option<User>> {
    let found = find_credentials(store, email).await?;

    Ok(found.map(|credentials| credentials.user))
}

/// Returns the user with this email address together with the password hash, for the
/// login to verify. An address that is not valid belongs to nobody.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::user::Error> {
/// let found = identity::user::find_credentials(store, "ada@example.com").await?;
/// # let _ = found;
/// # Ok(())
/// # }
/// ```
pub async fn find_credentials(store: &store::Store, email: &str) -> Result<Option<Credentials>> {
    let Ok(email) = normalize_email(email) else {
        return Ok(None);
    };

    let query = sql!(
        "SELECT id, email, email_verified, name, password_hash IS NOT NULL AS has_password,
            disabled_at, created_at, updated_at, password_hash
        FROM users WHERE email = ?1"
    );

    let found = store
        .client()
        .query_map_optional(query, params!(email))
        .await;

    found.map_err(Error::Store)
}

/// Returns the user with this id together with the password hash, for a login that goes on
/// after its password was checked.
pub(crate) async fn find_credentials_by_id(
    store: &store::Store,
    id: &str,
) -> Result<Option<Credentials>> {
    let query = sql!(
        "SELECT id, email, email_verified, name, password_hash IS NOT NULL AS has_password,
            disabled_at, created_at, updated_at, password_hash
        FROM users WHERE id = ?1"
    );

    let found = store
        .client()
        .query_map_optional(query, params!(id.to_owned()))
        .await;

    found.map_err(Error::Store)
}

/// Changes the fields of a user that `changes` names, and returns the user as it is then.
/// Returns `None` when no user has this id.
///
/// A new address is not verified unless `changes` says so, and ends the links that were sent to
/// the one before.
///
/// # Errors
///
/// Returns [`Error::InvalidEmail`] or [`Error::InvalidName`] for input that fails its
/// check, [`Error::EmailTaken`] when another user has the new address, and
/// [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str) -> Result<(), identity::user::Error> {
/// use identity::store;
/// use identity::user;
///
/// let changes = user::Changes { email_verified: Some(true), ..user::Changes::default() };
/// let updated = user::update(store, id, &changes, store::now()).await?;
/// # let _ = updated;
/// # Ok(())
/// # }
/// ```
pub async fn update(
    store: &store::Store,
    id: &str,
    changes: &Changes,
    now: i64,
) -> Result<Option<User>> {
    let email = changes.email.as_deref().map(normalize_email).transpose()?;
    let name = changes
        .name
        .as_deref()
        .map(|name| normalize_name(name, true))
        .transpose()?;
    let verified = changes.email_verified.map(i64::from);
    let disabled = changes.disabled.map(i64::from);

    // The subquery names the one administrator who can sign in, when there is only one.
    let update = sql!(
        "UPDATE users
        SET email = coalesce(?2, email), email_verified = coalesce(?3, email_verified AND (?2 IS NULL OR email = ?2)),
            name = coalesce(?4, name), updated_at = ?5,
            disabled_at = CASE ?6 WHEN 1 THEN coalesce(disabled_at, ?5) WHEN 0 THEN NULL ELSE disabled_at END
        WHERE id = ?1 AND NOT EXISTS (SELECT 1 FROM users WHERE email = ?2 AND id != ?1)
        AND (?6 IS NOT 1 OR id IS NOT (
            SELECT CASE WHEN count(*) = 1 THEN max(members.user_id) END
            FROM group_members AS members JOIN users AS admins ON admins.id = members.user_id
            WHERE members.group_id = '00000000-0000-7000-8000-000000000001' AND admins.disabled_at IS NULL
        ))"
    );

    // In the same batch, so a disabled user never has a session.
    let end_sessions = sql!(
        "DELETE FROM sessions
        WHERE user_id = ?1
        AND EXISTS (SELECT 1 FROM users WHERE id = ?1 AND disabled_at IS NOT NULL)"
    );

    // A link in the mailbox of an address that was taken away opens the account no more.
    let end_links = sql!(
        "DELETE FROM links
        WHERE user_id = ?1 AND used_at IS NULL
            AND emailed_to != (SELECT email FROM users WHERE id = ?1)"
    );

    let parameters = params!(id.to_owned(), email.clone(), verified, name, now, disabled);
    let batch = vec![
        (update, parameters),
        (end_sessions, params!(id.to_owned())),
        (end_links, params!(id.to_owned())),
    ];
    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let updated = outcomes
        .into_iter()
        .next()
        .transpose()
        .map_err(Error::Store)?;
    let user = find_fresh(store, id).await?;

    if updated == Some(1) {
        return Ok(user);
    }

    // No row changed although the user exists: one of the two conditions failed.
    if user.is_none() {
        return Ok(None);
    }

    let owner = match email {
        Some(email) => find_by_email(store, &email).await?,
        None => None,
    };

    Err(match owner.filter(|owner| owner.id != id) {
        Some(_) => Error::EmailTaken,
        None => Error::LastAdministrator,
    })
}

/// Returns a page of the users, in the order they were created. With `search`, only the
/// ones whose address or name contains it, where the case of letters outside ASCII counts.
pub(crate) async fn list(
    store: &store::Store,
    search: &str,
    page: &store::Page,
) -> Result<Vec<User>> {
    let query = sql!(
        "SELECT id, email, email_verified, name, password_hash IS NOT NULL AS has_password,
            disabled_at, created_at, updated_at
        FROM users
        WHERE id > ?1 AND (instr(email, lower(?2)) > 0 OR instr(lower(name), lower(?2)) > 0)
        ORDER BY id LIMIT ?3"
    );

    let after = page.after.clone().unwrap_or_default();
    let parameters = params!(after, search.to_owned(), i64::from(page.limit));
    let found = store.client().query_map(query, parameters).await;

    found.map_err(Error::Store)
}

/// Returns a page of the members of a group, in the order the users were created.
pub(crate) async fn members(
    store: &store::Store,
    group_id: &str,
    page: &store::Page,
) -> Result<Vec<User>> {
    let query = sql!(
        "SELECT users.id, users.email, users.email_verified, users.name,
            users.password_hash IS NOT NULL AS has_password, users.disabled_at,
            users.created_at, users.updated_at
        FROM group_members JOIN users ON users.id = group_members.user_id
        WHERE group_members.group_id = ?1 AND users.id > ?2
        ORDER BY users.id LIMIT ?3"
    );

    let after = page.after.clone().unwrap_or_default();
    let parameters = params!(group_id.to_owned(), after, i64::from(page.limit));
    let found = store.client().query_map(query, parameters).await;

    found.map_err(Error::Store)
}

/// Reads a user through the leader, so that a write this instance just made is seen.
pub(crate) async fn find_fresh(store: &store::Store, id: &str) -> Result<Option<User>> {
    let query = sql!(
        "SELECT id, email, email_verified, name, password_hash IS NOT NULL AS has_password,
            disabled_at, created_at, updated_at
        FROM users WHERE id = ?1"
    );

    let policy = hiqlite::ReadPolicy::ReadIndex;
    let read = store
        .client()
        .query_consistent_map(query, params!(id.to_owned()), policy)
        .await;

    Ok(read.map_err(Error::Store)?.into_iter().next())
}

/// Disables a user or enables it again. Returns whether a user has this id.
///
/// A disabled user stays readable and keeps its data, and is refused at every login. Its
/// sessions end, and their refresh tokens with them.
///
/// # Errors
///
/// Returns [`Error::LastAdministrator`] when nobody could manage Identity any more, and
/// [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str) -> Result<(), identity::user::Error> {
/// use identity::store;
/// use identity::user;
///
/// user::set_disabled(store, id, true, store::now()).await?;
/// # Ok(())
/// # }
/// ```
pub async fn set_disabled(
    store: &store::Store,
    id: &str,
    disabled: bool,
    now: i64,
) -> Result<bool> {
    let changes = Changes {
        disabled: Some(disabled),
        ..Changes::default()
    };
    let updated = update(store, id, &changes, now).await?;

    Ok(updated.is_some())
}

/// Stores a new password hash for a user. Returns whether a user has this id.
///
/// The hash is a PHC string from the password module. This function does not look at it.
///
/// # Errors
///
/// Returns [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str, hash: &str)
/// # -> Result<(), identity::user::Error> {
/// use identity::store;
/// use identity::user;
///
/// user::set_password_hash(store, id, hash, store::now()).await?;
/// # Ok(())
/// # }
/// ```
pub async fn set_password_hash(
    store: &store::Store,
    id: &str,
    hash: &str,
    now: i64,
) -> Result<bool> {
    let update = sql!("UPDATE users SET password_hash = ?2, updated_at = ?3 WHERE id = ?1");
    let parameters = params!(id.to_owned(), hash.to_owned(), now);
    let updated = store
        .client()
        .execute(update, parameters)
        .await
        .map_err(Error::Store)?;

    Ok(updated > 0)
}

/// Stores the hash of the same password at another cost, while the user still has `old`.
/// Returns whether it did: a password that was replaced in the meantime stays.
pub(crate) async fn upgrade_password_hash(
    store: &store::Store,
    id: &str,
    old: &str,
    new: &str,
    now: i64,
) -> Result<bool> {
    let update = sql!(
        "UPDATE users SET password_hash = ?3, updated_at = ?4 WHERE id = ?1 AND password_hash = ?2"
    );
    let parameters = params!(id.to_owned(), old.to_owned(), new.to_owned(), now);
    let updated = store
        .client()
        .execute(update, parameters)
        .await
        .map_err(Error::Store)?;

    Ok(updated > 0)
}

/// Sets a new password, and together with it ends every session of the user but
/// `kept_session` and every one-time link that could replace the password or the address.
pub(crate) async fn change_password(
    store: &store::Store,
    id: &str,
    hash: &str,
    kept_session: &str,
    now: i64,
) -> Result<()> {
    let set_password = sql!("UPDATE users SET password_hash = ?2, updated_at = ?3 WHERE id = ?1");
    let end_sessions = sql!("DELETE FROM sessions WHERE user_id = ?1 AND id != ?2");
    let end_links = sql!("DELETE FROM links WHERE user_id = ?1 AND used_at IS NULL");
    let end_moves = sql!("DELETE FROM mailbox_links WHERE user_id = ?1");
    let id = id.to_owned();
    let batch = vec![
        (set_password, params!(id.clone(), hash.to_owned(), now)),
        (end_sessions, params!(id.clone(), kept_session.to_owned())),
        (end_links, params!(id.clone())),
        (end_moves, params!(id)),
    ];

    store
        .client()
        .txn(batch)
        .await
        .map_err(Error::Store)?
        .into_iter()
        .collect::<std::result::Result<Vec<_>, _>>()
        .map(|_| ())
        .map_err(Error::Store)
}

/// Returns the scopes of `asked` that the user may hold: [`oauth::MANAGE_SCOPE`] only as a
/// member of [`ADMINS`], the scope of an API that is limited to groups only as a member of
/// one of them, and all the others.
///
/// A login that asks for more goes on with less, as OAuth allows: one client, such as the
/// console, serves administrators and everyone else, and the token answer says what was
/// granted. It is asked again for every token, so leaving the group takes effect at the
/// next one.
pub(crate) async fn allowed_scopes(
    store: &store::Store,
    user_id: &str,
    asked: Vec<String>,
) -> Result<Vec<String>> {
    let wants_to_manage = asked.iter().any(|scope| scope == oauth::MANAGE_SCOPE);
    let may_manage = wants_to_manage && is_member(store, ADMINS, user_id).await?;
    let held = held_scopes(store, user_id, &asked).await?;
    let is_allowed = |scope: &String| match scope.as_str() {
        oauth::MANAGE_SCOPE => may_manage,
        scope if oauth::is_scope(scope) => true,
        _ => held.contains(scope),
    };

    Ok(asked.into_iter().filter(is_allowed).collect())
}

/// Returns the scopes of APIs and of attributes among `asked` that the user may hold.
async fn held_scopes(store: &store::Store, user_id: &str, asked: &[String]) -> Result<Vec<String>> {
    if asked.iter().all(|scope| oauth::is_scope(scope)) {
        return Ok(Vec::new());
    }

    let query = sql!(
        "SELECT name FROM api_scopes
        WHERE name IN (SELECT value FROM json_each(?1)) AND (
            restricted = 0 OR EXISTS (
                SELECT 1 FROM api_scope_groups
                JOIN group_members ON group_members.group_id = api_scope_groups.group_id
                WHERE scope = api_scopes.name AND user_id = ?2
            )
        )
        UNION ALL
        SELECT name FROM attributes
        WHERE with_profile = 0 AND name IN (SELECT value FROM json_each(?1))"
    );
    let list = serde_json::json!(asked).to_string();
    let rows: Vec<NameRow> = store
        .client()
        .query_as(query, params!(list, user_id.to_owned()))
        .await
        .map_err(Error::Store)?;

    Ok(rows.into_iter().map(|row| row.name).collect())
}

/// Deletes a user and everything that belongs to it. Returns whether a user had this id.
///
/// The rows of other tables that name the user go with it, through their foreign keys.
///
/// # Errors
///
/// Returns [`Error::LastAdministrator`] when nobody could manage Identity any more, and
/// [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str) -> Result<(), identity::user::Error> {
/// let existed = identity::user::delete(store, id).await?;
/// # let _ = existed;
/// # Ok(())
/// # }
/// ```
pub async fn delete(store: &store::Store, id: &str) -> Result<bool> {
    let delete = sql!(
        "DELETE FROM users
        WHERE id = ?1 AND id IS NOT (
            SELECT CASE WHEN count(*) = 1 THEN max(members.user_id) END
            FROM group_members AS members JOIN users AS admins ON admins.id = members.user_id
            WHERE members.group_id = '00000000-0000-7000-8000-000000000001' AND admins.disabled_at IS NULL
        )"
    );
    let deleted = store.client().execute(delete, params!(id.to_owned())).await;

    if deleted.map_err(Error::Store)? > 0 {
        return Ok(true);
    }

    match find_fresh(store, id).await? {
        Some(_) => Err(Error::LastAdministrator),
        None => Ok(false),
    }
}

/// A named set of users.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::user::Error> {
/// use identity::store;
/// use identity::user;
///
/// let group = user::create_group(store, "billing", store::now()).await?;
///
/// assert_eq!(group.name, "billing");
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[non_exhaustive]
pub struct Group {
    /// The id of the group, a UUID version 7.
    pub id: String,

    /// The name of the group, which is what the `groups` claim carries.
    pub name: String,

    /// When the group was created, in Unix seconds.
    pub created_at: i64,
}

/// Reads a group from a row with every column of the table.
impl From<&mut hiqlite::Row<'_>> for Group {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            name: row.get("name"),
            created_at: row.get("created_at"),
        }
    }
}

/// Creates a group and returns it.
///
/// # Errors
///
/// Returns [`Error::InvalidName`] for an empty or too long name, [`Error::GroupExists`]
/// when a group has the name, and [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::user::Error> {
/// use identity::store;
/// use identity::user;
///
/// let group = user::create_group(store, "billing", store::now()).await?;
/// # let _ = group;
/// # Ok(())
/// # }
/// ```
pub async fn create_group(store: &store::Store, name: &str, now: i64) -> Result<Group> {
    let name = normalize_name(name, false)?;
    let id = uuid::Uuid::now_v7().to_string();

    let insert = sql!(
        "INSERT INTO groups (id, name, created_at)
        SELECT ?1, ?2, ?3 WHERE NOT EXISTS (SELECT 1 FROM groups WHERE name = ?2)"
    );

    let parameters = params!(id.clone(), name.clone(), now);
    let inserted = store
        .client()
        .execute(insert, parameters)
        .await
        .map_err(Error::Store)?;

    if inserted == 0 {
        return Err(Error::GroupExists);
    }

    Ok(Group {
        id,
        name,
        created_at: now,
    })
}

/// Returns the group with this name, or `None`.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::user::Error> {
/// use identity::user;
///
/// let admins = user::find_group(store, user::ADMINS).await?;
///
/// assert!(admins.is_some());
/// # Ok(())
/// # }
/// ```
pub async fn find_group(store: &store::Store, name: &str) -> Result<Option<Group>> {
    let query = sql!("SELECT id, name, created_at FROM groups WHERE name = ?1");
    let found = store
        .client()
        .query_as_optional(query, params!(name.to_owned()))
        .await;

    found.map_err(Error::Store)
}

/// Adds a user to the group named `group`. Returns `false` when the group or the user
/// does not exist. Adding a member twice changes nothing.
///
/// # Errors
///
/// Returns [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str) -> Result<(), identity::user::Error> {
/// use identity::store;
/// use identity::user;
///
/// user::add_member(store, user::ADMINS, user_id, store::now()).await?;
/// # Ok(())
/// # }
/// ```
pub async fn add_member(
    store: &store::Store,
    group: &str,
    user_id: &str,
    now: i64,
) -> Result<bool> {
    let insert = sql!(
        "INSERT INTO group_members (group_id, user_id, created_at)
        SELECT groups.id, users.id, ?3 FROM groups, users
        WHERE groups.name = ?1 AND users.id = ?2
        ON CONFLICT (group_id, user_id) DO NOTHING"
    );

    let parameters = params!(group.to_owned(), user_id.to_owned(), now);

    store
        .client()
        .execute(insert, parameters)
        .await
        .map_err(Error::Store)?;

    is_member(store, group, user_id).await
}

/// Removes a user from the group named `group`. Returns whether the user was a member.
///
/// # Errors
///
/// Returns [`Error::LastAdministrator`] when nobody could manage Identity any more, and
/// [`Error::Store`] when the store refuses the write.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str) -> Result<(), identity::user::Error> {
/// let removed = identity::user::remove_member(store, "billing", user_id).await?;
/// # let _ = removed;
/// # Ok(())
/// # }
/// ```
pub async fn remove_member(store: &store::Store, group: &str, user_id: &str) -> Result<bool> {
    let delete = sql!(
        "DELETE FROM group_members
        WHERE user_id = ?2 AND group_id = (SELECT id FROM groups WHERE name = ?1)
        AND (?1 != 'admins' OR user_id IS NOT (
            SELECT CASE WHEN count(*) = 1 THEN max(members.user_id) END
            FROM group_members AS members JOIN users AS admins ON admins.id = members.user_id
            WHERE members.group_id = '00000000-0000-7000-8000-000000000001' AND admins.disabled_at IS NULL
        ))"
    );

    let parameters = params!(group.to_owned(), user_id.to_owned());
    let deleted = store
        .client()
        .execute(delete, parameters)
        .await
        .map_err(Error::Store)?;

    if deleted > 0 {
        return Ok(true);
    }

    // A follower can still show a membership that ended a moment ago. The answer is then
    // too strict, and right when it is asked again.
    if group == ADMINS && is_member(store, group, user_id).await? {
        return Err(Error::LastAdministrator);
    }

    Ok(false)
}

/// The one column of a query that returns names.
#[derive(serde::Deserialize)]
struct NameRow {
    /// The name of a group.
    name: String,
}

/// Returns the names of the groups a user belongs to, in alphabetical order.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str) -> Result<(), identity::user::Error> {
/// let groups = identity::user::groups_of(store, user_id).await?;
///
/// println!("{}", groups.join(", "));
/// # Ok(())
/// # }
/// ```
pub async fn groups_of(store: &store::Store, user_id: &str) -> Result<Vec<String>> {
    let query = sql!(
        "SELECT groups.name AS name FROM group_members
        JOIN groups ON groups.id = group_members.group_id
        WHERE group_members.user_id = ?1 ORDER BY groups.name"
    );

    let rows = store
        .client()
        .query_as::<NameRow, _>(query, params!(user_id.to_owned()))
        .await;

    Ok(rows
        .map_err(Error::Store)?
        .into_iter()
        .map(|row| row.name)
        .collect())
}

/// Tells whether a user belongs to the group named `group`.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str) -> Result<(), identity::user::Error> {
/// use identity::user;
///
/// if user::is_member(store, user::ADMINS, user_id).await? {
///     println!("an administrator");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn is_member(store: &store::Store, group: &str, user_id: &str) -> Result<bool> {
    let groups = groups_of(store, user_id).await?;

    Ok(groups.iter().any(|name| name == group))
}

/// Returns the group with this id. A miss is asked again through the leader, for a group
/// another instance created a moment ago.
pub(crate) async fn group(store: &store::Store, id: &str) -> Result<Option<Group>> {
    let query = sql!("SELECT id, name, created_at FROM groups WHERE id = ?1");
    let local = store
        .client()
        .query_map_optional(query, params!(id.to_owned()))
        .await
        .map_err(Error::Store)?;

    if local.is_some() {
        return Ok(local);
    }

    let policy = hiqlite::ReadPolicy::ReadIndex;
    let read = store
        .client()
        .query_consistent_map(query, params!(id.to_owned()), policy)
        .await;

    Ok(read.map_err(Error::Store)?.into_iter().next())
}

/// Returns a page of the groups, in the order they were created.
pub(crate) async fn groups(store: &store::Store, page: &store::Page) -> Result<Vec<Group>> {
    let query = sql!("SELECT id, name, created_at FROM groups WHERE id > ?1 ORDER BY id LIMIT ?2");
    let after = page.after.clone().unwrap_or_default();
    let parameters = params!(after, i64::from(page.limit));
    let found = store.client().query_map(query, parameters).await;

    found.map_err(Error::Store)
}

/// Returns a page of the groups a user is in, in the order the groups were created.
pub(crate) async fn memberships(
    store: &store::Store,
    user_id: &str,
    page: &store::Page,
) -> Result<Vec<Group>> {
    let query = sql!(
        "SELECT groups.id, groups.name, groups.created_at
        FROM group_members JOIN groups ON groups.id = group_members.group_id
        WHERE group_members.user_id = ?1 AND groups.id > ?2
        ORDER BY groups.id LIMIT ?3"
    );

    let after = page.after.clone().unwrap_or_default();
    let parameters = params!(user_id.to_owned(), after, i64::from(page.limit));
    let found = store.client().query_map(query, parameters).await;

    found.map_err(Error::Store)
}

/// Renames a group. The next tokens of its members carry the new name.
pub(crate) async fn rename_group(store: &store::Store, group: &Group, name: &str) -> Result<Group> {
    let name = normalize_name(name, false)?;

    if group.name == ADMINS && name != ADMINS {
        return Err(Error::BuiltInGroup);
    }

    let update = sql!(
        "UPDATE groups SET name = ?2
        WHERE id = ?1 AND NOT EXISTS (SELECT 1 FROM groups WHERE name = ?2 AND id != ?1)"
    );

    let parameters = params!(group.id.clone(), name.clone());
    let updated = store
        .client()
        .execute(update, parameters)
        .await
        .map_err(Error::Store)?;

    if updated == 0 {
        return Err(Error::GroupExists);
    }

    Ok(Group {
        name,
        ..group.clone()
    })
}

/// Deletes a group. Its members stay.
pub(crate) async fn delete_group(store: &store::Store, group: &Group) -> Result<()> {
    if group.name == ADMINS {
        return Err(Error::BuiltInGroup);
    }

    let delete = sql!("DELETE FROM groups WHERE id = ?1");
    let deleted = store
        .client()
        .execute(delete, params!(group.id.clone()))
        .await;

    deleted.map(|_| ()).map_err(Error::Store)
}
