//! The providers that people can sign in with besides Identity itself.
//!
//! An administrator registers Identity at the provider and the provider here, and every
//! instance knows it from the next request on. [`crate::federation`] speaks to it,
//! [`crate::connection`] remembers whose account is whose, and the pages under `/login/with`
//! put the two together.

use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::config;
use crate::secret;
use crate::sign_up;
use crate::store;

/// The address of GitHub itself. A company can run its own somewhere else.
pub const GITHUB: &str = "https://github.com";

/// The most characters a name may have. It has to fit on a button.
const MAX_NAME: usize = 64;

/// The most characters of an id or a secret that a provider gave out.
const MAX_CREDENTIAL: usize = 2048;

/// Why a provider could not be read or written.
///
/// # Examples
///
/// ```
/// use identity::provider;
///
/// let error = provider::Error::from(provider::InvalidError::new("name", "is empty"));
///
/// assert_eq!(error.to_string(), "`name` is empty");
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A field cannot have this value.
    #[error(transparent)]
    Invalid(#[from] InvalidError),

    /// The secret could not be sealed or opened.
    #[error(transparent)]
    Secret(#[from] secret::Error),

    /// The store refused a statement or could not be reached.
    #[error("reading or writing a provider")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// A field that cannot have its value.
///
/// # Examples
///
/// ```
/// let error = identity::provider::InvalidError::new("scopes", "must have `openid`");
///
/// assert_eq!(error.field, "scopes");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{field}` {reason}")]
pub struct InvalidError {
    /// The name of the field in the API.
    pub field: &'static str,

    /// What is wrong with it.
    pub reason: String,
}

/// Provides the constructor.
impl InvalidError {
    /// Names a field and what is wrong with it.
    ///
    /// # Examples
    ///
    /// ```
    /// let error = identity::provider::InvalidError::new("name", "is empty");
    ///
    /// assert_eq!(error.reason, "is empty");
    /// ```
    pub fn new(field: &'static str, reason: impl Into<String>) -> Self {
        Self {
            field,
            reason: reason.into(),
        }
    }
}

/// How a provider is spoken to.
///
/// # Examples
///
/// ```
/// use identity::provider;
///
/// assert_eq!(provider::Kind::Openid.as_str(), "openid");
/// ```
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = ProviderKind)]
pub enum Kind {
    /// `OpenID` Connect, which nearly every provider speaks.
    Openid,

    /// GitHub, which only speaks OAuth and tells who somebody is through its API.
    Github,
}

/// Provides what differs between the kinds before the first call.
impl Kind {
    /// Returns the name in the store and in the API.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::provider::Kind::Github.as_str(), "github");
    /// ```
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Openid => "openid",
            Self::Github => "github",
        }
    }

    /// Reads the name in the store. The table accepts no other.
    fn parse(text: &str) -> Self {
        match text {
            "github" => Self::Github,
            _ => Self::Openid,
        }
    }

    /// Returns what a provider of this kind is asked for when nobody says otherwise.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::provider;
    ///
    /// assert!(provider::Kind::Openid.default_scopes().contains(&"openid"));
    /// ```
    pub fn default_scopes(self) -> &'static [&'static str] {
        match self {
            Self::Openid => &["openid", "profile", "email"],
            Self::Github => &["read:user", "user:email"],
        }
    }
}

/// What an administrator decides about a provider, and can change.
///
/// # Examples
///
/// ```
/// use identity::provider;
///
/// let choices = provider::Choices::new("Google", provider::Kind::Openid);
///
/// assert!(!choices.creates_users);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choices {
    /// What the button on the login page says.
    pub name: String,

    /// The scopes to ask for.
    pub scopes: Vec<String>,

    /// Whether somebody who has no account here gets one.
    pub creates_users: bool,

    /// The domains whose addresses get an account. None means all.
    pub domains: Vec<String>,

    /// Whether an address that the provider verified finds the user who has it here.
    pub trusts_email: bool,
}

/// Provides the safe start and the check.
impl Choices {
    /// Starts with the usual scopes, for people who are known here already.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::provider;
    ///
    /// let choices = provider::Choices::new("GitHub", provider::Kind::Github);
    ///
    /// assert_eq!(choices.name, "GitHub");
    /// ```
    pub fn new(name: impl Into<String>, kind: Kind) -> Self {
        let scopes = kind
            .default_scopes()
            .iter()
            .map(|scope| (*scope).to_owned());

        Self {
            name: name.into(),
            scopes: scopes.collect(),
            creates_users: false,
            domains: Vec::new(),
            trusts_email: false,
        }
    }

    /// Checks every choice and returns them as they are stored.
    fn checked(mut self, kind: Kind) -> std::result::Result<Self, InvalidError> {
        self.name = check_text("name", &self.name, MAX_NAME)?;

        for scope in &self.scopes {
            // The characters of RFC 6749, which leave out the space between two scopes.
            let is_scope = scope
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\');

            if scope.is_empty() || !is_scope {
                return Err(InvalidError::new(
                    "scopes",
                    format!("has `{scope}`, which is no scope"),
                ));
            }
        }

        if kind == Kind::Openid && !self.scopes.iter().any(|scope| scope == "openid") {
            return Err(InvalidError::new("scopes", "must have `openid`"));
        }

        if !self.domains.is_empty() {
            let policy = sign_up::Policy::domains(&self.domains)
                .map_err(|error| InvalidError::new("domains", error.to_string()))?;

            self.domains = policy.listed().to_vec();
        }

        Ok(self)
    }
}

/// Trims a text and checks its length and its characters.
fn check_text(
    field: &'static str,
    text: &str,
    most: usize,
) -> std::result::Result<String, InvalidError> {
    let text = text.trim();

    if text.is_empty() {
        return Err(InvalidError::new(field, "is empty"));
    }

    if text.chars().count() > most {
        return Err(InvalidError::new(
            field,
            format!("has more than {most} characters"),
        ));
    }

    if text.contains(char::is_control) {
        return Err(InvalidError::new(field, "has a control character"));
    }

    Ok(text.to_owned())
}

/// A provider to add.
///
/// # Examples
///
/// ```
/// use identity::provider;
///
/// let draft = provider::Draft {
///     kind: provider::Kind::Openid,
///     issuer: "https://accounts.google.com".to_owned(),
///     client_id: "identity".to_owned(),
///     client_secret: "a secret".to_owned(),
///     choices: provider::Choices::new("Google", provider::Kind::Openid),
/// };
///
/// assert!(!format!("{draft:?}").contains("a secret"));
/// ```
#[derive(Clone)]
pub struct Draft {
    /// How it is spoken to.
    pub kind: Kind,

    /// Its issuer as its own documents write it, or the address of a GitHub.
    pub issuer: String,

    /// Who Identity is there.
    pub client_id: String,

    /// The secret of that client.
    pub client_secret: String,

    /// What the administrator decides.
    pub choices: Choices,
}

/// Prints everything but the secret.
impl std::fmt::Debug for Draft {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Draft")
            .field("kind", &self.kind)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("choices", &self.choices)
            .finish_non_exhaustive()
    }
}

/// A provider, as the store holds it.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::provider::Error> {
/// for provider in identity::provider::all(store).await? {
///     println!("{} at {}", provider.choices.name, provider.issuer);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Provider {
    /// The id, a UUID version 7.
    pub id: String,

    /// How it is spoken to.
    pub kind: Kind,

    /// Its issuer, or the address of a GitHub.
    pub issuer: String,

    /// Who Identity is there.
    pub client_id: String,

    /// The secret of that client, sealed.
    sealed_client_secret: Vec<u8>,

    /// What the administrator decided.
    pub choices: Choices,

    /// How many accounts of the provider are connected to a user.
    pub connections: i64,

    /// When it was added, in Unix seconds.
    pub created_at: i64,

    /// When it changed last, in Unix seconds.
    pub updated_at: i64,
}

/// Reads a provider from its columns.
impl From<&mut hiqlite::Row<'_>> for Provider {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        let kind: String = row.get("kind");
        let scopes: String = row.get("scopes");
        let domains: String = row.get("domains");
        let creates_users: i64 = row.get("creates_users");
        let trusts_email: i64 = row.get("trusts_email");

        Self {
            id: row.get("id"),
            kind: Kind::parse(&kind),
            issuer: row.get("issuer"),
            client_id: row.get("client_id"),
            sealed_client_secret: row.get("sealed_client_secret"),
            choices: Choices {
                name: row.get("name"),
                scopes: scopes.split_whitespace().map(str::to_owned).collect(),
                creates_users: creates_users != 0,
                domains: domains.lines().map(str::to_owned).collect(),
                trusts_email: trusts_email != 0,
            },
            connections: row.get("connections"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        }
    }
}

/// Provides what the login needs of a provider.
impl Provider {
    /// Returns the address the provider sends people back to. It is registered there.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(provider: &identity::provider::Provider, settings: &identity::config::Settings) {
    /// println!("register {}", provider.callback_url(settings));
    /// # }
    /// ```
    pub fn callback_url(&self, settings: &config::Settings) -> String {
        format!("{}/login/with/{}/callback", settings.issuer, self.id)
    }

    /// Opens the secret of the client.
    pub(crate) fn client_secret(&self, settings: &config::Settings) -> Result<secret::Opened> {
        let context = seal_context(&self.id);
        let opened = secret::open(&settings.master_key, &context, &self.sealed_client_secret)?;

        Ok(opened)
    }

    /// Tells whether somebody with this address gets an account. The address must be
    /// normalized, see [`crate::user::normalize_email`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(provider: &identity::provider::Provider) {
    /// println!("{}", provider.admits("ada@example.com"));
    /// # }
    /// ```
    pub fn admits(&self, email: &str) -> bool {
        let domain = email.split_once('@').map(|(_, domain)| domain);
        let domains = &self.choices.domains;
        let is_listed = || domains.iter().any(|listed| Some(listed.as_str()) == domain);

        self.choices.creates_users && (domains.is_empty() || is_listed())
    }
}

/// Returns the context that the secret of a provider is sealed under.
pub(crate) fn seal_context(id: &str) -> String {
    format!("provider:{id}")
}

/// Adds a provider. Whether it answers is for the caller to find out before: see
/// [`crate::federation::Directory::discover`].
///
/// # Errors
///
/// Returns [`Error::Invalid`] for a field that cannot have its value, [`Error::Secret`] when
/// the system has no randomness, and [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(
/// #     store: &identity::store::Store,
/// #     settings: &identity::config::Settings,
/// #     draft: identity::provider::Draft,
/// # ) -> Result<(), identity::provider::Error> {
/// let provider = identity::provider::create(store, settings, draft, 0).await?;
///
/// println!("register {}", provider.callback_url(settings));
/// # Ok(())
/// # }
/// ```
pub async fn create(
    store: &store::Store,
    settings: &config::Settings,
    draft: Draft,
    now: i64,
) -> Result<Provider> {
    let choices = draft.choices.checked(draft.kind)?;
    let client_id = check_text("client_id", &draft.client_id, MAX_CREDENTIAL)?;
    let id = uuid::Uuid::now_v7().to_string();
    let sealed_client_secret = seal(settings, &id, &draft.client_secret)?;

    let provider = Provider {
        id,
        kind: draft.kind,
        issuer: draft.issuer,
        client_id,
        sealed_client_secret,
        choices,
        connections: 0,
        created_at: now,
        updated_at: now,
    };

    let insert = sql!(
        "INSERT INTO providers
            (id, name, kind, issuer, client_id, sealed_client_secret, scopes, creates_users,
            domains, trusts_email, created_at, updated_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)"
    );

    let choices = &provider.choices;
    let parameters = params!(
        provider.id.clone(),
        choices.name.clone(),
        provider.kind.as_str(),
        provider.issuer.clone(),
        provider.client_id.clone(),
        provider.sealed_client_secret.clone(),
        choices.scopes.join(" "),
        i64::from(choices.creates_users),
        choices.domains.join("\n"),
        i64::from(choices.trusts_email),
        now
    );

    store
        .client()
        .execute(insert, parameters)
        .await
        .map_err(Error::Store)?;

    Ok(provider)
}

/// Checks and seals the secret of a client.
fn seal(settings: &config::Settings, id: &str, client_secret: &str) -> Result<Vec<u8>> {
    let client_secret = check_text("client_secret", client_secret, MAX_CREDENTIAL)?;
    let context = seal_context(id);

    Ok(secret::seal(
        &settings.master_key,
        &context,
        client_secret.as_bytes(),
    )?)
}

/// What a change of a provider sets. What is `None` stays.
///
/// # Examples
///
/// ```
/// let changes = identity::provider::Changes::default();
///
/// assert!(changes.client_id.is_none());
/// ```
#[derive(Clone, Default)]
pub struct Changes {
    /// Who Identity is there from now on.
    pub client_id: Option<String>,

    /// The new secret.
    pub client_secret: Option<String>,

    /// What the administrator decides now.
    pub choices: Option<Choices>,
}

/// Changes a provider that was just read, and returns it as it is now, or `None` when it is
/// gone.
///
/// # Errors
///
/// Returns what [`create`] does.
///
/// # Examples
///
/// ```no_run
/// # async fn run(
/// #     store: &identity::store::Store,
/// #     settings: &identity::config::Settings,
/// #     provider: identity::provider::Provider,
/// # ) -> Result<(), identity::provider::Error> {
/// use identity::provider;
///
/// let changes = provider::Changes {
///     client_secret: Some("a new secret".to_owned()),
///     ..provider::Changes::default()
/// };
///
/// provider::update(store, settings, provider, changes, 0).await?;
/// # Ok(())
/// # }
/// ```
pub async fn update(
    store: &store::Store,
    settings: &config::Settings,
    mut provider: Provider,
    changes: Changes,
    now: i64,
) -> Result<Option<Provider>> {
    if let Some(choices) = changes.choices {
        provider.choices = choices.checked(provider.kind)?;
    }

    if let Some(client_id) = changes.client_id {
        provider.client_id = check_text("client_id", &client_id, MAX_CREDENTIAL)?;
    }

    let sealed = changes
        .client_secret
        .map(|client_secret| seal(settings, &provider.id, &client_secret))
        .transpose()?;

    // A secret that does not change is not written, so this never undoes a new master key.
    let update = sql!(
        "UPDATE providers
        SET name = ?2, client_id = ?3, sealed_client_secret = COALESCE(?4, sealed_client_secret),
            scopes = ?5, creates_users = ?6, domains = ?7, trusts_email = ?8, updated_at = ?9
        WHERE id = ?1"
    );

    let choices = &provider.choices;
    let parameters = params!(
        provider.id.clone(),
        choices.name.clone(),
        provider.client_id.clone(),
        sealed.clone(),
        choices.scopes.join(" "),
        i64::from(choices.creates_users),
        choices.domains.join("\n"),
        i64::from(choices.trusts_email),
        now
    );

    let updated = store
        .client()
        .execute(update, parameters)
        .await
        .map_err(Error::Store)?;

    provider.updated_at = now;
    provider.sealed_client_secret = sealed.unwrap_or(provider.sealed_client_secret);

    Ok((updated == 1).then_some(provider))
}

/// Returns a provider, or `None` when there is none with this id.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::provider::Error> {
/// assert!(identity::provider::find(store, "nothing").await?.is_none());
/// # Ok(())
/// # }
/// ```
pub async fn find(store: &store::Store, id: &str) -> Result<Option<Provider>> {
    let query = sql!(
        "SELECT id, name, kind, issuer, client_id, sealed_client_secret, scopes, creates_users,
            domains, trusts_email, created_at, updated_at,
            (SELECT COUNT(*) FROM connections WHERE provider_id = providers.id) AS connections
        FROM providers WHERE id = ?1"
    );
    let found = store
        .client()
        .query_map_optional(query, params!(id.to_owned()));

    found.await.map_err(Error::Store)
}

/// Returns every provider, in the order of their names. There are a few at most.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::provider::Error> {
/// println!("{} providers", identity::provider::all(store).await?.len());
/// # Ok(())
/// # }
/// ```
pub async fn all(store: &store::Store) -> Result<Vec<Provider>> {
    let query = sql!(
        "SELECT id, name, kind, issuer, client_id, sealed_client_secret, scopes, creates_users,
            domains, trusts_email, created_at, updated_at,
            (SELECT COUNT(*) FROM connections WHERE provider_id = providers.id) AS connections
        FROM providers ORDER BY name COLLATE NOCASE, id"
    );
    let found = store.client().query_map(query, params!()).await;

    found.map_err(Error::Store)
}

/// Deletes a provider with every connection to it. Returns whether there was one.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::provider::Error> {
/// assert!(!identity::provider::delete(store, "nothing").await?);
/// # Ok(())
/// # }
/// ```
pub async fn delete(store: &store::Store, id: &str) -> Result<bool> {
    let delete = sql!("DELETE FROM providers WHERE id = ?1");
    let deleted = store.client().execute(delete, params!(id.to_owned())).await;

    Ok(deleted.map_err(Error::Store)? == 1)
}
