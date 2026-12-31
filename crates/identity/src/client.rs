//! The applications that are registered with Identity, and the rules that keep their
//! redirects safe.
//!
//! A client is an app that signs people in, or a machine that calls an API. It is
//! registered once, with everything a request of it is later held against:
//!
//! - [`create`], [`find`], [`list`], [`update`] and [`delete`] manage the registrations.
//! - A confidential client gets a secret that the server makes. [`create`] and
//!   [`rotate_secret`] return it once, only its digest is stored, and
//!   [`Client::verify_secret`] compares it in constant time.
//! - [`admits`] decides which people may use a client: everyone, or the members of some
//!   groups.
//! - [`check_redirect_uri`] decides which addresses may be registered, and
//!   [`Client::allows_redirect`] matches the address of a request against them: the same
//!   string, with one exception for the port of a loopback address.

use std::fmt;

use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::bootstrap;
use crate::change;
use crate::document;
use crate::key;
use crate::oauth;
use crate::outbound;
use crate::secret;
use crate::store;
use crate::user;

/// The longest id and the longest name a client may have, in characters.
pub const MAX_NAME_LENGTH: usize = 64;

/// Why a client could not be created, read or changed.
///
/// # Examples
///
/// ```
/// use identity::client;
///
/// let error = client::check_redirect_uri("https://app.example.com/*").unwrap_err();
///
/// assert_eq!(error.to_string(), "`https://app.example.com/*` must not hold a wildcard");
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The change is about something that the document of the client says.
    #[error("nobody registered this client, so only its groups and its second factor can change")]
    Unregistered,

    /// The id is empty, too long, or has a character other than a letter, a digit, `-`,
    /// `_` or `.`.
    #[error("the id of a client is 1 to 64 letters, digits, `-`, `_` or `.`")]
    InvalidId,

    /// The name is empty, too long, or has a control character.
    #[error("the name of a client is 1 to 64 characters")]
    InvalidName,

    /// Another client has the id.
    #[error("a client with this id exists")]
    IdTaken,

    /// A redirect address breaks a rule.
    #[error(transparent)]
    InvalidUri(#[from] UriError),

    /// The address for the end of a session cannot be called.
    #[error("{0}")]
    InvalidLogoutUri(#[from] outbound::Error),

    /// A scope is neither built in nor defined by an API.
    #[error("`{0}` is not a scope")]
    UnknownScope(String),

    /// A group the client is limited to does not exist.
    #[error("`{0}` is not the id of a group")]
    UnknownGroup(String),

    /// The grant types do not fit the client. The text says how.
    #[error("{0}")]
    InvalidGrants(&'static str),

    /// The system gave no random bytes for a secret.
    #[error(transparent)]
    Secret(#[from] secret::Error),

    /// The store refused a statement or could not be reached.
    #[error("reading or writing a client")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// A redirect address that may not be registered, and the rule it breaks.
///
/// # Examples
///
/// ```
/// use identity::client;
///
/// let error = client::check_redirect_uri("http://app.example.com/callback").unwrap_err();
///
/// assert_eq!(error.problem, client::UriProblem::Insecure);
/// assert_eq!(error.uri, "http://app.example.com/callback");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{uri}` {problem}")]
pub struct UriError {
    /// The address as it was given.
    pub uri: String,

    /// The rule it breaks.
    pub problem: UriProblem,
}

/// The rule a redirect address breaks.
///
/// # Examples
///
/// ```
/// use identity::client;
///
/// assert_eq!(client::UriProblem::Fragment.to_string(), "must not have a fragment");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriProblem {
    /// It is not an absolute address with a host, or it holds a space or a control
    /// character.
    Malformed,

    /// It has a fragment, the part after `#`.
    Fragment,

    /// It holds a `*`. Addresses are compared whole, so a pattern would never match.
    Wildcard,

    /// It carries a user name or a password.
    Credentials,

    /// It does not use `https`, and it is not `http` on a loopback host.
    Insecure,
}

/// Says which rule is broken, as the end of a sentence that starts with the address.
impl fmt::Display for UriProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Malformed => {
                "is not an absolute address such as https://app.example.com/callback"
            }
            Self::Fragment => "must not have a fragment",
            Self::Wildcard => "must not hold a wildcard",
            Self::Credentials => "must not carry a user name or a password",
            Self::Insecure => "must use https, because http is accepted only for a loopback host",
        })
    }
}

/// Whether a client can keep a secret.
///
/// # Examples
///
/// ```
/// use identity::client;
///
/// assert_eq!(client::Kind::Public.as_str(), "public");
/// assert_eq!(client::Kind::parse("confidential"), Some(client::Kind::Confidential));
/// ```
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(
    as = ClientKind,
    rename_all = "snake_case",
    description = "`confidential` keeps a secret on a server. `public` runs where users can read it, such \
        as a browser or a phone."
)]
pub enum Kind {
    /// A client with a backend, which holds a secret and proves itself with it.
    Confidential,

    /// A client in a browser or on a device, which has no secret and relies on PKCE.
    Public,
}

/// Provides the stored name of a kind.
impl Kind {
    /// Returns the name the kind has in the store and in the API.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::client::Kind::Confidential.as_str(), "confidential");
    /// ```
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confidential => "confidential",
            Self::Public => "public",
        }
    }

    /// Returns the kind with the given stored name, or `None`.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::client::Kind::parse("native"), None);
    /// ```
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "confidential" => Some(Self::Confidential),
            "public" => Some(Self::Public),
            _ => None,
        }
    }
}

/// A way a client may get tokens.
///
/// # Examples
///
/// ```
/// use identity::client;
///
/// assert_eq!(client::Grant::AuthorizationCode.as_str(), "authorization_code");
/// assert_eq!(client::Grant::parse("password"), None);
/// ```
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(as = GrantType, rename_all = "snake_case", description = "How a client gets tokens.")]
pub enum Grant {
    /// A person signs in and the client exchanges the code it gets back.
    AuthorizationCode,

    /// The client trades a refresh token for new tokens.
    RefreshToken,

    /// The client asks for a token for itself, with its secret and no person.
    ClientCredentials,

    /// The client trades a token it was called with for one for another API (RFC 8693).
    #[serde(rename = "urn:ietf:params:oauth:grant-type:token-exchange")]
    #[schema(rename = "urn:ietf:params:oauth:grant-type:token-exchange")]
    TokenExchange,

    /// A device shows a code, and a person approves it on their phone or computer (RFC 8628).
    #[serde(rename = "urn:ietf:params:oauth:grant-type:device_code")]
    #[schema(rename = "urn:ietf:params:oauth:grant-type:device_code")]
    DeviceCode,
}

/// Provides the name of a grant in the protocol.
impl Grant {
    /// Every grant Identity has.
    pub const ALL: [Self; 5] = [
        Self::AuthorizationCode,
        Self::RefreshToken,
        Self::ClientCredentials,
        Self::TokenExchange,
        Self::DeviceCode,
    ];

    /// Returns the `grant_type` value, which is also the value in the store.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::client::Grant::RefreshToken.as_str(), "refresh_token");
    /// ```
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthorizationCode => "authorization_code",
            Self::RefreshToken => "refresh_token",
            Self::ClientCredentials => "client_credentials",
            Self::TokenExchange => "urn:ietf:params:oauth:grant-type:token-exchange",
            Self::DeviceCode => "urn:ietf:params:oauth:grant-type:device_code",
        }
    }

    /// Parses a `grant_type` value, or returns `None` for a grant Identity does not have.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    ///
    /// assert_eq!(client::Grant::parse("client_credentials"), Some(client::Grant::ClientCredentials));
    /// ```
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|grant| grant.as_str() == name)
    }
}

/// A registered client.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::client::Error> {
/// let found = identity::client::find(store, "identity-console").await?;
///
/// if let Some(client) = found {
///     println!("{} may redirect to {:?}", client.name, client.redirect_uris);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// The `client_id`.
    pub id: String,

    /// The name people see, on the consent page for one.
    pub name: String,

    /// Whether the client can keep a secret.
    pub kind: Kind,

    /// The addresses a login may send the browser back to.
    pub redirect_uris: Vec<String>,

    /// The addresses a logout may send the browser on to.
    pub post_logout_redirect_uris: Vec<String>,

    /// Where it hears that a session it had a login in has ended, or `None` when it does not.
    pub backchannel_logout_uri: Option<String>,

    /// The scopes the client may ask for.
    pub scopes: Vec<String>,

    /// The ways the client may get tokens.
    pub grants: Vec<Grant>,

    /// The algorithm that signs the tokens of this client.
    pub signing_algorithm: key::Algorithm,

    /// Whether the consent page is skipped, because the client is the operator's own.
    pub trusted: bool,

    /// Whether nobody gets into it with a password alone: a login for it needs a second
    /// factor as well.
    pub requires_second_factor: bool,

    /// The ids of the groups whose members may use the client, in order, or `None` when
    /// everyone may. An empty list lets in nobody.
    pub groups: Option<Vec<String>>,

    /// When the client was registered, in Unix seconds.
    pub created_at: i64,

    /// When the client last changed, in Unix seconds.
    pub updated_at: i64,

    /// When the document of a client that nobody registered has to be read again, in Unix
    /// seconds, or `None` for a registered client: see [`document`].
    pub(crate) document_expires_at: Option<i64>,

    /// When a client that nobody registered was last used, to a day.
    pub(crate) last_used_at: Option<i64>,

    /// When the secret before the current one stops working, in Unix seconds, or `None` when
    /// there is none. The time may have passed: see [`Client::old_secret_expiry`].
    old_secret_expires_at: Option<i64>,

    /// The digest of the secret, or `None` for a public client.
    secret_digest: Option<secret::Digest>,

    /// The digest of the secret before it.
    old_secret_digest: Option<secret::Digest>,
}

/// Provides the checks a request of the client is held against.
impl Client {
    /// Tells whether an administrator registered the client. One that nobody registered has the
    /// address of its document as its id: see [`document`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(client: &identity::client::Client) {
    /// if !client.is_registered() {
    ///     println!("{} is only what it says it is called", client.name);
    /// }
    /// # }
    /// ```
    pub fn is_registered(&self) -> bool {
        !document::is_address(&self.id)
    }

    /// Tells whether `presented` is the secret of the client, or the one before it while that
    /// still works.
    ///
    /// The digest of what was presented is compared with the stored digests in constant
    /// time. A public client has no secret, so nothing is its secret.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(client: &identity::client::Client) {
    /// let now = identity::store::now();
    ///
    /// if !client.verify_secret("what the request carried", now) {
    ///     println!("invalid_client");
    /// }
    /// # }
    /// ```
    pub fn verify_secret(&self, presented: &str, now: i64) -> bool {
        let presented = secret::Digest::of(presented);
        let old = self
            .old_secret_expiry(now)
            .and(self.old_secret_digest.as_ref());

        self.secret_digest
            .iter()
            .chain(old)
            .any(|stored| *stored == presented)
    }

    /// Returns when the secret before the current one stops working, in Unix seconds, or
    /// `None` when it does not work any more.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(client: &identity::client::Client) {
    /// if client.old_secret_expiry(identity::store::now()).is_some() {
    ///     println!("two secrets work");
    /// }
    /// # }
    /// ```
    pub fn old_secret_expiry(&self, now: i64) -> Option<i64> {
        self.old_secret_expires_at.filter(|end| *end > now)
    }

    /// Tells whether a request may send the browser to `presented`.
    ///
    /// The address must be one the client registered, character for character. The one
    /// exception is a registered `http` address on a loopback host: there the port may
    /// differ, because a native app listens on whatever port the system gives it
    /// (RFC 8252, section 7.3).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(client: &identity::client::Client) {
    /// if !client.allows_redirect("https://app.example.com/callback") {
    ///     println!("show our own error page, and never redirect");
    /// }
    /// # }
    /// ```
    pub fn allows_redirect(&self, presented: &str) -> bool {
        self.redirect_uris
            .iter()
            .any(|registered| same_redirect(registered, presented))
    }

    /// Tells whether a logout may send the browser on to `presented`, under the rules of
    /// [`Client::allows_redirect`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(client: &identity::client::Client) {
    /// assert!(!client.allows_post_logout_redirect("https://evil.example.com/"));
    /// # }
    /// ```
    pub fn allows_post_logout_redirect(&self, presented: &str) -> bool {
        self.post_logout_redirect_uris
            .iter()
            .any(|registered| same_redirect(registered, presented))
    }

    /// Tells whether the client may get tokens through `grant`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(client: &identity::client::Client) {
    /// use identity::client;
    ///
    /// if !client.allows_grant(client::Grant::ClientCredentials) {
    ///     println!("unauthorized_client");
    /// }
    /// # }
    /// ```
    pub fn allows_grant(&self, grant: Grant) -> bool {
        self.grants.contains(&grant)
    }

    /// Tells whether the client may ask for `scope`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(client: &identity::client::Client) {
    /// assert!(client.allows_scope("openid"));
    /// # }
    /// ```
    pub fn allows_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|allowed| allowed == scope)
    }
}

/// Reads a client from a row as the view `known_clients` has it.
impl From<&mut hiqlite::Row<'_>> for Client {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        let kind: String = row.get("kind");
        let algorithm: String = row.get("signing_algorithm");
        let digest: Option<String> = row.get("secret_digest");
        let old_digest: Option<String> = row.get("old_secret_digest");
        let grants: String = row.get("grant_types");
        let restricted = row.get::<i64>("restricted") != 0;
        let groups: Option<String> = row.get("group_ids");

        Self {
            id: row.get("id"),
            name: row.get("name"),
            // The table only accepts the two names. Anything else reads as the kind that
            // is trusted less.
            kind: Kind::parse(&kind).unwrap_or(Kind::Public),
            redirect_uris: split(&row.get::<String>("redirect_uris"), '\n'),
            post_logout_redirect_uris: split(&row.get::<String>("post_logout_redirect_uris"), '\n'),
            backchannel_logout_uri: row.get("backchannel_logout_uri"),
            scopes: split(&row.get::<String>("held_scopes"), ' '),
            grants: grants.split(' ').filter_map(Grant::parse).collect(),
            signing_algorithm: key::Algorithm::parse(&algorithm).unwrap_or(key::Algorithm::Es256),
            trusted: row.get::<i64>("trusted") != 0,
            requires_second_factor: row.get::<i64>("requires_second_factor") != 0,
            groups: restricted.then(|| split(&groups.unwrap_or_default(), ' ')),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
            document_expires_at: row.get("document_expires_at"),
            last_used_at: row.get("last_used_at"),
            old_secret_expires_at: row.get("old_secret_expires_at"),
            secret_digest: digest.as_deref().and_then(secret::Digest::from_hex),
            old_secret_digest: old_digest.as_deref().and_then(secret::Digest::from_hex),
        }
    }
}

/// Splits a stored list into its items, dropping blanks.
fn split(text: &str, separator: char) -> Vec<String> {
    let items = text.split(separator).filter(|item| !item.is_empty());

    items.map(str::to_owned).collect()
}

/// A client to register.
///
/// # Examples
///
/// ```
/// use identity::client;
///
/// let draft = client::Draft::new("Wiki", client::Kind::Confidential)
///     .redirect_uri("https://wiki.example.com/callback")
///     .scope("openid")
///     .scope("email")
///     .grant(client::Grant::AuthorizationCode)
///     .grant(client::Grant::RefreshToken);
/// # let _ = draft;
/// ```
#[derive(Debug, Clone)]
pub struct Draft {
    /// The id to give the client, or `None` for a new UUID.
    id: Option<String>,

    /// The name people see.
    name: String,

    /// Whether the client can keep a secret.
    kind: Kind,

    /// The digest of a secret that is known before the registration, or `None` to have one
    /// made.
    secret: Option<secret::Digest>,

    /// What can change after the registration.
    settings: Settings,
}

/// What a registration holds besides its id, its name and its kind.
#[derive(Debug, Clone, Default)]
struct Settings {
    /// See [`Client::redirect_uris`].
    redirect_uris: Vec<String>,

    /// See [`Client::post_logout_redirect_uris`].
    post_logout_redirect_uris: Vec<String>,

    /// Where it hears that a session it had a login in has ended, or `None` when it does not.
    backchannel_logout_uri: Option<String>,

    /// See [`Client::scopes`].
    scopes: Vec<String>,

    /// See [`Client::grants`].
    grants: Vec<Grant>,

    /// See [`Client::signing_algorithm`].
    signing_algorithm: key::Algorithm,

    /// See [`Client::trusted`].
    trusted: bool,

    /// See [`Client::requires_second_factor`].
    requires_second_factor: bool,

    /// See [`Client::groups`].
    groups: Option<Vec<String>>,
}

/// Provides the settings of a client to register. List settings append one item per call.
impl Draft {
    /// Starts a client with a name and a kind, and nothing else: no address, no scope and
    /// no grant.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    ///
    /// let draft = client::Draft::new("Billing job", client::Kind::Confidential);
    /// # let _ = draft;
    /// ```
    pub fn new(name: impl Into<String>, kind: Kind) -> Self {
        Self {
            id: None,
            name: name.into(),
            kind,
            secret: None,
            settings: Settings::default(),
        }
    }

    /// Sets the secret of a confidential client to one that is known already, by its
    /// digest. Without it [`create`] makes one. A public client has none either way.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    /// use identity::secret;
    ///
    /// let digest = secret::Digest::of("a secret from the vault of the deployment");
    /// let draft = client::Draft::new("Billing job", client::Kind::Confidential).secret(digest);
    /// # let _ = draft;
    /// ```
    #[must_use]
    pub fn secret(mut self, digest: secret::Digest) -> Self {
        self.secret = Some(digest);

        self
    }

    /// Chooses the `client_id`, for an app that has to know it before it is registered.
    /// The default is a new UUID.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    ///
    /// let draft = client::Draft::new("Console", client::Kind::Public).id("identity-console");
    /// # let _ = draft;
    /// ```
    #[must_use]
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());

        self
    }

    /// Adds an address a login may send the browser back to.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    ///
    /// let draft = client::Draft::new("App", client::Kind::Public)
    ///     .redirect_uri("http://127.0.0.1/callback");
    /// # let _ = draft;
    /// ```
    #[must_use]
    pub fn redirect_uri(mut self, uri: impl Into<String>) -> Self {
        self.settings.redirect_uris.push(uri.into());

        self
    }

    /// Adds an address a logout may send the browser on to.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    ///
    /// let draft = client::Draft::new("App", client::Kind::Public)
    ///     .post_logout_redirect_uri("https://app.example.com/");
    /// # let _ = draft;
    /// ```
    #[must_use]
    pub fn post_logout_redirect_uri(mut self, uri: impl Into<String>) -> Self {
        self.settings.post_logout_redirect_uris.push(uri.into());

        self
    }

    /// Sets where it hears that a session it had a login in has ended.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    ///
    /// let draft = client::Draft::new("Wiki", client::Kind::Confidential)
    ///     .backchannel_logout_uri("https://wiki.example.com/logged-out");
    /// # let _ = draft;
    /// ```
    #[must_use]
    pub fn backchannel_logout_uri(mut self, uri: impl Into<String>) -> Self {
        self.settings.backchannel_logout_uri = Some(uri.into());

        self
    }

    /// Adds a scope the client may ask for.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    ///
    /// let draft = client::Draft::new("App", client::Kind::Public).scope("openid");
    /// # let _ = draft;
    /// ```
    #[must_use]
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.settings.scopes.push(scope.into());

        self
    }

    /// Adds a way the client may get tokens.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    ///
    /// let draft = client::Draft::new("Job", client::Kind::Confidential)
    ///     .grant(client::Grant::ClientCredentials);
    /// # let _ = draft;
    /// ```
    #[must_use]
    pub fn grant(mut self, grant: Grant) -> Self {
        self.settings.grants.push(grant);

        self
    }

    /// Sets the algorithm that signs the tokens of the client. The default is ES256.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    /// use identity::key;
    ///
    /// let draft = client::Draft::new("Old app", client::Kind::Confidential)
    ///     .signing_algorithm(key::Algorithm::Rs256);
    /// # let _ = draft;
    /// ```
    #[must_use]
    pub fn signing_algorithm(mut self, algorithm: key::Algorithm) -> Self {
        self.settings.signing_algorithm = algorithm;

        self
    }

    /// Sets whether the consent page is skipped for the client. The default is to ask.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    ///
    /// let draft = client::Draft::new("Console", client::Kind::Public).trusted(true);
    /// # let _ = draft;
    /// ```
    #[must_use]
    pub fn trusted(mut self, trusted: bool) -> Self {
        self.settings.trusted = trusted;

        self
    }

    /// Sets whether a login for the client needs a second factor. The default is that the
    /// password is enough for whoever has no more.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    ///
    /// let draft = client::Draft::new("Payroll", client::Kind::Public).requires_second_factor(true);
    /// # let _ = draft;
    /// ```
    #[must_use]
    pub fn requires_second_factor(mut self, required: bool) -> Self {
        self.settings.requires_second_factor = required;

        self
    }

    /// Limits the client to the members of these groups, by their ids. No id lets in
    /// nobody. The default is to let everyone in.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    ///
    /// let editors = "019b6f3e-8c1a-7d52-9a40-3f6f0a1b2c40";
    /// let draft = client::Draft::new("Wiki", client::Kind::Public).groups([editors.to_owned()]);
    /// # let _ = draft;
    /// ```
    #[must_use]
    pub fn groups(mut self, ids: impl IntoIterator<Item = String>) -> Self {
        self.settings.groups = Some(ids.into_iter().collect());

        self
    }
}

/// The fields of a client to change. A field left `None` keeps its value, and a list
/// that is given replaces the whole list. The id and the kind never change.
///
/// # Examples
///
/// ```
/// use identity::client;
///
/// let changes = client::Changes { trusted: Some(true), ..client::Changes::default() };
///
/// assert_eq!(changes.name, None);
/// ```
#[derive(Debug, Clone, Default)]
pub struct Changes {
    /// A new name.
    pub name: Option<String>,

    /// The new list of redirect addresses.
    pub redirect_uris: Option<Vec<String>>,

    /// The new list of addresses after a logout.
    pub post_logout_redirect_uris: Option<Vec<String>>,

    /// Where it hears that a session it had a login in has ended.
    pub backchannel_logout_uri: change::Field<String>,

    /// The new list of scopes.
    pub scopes: Option<Vec<String>>,

    /// The new list of grants.
    pub grants: Option<Vec<Grant>>,

    /// A new signing algorithm.
    pub signing_algorithm: Option<key::Algorithm>,

    /// Whether the consent page is skipped.
    pub trusted: Option<bool>,

    /// Whether a login for it needs a second factor.
    pub requires_second_factor: Option<bool>,

    /// The new list of groups whose members may use the client. Removing it lets everyone
    /// in.
    pub groups: change::Field<Vec<String>>,
}

/// Provides the rule for clients that nobody registered.
impl Changes {
    /// Checks that only what an administrator decides about such a client changes. Its document
    /// says the rest.
    fn check_unregistered(&self) -> Result<()> {
        let is_described = self.name.is_some()
            || self.redirect_uris.is_some()
            || self.post_logout_redirect_uris.is_some()
            || self.scopes.is_some()
            || self.grants.is_some()
            || self.signing_algorithm.is_some()
            || self.trusted.is_some();

        if is_described {
            return Err(Error::Unregistered);
        }

        Ok(())
    }
}

/// A client that was just registered, with its secret. This is the only moment the
/// secret exists in the clear.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::client::Error> {
/// use identity::client;
///
/// let draft = client::Draft::new("Job", client::Kind::Confidential)
///     .grant(client::Grant::ClientCredentials);
/// let created = client::create(store, &draft, identity::store::now()).await?;
///
/// if let Some(secret) = &created.secret {
///     println!("{} {}", created.client.id, secret.expose());
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Created {
    /// The client as it is stored.
    pub client: Client,

    /// The secret made for a confidential client, or `None` for a public one and for one
    /// whose secret came with the draft.
    pub secret: Option<secret::Token>,
}

/// Checks that an address may be registered as a redirect address.
///
/// It must be absolute, with a host and no user name or password. It must have no
/// fragment and no `*`. And it must use `https`, or `http` on a loopback host, which is
/// where a native app or a developer's machine listens.
///
/// # Errors
///
/// Returns the [`UriError`] of the first rule the address breaks.
///
/// # Examples
///
/// ```
/// use identity::client;
///
/// assert!(client::check_redirect_uri("https://app.example.com/callback?tenant=a").is_ok());
/// assert!(client::check_redirect_uri("http://127.0.0.1:8000/callback").is_ok());
/// assert!(client::check_redirect_uri("http://app.example.com/callback").is_err());
/// assert!(client::check_redirect_uri("/callback").is_err());
/// ```
pub fn check_redirect_uri(uri: &str) -> std::result::Result<(), UriError> {
    let refuse = |problem| UriError {
        uri: uri.to_owned(),
        problem,
    };

    if uri.contains(|character: char| character.is_whitespace() || character.is_control()) {
        return Err(refuse(UriProblem::Malformed));
    }

    let parsed = url::Url::parse(uri).map_err(|_| refuse(UriProblem::Malformed))?;

    let Some(host) = parsed.host() else {
        return Err(refuse(UriProblem::Malformed));
    };

    if parsed.fragment().is_some() {
        return Err(refuse(UriProblem::Fragment));
    }

    if uri.contains('*') {
        return Err(refuse(UriProblem::Wildcard));
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(refuse(UriProblem::Credentials));
    }

    match parsed.scheme() {
        "https" => Ok(()),
        "http" if is_loopback(&host) => Ok(()),
        _ => Err(refuse(UriProblem::Insecure)),
    }
}

/// Returns whether a host can only be reached from the machine itself.
fn is_loopback(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Domain(domain) => *domain == "localhost" || domain.ends_with(".localhost"),
        url::Host::Ipv4(address) => address.is_loopback(),
        url::Host::Ipv6(address) => address.is_loopback(),
    }
}

/// Tells whether a presented address is the registered one: the same string, or the same
/// loopback address on another port.
fn same_redirect(registered: &str, presented: &str) -> bool {
    if registered == presented {
        return true;
    }

    let (Some(registered), Some(presented)) = (portless(registered), portless(presented)) else {
        return false;
    };

    registered == presented
}

/// Tells whether an address leads to a program on the computer of the person.
pub(crate) fn is_loopback_uri(uri: &str) -> bool {
    portless(uri).is_some()
}

/// Returns an `http` address on a loopback host without its port, or `None` for any
/// other address.
fn portless(uri: &str) -> Option<url::Url> {
    let mut parsed = url::Url::parse(uri).ok()?;
    let loopback = parsed.host().is_some_and(|host| is_loopback(&host));

    if parsed.scheme() != "http" || !loopback {
        return None;
    }

    parsed.set_port(None).ok()?;

    Some(parsed)
}

/// Checks an id an administrator chose.
fn check_id(id: &str) -> Result<()> {
    let allowed = |character: char| character.is_ascii_alphanumeric() || "-_.".contains(character);

    if id.is_empty() || id.len() > MAX_NAME_LENGTH || !id.chars().all(allowed) {
        return Err(Error::InvalidId);
    }

    Ok(())
}

/// Cuts a name that somebody else chose to the length that a client may have.
pub(crate) fn shortened(name: &str) -> String {
    name.trim().chars().take(MAX_NAME_LENGTH).collect()
}

/// Returns a name trimmed, when it is one a client may have.
pub(crate) fn normalize_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    let length = trimmed.chars().count();

    if length == 0 || length > MAX_NAME_LENGTH || trimmed.contains(char::is_control) {
        return Err(Error::InvalidName);
    }

    Ok(trimmed.to_owned())
}

/// Checks that the settings of a client fit together and fit its kind.
fn check(kind: Kind, settings: &Settings) -> Result<()> {
    let has = |grant| settings.grants.contains(&grant);

    for uri in settings
        .redirect_uris
        .iter()
        .chain(&settings.post_logout_redirect_uris)
    {
        check_redirect_uri(uri)?;
    }

    if let Some(uri) = &settings.backchannel_logout_uri {
        // Section 2.2 of the specification: `http` is only for a client that can keep a secret.
        outbound::check(uri, kind == Kind::Confidential)?;
    }

    if settings.grants.is_empty() {
        return Err(Error::InvalidGrants(
            "a client needs at least one grant type",
        ));
    }

    if kind == Kind::Public && has(Grant::ClientCredentials) {
        return Err(Error::InvalidGrants(
            "a public client has no secret, so it cannot use client_credentials",
        ));
    }

    if has(Grant::TokenExchange) && (kind == Kind::Public || !settings.trusted) {
        return Err(Error::InvalidGrants(
            "token exchange is only for a trusted client with a secret",
        ));
    }

    if has(Grant::RefreshToken) && !has(Grant::AuthorizationCode) && !has(Grant::DeviceCode) {
        return Err(Error::InvalidGrants(
            "refresh_token needs authorization_code or device_code, which issue the first one",
        ));
    }

    if has(Grant::AuthorizationCode) && settings.redirect_uris.is_empty() {
        return Err(Error::InvalidGrants(
            "authorization_code needs at least one redirect address",
        ));
    }

    Ok(())
}

/// Returns a list without its repeats, in the order the items first appear.
fn unique<T: PartialEq + Clone>(items: &[T]) -> Vec<T> {
    let mut kept = Vec::with_capacity(items.len());

    for item in items {
        if !kept.contains(item) {
            kept.push(item.clone());
        }
    }

    kept
}

/// Returns ids in order, without their repeats.
pub(crate) fn in_order(ids: &[String]) -> Vec<String> {
    let mut ids = unique(ids);

    ids.sort_unstable();

    ids
}

/// Checks that every scope is built in, or is one that an API defines, as the leader knows
/// them.
async fn check_scopes(store: &store::Store, scopes: &[String]) -> Result<()> {
    if scopes.iter().all(|scope| oauth::is_scope(scope)) {
        return Ok(());
    }

    let defined: Vec<&String> = scopes
        .iter()
        .filter(|scope| !oauth::is_scope(scope))
        .collect();
    let query = sql!(
        "SELECT value FROM json_each(?1)
        WHERE value NOT IN (
            SELECT name FROM api_scopes
            UNION ALL SELECT name FROM attributes WHERE with_profile = 0
        )
        ORDER BY key LIMIT 1"
    );
    let parameters = params!(serde_json::json!(defined).to_string());
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let read = store
        .client()
        .query_consistent_map(query, parameters, policy)
        .await;
    let unknown: Vec<ValueRow> = read.map_err(Error::Store)?;

    match unknown.into_iter().next() {
        Some(row) => Err(Error::UnknownScope(row.value)),
        None => Ok(()),
    }
}

/// Checks that every group a client is limited to exists, as the leader knows them.
pub(crate) async fn check_groups(store: &store::Store, groups: Option<&[String]>) -> Result<()> {
    let Some(asked) = groups.filter(|asked| !asked.is_empty()) else {
        return Ok(());
    };

    let query = sql!(
        "SELECT value FROM json_each(?1)
        WHERE value NOT IN (SELECT id FROM groups) ORDER BY key LIMIT 1"
    );
    let parameters = params!(serde_json::Value::from(asked).to_string());
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let read = store
        .client()
        .query_consistent_map(query, parameters, policy)
        .await;
    let unknown: Vec<ValueRow> = read.map_err(Error::Store)?;

    match unknown.into_iter().next() {
        Some(row) => Err(Error::UnknownGroup(row.value)),
        None => Ok(()),
    }
}

/// One row with a value of a list.
struct ValueRow {
    /// The value.
    value: String,
}

/// Reads the value from a row with the column `value`.
impl From<&mut hiqlite::Row<'_>> for ValueRow {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            value: row.get("value"),
        }
    }
}

/// Returns the groups of a client as the store takes them, a JSON list.
fn group_text(groups: Option<&Vec<String>>) -> String {
    serde_json::Value::from(groups.cloned().unwrap_or_default()).to_string()
}

/// Returns settings with no repeats in any list, and the groups in order.
fn tidy(settings: &Settings) -> Settings {
    Settings {
        redirect_uris: unique(&settings.redirect_uris),
        post_logout_redirect_uris: unique(&settings.post_logout_redirect_uris),
        backchannel_logout_uri: settings.backchannel_logout_uri.clone(),
        scopes: unique(&settings.scopes),
        grants: unique(&settings.grants),
        signing_algorithm: settings.signing_algorithm,
        trusted: settings.trusted,
        requires_second_factor: settings.requires_second_factor,
        groups: settings.groups.as_deref().map(in_order),
    }
}

/// Joins the grants as the store holds them.
fn grant_text(grants: &[Grant]) -> String {
    let names: Vec<&str> = grants.iter().map(|grant| grant.as_str()).collect();

    names.join(" ")
}

/// Registers a client. A confidential one gets a secret, returned here and never again,
/// unless the draft brings one.
///
/// # Errors
///
/// Returns [`Error::InvalidId`], [`Error::InvalidName`], [`Error::InvalidUri`],
/// [`Error::UnknownScope`], [`Error::UnknownGroup`] or [`Error::InvalidGrants`] when the
/// draft breaks a rule,
/// [`Error::IdTaken`] when the chosen id is in use, [`Error::Secret`] when the system has
/// no randomness, and [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::client::Error> {
/// use identity::client;
///
/// let draft = client::Draft::new("Wiki", client::Kind::Public)
///     .redirect_uri("https://wiki.example.com/callback")
///     .scope("openid")
///     .grant(client::Grant::AuthorizationCode);
/// let created = client::create(store, &draft, identity::store::now()).await?;
///
/// assert!(created.secret.is_none());
/// # Ok(())
/// # }
/// ```
pub async fn create(store: &store::Store, draft: &Draft, now: i64) -> Result<Created> {
    let name = normalize_name(&draft.name)?;
    let settings = tidy(&draft.settings);

    if let Some(id) = &draft.id {
        check_id(id)?;
    }

    check(draft.kind, &settings)?;
    check_scopes(store, &settings.scopes).await?;
    check_groups(store, settings.groups.as_deref()).await?;

    let id = draft
        .id
        .clone()
        .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());

    let secret = match (draft.kind, draft.secret) {
        (Kind::Confidential, None) => Some(secret::Token::generate()?),
        _ => None,
    };

    let digest = match draft.kind {
        Kind::Confidential => secret.as_ref().map(secret::Token::digest).or(draft.secret),
        Kind::Public => None,
    };

    // The condition keeps the outcome a row count, as for the address of a user.
    let insert = sql!(
        "INSERT INTO clients
            (id, name, kind, secret_digest, redirect_uris, post_logout_redirect_uris, scopes,
            grant_types, signing_algorithm, trusted, restricted, requires_second_factor,
            created_at, updated_at, backchannel_logout_uri)
        SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13, ?14
        WHERE NOT EXISTS (SELECT 1 FROM clients WHERE id = ?1)"
    );

    let parameters = params!(
        id.clone(),
        name.clone(),
        draft.kind.as_str(),
        digest.as_ref().map(secret::Digest::to_hex),
        settings.redirect_uris.join("\n"),
        settings.post_logout_redirect_uris.join("\n"),
        settings.scopes.join(" "),
        grant_text(&settings.grants),
        settings.signing_algorithm.as_str(),
        i64::from(settings.trusted),
        i64::from(settings.groups.is_some()),
        i64::from(settings.requires_second_factor),
        now,
        settings.backchannel_logout_uri.clone()
    );

    // Without a new client nothing is added, so the groups of the one that has the id stay.
    let limit = sql!(
        "INSERT INTO client_groups (client_id, group_id)
        SELECT ?1, id FROM groups
        WHERE changes() = 1 AND id IN (SELECT value FROM json_each(?2))"
    );

    let batch = vec![
        (insert, parameters),
        (
            limit,
            params!(id.clone(), group_text(settings.groups.as_ref())),
        ),
    ];

    if write(store, batch).await? == 0 {
        return Err(Error::IdTaken);
    }

    let client = Client {
        id,
        name,
        kind: draft.kind,
        redirect_uris: settings.redirect_uris,
        post_logout_redirect_uris: settings.post_logout_redirect_uris,
        backchannel_logout_uri: settings.backchannel_logout_uri,
        scopes: settings.scopes,
        grants: settings.grants,
        signing_algorithm: settings.signing_algorithm,
        trusted: settings.trusted,
        requires_second_factor: settings.requires_second_factor,
        groups: settings.groups,
        created_at: now,
        updated_at: now,
        document_expires_at: None,
        last_used_at: None,
        old_secret_expires_at: None,
        secret_digest: digest,
        old_secret_digest: None,
    };

    Ok(Created { client, secret })
}

/// Runs statements in one transaction, and returns how many rows the first one wrote.
async fn write(
    store: &store::Store,
    batch: Vec<(impl Into<std::borrow::Cow<'static, str>>, hiqlite::Params)>,
) -> Result<usize> {
    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let written = outcomes
        .into_iter()
        .collect::<std::result::Result<Vec<usize>, _>>()
        .map_err(Error::Store)?;

    Ok(written.first().copied().unwrap_or_default())
}

/// Tells whether a person may use a client: everyone may use one that is not limited, and
/// only the members of its groups one that is. Administrators may always use the console,
/// so that nobody locks them out of it.
///
/// It reads the local copy, so a change counts from the next request on.
///
/// # Errors
///
/// Returns [`Error::Store`] when a read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(
/// #     store: &identity::store::Store,
/// #     client: &identity::client::Client,
/// #     user_id: &str,
/// # ) -> Result<(), identity::client::Error> {
/// if !identity::client::admits(store, client, user_id).await? {
///     println!("access_denied");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn admits(store: &store::Store, client: &Client, user_id: &str) -> Result<bool> {
    if client.groups.is_none() {
        return Ok(true);
    }

    // The group `admins` always lets its members into the console.
    let query = sql!(
        "SELECT group_id AS value FROM group_members
        WHERE user_id = ?2 AND (
            group_id IN (SELECT group_id FROM client_groups WHERE client_id = ?1)
            OR (?1 = ?3 AND group_id = (SELECT id FROM groups WHERE name = ?4))
        )
        LIMIT 1"
    );
    let parameters = params!(
        client.id.clone(),
        user_id.to_owned(),
        bootstrap::CONSOLE_CLIENT_ID,
        user::ADMINS
    );
    let found: Option<ValueRow> = store
        .client()
        .query_map_optional(query, parameters)
        .await
        .map_err(Error::Store)?;

    Ok(found.is_some())
}

/// Returns the client with the given id, from the local copy.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::client::Error> {
/// let found = identity::client::find(store, "no-such-client").await?;
///
/// assert_eq!(found, None);
/// # Ok(())
/// # }
/// ```
pub async fn find(store: &store::Store, id: &str) -> Result<Option<Client>> {
    let query = sql!("SELECT * FROM known_clients WHERE id = ?1");
    let found = store
        .client()
        .query_map_optional(query, params!(id.to_owned()))
        .await
        .map_err(Error::Store)?;

    // One that nobody registered may be some milliseconds old, from another instance.
    if found.is_none() && document::is_address(id) {
        return find_fresh(store, id).await;
    }

    Ok(found)
}

/// Returns the client with the given id as the leader holds it, for a caller that is
/// about to write, or that just wrote.
pub(crate) async fn find_fresh(store: &store::Store, id: &str) -> Result<Option<Client>> {
    let query = sql!("SELECT * FROM known_clients WHERE id = ?1");
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let read = store
        .client()
        .query_consistent_map(query, params!(id.to_owned()), policy)
        .await;

    Ok(read.map_err(Error::Store)?.into_iter().next())
}

/// Returns a page of the clients, in the order of their ids. The page goes on after the id
/// in [`store::Page::after`]. `is_registered` picks the ones that an administrator registered,
/// or the others.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::client::Error> {
/// use identity::client;
/// use identity::store;
///
/// let first = client::list(store, &store::Page::first(50), None).await?;
/// let after = first.last().map(|client| client.id.clone());
/// let second = client::list(store, &store::Page { after, limit: 50 }, None).await?;
/// # let _ = second;
/// # Ok(())
/// # }
/// ```
pub async fn list(
    store: &store::Store,
    page: &store::Page,
    is_registered: Option<bool>,
) -> Result<Vec<Client>> {
    let query = sql!(
        "SELECT * FROM known_clients
        WHERE id > ?1 AND (?3 IS NULL OR (document_expires_at IS NULL) = ?3)
        ORDER BY id LIMIT ?2"
    );
    let after = page.after.clone().unwrap_or_default();
    let parameters = params!(after, i64::from(page.limit), is_registered.map(i64::from));
    let found = store.client().query_map(query, parameters).await;

    found.map_err(Error::Store)
}

/// Returns a page of the clients that are limited to a group, in the order of their ids.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, group_id: &str) -> Result<(), identity::client::Error> {
/// use identity::client;
/// use identity::store;
///
/// let limited = client::list_of_group(store, group_id, &store::Page::first(50)).await?;
/// # let _ = limited;
/// # Ok(())
/// # }
/// ```
pub async fn list_of_group(
    store: &store::Store,
    group_id: &str,
    page: &store::Page,
) -> Result<Vec<Client>> {
    let query = sql!(
        "SELECT * FROM known_clients
        WHERE id > ?1 AND restricted = 1
            AND id IN (SELECT client_id FROM client_groups WHERE group_id = ?3)
        ORDER BY id LIMIT ?2"
    );
    let after = page.after.clone().unwrap_or_default();
    let parameters = params!(after, i64::from(page.limit), group_id.to_owned());
    let found = store.client().query_map(query, parameters).await;

    found.map_err(Error::Store)
}

/// The redirect addresses of a client, one on each line.
struct RedirectRow {
    /// The addresses.
    redirect_uris: String,
}

/// Reads the addresses from a row with the column `redirect_uris`.
impl From<&mut hiqlite::Row<'_>> for RedirectRow {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            redirect_uris: row.get("redirect_uris"),
        }
    }
}

/// Tells whether a registered client gets its answers on `origin`, as a browser writes it
/// in the `Origin` header.
pub(crate) async fn has_origin(store: &store::Store, origin: &str) -> Result<bool> {
    // A page without an origin of its own says `null`. No client is there.
    if origin.is_empty() || origin == "null" {
        return Ok(false);
    }

    // The query only narrows down the rows: `https://a.example` is also a part of
    // `https://a.example.net/`.
    let query = sql!("SELECT redirect_uris FROM clients WHERE instr(redirect_uris, ?1) > 0");
    let rows: Vec<RedirectRow> = store
        .client()
        .query_map(query, params!(origin.to_owned()))
        .await
        .map_err(Error::Store)?;
    let is_there = |uri: &str| {
        url::Url::parse(uri).is_ok_and(|url| url.origin().ascii_serialization() == origin)
    };

    Ok(rows
        .iter()
        .any(|row| row.redirect_uris.split('\n').any(is_there)))
}

/// Changes a client and returns it as it is now, or `None` when there is no such client.
///
/// The changes are laid over the client as the leader holds it, and the result is held
/// against every rule of [`create`] before it is written.
///
/// # Errors
///
/// Returns the errors of [`create`] for a rule the changed client would break, and
/// [`Error::Store`] when a read or the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str) -> Result<(), identity::client::Error> {
/// use identity::client;
///
/// let changes = client::Changes {
///     redirect_uris: Some(vec!["https://wiki.example.com/callback".to_owned()]),
///     ..client::Changes::default()
/// };
/// let changed = client::update(store, id, &changes, identity::store::now()).await?;
/// # let _ = changed;
/// # Ok(())
/// # }
/// ```
pub async fn update(
    store: &store::Store,
    id: &str,
    changes: &Changes,
    now: i64,
) -> Result<Option<Client>> {
    let Some(mut client) = find_fresh(store, id).await? else {
        return Ok(None);
    };

    if !client.is_registered() {
        changes.check_unregistered()?;
    }

    let name = changes.name.as_deref().map(normalize_name).transpose()?;
    let lists = changes.clone();

    let settings = tidy(&Settings {
        redirect_uris: lists.redirect_uris.unwrap_or(client.redirect_uris),
        post_logout_redirect_uris: lists
            .post_logout_redirect_uris
            .unwrap_or(client.post_logout_redirect_uris),
        backchannel_logout_uri: lists
            .backchannel_logout_uri
            .over(client.backchannel_logout_uri),
        scopes: lists.scopes.unwrap_or(client.scopes),
        grants: lists.grants.unwrap_or(client.grants),
        signing_algorithm: lists.signing_algorithm.unwrap_or(client.signing_algorithm),
        trusted: lists.trusted.unwrap_or(client.trusted),
        requires_second_factor: lists
            .requires_second_factor
            .unwrap_or(client.requires_second_factor),
        groups: lists.groups.over(client.groups),
    });

    check(client.kind, &settings)?;

    if changes.scopes.is_some() {
        check_scopes(store, &settings.scopes).await?;
    }

    // A group that was deleted since is no fault of a change that does not name it.
    if changes.groups.is_change() {
        check_groups(store, settings.groups.as_deref()).await?;
    }

    let update = sql!(
        "UPDATE clients
        SET name = ?2, redirect_uris = ?3, post_logout_redirect_uris = ?4,
            scopes = coalesce(?5, scopes),
            grant_types = ?6, signing_algorithm = ?7, trusted = ?8, restricted = ?9,
            requires_second_factor = ?10, updated_at = ?11, backchannel_logout_uri = ?12
        WHERE id = ?1"
    );

    client.name = name.unwrap_or(client.name);

    let parameters = params!(
        id.to_owned(),
        client.name.clone(),
        settings.redirect_uris.join("\n"),
        settings.post_logout_redirect_uris.join("\n"),
        // The scopes of a client that nobody registered are more than its row has.
        changes.scopes.as_ref().map(|_| settings.scopes.join(" ")),
        grant_text(&settings.grants),
        settings.signing_algorithm.as_str(),
        i64::from(settings.trusted),
        i64::from(settings.groups.is_some()),
        i64::from(settings.requires_second_factor),
        now,
        settings.backchannel_logout_uri.clone()
    );

    let open = sql!("DELETE FROM client_groups WHERE client_id = ?1");
    let limit = sql!(
        "INSERT INTO client_groups (client_id, group_id)
        SELECT clients.id, groups.id FROM clients, groups
        WHERE clients.id = ?1 AND groups.id IN (SELECT value FROM json_each(?2))"
    );
    let groups = group_text(settings.groups.as_ref());

    let batch = vec![
        (update, parameters),
        (open, params!(id.to_owned())),
        (limit, params!(id.to_owned(), groups)),
    ];

    let updated = write(store, batch).await?;

    // The client was deleted between the read and the write.
    if updated == 0 {
        return Ok(None);
    }

    client.redirect_uris = settings.redirect_uris;
    client.post_logout_redirect_uris = settings.post_logout_redirect_uris;
    client.backchannel_logout_uri = settings.backchannel_logout_uri;
    client.scopes = settings.scopes;
    client.grants = settings.grants;
    client.signing_algorithm = settings.signing_algorithm;
    client.trusted = settings.trusted;
    client.requires_second_factor = settings.requires_second_factor;
    client.groups = settings.groups;
    client.updated_at = now;

    Ok(Some(client))
}

/// How long the secret before the current one can go on working, in seconds: seven days.
pub const LONGEST_OLD_SECRET: i64 = 7 * 24 * 60 * 60;

/// Gives a confidential client a new secret and returns it, once. Returns `None` when there
/// is no such client, or when it is public.
///
/// The old secret goes on working for `keep_old_for` seconds, at most
/// [`LONGEST_OLD_SECRET`]. With 0 it stops with the same write, which is what a secret that
/// leaked needs. The one before the old secret always stops, so a client never has more than
/// two.
///
/// # Errors
///
/// Returns [`Error::Secret`] when the system has no randomness, and [`Error::Store`] when
/// the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str) -> Result<(), identity::client::Error> {
/// let rotated = identity::client::rotate_secret(store, id, 0, identity::store::now()).await?;
///
/// if let Some(secret) = rotated {
///     println!("{}", secret.expose());
/// }
/// # Ok(())
/// # }
/// ```
pub async fn rotate_secret(
    store: &store::Store,
    id: &str,
    keep_old_for: i64,
    now: i64,
) -> Result<Option<secret::Token>> {
    let secret = secret::Token::generate()?;
    let end = now.saturating_add(keep_old_for.clamp(0, LONGEST_OLD_SECRET));

    let update = sql!(
        "UPDATE clients SET secret_digest = ?2, updated_at = ?3,
            old_secret_digest = CASE WHEN ?4 > ?3 THEN secret_digest END,
            old_secret_expires_at = CASE WHEN ?4 > ?3 THEN ?4 END
        WHERE id = ?1 AND kind = 'confidential'"
    );

    let parameters = params!(id.to_owned(), secret.digest().to_hex(), now, end);
    let updated = store
        .client()
        .execute(update, parameters)
        .await
        .map_err(Error::Store)?;

    Ok((updated == 1).then_some(secret))
}

/// Ends the secret before the current one now, and tells whether the client exists.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str) -> Result<(), identity::client::Error> {
/// let exists = identity::client::end_old_secret(store, id, identity::store::now()).await?;
/// # let _ = exists;
/// # Ok(())
/// # }
/// ```
pub async fn end_old_secret(store: &store::Store, id: &str, now: i64) -> Result<bool> {
    let update = sql!(
        "UPDATE clients SET old_secret_digest = NULL, old_secret_expires_at = NULL, updated_at = ?2
        WHERE id = ?1"
    );
    let updated = store
        .client()
        .execute(update, params!(id.to_owned(), now))
        .await
        .map_err(Error::Store)?;

    Ok(updated == 1)
}

/// Removes a client, and tells whether there was one.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, id: &str) -> Result<(), identity::client::Error> {
/// let deleted = identity::client::delete(store, id).await?;
/// # let _ = deleted;
/// # Ok(())
/// # }
/// ```
pub async fn delete(store: &store::Store, id: &str) -> Result<bool> {
    let delete = sql!("DELETE FROM clients WHERE id = ?1");
    let deleted = store
        .client()
        .execute(delete, params!(id.to_owned()))
        .await
        .map_err(Error::Store)?;

    Ok(deleted == 1)
}
