//! The settings of one Identity instance.
//!
//! [`Settings`] is built once at start and passed by reference to everything else, so no
//! module reads the environment or keeps global state. There are two ways to get one:
//!
//! - [`Settings::builder`] takes typed values and does no I/O. Tests use it.
//! - [`Settings::from_env`] reads the `IDENTITY_*` variables and the settings file, parses them
//!   and feeds the builder. The binary uses it.
//!
//! Both end in [`Builder::build`], which checks every rule at once and returns an [`Error`]
//! that names the offending setting by its environment variable.

use std::fmt;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::path::Path;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use crate::backup;
use crate::brand;
use crate::mail;
use crate::password;
use crate::secret;
use crate::sign_up;
use crate::user;

mod file;

/// The variable that names the settings file, which holds any of the other settings. A variable
/// wins over the file.
pub const CONFIG: &str = "IDENTITY_CONFIG";

/// The variable that holds the primary color of the pages, as `#rrggbb`. When it is set, nobody
/// can change the color in the console.
pub const PRIMARY_COLOR: &str = "IDENTITY_PRIMARY_COLOR";

/// The variable that holds the path of the logo of the pages, an SVG or a PNG. When it is set,
/// nobody can change the logo in the console.
pub const LOGO: &str = "IDENTITY_LOGO";

/// The variable that holds the address of the mail server. See [`mail::Server::new`].
pub const SMTP_URL: &str = "IDENTITY_SMTP_URL";

/// The variable that holds the user name for the mail server.
pub const SMTP_USERNAME: &str = "IDENTITY_SMTP_USERNAME";

/// The variable that holds the password for the mail server.
pub const SMTP_PASSWORD: &str = "IDENTITY_SMTP_PASSWORD";

/// The variable that holds the sender of every message.
pub const EMAIL_FROM: &str = "IDENTITY_EMAIL_FROM";

/// The variable that holds how many messages an hour one network address can have sent
/// through the public pages. Zero turns the limit off.
pub const EMAIL_LIMIT: &str = "IDENTITY_EMAIL_LIMIT";

/// The variable that says whether people move their account to another address on their own,
/// `true` or `false`.
pub const ACCOUNT_EMAIL_CHANGE: &str = "IDENTITY_ACCOUNT_EMAIL_CHANGE";

/// The variable that says who can make an account: `closed`, `open`, or domains. When it is
/// set, nobody can change it in the console.
pub const SIGN_UP: &str = "IDENTITY_SIGN_UP";

/// The variable that holds the directory of the embedded store.
pub const DATA_DIR: &str = "IDENTITY_DATA_DIR";

/// The variable that holds the issuer, the public base address of this deployment.
pub const ISSUER: &str = "IDENTITY_ISSUER";

/// The variable that holds the address the HTTP server listens on.
pub const LISTEN: &str = "IDENTITY_LISTEN";

/// The variable that holds the master key, as 64 hexadecimal characters.
pub const MASTER_KEY: &str = "IDENTITY_MASTER_KEY";

/// The variable that holds another master key, which only opens, while the key is changed.
pub const OTHER_MASTER_KEY: &str = "IDENTITY_OTHER_MASTER_KEY";

/// The variable that holds the lifetime of an access token, in seconds.
pub const ACCESS_TOKEN_TTL: &str = "IDENTITY_ACCESS_TOKEN_TTL";

/// The variable that holds the lifetime of an authorization code, in seconds.
pub const AUTHORIZATION_CODE_TTL: &str = "IDENTITY_AUTHORIZATION_CODE_TTL";

/// The variable that holds how long a person has to approve the login of a device, in seconds.
pub const DEVICE_CODE_TTL: &str = "IDENTITY_DEVICE_CODE_TTL";

/// The variable that holds the longest life of a session, in seconds.
pub const SESSION_TTL: &str = "IDENTITY_SESSION_TTL";

/// The variable that holds how long a session may stay unused, in seconds.
pub const SESSION_IDLE_TTL: &str = "IDENTITY_SESSION_IDLE_TTL";

/// The variable that holds the networks whose `X-Forwarded-For` header is believed.
pub const TRUSTED_PROXIES: &str = "IDENTITY_TRUSTED_PROXIES";

/// The variable that holds the private networks that calls to other servers may reach.
pub const OUTBOUND_NETWORKS: &str = "IDENTITY_OUTBOUND_NETWORKS";

/// The variable that holds the hosts whose clients work without a registration, or `*` for every
/// host.
pub const CLIENT_HOSTS: &str = "IDENTITY_CLIENT_METADATA_HOSTS";

/// The variable that holds the origins of web applications that may read answers of the API
/// and the token endpoint from a browser, besides the origins of registered clients.
pub const CORS_ORIGINS: &str = "IDENTITY_CORS_ORIGINS";

/// The variable that holds the largest request body accepted, in bytes.
pub const REQUEST_BODY_LIMIT: &str = "IDENTITY_REQUEST_BODY_LIMIT";

/// The variable that holds the longest a request may take, in seconds.
pub const REQUEST_TIMEOUT: &str = "IDENTITY_REQUEST_TIMEOUT";

/// The variable that holds how many requests a minute one address may send to `/login`,
/// `/oauth/token` and `/api`, on each instance. Zero turns the limit off.
pub const ADDRESS_REQUEST_LIMIT: &str = "IDENTITY_ADDRESS_REQUEST_LIMIT";

/// The variable that holds how often expired rows are removed, in seconds.
pub const CLEANUP_INTERVAL: &str = "IDENTITY_CLEANUP_INTERVAL";

/// The variable that holds how many expired rows one statement of the cleanup removes.
pub const CLEANUP_BATCH_SIZE: &str = "IDENTITY_CLEANUP_BATCH_SIZE";

/// The variable that holds how long an event of the audit log is kept, in seconds. Zero
/// keeps every event for good.
pub const EVENT_RETENTION: &str = "IDENTITY_EVENT_RETENTION";

/// The variable that holds how long a signing key signs before a new one replaces it, in
/// seconds. Zero turns scheduled rotation off.
pub const KEY_ROTATION_INTERVAL: &str = "IDENTITY_KEY_ROTATION_INTERVAL";

/// The variable that holds the id of this node in the cluster.
pub const NODE_ID: &str = "IDENTITY_NODE_ID";

/// The variable that holds the email address of the first administrator.
pub const BOOTSTRAP_EMAIL: &str = "IDENTITY_BOOTSTRAP_EMAIL";

/// The variable that holds the secret of the first client of the management API.
pub const BOOTSTRAP_CLIENT_SECRET: &str = "IDENTITY_BOOTSTRAP_CLIENT_SECRET";

/// The variable that turns the management console on, with `true`.
pub const CONSOLE: &str = "IDENTITY_CONSOLE";

/// The variable that serves the contract of the management API, with `true`.
pub const OPENAPI: &str = "IDENTITY_OPENAPI";

/// The variable that lets administrators manage without a second factor, with `false`.
pub const ADMIN_SECOND_FACTOR: &str = "IDENTITY_ADMIN_SECOND_FACTOR";

/// The variable that holds the list of cluster nodes.
pub const NODES: &str = "IDENTITY_NODES";

/// The variable that holds the secret shared by the Raft ports of all nodes.
pub const SECRET_RAFT: &str = "IDENTITY_SECRET_RAFT";

/// The variable that holds the secret shared by the store ports of all nodes.
pub const SECRET_STORE: &str = "IDENTITY_SECRET_STORE";

/// The variable that holds how long a stopping cluster member waits before it leaves, in
/// seconds.
pub const STORE_DRAIN: &str = "IDENTITY_STORE_DRAIN";

/// The variable that holds when a backup is taken, as the five fields of cron. See
/// [`backup::Schedule`].
pub const BACKUP_SCHEDULE: &str = "IDENTITY_BACKUP_SCHEDULE";

/// The variable that holds how long a backup is kept, in seconds.
pub const BACKUP_RETENTION: &str = "IDENTITY_BACKUP_RETENTION";

/// The variable that holds the address of the S3 service that gets a copy of each backup.
pub const BACKUP_S3_ENDPOINT: &str = "IDENTITY_BACKUP_S3_ENDPOINT";

/// The variable that holds the name of the bucket.
pub const BACKUP_S3_BUCKET: &str = "IDENTITY_BACKUP_S3_BUCKET";

/// The variable that holds the region of the bucket.
pub const BACKUP_S3_REGION: &str = "IDENTITY_BACKUP_S3_REGION";

/// The variable that holds the public half of the key to the bucket.
pub const BACKUP_S3_ACCESS_KEY: &str = "IDENTITY_BACKUP_S3_ACCESS_KEY";

/// The variable that holds the secret half of the key to the bucket.
pub const BACKUP_S3_SECRET_KEY: &str = "IDENTITY_BACKUP_S3_SECRET_KEY";

/// The variable that names the backup to start from. See [`backup::Source`].
pub const RESTORE: &str = "IDENTITY_RESTORE";

/// Every setting that a variable or the settings file can hold: all but [`CONFIG`], which says
/// where that file is.
pub const NAMES: [&str; 48] = [
    DATA_DIR,
    ISSUER,
    LISTEN,
    MASTER_KEY,
    OTHER_MASTER_KEY,
    ACCESS_TOKEN_TTL,
    AUTHORIZATION_CODE_TTL,
    DEVICE_CODE_TTL,
    SESSION_TTL,
    SESSION_IDLE_TTL,
    TRUSTED_PROXIES,
    OUTBOUND_NETWORKS,
    CLIENT_HOSTS,
    CORS_ORIGINS,
    REQUEST_BODY_LIMIT,
    REQUEST_TIMEOUT,
    ADDRESS_REQUEST_LIMIT,
    CLEANUP_INTERVAL,
    CLEANUP_BATCH_SIZE,
    EVENT_RETENTION,
    KEY_ROTATION_INTERVAL,
    NODE_ID,
    BOOTSTRAP_EMAIL,
    BOOTSTRAP_CLIENT_SECRET,
    CONSOLE,
    OPENAPI,
    ADMIN_SECOND_FACTOR,
    NODES,
    SECRET_RAFT,
    SECRET_STORE,
    STORE_DRAIN,
    BACKUP_SCHEDULE,
    BACKUP_RETENTION,
    BACKUP_S3_ENDPOINT,
    BACKUP_S3_BUCKET,
    BACKUP_S3_REGION,
    BACKUP_S3_ACCESS_KEY,
    BACKUP_S3_SECRET_KEY,
    RESTORE,
    PRIMARY_COLOR,
    LOGO,
    SMTP_URL,
    SMTP_USERNAME,
    SMTP_PASSWORD,
    EMAIL_FROM,
    EMAIL_LIMIT,
    ACCOUNT_EMAIL_CHANGE,
    SIGN_UP,
];

/// The variable the operating system or Kubernetes sets to the host name.
///
/// A `StatefulSet` names its pods `name-0`, `name-1` and so on. When [`NODE_ID`] is not
/// set, the node id is that ordinal plus one.
pub const HOSTNAME: &str = "HOSTNAME";

/// The directory of the store when [`DATA_DIR`] is not set.
pub const DEFAULT_DATA_DIR: &str = "data";

/// The listen address when [`LISTEN`] is not set: every interface, port 8080.
pub const DEFAULT_LISTEN: SocketAddr =
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 8080);

/// The lifetime of an access token when [`ACCESS_TOKEN_TTL`] is not set: five minutes.
pub const DEFAULT_ACCESS_TOKEN_TTL: Duration = Duration::from_mins(5);

/// The lifetime of an authorization code when [`AUTHORIZATION_CODE_TTL`] is not set.
pub const DEFAULT_AUTHORIZATION_CODE_TTL: Duration = Duration::from_secs(60);

/// How long a person has to approve the login of a device when [`DEVICE_CODE_TTL`] is not set.
pub const DEFAULT_DEVICE_CODE_TTL: Duration = Duration::from_mins(10);

/// The longest life of a session when [`SESSION_TTL`] is not set: fourteen days.
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_hours(14 * 24);

/// How long a session may stay unused when [`SESSION_IDLE_TTL`] is not set: one day.
pub const DEFAULT_SESSION_IDLE_TTL: Duration = Duration::from_hours(24);

/// Whether administrators need a second factor when [`ADMIN_SECOND_FACTOR`] is not set. They
/// can change everything, so a password alone is not enough unless someone decides it is.
pub const DEFAULT_ADMIN_SECOND_FACTOR: bool = true;

/// The largest request body when [`REQUEST_BODY_LIMIT`] is not set: 64 KiB. No request of
/// the protocol or the API comes near it.
pub const DEFAULT_REQUEST_BODY_LIMIT: usize = 64 * 1024;

/// How often an instance reads the signing keys again, unless the builder says otherwise.
/// The delays of a key rotation are built on it: a new key is published by every instance
/// within this time.
pub const DEFAULT_KEY_REFRESH_INTERVAL: Duration = Duration::from_mins(1);

/// How many requests a minute one address may send when [`ADDRESS_REQUEST_LIMIT`] is not
/// set. The backend of an app sends the token requests of all its users from one address,
/// so this leaves room for a few thousand of them.
pub const DEFAULT_ADDRESS_REQUEST_LIMIT: u32 = 600;

/// The messages an hour for one network address when [`EMAIL_LIMIT`] is not set.
pub const DEFAULT_EMAIL_LIMIT: u32 = 20;

/// How often expired rows are removed when [`CLEANUP_INTERVAL`] is not set.
pub const DEFAULT_CLEANUP_INTERVAL: Duration = Duration::from_mins(5);

/// How many expired rows one statement of the cleanup removes when
/// [`CLEANUP_BATCH_SIZE`] is not set. Every statement is one entry of the Raft log, and a
/// small one keeps the other writes moving.
pub const DEFAULT_CLEANUP_BATCH_SIZE: u32 = 500;

/// How long an event of the audit log is kept when [`EVENT_RETENTION`] is not set: 90 days.
/// Every instance holds all of them, and every login adds some.
pub const DEFAULT_EVENT_RETENTION: Duration = Duration::from_hours(24 * 90);

/// How long a signing key signs when [`KEY_ROTATION_INTERVAL`] is not set: 90 days.
pub const DEFAULT_KEY_ROTATION_INTERVAL: Duration = Duration::from_hours(90 * 24);

/// How long a new signing key is published before it signs, unless the builder says
/// otherwise: ten minutes. It covers the five minutes a client may cache JWKS, the minute
/// an instance may take to read the key, and a margin.
pub const DEFAULT_KEY_PROMOTION_DELAY: Duration = Duration::from_mins(10);

/// How long a signing key stays published after it stopped signing, unless the builder
/// says otherwise: one hour, far beyond the life of the last token it signed.
pub const DEFAULT_KEY_RETIREMENT_DELAY: Duration = Duration::from_hours(1);

/// The longest a request may take when [`REQUEST_TIMEOUT`] is not set.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// What is wrong with a [`BACKUP_SCHEDULE`] that does not parse.
const SCHEDULE_REASON: &str = "must be five cron fields, such as `30 2 * * *`";

/// What is wrong with a [`RESTORE`] that does not parse.
const SOURCE_REASON: &str =
    "must be `file:` and a path, or `s3:` and the name of an object in the bucket";

/// How long a stopping cluster member waits before it leaves, unless told otherwise.
pub const DEFAULT_STORE_DRAIN: Duration = Duration::from_millis(9500);

/// The shortest wait the store accepts from a stopping member of a cluster of several.
pub const MIN_STORE_DRAIN: Duration = Duration::from_secs(3);

/// The shortest secret the store accepts for its Raft and store ports.
pub const MIN_SECRET_LENGTH: usize = 16;

/// The shortest secret the first client may have. Whoever guesses it controls everything.
pub const MIN_CLIENT_SECRET_LENGTH: usize = 32;

/// The result of building or reading settings.
pub type Result<T> = std::result::Result<T, Error>;

/// Why settings could not be built.
///
/// Every variant names the setting by its environment variable, so an operator can fix it
/// without reading the code.
///
/// # Examples
///
/// ```
/// use identity::config;
///
/// let error = config::Settings::builder("data", "http://example.com")
///     .master_key(config::MasterKey::new([7; 32]))
///     .build()
///     .unwrap_err();
///
/// assert!(matches!(error, config::Error::Invalid(_)));
/// assert!(error.to_string().starts_with("IDENTITY_ISSUER"));
/// ```
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// A setting with no safe default was not given.
    #[error(transparent)]
    Missing(#[from] MissingError),

    /// A setting was given, and its value breaks a rule.
    #[error(transparent)]
    Invalid(#[from] InvalidError),
}

/// Provides the name of the setting an [`Error`] is about.
impl Error {
    /// Returns the environment variable of the offending setting.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let error = config::Settings::builder("data", "https://id.example.com")
    ///     .build()
    ///     .unwrap_err();
    ///
    /// assert_eq!(error.setting(), config::MASTER_KEY);
    /// ```
    pub fn setting(&self) -> &'static str {
        match self {
            Self::Missing(error) => error.setting,
            Self::Invalid(error) => error.setting,
        }
    }
}

/// A required setting that was not given.
///
/// # Examples
///
/// ```
/// use identity::config;
///
/// let error = config::MissingError { setting: config::ISSUER };
///
/// assert_eq!(error.to_string(), "IDENTITY_ISSUER is required");
/// ```
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("{setting} is required")]
pub struct MissingError {
    /// The environment variable of the missing setting.
    pub setting: &'static str,
}

/// A setting whose value breaks a rule.
///
/// # Examples
///
/// ```
/// use identity::config;
///
/// let error = config::InvalidError::new(config::LISTEN, "is not an address");
///
/// assert_eq!(error.to_string(), "IDENTITY_LISTEN is not an address");
/// ```
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("{setting} {reason}")]
pub struct InvalidError {
    /// The environment variable of the offending setting.
    pub setting: &'static str,

    /// What is wrong, phrased to follow the name: "must use https".
    pub reason: String,
}

/// Provides the constructor of an [`InvalidError`].
impl InvalidError {
    /// Creates the error for `setting`, with a reason that reads after its name.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let error = config::InvalidError::new(config::NODE_ID, "must be 1 or more");
    ///
    /// assert_eq!(error.setting, config::NODE_ID);
    /// ```
    pub fn new(setting: &'static str, reason: impl Into<String>) -> Self {
        let reason = reason.into();

        Self { setting, reason }
    }
}

/// The key that seals what must be read back from the store: signing keys and TOTP secrets.
///
/// While the key is changed there is another one beside it, which only opens. See
/// [`crate::reseal`].
///
/// It is 32 random bytes, the same on every instance of a deployment. `Debug` never prints
/// it, so it cannot reach a log through a formatted [`Settings`].
///
/// # Examples
///
/// ```
/// use identity::config;
///
/// let key: config::MasterKey = "07".repeat(32).parse().unwrap();
///
/// assert_eq!(key.bytes(), &[7; 32]);
/// assert_eq!(format!("{key:?}"), "MasterKey(..)");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct MasterKey {
    /// The key that seals.
    first: [u8; 32],

    /// Another key that values may still be sealed with.
    other: Option<[u8; 32]>,
}

/// Provides construction from bytes and access to them.
impl MasterKey {
    /// Wraps 32 bytes that came from a secure random source.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let key = config::MasterKey::new([1; 32]);
    ///
    /// assert_eq!(key.bytes().len(), 32);
    /// ```
    pub fn new(bytes: [u8; 32]) -> Self {
        Self {
            first: bytes,
            other: None,
        }
    }

    /// Adds another key that opens values and seals none: the one before, or the next one.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let key = config::MasterKey::new([2; 32]).with_other(&config::MasterKey::new([1; 32]));
    ///
    /// assert!(key.has_other());
    /// ```
    #[must_use]
    pub fn with_other(mut self, other: &Self) -> Self {
        self.other = Some(other.first);

        self
    }

    /// Tells whether there is another key that opens values.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(!identity::config::MasterKey::new([1; 32]).has_other());
    /// ```
    pub fn has_other(&self) -> bool {
        self.other.is_some()
    }

    /// Returns the bytes of the other key.
    pub(crate) fn other_bytes(&self) -> Option<&[u8; 32]> {
        self.other.as_ref()
    }

    /// Returns the bytes of the key that seals.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let key = config::MasterKey::new([1; 32]);
    ///
    /// assert_eq!(key.bytes()[0], 1);
    /// ```
    pub fn bytes(&self) -> &[u8; 32] {
        &self.first
    }
}

/// Clears the key bytes from memory when the key is dropped.
impl Drop for MasterKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.first);
        zeroize::Zeroize::zeroize(&mut self.other);
    }
}

/// Hides the key bytes from every formatted output.
impl fmt::Debug for MasterKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MasterKey(..)")
    }
}

/// Parses the 64 hexadecimal characters that `openssl rand -hex 32` prints.
impl FromStr for MasterKey {
    type Err = InvalidError;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        let invalid = || InvalidError::new(MASTER_KEY, "must be 64 hexadecimal characters");

        if text.len() != 64 || !text.is_ascii() {
            return Err(invalid());
        }

        let mut bytes = [0; 32];

        for (index, byte) in bytes.iter_mut().enumerate() {
            let pair = &text[index * 2..index * 2 + 2];
            *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
        }

        Ok(Self::new(bytes))
    }
}

/// A block of addresses, such as `10.0.0.0/8`, that a trusted proxy may connect from.
///
/// # Examples
///
/// ```
/// use identity::config;
///
/// let network: config::Network = "10.0.0.0/8".parse().unwrap();
///
/// assert!(network.contains("10.1.2.3".parse().unwrap()));
/// assert!(!network.contains("192.168.1.1".parse().unwrap()));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    /// The first address of the block.
    address: IpAddr,

    /// How many leading bits an address must share with [`Self::address`].
    prefix: u8,
}

/// Provides the membership test of a [`Network`].
impl Network {
    /// Returns whether `address` lies inside this block.
    ///
    /// An IPv4 address never matches an IPv6 block, and the reverse.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let single: config::Network = "::1".parse().unwrap();
    ///
    /// assert!(single.contains("::1".parse().unwrap()));
    /// assert!(!single.contains("127.0.0.1".parse().unwrap()));
    /// ```
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                let shift = 32 - u32::from(self.prefix);
                let mask = u32::MAX.checked_shl(shift).unwrap_or(0);

                network.to_bits() & mask == candidate.to_bits() & mask
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                let shift = 128 - u32::from(self.prefix);
                let mask = u128::MAX.checked_shl(shift).unwrap_or(0);

                network.to_bits() & mask == candidate.to_bits() & mask
            }
            _ => false,
        }
    }
}

/// Parses `address/prefix`, or a single address, which is a block of one.
impl FromStr for Network {
    type Err = InvalidError;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        let invalid = || {
            let reason = format!("has `{text}`, which is not an address or an address/prefix");

            InvalidError::new(TRUSTED_PROXIES, reason)
        };

        let (address, prefix) = text
            .split_once('/')
            .map_or((text, None), |(address, prefix)| (address, Some(prefix)));
        let address: IpAddr = address.parse().map_err(|_| invalid())?;
        let longest = if address.is_ipv4() { 32 } else { 128 };
        let prefix = prefix
            .map_or(Ok(longest), str::parse)
            .map_err(|_| invalid())?;

        if prefix > longest {
            return Err(invalid());
        }

        Ok(Self { address, prefix })
    }
}

/// One member of the cluster: its id and the two private addresses the others reach it on.
///
/// # Examples
///
/// ```
/// use identity::config;
///
/// let node: config::Node = "1 identity-0.identity:8100 identity-0.identity:8200".parse().unwrap();
///
/// assert_eq!(node.id, 1);
/// assert_eq!(node.raft, "identity-0.identity:8100");
/// assert_eq!(node.store, "identity-0.identity:8200");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// The id of the node, 1 or more. Node 1 forms the cluster at first start.
    pub id: u64,

    /// The `host:port` the Raft protocol of this node listens on.
    pub raft: String,

    /// The `host:port` the store API of this node listens on, where writes are forwarded.
    pub store: String,
}

/// Provides the constructor of a [`Node`].
impl Node {
    /// Creates a node from its id and its two `host:port` addresses.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let node = config::Node::new(2, "10.0.0.2:8100", "10.0.0.2:8200");
    ///
    /// assert_eq!(node.id, 2);
    /// ```
    pub fn new(id: u64, raft: impl Into<String>, store: impl Into<String>) -> Self {
        let raft = raft.into();
        let store = store.into();

        Self { id, raft, store }
    }
}

/// Parses one line of [`NODES`]: `id raft-address store-address`, separated by spaces.
impl FromStr for Node {
    type Err = InvalidError;

    fn from_str(line: &str) -> std::result::Result<Self, Self::Err> {
        let invalid = || {
            let reason =
                format!("has the line `{line}`, which is not `id raft-address store-address`");

            InvalidError::new(NODES, reason)
        };

        let mut parts = line.split_whitespace();
        let id = parts
            .next()
            .and_then(|id| id.parse().ok())
            .ok_or_else(invalid)?;
        let raft = parts.next().ok_or_else(invalid)?;
        let store = parts.next().ok_or_else(invalid)?;

        if parts.next().is_some() {
            return Err(invalid());
        }

        Ok(Self::new(id, raft, store))
    }
}

/// The settings that make an instance a member of a cluster of several.
///
/// Without one, an instance is a single node and needs no cluster setting at all.
///
/// # Examples
///
/// ```
/// use identity::config;
///
/// let cluster = config::Cluster::new(1, "a secret for raft", "a secret for store")
///     .with_node(config::Node::new(1, "10.0.0.1:8100", "10.0.0.1:8200"))
///     .with_node(config::Node::new(2, "10.0.0.2:8100", "10.0.0.2:8200"))
///     .with_node(config::Node::new(3, "10.0.0.3:8100", "10.0.0.3:8200"));
///
/// assert_eq!(cluster.nodes.len(), 3);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Cluster {
    /// The id of this instance. It must be the id of one entry of [`Self::nodes`].
    pub node_id: u64,

    /// Every member of the cluster, this instance included, the same list on all of them.
    pub nodes: Vec<Node>,

    /// The secret that authenticates Raft traffic between the nodes.
    pub secret_raft: String,

    /// The secret that authenticates store traffic between the nodes.
    pub secret_store: String,

    /// How long a stopping node stays up, answering not ready, before it leaves the cluster.
    /// The proxy uses that time to stop routing to it. The store refuses less than
    /// [`MIN_STORE_DRAIN`] for a cluster of several nodes.
    pub drain: Duration,
}

/// Provides construction of a [`Cluster`], one node at a time.
impl Cluster {
    /// Creates the cluster settings of the instance `node_id`, with no node listed yet.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let cluster = config::Cluster::new(1, "a secret for raft", "a secret for store");
    ///
    /// assert!(cluster.nodes.is_empty());
    /// ```
    pub fn new(
        node_id: u64,
        secret_raft: impl Into<String>,
        secret_store: impl Into<String>,
    ) -> Self {
        Self {
            node_id,
            nodes: Vec::new(),
            secret_raft: secret_raft.into(),
            secret_store: secret_store.into(),
            drain: DEFAULT_STORE_DRAIN,
        }
    }

    /// Sets how long a stopping node waits before it leaves. The default is
    /// [`DEFAULT_STORE_DRAIN`], and the shortest a cluster accepts is [`MIN_STORE_DRAIN`].
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let cluster = config::Cluster::new(1, "a secret for raft", "a secret for store")
    ///     .with_drain(config::MIN_STORE_DRAIN);
    ///
    /// assert_eq!(cluster.drain, config::MIN_STORE_DRAIN);
    /// ```
    #[must_use]
    pub fn with_drain(mut self, drain: Duration) -> Self {
        self.drain = drain;

        self
    }

    /// Adds one member to the list. Call it once for every node, this instance included.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let cluster = config::Cluster::new(1, "a secret for raft", "a secret for store")
    ///     .with_node(config::Node::new(1, "10.0.0.1:8100", "10.0.0.1:8200"));
    ///
    /// assert_eq!(cluster.nodes[0].id, 1);
    /// ```
    #[must_use]
    pub fn with_node(mut self, node: Node) -> Self {
        self.nodes.push(node);

        self
    }

    /// Checks the rules a cluster must hold, naming the first setting that breaks one.
    fn validate(&self) -> Result<()> {
        if self.nodes.iter().all(|node| node.id != 1) {
            return Err(InvalidError::new(
                NODES,
                "must list a node with id 1, which forms the cluster",
            )
            .into());
        }

        if self.nodes.iter().any(|node| node.id == 0) {
            return Err(
                InvalidError::new(NODES, "has a node with id 0, and ids start at 1").into(),
            );
        }

        let mut ids: Vec<u64> = self.nodes.iter().map(|node| node.id).collect();
        ids.sort_unstable();
        ids.dedup();

        if ids.len() != self.nodes.len() {
            return Err(InvalidError::new(NODES, "lists the same node id twice").into());
        }

        if !ids.contains(&self.node_id) {
            let reason = format!(
                "is {}, which is not the id of a node in {NODES}",
                self.node_id
            );

            return Err(InvalidError::new(NODE_ID, reason).into());
        }

        validate_secret(SECRET_RAFT, &self.secret_raft, MIN_SECRET_LENGTH)?;
        validate_secret(SECRET_STORE, &self.secret_store, MIN_SECRET_LENGTH)?;

        if self.nodes.len() > 1 && self.drain < MIN_STORE_DRAIN {
            let reason = format!(
                "must be at least {} seconds in a cluster",
                MIN_STORE_DRAIN.as_secs()
            );

            return Err(InvalidError::new(STORE_DRAIN, reason).into());
        }

        if self.secret_raft == self.secret_store {
            return Err(
                InvalidError::new(SECRET_STORE, format!("must differ from {SECRET_RAFT}")).into(),
            );
        }

        Ok(())
    }
}

/// Prints the cluster without its two secrets.
impl fmt::Debug for Cluster {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Cluster")
            .field("node_id", &self.node_id)
            .field("nodes", &self.nodes)
            .finish_non_exhaustive()
    }
}

/// Checks that a secret is long enough to resist guessing.
fn validate_secret(setting: &'static str, secret: &str, shortest: usize) -> Result<()> {
    if secret.chars().count() < shortest {
        let reason = format!("must be at least {shortest} characters");

        return Err(InvalidError::new(setting, reason).into());
    }

    Ok(())
}

/// The validated settings of one instance.
///
/// Every field can be read, and none can be set from outside the crate: the only way to a
/// `Settings` is [`Builder::build`], so a value that exists has passed every rule.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use identity::config;
///
/// let settings = config::Settings::builder("/var/lib/identity", "https://id.example.com")
///     .master_key(config::MasterKey::new([7; 32]))
///     .access_token_ttl(Duration::from_secs(120))
///     .build()
///     .unwrap();
///
/// assert_eq!(settings.issuer, "https://id.example.com");
/// assert_eq!(settings.access_token_ttl, Duration::from_secs(120));
/// assert!(settings.cluster.is_none());
/// ```
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a setting, and none excludes another"
)]
#[non_exhaustive]
pub struct Settings {
    /// The directory that holds the embedded store. It is created at start when missing.
    pub data_dir: PathBuf,

    /// The public base address of this deployment: scheme, host and optional port, with no
    /// path and no trailing slash. Tokens carry it as `iss`, and discovery publishes it.
    pub issuer: String,

    /// The address the HTTP server listens on.
    pub listen: SocketAddr,

    /// The key that seals signing keys and TOTP secrets in the store.
    pub master_key: MasterKey,

    /// How long an access token and an ID token are valid.
    pub access_token_ttl: Duration,

    /// How long an authorization code can be exchanged after it is issued.
    pub authorization_code_ttl: Duration,

    /// How long a person has to approve the login of a device.
    pub device_code_ttl: Duration,

    /// The longest a session lives, however much it is used.
    pub session_ttl: Duration,

    /// How long a session may stay unused before it ends.
    pub session_idle_ttl: Duration,

    /// The networks whose `X-Forwarded-For` header names the real client address. Empty
    /// means the header is never believed.
    pub trusted_proxies: Vec<Network>,

    /// The private networks that a call to another server may reach, when an administrator
    /// chose its address. Empty means public addresses alone. See [`crate::outbound`].
    pub outbound_networks: Vec<Network>,

    /// The hosts whose clients work without a registration, or `*` for every host. Empty means
    /// that a client has to be registered. See [`crate::document`].
    pub client_hosts: Vec<String>,

    /// The origins, such as `https://admin.example.com`, that may read answers from a
    /// browser, besides the ones of registered clients.
    pub cors_origins: Vec<String>,

    /// The largest request body accepted, in bytes. A larger one is refused with 413.
    pub request_body_limit: usize,

    /// The longest a request may take. A slower one is answered with 408 and dropped.
    pub request_timeout: Duration,

    /// How often the instance reads the signing keys from the store again. Between two
    /// reads it signs and publishes from memory.
    pub key_refresh_interval: Duration,

    /// How many requests a minute one client address may send to the limited paths of
    /// this instance. Zero means no limit. See [`crate::limiter`].
    pub address_request_limit: u32,

    /// How often the instance that leads the cluster removes expired rows.
    pub cleanup_interval: Duration,

    /// How many expired rows one statement of the cleanup removes.
    pub cleanup_batch_size: u32,

    /// How long an event of the audit log is kept. Zero means for good.
    pub event_retention: Duration,

    /// How much work hashing one password is.
    pub password_cost: password::Cost,

    /// The address of the first administrator, trimmed and lowercased, or `None` to
    /// create none. It only matters while there is no administrator.
    pub bootstrap_email: Option<String>,

    /// The digest of the secret of the first client of the management API, or `None` to
    /// register none.
    pub bootstrap_client_secret: Option<secret::Digest>,

    /// Whether the management console is on. An instance then registers the client the
    /// console signs in with, at its start.
    pub console: bool,

    /// Whether the contract of the management API is served, at `/api/v1/openapi.json`.
    pub openapi: bool,

    /// Whether an administrator needs a login with a second factor to manage Identity.
    pub admin_second_factor: bool,

    /// The primary color of the pages, or `None` when administrators choose it.
    pub primary_color: Option<brand::Color>,

    /// The logo of the pages, or `None` when administrators choose it.
    pub logo: Option<brand::Logo>,

    /// The mail server that takes the messages of this deployment. Without one, it sends
    /// none, and whoever calls the API delivers the links.
    pub mail_server: Option<mail::Server>,

    /// How many messages an hour one network address can have sent through the public
    /// pages, counted for the whole cluster. Zero is no limit.
    pub email_limit: u32,

    /// Whether people move their account to another address on their own, once they proved
    /// that it is theirs. It needs a mail server. An administrator always can.
    pub account_email_change: bool,

    /// Who can make an account, or `None` when administrators choose it.
    pub sign_up: Option<sign_up::Policy>,

    /// How long a signing key signs before a rotation prepares its successor. Zero turns
    /// the schedule off: keys then rotate only when someone starts a rotation.
    pub key_rotation_interval: Duration,

    /// How long a new signing key is published before it starts to sign. It must cover
    /// the time a client caches JWKS plus [`Settings::key_refresh_interval`].
    pub key_promotion_delay: Duration,

    /// How long a signing key stays published after it stopped signing. It must cover the
    /// longest life of a token plus [`Settings::key_refresh_interval`], because an
    /// instance may sign with the old key until its next refresh.
    pub key_retirement_delay: Duration,

    /// When backups are taken, how long they are kept and where a copy goes.
    pub backup: backup::Plan,

    /// The backup to start from, in place of what the data directory holds. An instance
    /// restores one backup once, so the setting can stay until the next start.
    pub restore: Option<backup::Source>,

    /// The cluster this instance belongs to, or `None` for a single node.
    pub cluster: Option<Cluster>,
}

/// Provides the two ways to get a [`Settings`]: the builder and the environment.
impl Settings {
    /// Starts a builder from the two settings every instance has to choose.
    ///
    /// `data_dir` is where the embedded store lives, and `issuer` is the public base
    /// address, such as `https://id.example.com`. Everything else has a default except the
    /// master key, which [`Builder::build`] asks for.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let settings = config::Settings::builder("data", "http://localhost:8080")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .build()
    ///     .unwrap();
    ///
    /// assert_eq!(settings.listen, config::DEFAULT_LISTEN);
    /// ```
    pub fn builder(data_dir: impl Into<PathBuf>, issuer: impl Into<String>) -> Builder {
        Builder {
            data_dir: data_dir.into(),
            issuer: issuer.into(),
            listen: DEFAULT_LISTEN,
            master_key: None,
            access_token_ttl: DEFAULT_ACCESS_TOKEN_TTL,
            authorization_code_ttl: DEFAULT_AUTHORIZATION_CODE_TTL,
            device_code_ttl: DEFAULT_DEVICE_CODE_TTL,
            session_ttl: DEFAULT_SESSION_TTL,
            session_idle_ttl: DEFAULT_SESSION_IDLE_TTL,
            trusted_proxies: Vec::new(),
            outbound_networks: Vec::new(),
            client_hosts: Vec::new(),
            cors_origins: Vec::new(),
            request_body_limit: DEFAULT_REQUEST_BODY_LIMIT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            key_refresh_interval: DEFAULT_KEY_REFRESH_INTERVAL,
            address_request_limit: DEFAULT_ADDRESS_REQUEST_LIMIT,
            cleanup_interval: DEFAULT_CLEANUP_INTERVAL,
            cleanup_batch_size: DEFAULT_CLEANUP_BATCH_SIZE,
            event_retention: DEFAULT_EVENT_RETENTION,
            password_cost: password::Cost::default(),
            bootstrap_email: None,
            bootstrap_client_secret: None,
            console: false,
            openapi: false,
            admin_second_factor: DEFAULT_ADMIN_SECOND_FACTOR,
            primary_color: None,
            logo: None,
            mail_server: None,
            email_limit: DEFAULT_EMAIL_LIMIT,
            account_email_change: true,
            sign_up: None,
            key_rotation_interval: DEFAULT_KEY_ROTATION_INTERVAL,
            key_promotion_delay: DEFAULT_KEY_PROMOTION_DELAY,
            key_retirement_delay: DEFAULT_KEY_RETIREMENT_DELAY,
            backup: backup::Plan::default(),
            restore: None,
            cluster: None,
        }
    }

    /// Reads the `IDENTITY_*` variables of the process and builds the settings.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Missing`] when [`ISSUER`] or [`MASTER_KEY`] is not set, and
    /// [`Error::Invalid`] when a value cannot be parsed or breaks a rule of
    /// [`Builder::build`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use identity::config;
    ///
    /// let settings = config::Settings::from_env()?;
    ///
    /// println!("listening on {}", settings.listen);
    /// # Ok::<(), config::Error>(())
    /// ```
    pub fn from_env() -> Result<Self> {
        Self::from_variables(|name| std::env::var(name).ok())
    }

    /// Builds the settings from variables that `lookup` returns by name.
    ///
    /// This is [`Self::from_env`] with the environment passed in, so a test can supply its
    /// own variables without touching the process. An empty value counts as not set, and what
    /// is not set is looked up in the file that [`CONFIG`] names.
    ///
    /// # Errors
    ///
    /// The same as [`Self::from_env`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::HashMap;
    ///
    /// use identity::config;
    ///
    /// let key = "07".repeat(32);
    /// let variables = HashMap::from([
    ///     (config::ISSUER, "https://id.example.com"),
    ///     (config::MASTER_KEY, key.as_str()),
    ///     (config::LISTEN, "127.0.0.1:9000"),
    /// ]);
    ///
    /// let settings = config::Settings::from_variables(|name| variables.get(name).map(ToString::to_string))?;
    ///
    /// assert_eq!(settings.listen.port(), 9000);
    /// # Ok::<(), config::Error>(())
    /// ```
    pub fn from_variables(lookup: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let given = |name: &str| lookup(name).filter(|value| !value.trim().is_empty());

        let file = match given(CONFIG) {
            Some(path) => file::File::read(Path::new(path.trim()))?,
            None => file::File::default(),
        };

        let lookup = |name: &str| given(name).or_else(|| file.get(name));
        let variables = Variables { lookup: &lookup };
        let data_dir = variables
            .text(DATA_DIR)
            .unwrap_or_else(|| DEFAULT_DATA_DIR.to_owned());
        let issuer = variables.required(ISSUER)?;
        let master_key = variables.master_key()?;
        let mut builder = Self::builder(data_dir, issuer).master_key(master_key);

        if let Some(listen) = variables.parsed(LISTEN, "is not an address such as 0.0.0.0:8080")? {
            builder = builder.listen(listen);
        }

        if let Some(ttl) = variables.seconds(ACCESS_TOKEN_TTL)? {
            builder = builder.access_token_ttl(ttl);
        }

        if let Some(ttl) = variables.seconds(AUTHORIZATION_CODE_TTL)? {
            builder = builder.authorization_code_ttl(ttl);
        }

        if let Some(ttl) = variables.seconds(DEVICE_CODE_TTL)? {
            builder = builder.device_code_ttl(ttl);
        }

        if let Some(ttl) = variables.seconds(SESSION_TTL)? {
            builder = builder.session_ttl(ttl);
        }

        if let Some(ttl) = variables.seconds(SESSION_IDLE_TTL)? {
            builder = builder.session_idle_ttl(ttl);
        }

        if let Some(bytes) =
            variables.parsed(REQUEST_BODY_LIMIT, "must be a whole number of bytes")?
        {
            builder = builder.request_body_limit(bytes);
        }

        if let Some(timeout) = variables.seconds(REQUEST_TIMEOUT)? {
            builder = builder.request_timeout(timeout);
        }

        if let Some(interval) = variables.seconds(KEY_ROTATION_INTERVAL)? {
            builder = builder.key_rotation_interval(interval);
        }

        let whole = "must be a whole number of requests";

        if let Some(limit) = variables.parsed(ADDRESS_REQUEST_LIMIT, whole)? {
            builder = builder.address_request_limit(limit);
        }

        if let Some(interval) = variables.seconds(CLEANUP_INTERVAL)? {
            builder = builder.cleanup_interval(interval);
        }

        if let Some(size) =
            variables.parsed(CLEANUP_BATCH_SIZE, "must be a whole number of rows")?
        {
            builder = builder.cleanup_batch_size(size);
        }

        if let Some(retention) = variables.seconds(EVENT_RETENTION)? {
            builder = builder.event_retention(retention);
        }

        if let Some(email) = variables.text(BOOTSTRAP_EMAIL) {
            builder = builder.bootstrap_email(email);
        }

        if let Some(secret) = variables.text(BOOTSTRAP_CLIENT_SECRET) {
            builder = builder.bootstrap_client_secret(secret);
        }

        if let Some(enabled) = variables.parsed(CONSOLE, "must be true or false")? {
            builder = builder.console(enabled);
        }

        if let Some(enabled) = variables.parsed(OPENAPI, "must be true or false")? {
            builder = builder.openapi(enabled);
        }

        if let Some(required) = variables.parsed(ADMIN_SECOND_FACTOR, "must be true or false")? {
            builder = builder.admin_second_factor(required);
        }

        let reason = brand::InvalidColor.to_string();

        if let Some(color) = variables.parsed(PRIMARY_COLOR, &reason)? {
            builder = builder.primary_color(color);
        }

        if let Some(logo) = variables.logo()? {
            builder = builder.logo(logo);
        }

        builder = variables.email(builder)?;

        for network in variables.networks(TRUSTED_PROXIES)? {
            builder = builder.trusted_proxy(network);
        }

        for network in variables.networks(OUTBOUND_NETWORKS)? {
            builder = builder.outbound_network(network);
        }

        for host in variables.list(CLIENT_HOSTS) {
            builder = builder.client_host(host);
        }

        for origin in variables.list(CORS_ORIGINS) {
            builder = builder.cors_origin(origin);
        }

        if let Some(source) = variables.parsed(RESTORE, SOURCE_REASON)? {
            builder = builder.restore(source);
        }

        builder = builder.backup(variables.backup()?);

        if let Some(cluster) = variables.cluster()? {
            builder = builder.cluster(cluster);
        }

        builder.build()
    }
}

/// The environment as a function, with the parsing every variable shares.
struct Variables<'lookup> {
    /// Returns the value of a variable by name, or `None` when it is not set.
    lookup: &'lookup dyn Fn(&str) -> Option<String>,
}

/// Provides typed reads of variables, each naming the variable in its error.
impl Variables<'_> {
    /// Returns the trimmed value of `name`, or `None` when it is unset or empty.
    fn text(&self, name: &str) -> Option<String> {
        let value = (self.lookup)(name)?;
        let trimmed = value.trim();

        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }

    /// Returns the value of `name`, or [`Error::Missing`] when it is unset or empty.
    fn required(&self, name: &'static str) -> Result<String> {
        self.text(name)
            .ok_or(MissingError { setting: name })
            .map_err(Error::from)
    }

    /// Parses the value of `name`, with `reason` as the error when it does not parse.
    fn parsed<T: FromStr>(&self, name: &'static str, reason: &str) -> Result<Option<T>> {
        let Some(text) = self.text(name) else {
            return Ok(None);
        };

        let value = text.parse().map_err(|_| InvalidError::new(name, reason))?;

        Ok(Some(value))
    }

    /// Parses the value of `name` as a whole number of seconds.
    fn seconds(&self, name: &'static str) -> Result<Option<Duration>> {
        let seconds = self.parsed(name, "must be a whole number of seconds")?;

        Ok(seconds.map(Duration::from_secs))
    }

    /// Splits the value of `name` on commas, semicolons and line breaks, dropping blanks.
    fn list(&self, name: &str) -> Vec<String> {
        let text = self.text(name).unwrap_or_default();
        let items = text.split([',', ';', '\n']);

        items
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Reads a list of networks, and names this variable when one of them is not valid.
    fn networks(&self, name: &'static str) -> Result<Vec<Network>> {
        let networks = self.list(name).into_iter().map(|text| {
            let parsed = text.parse::<Network>();

            parsed.map_err(|error| InvalidError::new(name, error.reason).into())
        });

        networks.collect()
    }

    /// Reads the file of the logo, or `None` when [`LOGO`] is not set.
    fn logo(&self) -> Result<Option<brand::Logo>> {
        let Some(path) = self.text(LOGO) else {
            return Ok(None);
        };

        let bytes = std::fs::read(&path)
            .map_err(|error| InvalidError::new(LOGO, format!("cannot be read: {path}: {error}")))?;
        let logo =
            brand::Logo::new(bytes).map_err(|error| InvalidError::new(LOGO, error.to_string()))?;

        Ok(Some(logo))
    }

    /// Reads the master key, and the other one while there is one.
    fn master_key(&self) -> Result<MasterKey> {
        let first: MasterKey = self.required(MASTER_KEY)?.parse()?;

        let Some(other) = self.text(OTHER_MASTER_KEY) else {
            return Ok(first);
        };

        let other: MasterKey = other.parse().map_err(|_| {
            InvalidError::new(OTHER_MASTER_KEY, "must be 64 hexadecimal characters")
        })?;

        if other.bytes() == first.bytes() {
            return Err(
                InvalidError::new(OTHER_MASTER_KEY, "must differ from the master key").into(),
            );
        }

        Ok(first.with_other(&other))
    }

    /// Reads everything about email, and who can make an account with it, into the builder.
    fn email(&self, mut builder: Builder) -> Result<Builder> {
        if let Some(server) = self.mail_server()? {
            builder = builder.mail_server(server);
        }

        let whole = "must be a whole number of messages";

        if let Some(limit) = self.parsed(EMAIL_LIMIT, whole)? {
            builder = builder.email_limit(limit);
        }

        if let Some(enabled) = self.parsed(ACCOUNT_EMAIL_CHANGE, "must be true or false")? {
            builder = builder.account_email_change(enabled);
        }

        if let Some(text) = self.text(SIGN_UP) {
            let policy = text.parse().map_err(|error: sign_up::InvalidDomains| {
                InvalidError::new(SIGN_UP, error.to_string())
            })?;

            builder = builder.sign_up(policy);
        }

        Ok(builder)
    }

    /// Reads the mail server, when there is an address or a sender. One without the other is
    /// a mistake, and so is half of the credentials.
    fn mail_server(&self) -> Result<Option<mail::Server>> {
        if self.text(SMTP_URL).is_none() && self.text(EMAIL_FROM).is_none() {
            return Ok(None);
        }

        let address = self.required(SMTP_URL)?;
        let from = self.required(EMAIL_FROM)?;

        let server = mail::Server::new(&address, &from).map_err(|error| {
            let setting = match error {
                mail::InvalidServer::Sender => EMAIL_FROM,
                _ => SMTP_URL,
            };

            InvalidError::new(setting, error.to_string())
        })?;

        if self.text(SMTP_USERNAME).is_none() && self.text(SMTP_PASSWORD).is_none() {
            return Ok(Some(server));
        }

        let username = self.required(SMTP_USERNAME)?;
        let password = self.required(SMTP_PASSWORD)?;

        Ok(Some(server.with_credentials(username, password)))
    }

    /// Reads when backups are taken, how long they are kept and where a copy goes.
    fn backup(&self) -> Result<backup::Plan> {
        let schedule = self.parsed(BACKUP_SCHEDULE, SCHEDULE_REASON)?;
        let retention = self.seconds(BACKUP_RETENTION)?.map(backup::Retention);

        Ok(backup::Plan {
            schedule: schedule.unwrap_or_default(),
            retention: retention.unwrap_or_default(),
            bucket: self.bucket()?,
        })
    }

    /// Reads the bucket of the backups, or `None` when [`BACKUP_S3_ENDPOINT`] is not set.
    fn bucket(&self) -> Result<Option<backup::Bucket>> {
        let Some(endpoint) = self.text(BACKUP_S3_ENDPOINT) else {
            return Ok(None);
        };

        let name = self.required(BACKUP_S3_BUCKET)?;
        let access_key = self.required(BACKUP_S3_ACCESS_KEY)?;
        let secret_key = self.required(BACKUP_S3_SECRET_KEY)?;
        let bucket = backup::Bucket::new(endpoint, name).with_key(access_key, secret_key);

        Ok(Some(match self.text(BACKUP_S3_REGION) {
            Some(region) => bucket.with_region(region),
            None => bucket,
        }))
    }

    /// Reads the cluster settings, or `None` when [`NODES`] is not set.
    fn cluster(&self) -> Result<Option<Cluster>> {
        let lines = self.list(NODES);

        if lines.is_empty() {
            return Ok(None);
        }

        let node_id = self.node_id()?;
        let secret_raft = self.required(SECRET_RAFT)?;
        let secret_store = self.required(SECRET_STORE)?;
        let mut cluster = Cluster::new(node_id, secret_raft, secret_store);

        if let Some(drain) = self.seconds(STORE_DRAIN)? {
            cluster = cluster.with_drain(drain);
        }

        for line in lines {
            cluster = cluster.with_node(line.parse()?);
        }

        Ok(Some(cluster))
    }

    /// Reads the node id from [`NODE_ID`], or from the ordinal that ends the host name.
    fn node_id(&self) -> Result<u64> {
        if let Some(node_id) = self.parsed(NODE_ID, "must be a whole number, 1 or more")? {
            return Ok(node_id);
        }

        let hostname = self.text(HOSTNAME).unwrap_or_default();
        let ordinal = hostname
            .rsplit_once('-')
            .and_then(|(_, ordinal)| ordinal.parse::<u64>().ok());

        // A StatefulSet counts its pods from 0, and node ids start at 1.
        ordinal
            .map(|ordinal| ordinal + 1)
            .ok_or(MissingError { setting: NODE_ID })
            .map_err(Error::from)
    }
}

/// Collects the settings of an instance and validates them all in [`Builder::build`].
///
/// A setter replaces what an earlier call set, except [`Builder::trusted_proxy`] and
/// [`Builder::cors_origin`], which
/// adds one network per call. The builder does no I/O.
///
/// # Examples
///
/// ```
/// use identity::config;
///
/// let settings = config::Settings::builder("data", "https://id.example.com")
///     .master_key(config::MasterKey::new([7; 32]))
///     .listen("127.0.0.1:9000".parse().unwrap())
///     .trusted_proxy("10.0.0.0/8".parse().unwrap())
///     .build()
///     .unwrap();
///
/// assert_eq!(settings.trusted_proxies.len(), 1);
/// ```
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a setting, and none excludes another"
)]
pub struct Builder {
    /// See [`Settings::data_dir`].
    data_dir: PathBuf,

    /// See [`Settings::issuer`]. Not validated until [`Builder::build`].
    issuer: String,

    /// See [`Settings::listen`].
    listen: SocketAddr,

    /// See [`Settings::master_key`]. `None` until [`Builder::master_key`] is called.
    master_key: Option<MasterKey>,

    /// See [`Settings::access_token_ttl`].
    access_token_ttl: Duration,

    /// See [`Settings::authorization_code_ttl`].
    authorization_code_ttl: Duration,

    /// See [`Settings::device_code_ttl`].
    device_code_ttl: Duration,

    /// See [`Settings::session_ttl`].
    session_ttl: Duration,

    /// See [`Settings::session_idle_ttl`].
    session_idle_ttl: Duration,

    /// See [`Settings::trusted_proxies`].
    trusted_proxies: Vec<Network>,

    /// See [`Settings::outbound_networks`].
    outbound_networks: Vec<Network>,

    /// See [`Settings::client_hosts`].
    client_hosts: Vec<String>,

    /// See [`Settings::cors_origins`].
    cors_origins: Vec<String>,

    /// See [`Settings::request_body_limit`].
    request_body_limit: usize,

    /// See [`Settings::request_timeout`].
    request_timeout: Duration,

    /// See [`Settings::key_refresh_interval`].
    key_refresh_interval: Duration,

    /// See [`Settings::address_request_limit`].
    address_request_limit: u32,

    /// See [`Settings::cleanup_interval`].
    cleanup_interval: Duration,

    /// See [`Settings::cleanup_batch_size`].
    cleanup_batch_size: u32,

    /// See [`Settings::event_retention`].
    event_retention: Duration,

    /// See [`Settings::password_cost`].
    password_cost: password::Cost,

    /// See [`Settings::bootstrap_email`].
    bootstrap_email: Option<String>,

    /// The secret whose digest becomes [`Settings::bootstrap_client_secret`].
    bootstrap_client_secret: Option<String>,

    /// See [`Settings::console`].
    console: bool,

    /// See [`Settings::openapi`].
    openapi: bool,

    /// See [`Settings::admin_second_factor`].
    admin_second_factor: bool,

    /// See [`Settings::primary_color`].
    primary_color: Option<brand::Color>,

    /// See [`Settings::logo`].
    logo: Option<brand::Logo>,

    /// See [`Settings::mail_server`].
    mail_server: Option<mail::Server>,

    /// See [`Settings::email_limit`].
    email_limit: u32,

    /// See [`Settings::account_email_change`].
    account_email_change: bool,

    /// See [`Settings::sign_up`].
    sign_up: Option<sign_up::Policy>,

    /// See [`Settings::key_rotation_interval`].
    key_rotation_interval: Duration,

    /// See [`Settings::key_promotion_delay`].
    key_promotion_delay: Duration,

    /// See [`Settings::key_retirement_delay`].
    key_retirement_delay: Duration,

    /// See [`Settings::backup`].
    backup: backup::Plan,

    /// See [`Settings::restore`].
    restore: Option<backup::Source>,

    /// See [`Settings::cluster`].
    cluster: Option<Cluster>,
}

/// Provides one setter per optional setting, and the validating [`Builder::build`].
impl Builder {
    /// Sets the address the HTTP server listens on. The default is [`DEFAULT_LISTEN`].
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .listen("127.0.0.1:0".parse().unwrap());
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn listen(mut self, listen: SocketAddr) -> Self {
        self.listen = listen;

        self
    }

    /// Sets the key that seals secrets in the store. It has no default.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .master_key(config::MasterKey::new([7; 32]));
    ///
    /// assert!(builder.build().is_ok());
    /// ```
    #[must_use]
    pub fn master_key(mut self, master_key: MasterKey) -> Self {
        self.master_key = Some(master_key);

        self
    }

    /// Sets how long an access token is valid. The default is
    /// [`DEFAULT_ACCESS_TOKEN_TTL`], and zero makes every token expired at once, for tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .access_token_ttl(Duration::ZERO);
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn access_token_ttl(mut self, ttl: Duration) -> Self {
        self.access_token_ttl = ttl;

        self
    }

    /// Sets how long an authorization code can be exchanged. The default is
    /// [`DEFAULT_AUTHORIZATION_CODE_TTL`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .authorization_code_ttl(Duration::from_secs(30));
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn authorization_code_ttl(mut self, ttl: Duration) -> Self {
        self.authorization_code_ttl = ttl;

        self
    }

    /// Sets how long a person has to approve the login of a device. The default is
    /// [`DEFAULT_DEVICE_CODE_TTL`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .device_code_ttl(Duration::from_mins(5));
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn device_code_ttl(mut self, ttl: Duration) -> Self {
        self.device_code_ttl = ttl;

        self
    }

    /// Sets the longest life of a session. The default is [`DEFAULT_SESSION_TTL`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .session_ttl(Duration::from_secs(3600));
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn session_ttl(mut self, ttl: Duration) -> Self {
        self.session_ttl = ttl;

        self
    }

    /// Sets how long a session may stay unused. The default is
    /// [`DEFAULT_SESSION_IDLE_TTL`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .session_idle_ttl(Duration::from_secs(600));
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn session_idle_ttl(mut self, ttl: Duration) -> Self {
        self.session_idle_ttl = ttl;

        self
    }

    /// Adds one network whose `X-Forwarded-For` header is believed. Call it once per
    /// network.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .trusted_proxy("10.0.0.0/8".parse().unwrap())
    ///     .trusted_proxy("fd00::/8".parse().unwrap());
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn trusted_proxy(mut self, network: Network) -> Self {
        self.trusted_proxies.push(network);

        self
    }

    /// Adds one private network that calls to other servers may reach. Call it once per
    /// network.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .outbound_network("10.0.0.0/8".parse().unwrap());
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn outbound_network(mut self, network: Network) -> Self {
        self.outbound_networks.push(network);

        self
    }

    /// Accepts the clients of one host without a registration, or with `*` those of every host.
    /// Call it once per host.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let settings = config::Settings::builder("data", "https://id.example.com")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .client_host("tool.example.com")
    ///     .build()?;
    ///
    /// assert_eq!(settings.client_hosts, ["tool.example.com"]);
    /// # Ok::<(), config::Error>(())
    /// ```
    #[must_use]
    pub fn client_host(mut self, host: impl Into<String>) -> Self {
        self.client_hosts.push(host.into());

        self
    }

    /// Adds an origin whose web applications may read answers from a browser. A registered
    /// client needs none: the origins it gets its answers on are allowed already.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let settings = config::Settings::builder("data", "https://id.example.com")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .cors_origin("https://admin.example.com")
    ///     .build()?;
    ///
    /// assert_eq!(settings.cors_origins, ["https://admin.example.com"]);
    /// # Ok::<(), config::Error>(())
    /// ```
    #[must_use]
    pub fn cors_origin(mut self, origin: impl Into<String>) -> Self {
        self.cors_origins.push(origin.into());

        self
    }

    /// Sets the largest request body accepted, in bytes. The default is
    /// [`DEFAULT_REQUEST_BODY_LIMIT`].
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .request_body_limit(16 * 1024);
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn request_body_limit(mut self, bytes: usize) -> Self {
        self.request_body_limit = bytes;

        self
    }

    /// Sets the longest a request may take. The default is [`DEFAULT_REQUEST_TIMEOUT`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .request_timeout(Duration::from_secs(5));
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;

        self
    }

    /// Sets how often the signing keys are read again. The default is
    /// [`DEFAULT_KEY_REFRESH_INTERVAL`].
    ///
    /// The environment has no variable for it: the delays of a key rotation assume the
    /// default, and only a test has a reason to shorten it.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .key_refresh_interval(Duration::from_secs(30));
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn key_refresh_interval(mut self, interval: Duration) -> Self {
        self.key_refresh_interval = interval;

        self
    }

    /// Sets how many requests a minute one address may send to the limited paths. The
    /// default is [`DEFAULT_ADDRESS_REQUEST_LIMIT`], and zero turns the limit off.
    ///
    /// Every instance counts on its own, so an address that reaches all of them gets this
    /// many times the number of instances.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .address_request_limit(1_200);
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn address_request_limit(mut self, per_minute: u32) -> Self {
        self.address_request_limit = per_minute;

        self
    }

    /// Sets how often expired rows are removed. The default is
    /// [`DEFAULT_CLEANUP_INTERVAL`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .cleanup_interval(Duration::from_mins(1));
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn cleanup_interval(mut self, interval: Duration) -> Self {
        self.cleanup_interval = interval;

        self
    }

    /// Sets how many expired rows one statement of the cleanup removes. The default is
    /// [`DEFAULT_CLEANUP_BATCH_SIZE`].
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .cleanup_batch_size(100);
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn cleanup_batch_size(mut self, size: u32) -> Self {
        self.cleanup_batch_size = size;

        self
    }

    /// Sets how long an event of the audit log is kept. The default is
    /// [`DEFAULT_EVENT_RETENTION`], and zero keeps every event for good.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// let builder = identity::config::Settings::builder("data", "https://id.example.com")
    ///     .event_retention(Duration::from_hours(24 * 365));
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn event_retention(mut self, retention: Duration) -> Self {
        self.event_retention = retention;

        self
    }

    /// Names the first administrator. At its start, an instance that finds no
    /// administrator creates this user and logs a one-time link that sets their password.
    /// The default is to create none.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let settings = config::Settings::builder("data", "https://id.example.com")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .bootstrap_email(" Ada@Example.com ")
    ///     .build()?;
    ///
    /// assert_eq!(settings.bootstrap_email.as_deref(), Some("ada@example.com"));
    /// # Ok::<(), config::Error>(())
    /// ```
    #[must_use]
    pub fn bootstrap_email(mut self, email: impl Into<String>) -> Self {
        self.bootstrap_email = Some(email.into());

        self
    }

    /// Sets the secret of the first client of the management API, at least
    /// [`MIN_CLIENT_SECRET_LENGTH`] characters. An instance registers that client at its
    /// start, unless it is registered already. The default is to register none.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let settings = config::Settings::builder("data", "https://id.example.com")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .bootstrap_client_secret("0123456789abcdef0123456789abcdef")
    ///     .build()?;
    ///
    /// assert!(settings.bootstrap_client_secret.is_some());
    /// # Ok::<(), config::Error>(())
    /// ```
    #[must_use]
    pub fn bootstrap_client_secret(mut self, secret: impl Into<String>) -> Self {
        self.bootstrap_client_secret = Some(secret.into());

        self
    }

    /// Turns the management console on or off. The default is off.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let settings = config::Settings::builder("data", "https://id.example.com")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .console(true)
    ///     .build()?;
    ///
    /// assert!(settings.console);
    /// # Ok::<(), config::Error>(())
    /// ```
    #[must_use]
    pub fn console(mut self, enabled: bool) -> Self {
        self.console = enabled;

        self
    }

    /// Sets whether the contract of the management API is served. The default is off.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let settings = config::Settings::builder("data", "https://id.example.com")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .openapi(true)
    ///     .build()?;
    ///
    /// assert!(settings.openapi);
    /// # Ok::<(), config::Error>(())
    /// ```
    #[must_use]
    pub fn openapi(mut self, enabled: bool) -> Self {
        self.openapi = enabled;

        self
    }

    /// Sets whether an administrator needs a login with a second factor to manage Identity.
    /// The default is [`DEFAULT_ADMIN_SECOND_FACTOR`].
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let settings = config::Settings::builder("data", "https://id.example.com")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .admin_second_factor(false)
    ///     .build()?;
    ///
    /// assert!(!settings.admin_second_factor);
    /// # Ok::<(), config::Error>(())
    /// ```
    #[must_use]
    pub fn admin_second_factor(mut self, required: bool) -> Self {
        self.admin_second_factor = required;

        self
    }

    /// Fixes the primary color of the pages. The default is to let administrators choose it.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let settings = config::Settings::builder("data", "https://id.example.com")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .primary_color("#4f46e5".parse()?)
    ///     .build()?;
    ///
    /// assert!(settings.primary_color.is_some());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn primary_color(mut self, color: brand::Color) -> Self {
        self.primary_color = Some(color);

        self
    }

    /// Fixes the logo of the pages. The default is to let administrators choose it.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::brand;
    /// use identity::config;
    ///
    /// let settings = config::Settings::builder("data", "https://id.example.com")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .logo(brand::Logo::new(b"<svg/>".to_vec())?)
    ///     .build()?;
    ///
    /// assert!(settings.logo.is_some());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn logo(mut self, logo: brand::Logo) -> Self {
        self.logo = Some(logo);

        self
    }

    /// Has this deployment send email through a server.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    /// use identity::mail;
    ///
    /// let server = mail::Server::new("smtps://mail.example.com", "id@example.com")?;
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .mail_server(server);
    /// # let _ = builder;
    /// # Ok::<(), mail::InvalidServer>(())
    /// ```
    #[must_use]
    pub fn mail_server(mut self, server: mail::Server) -> Self {
        self.mail_server = Some(server);

        self
    }

    /// Sets how many messages an hour one network address can have sent through the public
    /// pages. Zero is no limit.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com").email_limit(5);
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn email_limit(mut self, per_hour: u32) -> Self {
        self.email_limit = per_hour;

        self
    }

    /// Lets people move their account to another address on their own, or leaves that to the
    /// administrators.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .account_email_change(false);
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn account_email_change(mut self, enabled: bool) -> Self {
        self.account_email_change = enabled;

        self
    }

    /// Fixes who can make an account. The default is to let administrators choose it.
    ///
    /// Anything but nobody needs a mail server.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    /// use identity::sign_up;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .sign_up(sign_up::Policy::domains(["example.com"])?);
    /// # let _ = builder;
    /// # Ok::<(), sign_up::InvalidDomains>(())
    /// ```
    #[must_use]
    pub fn sign_up(mut self, policy: sign_up::Policy) -> Self {
        self.sign_up = Some(policy);

        self
    }

    /// Sets how much work hashing one password is. The default is the OWASP minimum,
    /// [`password::Cost::default`]. Raising it upgrades each user at their next login.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    /// use identity::password;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .password_cost(password::Cost::new(64 * 1024, 3, 1)?);
    /// # let _ = builder;
    /// # Ok::<(), password::Error>(())
    /// ```
    #[must_use]
    pub fn password_cost(mut self, cost: password::Cost) -> Self {
        self.password_cost = cost;

        self
    }

    /// Sets how long a signing key signs before its successor is prepared. The default is
    /// [`DEFAULT_KEY_ROTATION_INTERVAL`], and zero turns the schedule off.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .key_rotation_interval(Duration::from_hours(30 * 24));
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn key_rotation_interval(mut self, interval: Duration) -> Self {
        self.key_rotation_interval = interval;

        self
    }

    /// Sets how long a new signing key is published before it signs. The default is
    /// [`DEFAULT_KEY_PROMOTION_DELAY`], and the environment has no variable for it: a
    /// shorter delay lets a token reach a client that has not seen its key.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .key_promotion_delay(Duration::from_mins(20));
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn key_promotion_delay(mut self, delay: Duration) -> Self {
        self.key_promotion_delay = delay;

        self
    }

    /// Sets how long a signing key stays published after it stopped signing. The default
    /// is [`DEFAULT_KEY_RETIREMENT_DELAY`], and the environment has no variable for it: a
    /// shorter delay makes valid tokens fail to verify.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use identity::config;
    ///
    /// let builder = config::Settings::builder("data", "https://id.example.com")
    ///     .key_retirement_delay(Duration::from_hours(2));
    /// # let _ = builder;
    /// ```
    #[must_use]
    pub fn key_retirement_delay(mut self, delay: Duration) -> Self {
        self.key_retirement_delay = delay;

        self
    }

    /// Sets when backups are taken, how long they are kept and where a copy goes.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::backup;
    /// use identity::config;
    ///
    /// let plan = backup::Plan {
    ///     bucket: Some(backup::Bucket::new("http://minio:9000", "backups")),
    ///     ..backup::Plan::default()
    /// };
    ///
    /// let settings = config::Settings::builder("data", "https://id.example.com")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .backup(plan)
    ///     .build()
    ///     .unwrap();
    ///
    /// assert_eq!(settings.backup.bucket.unwrap().name, "backups");
    /// ```
    #[must_use]
    pub fn backup(mut self, plan: backup::Plan) -> Self {
        self.backup = plan;

        self
    }

    /// Names the backup to start from. Without this call the instance starts from its data.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::backup;
    /// use identity::config;
    ///
    /// let source = backup::Source::File("/restore/identity.sqlite".to_owned());
    /// let settings = config::Settings::builder("data", "https://id.example.com")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .restore(source.clone())
    ///     .build()
    ///     .unwrap();
    ///
    /// assert_eq!(settings.restore, Some(source));
    /// ```
    #[must_use]
    pub fn restore(mut self, source: backup::Source) -> Self {
        self.restore = Some(source);

        self
    }

    /// Makes the instance a member of `cluster`. Without this call it is a single node.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let cluster = config::Cluster::new(1, "a secret for raft", "a secret for store")
    ///     .with_node(config::Node::new(1, "10.0.0.1:8100", "10.0.0.1:8200"));
    ///
    /// let settings = config::Settings::builder("data", "https://id.example.com")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .cluster(cluster)
    ///     .build()
    ///     .unwrap();
    ///
    /// assert!(settings.cluster.is_some());
    /// ```
    #[must_use]
    pub fn cluster(mut self, cluster: Cluster) -> Self {
        self.cluster = Some(cluster);

        self
    }

    /// Validates every setting and returns the finished [`Settings`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Missing`] when no master key was set. Returns [`Error::Invalid`]
    /// when the issuer is not a bare `https` origin (`http` is accepted only for a loopback
    /// host), when the idle limit of a session is longer than its life, when the cleanup
    /// interval or its batch size is zero, when the address of the
    /// first administrator is not one, or when the cluster
    /// has no node 1, repeats an id, does not list this node, or has a secret shorter than
    /// [`MIN_SECRET_LENGTH`] characters.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    ///
    /// let error = config::Settings::builder("data", "https://id.example.com/tenant")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .build()
    ///     .unwrap_err();
    ///
    /// assert_eq!(error.setting(), config::ISSUER);
    /// ```
    pub fn build(self) -> Result<Settings> {
        let issuer = validate_issuer(&self.issuer)?;
        let master_key = self.master_key.ok_or(MissingError {
            setting: MASTER_KEY,
        })?;

        if self.session_idle_ttl > self.session_ttl {
            let reason = format!("must not be longer than {SESSION_TTL}");

            return Err(InvalidError::new(SESSION_IDLE_TTL, reason).into());
        }

        if self.cleanup_interval.is_zero() {
            return Err(InvalidError::new(CLEANUP_INTERVAL, "must be at least one second").into());
        }

        if self.cleanup_batch_size == 0 {
            return Err(InvalidError::new(CLEANUP_BATCH_SIZE, "must be at least one row").into());
        }

        if let Some(cluster) = &self.cluster {
            cluster.validate()?;
        }

        if let Some(secret) = &self.bootstrap_client_secret {
            validate_secret(BOOTSTRAP_CLIENT_SECRET, secret, MIN_CLIENT_SECRET_LENGTH)?;
        }

        let is_open = |policy: &sign_up::Policy| policy.mode() != sign_up::Mode::Closed;

        if self.sign_up.as_ref().is_some_and(is_open) && self.mail_server.is_none() {
            let reason = format!("needs {SMTP_URL}, because people prove their address by email");

            return Err(InvalidError::new(SIGN_UP, reason).into());
        }

        validate_backup(&self.backup, self.restore.as_ref())?;

        if let Some(wrong) = self.cors_origins.iter().find(|origin| !is_origin(origin)) {
            let reason = format!("`{wrong}` is not an origin such as https://admin.example.com");

            return Err(InvalidError::new(CORS_ORIGINS, reason).into());
        }

        if let Some(wrong) = self.client_hosts.iter().find(|host| !is_host(host)) {
            let reason = format!("`{wrong}` is neither a host such as tool.example.com nor `*`");

            return Err(InvalidError::new(CLIENT_HOSTS, reason).into());
        }

        let bootstrap_email = self
            .bootstrap_email
            .map(|email| user::normalize_email(&email))
            .transpose()
            .map_err(|_| InvalidError::new(BOOTSTRAP_EMAIL, "must be an email address"))?;

        Ok(Settings {
            data_dir: self.data_dir,
            issuer,
            listen: self.listen,
            master_key,
            access_token_ttl: self.access_token_ttl,
            authorization_code_ttl: self.authorization_code_ttl,
            device_code_ttl: self.device_code_ttl,
            session_ttl: self.session_ttl,
            session_idle_ttl: self.session_idle_ttl,
            trusted_proxies: self.trusted_proxies,
            outbound_networks: self.outbound_networks,
            client_hosts: self.client_hosts,
            cors_origins: self.cors_origins,
            request_body_limit: self.request_body_limit,
            request_timeout: self.request_timeout,
            key_refresh_interval: self.key_refresh_interval,
            address_request_limit: self.address_request_limit,
            cleanup_interval: self.cleanup_interval,
            cleanup_batch_size: self.cleanup_batch_size,
            event_retention: self.event_retention,
            password_cost: self.password_cost,
            bootstrap_email,
            bootstrap_client_secret: self
                .bootstrap_client_secret
                .as_deref()
                .map(secret::Digest::of),
            console: self.console,
            openapi: self.openapi,
            admin_second_factor: self.admin_second_factor,
            primary_color: self.primary_color,
            logo: self.logo,
            mail_server: self.mail_server,
            email_limit: self.email_limit,
            account_email_change: self.account_email_change,
            sign_up: self.sign_up,
            key_rotation_interval: self.key_rotation_interval,
            key_promotion_delay: self.key_promotion_delay,
            key_retirement_delay: self.key_retirement_delay,
            backup: self.backup,
            restore: self.restore,
            cluster: self.cluster,
        })
    }
}

/// Checks that the bucket has a usable address, and that a restore from it has one at all.
fn validate_backup(plan: &backup::Plan, restore: Option<&backup::Source>) -> Result<()> {
    let is_address = |bucket: &backup::Bucket| {
        url::Url::parse(&bucket.endpoint)
            .is_ok_and(|url| url.has_host() && matches!(url.scheme(), "http" | "https"))
    };

    if plan
        .bucket
        .as_ref()
        .is_some_and(|bucket| !is_address(bucket))
    {
        let reason = "is not an address such as https://s3.eu-west-1.amazonaws.com";

        return Err(InvalidError::new(BACKUP_S3_ENDPOINT, reason).into());
    }

    if matches!(restore, Some(backup::Source::Object(_))) && plan.bucket.is_none() {
        return Err(InvalidError::new(RESTORE, "names an object, but no bucket is set").into());
    }

    Ok(())
}

/// Checks the issuer and returns it in the one form tokens and discovery use.
///
/// The issuer must be an origin: a scheme, a host and an optional port. A path would move
/// every route, and a query or fragment is forbidden by `OpenID` Connect Discovery. The
/// scheme must be `https`, because tokens and cookies cross this address, except on a
/// loopback host, where a developer has no certificate.
fn validate_issuer(text: &str) -> Result<String> {
    let invalid = |reason: &str| Error::from(InvalidError::new(ISSUER, reason));
    let trimmed = text.trim().trim_end_matches('/');
    let url = url::Url::parse(trimmed)
        .map_err(|_| invalid("is not an address such as https://id.example.com"))?;

    let Some(host) = url.host() else {
        return Err(invalid("must have a host"));
    };

    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(invalid("must not have a path, a query or a fragment"));
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("must not carry a user name or a password"));
    }

    match url.scheme() {
        "https" => Ok(trimmed.to_owned()),
        "http" if is_loopback(&host) => Ok(trimmed.to_owned()),
        "http" => Err(invalid(
            "must use https, because http is accepted only for a loopback host",
        )),
        _ => Err(invalid("must use https")),
    }
}

/// Returns whether `text` is an origin, written the way a browser writes it: a scheme, a
/// host in lower case, and a port when it is not the usual one.
fn is_origin(text: &str) -> bool {
    url::Url::parse(text).is_ok_and(|url| {
        let origin = url.origin();

        origin.is_tuple() && origin.ascii_serialization() == text
    })
}

/// Returns whether `text` is `*` or a host alone, written the way it is in a parsed address.
fn is_host(text: &str) -> bool {
    let is_plain = |url: url::Url| url.host_str() == Some(text) && url.port().is_none();

    text == "*" || url::Url::parse(&format!("https://{text}/")).is_ok_and(is_plain)
}

/// Returns whether a host can only be reached from the machine itself.
fn is_loopback(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Domain(domain) => *domain == "localhost" || domain.ends_with(".localhost"),
        url::Host::Ipv4(address) => address.is_loopback(),
        url::Host::Ipv6(address) => address.is_loopback(),
    }
}
