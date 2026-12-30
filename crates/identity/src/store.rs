//! The embedded store: SQLite inside this process, replicated between instances with Raft.
//!
//! Hiqlite is the only store Identity has, so there is no storage trait: other modules take a
//! [`Store`] and write SQL against [`Store::client`]. Three steps bring a store up:
//!
//! 1. [`Store::open`] starts the node from the [`config::Settings`]. It returns as soon as
//!    the node runs, before the cluster has a leader.
//! 2. [`Store::migrate`] waits for a leader and applies the migrations embedded in the binary
//!    through the Raft log, so they run once for the whole cluster.
//! 3. [`Store::readiness`] tells the readiness probe whether this instance can serve.
//!
//! [`Store::close`] hands leadership over and stops the node.
//!
//! # Rules for queries
//!
//! - SQL is written with `hiqlite::macros::sql!`, which checks it against `migrations/` at
//!   compile time.
//! - A statement that writes never calls `now()` or `random()`: every instance replays it,
//!   so times and random values are bound as parameters by the instance that took the request.
//! - A transaction is a batch of statements with no read in between, so each statement
//!   carries its own condition.
//! - Reads are local and can trail the leader by a few milliseconds. A read that finds no
//!   row for a credential it was just handed is repeated as a consistent read.

use std::fmt::Write;
use std::os::unix::fs::DirBuilderExt;
use std::sync::Arc;
use std::sync::OnceLock;

use hiqlite::macros::embed::Embed;
use hiqlite::macros::embed::rust_embed;
use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::config;

/// Which part of a list to read: up to `limit` rows, after the row whose key is `after`.
///
/// # Examples
///
/// ```
/// use identity::store;
///
/// let first = store::Page::first(50);
///
/// assert_eq!(first.after, None);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// The key of the last row of the page before, or `None` to start at the beginning.
    pub after: Option<String>,

    /// The most rows to read.
    pub limit: u32,
}

/// Provides the start of a list.
impl Page {
    /// Returns the first page.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::store::Page::first(50).limit, 50);
    /// ```
    pub fn first(limit: u32) -> Self {
        Self { after: None, limit }
    }
}

/// How often a node checks whether its local copy has caught up with the migrations.
const LOCAL_SCHEMA_POLL: std::time::Duration = std::time::Duration::from_millis(5);

/// The file in the data directory where a single node records its two loopback ports.
const PORTS_FILE: &str = "store-ports";

/// The loopback interface, where a single node keeps its two store ports out of reach.
const LOOPBACK: &str = "127.0.0.1";

/// Every interface, where a cluster member listens so the other members can reach it.
const EVERY_INTERFACE: &str = "0.0.0.0";

/// The migrations in `migrations/`, compiled into the binary.
#[derive(Embed)]
#[folder = "migrations"]
struct Migrations;

/// The result of a store operation.
pub type Result<T> = std::result::Result<T, Error>;

/// Why the store could not be opened, migrated or closed.
///
/// # Examples
///
/// ```
/// use identity::store;
///
/// fn describe(error: &store::Error) -> &'static str {
///     match error {
///         store::Error::DataDir(_) => "the data directory cannot be created",
///         store::Error::Port(_) => "no local port could be reserved",
///         store::Error::Random(_) => "the system gave no random bytes",
///         store::Error::Start(_) => "the node did not start",
///         store::Error::Migrate(_) => "a migration failed",
///         store::Error::Query(_) => "a query failed",
///         store::Error::Close(_) => "the node did not stop cleanly",
///     }
/// }
/// # let _ = describe;
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The data directory could not be created.
    #[error(transparent)]
    DataDir(#[from] DataDirError),

    /// A single node could not reserve or record a loopback port for the store.
    #[error("reserving a local port for the store")]
    Port(#[source] std::io::Error),

    /// The operating system returned no random bytes for the secrets of a single node.
    #[error("reading random bytes: {0}")]
    Random(String),

    /// The Hiqlite node refused its configuration or could not open its files.
    #[error("starting the store")]
    Start(#[source] hiqlite::Error),

    /// A migration could not be applied.
    #[error("applying migrations")]
    Migrate(#[source] hiqlite::Error),

    /// A statement failed.
    #[error("querying the store")]
    Query(#[from] hiqlite::Error),

    /// The node did not finish its graceful shutdown.
    #[error("closing the store")]
    Close(#[source] hiqlite::Error),
}

/// A data directory that could not be created, and the reason the system gave.
///
/// # Examples
///
/// ```
/// use identity::store;
///
/// let source = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
/// let error = store::DataDirError { path: "/data".into(), source };
///
/// assert_eq!(error.to_string(), "creating the data directory /data");
/// ```
#[derive(Debug, thiserror::Error)]
#[error("creating the data directory {path}")]
pub struct DataDirError {
    /// The directory from [`config::Settings::data_dir`].
    pub path: std::path::PathBuf,

    /// What the operating system reported.
    #[source]
    pub source: std::io::Error,
}

/// Why an instance must not receive requests yet. The readiness probe prints it.
///
/// # Examples
///
/// ```
/// use identity::store;
///
/// let reason = store::NotReady::SchemaAhead(store::SchemaAhead { applied: 4, known: 3 });
///
/// assert_eq!(
///     reason.to_string(),
///     "the schema is at migration 4, and this binary knows only up to 3: update this instance",
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotReady {
    /// The migrations have not been applied or checked yet.
    #[error("the migrations have not finished")]
    Migrating,

    /// The store holds a schema from a newer release than this binary.
    #[error(transparent)]
    SchemaAhead(#[from] SchemaAhead),

    /// This node cannot reach a Raft leader, so it cannot write and its reads may be stale.
    #[error("the store has no leader: {0}")]
    NoLeader(String),
}

/// A schema that is newer than the binary reading it.
///
/// This happens when an old release starts against data a newer release already migrated.
/// The instance stays not ready, because it cannot know what the newer schema changed.
///
/// # Examples
///
/// ```
/// use identity::store;
///
/// let ahead = store::SchemaAhead { applied: 2, known: 1 };
///
/// assert!(ahead.to_string().contains("update this instance"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the schema is at migration {applied}, and this binary knows only up to {known}: update this instance"
)]
pub struct SchemaAhead {
    /// The highest migration id recorded in the store.
    pub applied: u32,

    /// The highest migration id embedded in this binary.
    pub known: u32,
}

/// A running store node. Cloning it is cheap and gives another handle to the same node.
///
/// # Examples
///
/// ```no_run
/// use identity::config;
/// use identity::store;
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let settings = config::Settings::from_env()?;
/// let store = store::Store::open(&settings).await?;
///
/// store.migrate().await?;
/// assert_eq!(store.readiness().await, Ok(()));
/// store.close().await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Store {
    /// The Hiqlite client of the node in this process.
    client: hiqlite::Client,

    /// The schema found by [`Store::migrate`], empty until it has run.
    schema: Arc<OnceLock<Schema>>,
}

/// The schema version of the store next to the one this binary was built with.
#[derive(Debug, Clone, Copy)]
struct Schema {
    /// The highest migration id recorded in the store.
    applied: u32,

    /// The highest migration id embedded in this binary.
    known: u32,
}

/// The one column of the query that reads the schema version.
#[derive(serde::Deserialize)]
struct AppliedRow {
    /// The highest id in `_migrations`, or `None` when the table is empty.
    applied: Option<u32>,
}

/// Returns the current time in Unix seconds, the unit of every time in the schema.
///
/// A statement that writes must not call SQLite's `now()`, because every node would
/// evaluate it on its own clock. The instance that writes reads the time here and passes
/// it as a parameter.
///
/// # Examples
///
/// ```
/// assert!(identity::store::now() > 1_700_000_000);
/// ```
pub fn now() -> i64 {
    let since_epoch = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);

    // A clock before 1970 reads as the epoch itself.
    since_epoch.map_or(0, |elapsed| {
        i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
    })
}

/// Provides the life cycle of the store and access to its client.
impl Store {
    /// Starts the store node of this instance.
    ///
    /// A single node listens on two loopback ports the system picks, with secrets made for
    /// this run. A cluster member listens on its two configured addresses, encrypts traffic
    /// with TLS, and authenticates the other members with the two shared secrets. Either way
    /// an acknowledged write is on disk first.
    ///
    /// With [`config::Settings::restore`] set, the node first replaces what it holds with
    /// that backup. A node that already did so with the same backup starts as usual.
    ///
    /// The call returns when the node runs. The cluster may not have a leader yet, so
    /// [`Store::migrate`] is the step that waits for one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DataDir`] when the data directory cannot be created, [`Error::Port`]
    /// or [`Error::Random`] when a single node cannot prepare its local setup, and
    /// [`Error::Start`] when Hiqlite refuses the configuration or cannot open its files.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use identity::config;
    /// use identity::store;
    ///
    /// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
    /// let settings = config::Settings::builder("data", "http://localhost:8080")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .build()?;
    ///
    /// let store = store::Store::open(&settings).await?;
    /// # let _ = store;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn open(settings: &config::Settings) -> Result<Self> {
        let path = settings.data_dir.clone();
        // It holds names, addresses and the audit log, so other users of the machine stay out.
        let created = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path);

        created.map_err(|source| DataDirError { path, source })?;

        let mut node = match &settings.cluster {
            Some(cluster) => member_node(settings, cluster),
            None => single_node(settings)?,
        };

        settings
            .backup
            .apply(&mut node, &settings.master_key)
            .await
            .map_err(Error::Start)?;

        let started = match &settings.restore {
            Some(source) => hiqlite::start_node_from_backup(node, source.to_hiqlite()).await,
            None => hiqlite::start_node(node).await,
        };
        let client = started.map_err(Error::Start)?;
        let schema = Arc::new(OnceLock::new());

        Ok(Self { client, schema })
    }

    /// Waits for a leader, applies the embedded migrations and records the schema version.
    ///
    /// Migrations go through the Raft log, so the first instance of a new release applies
    /// them once for the cluster and the others find them done. Calling it again is safe.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Migrate`] when a migration fails or the embedded files are malformed.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(store: identity::store::Store) -> Result<(), identity::store::Error> {
    /// store.migrate().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn migrate(&self) -> Result<()> {
        self.client.wait_until_healthy_db().await;

        let migrated = self.client.try_migrate::<Migrations>().await;

        migrated.map_err(Error::Migrate)?;

        let known = known_schema();
        let applied = self.local_schema(known).await;

        // A second call finds the value already set, and the first one stands.
        let _ = self.schema.set(Schema { applied, known });

        Ok(())
    }

    /// Waits until the local copy has applied the migrations up to `known`, and returns the
    /// highest migration id it then holds.
    ///
    /// A follower learns that the migrations are committed before its own copy has applied
    /// them, so its first local reads may find fewer, or no table at all. Until that passes a
    /// request would not find the newest tables, so the instance must not turn ready. The
    /// wait ends within milliseconds of the commit. A result above `known` means the store
    /// was migrated by a newer release.
    async fn local_schema(&self, known: u32) -> u32 {
        let query = sql!("SELECT max(id) AS applied FROM _migrations");

        loop {
            let local = self
                .client
                .query_as_one::<AppliedRow, _>(query, params!())
                .await;

            // An error here is the table that is not replicated yet, which is what we wait for.
            let applied = local.ok().and_then(|row| row.applied).unwrap_or(0);

            if applied >= known {
                return applied;
            }

            tokio::time::sleep(LOCAL_SCHEMA_POLL).await;
        }
    }

    /// Tells whether this instance can serve requests right now.
    ///
    /// It can when the migrations are done, the schema is not newer than this binary, and
    /// the node reaches a Raft leader. A minority cut off from the rest fails the last
    /// check, so a proxy stops sending it requests before its local reads go stale.
    ///
    /// The schema is compared once, by [`Store::migrate`]. A newer release that migrates
    /// while this instance runs does not make it unready, because every migration must work
    /// with the previous release.
    ///
    /// # Errors
    ///
    /// Returns the [`NotReady`] reason, which the probe prints in its body.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(store: identity::store::Store) {
    /// if let Err(reason) = store.readiness().await {
    ///     println!("not ready: {reason}");
    /// }
    /// # }
    /// ```
    pub async fn readiness(&self) -> std::result::Result<(), NotReady> {
        let Some(schema) = self.schema.get() else {
            return Err(NotReady::Migrating);
        };

        if schema.applied > schema.known {
            let ahead = SchemaAhead {
                applied: schema.applied,
                known: schema.known,
            };

            return Err(ahead.into());
        }

        let healthy = self.client.is_healthy_db().await;

        healthy.map_err(|error| NotReady::NoLeader(error.to_string()))
    }

    /// Tells whether this instance leads the cluster right now. A single node always
    /// leads. The answer can be stale a moment later, so nothing may depend on it for
    /// correctness: it only keeps the instances from doing the same chore at once.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(store: identity::store::Store) {
    /// if store.is_leader().await {
    ///     println!("this instance does the chores");
    /// }
    /// # }
    /// ```
    pub async fn is_leader(&self) -> bool {
        let metrics = self.client.metrics_db().await;

        metrics.is_ok_and(|metrics| metrics.current_leader == Some(metrics.id))
    }

    /// Returns the Hiqlite client, which other modules run their SQL on.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use hiqlite::macros::params;
    ///
    /// # async fn run(store: identity::store::Store) -> Result<(), hiqlite::Error> {
    /// let rows = store.client().query_raw("SELECT 1", params!()).await?;
    ///
    /// assert_eq!(rows.len(), 1);
    /// # Ok(())
    /// # }
    /// ```
    pub fn client(&self) -> &hiqlite::Client {
        &self.client
    }

    /// Stops the node: hands leadership over when it leads, then closes its files.
    ///
    /// Call it after the HTTP server has drained. A node that is stopped without it rebuilds
    /// its SQLite file from the Raft log at the next start, which is slower but loses nothing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Close`] when the shutdown does not finish in the time Hiqlite allows.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(store: identity::store::Store) -> Result<(), identity::store::Error> {
    /// store.close().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn close(&self) -> Result<()> {
        self.client.shutdown().await.map_err(Error::Close)
    }
}

/// Prints the store without its client, which holds the shared secrets.
impl std::fmt::Debug for Store {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Store")
            .field("schema", &self.schema.get())
            .finish_non_exhaustive()
    }
}

/// Returns the highest migration id embedded in this binary.
fn known_schema() -> u32 {
    let ids = Migrations::iter().filter_map(|name| name.split_once('_')?.0.parse::<u32>().ok());

    ids.max().unwrap_or(0)
}

/// Returns the settings every node shares, single or member.
fn base_node(settings: &config::Settings) -> hiqlite::NodeConfig {
    hiqlite::NodeConfig {
        data_dir: settings.data_dir.to_string_lossy().into_owned().into(),
        // An acknowledged write must survive a power loss on every node at once.
        wal_sync: hiqlite::LogSync::Immediate,
        ..Default::default()
    }
}

/// Builds the configuration of a cluster member from the cluster settings.
fn member_node(settings: &config::Settings, cluster: &config::Cluster) -> hiqlite::NodeConfig {
    let nodes = cluster.nodes.iter().map(|node| hiqlite::Node {
        id: node.id,
        addr_raft: node.raft.clone(),
        addr_api: node.store.clone(),
    });

    hiqlite::NodeConfig {
        node_id: cluster.node_id,
        nodes: nodes.collect(),
        listen_addr_raft: EVERY_INTERFACE.into(),
        listen_addr_api: EVERY_INTERFACE.into(),
        secret_raft: cluster.secret_raft.clone(),
        secret_api: cluster.secret_store.clone(),
        // Self-signed certificates encrypt the traffic. The two secrets authenticate it.
        tls_raft: Some(hiqlite::tls::ServerTlsConfig::TlsAutoCertificates),
        tls_api: Some(hiqlite::tls::ServerTlsConfig::TlsAutoCertificates),
        // Node 1 with an empty volume must wait for its peers. Alone, it would start a
        // second, separate cluster and split off from the data the others still hold.
        init_require_peers: cluster.nodes.len() > 1,
        shutdown_delay: cluster.drain,
        ..base_node(settings)
    }
}

/// Builds the configuration of a single node, which needs no cluster setting.
///
/// Hiqlite always opens its two ports, so a single node binds them to loopback, on ports
/// the system picks, and guards them with secrets that live only as long as the process.
fn single_node(settings: &config::Settings) -> Result<hiqlite::NodeConfig> {
    let ports = LocalPorts::load(&settings.data_dir)?;

    let node = hiqlite::Node {
        id: 1,
        addr_raft: format!("{LOOPBACK}:{}", ports.raft),
        addr_api: format!("{LOOPBACK}:{}", ports.api),
    };

    Ok(hiqlite::NodeConfig {
        node_id: 1,
        nodes: vec![node],
        listen_addr_raft: LOOPBACK.into(),
        listen_addr_api: LOOPBACK.into(),
        secret_raft: random_secret()?,
        secret_api: random_secret()?,
        ..base_node(settings)
    })
}

/// The two loopback ports of a single node.
///
/// The Raft log records the address of every member, the only one included. A node that came
/// back on other ports would look for its leader at the old address, so the ports are picked
/// once and kept in [`PORTS_FILE`] next to the data.
struct LocalPorts {
    /// The port of the Raft protocol.
    raft: u16,

    /// The port of the store API.
    api: u16,
}

/// Provides the ports of a single node, kept between starts.
impl LocalPorts {
    /// Returns the ports recorded in `data_dir`, or picks two free ones and records them.
    ///
    /// Recorded ports that another process has taken since are replaced the same way.
    fn load(data_dir: &std::path::Path) -> Result<Self> {
        let path = data_dir.join(PORTS_FILE);
        let recorded = std::fs::read_to_string(&path).ok();
        let kept = recorded
            .as_deref()
            .and_then(Self::parse)
            .filter(Self::is_free);

        if let Some(ports) = kept {
            return Ok(ports);
        }

        // Both are held until both are known, or the system could give the same one twice.
        let (raft, api) = (free_port()?, free_port()?);
        let ports = Self {
            raft: raft.local_addr().map_err(Error::Port)?.port(),
            api: api.local_addr().map_err(Error::Port)?.port(),
        };

        drop((raft, api));

        let line = format!("{} {}\n", ports.raft, ports.api);

        std::fs::write(&path, line).map_err(Error::Port)?;

        Ok(ports)
    }

    /// Parses the two port numbers of a [`PORTS_FILE`].
    fn parse(text: &str) -> Option<Self> {
        let (raft, api) = text.trim().split_once(' ')?;
        let raft = raft.parse().ok()?;
        let api = api.parse().ok()?;

        Some(Self { raft, api })
    }

    /// Returns whether both ports can be bound right now.
    fn is_free(&self) -> bool {
        [self.raft, self.api]
            .into_iter()
            .all(|port| std::net::TcpListener::bind((LOOPBACK, port)).is_ok())
    }
}

/// Asks the system for a loopback port that is free right now, and holds it.
fn free_port() -> Result<std::net::TcpListener> {
    std::net::TcpListener::bind((LOOPBACK, 0)).map_err(Error::Port)
}

/// Returns 32 hexadecimal characters from 16 random bytes of the operating system.
fn random_secret() -> Result<String> {
    let mut bytes = [0_u8; 16];

    getrandom::fill(&mut bytes).map_err(|error| Error::Random(error.to_string()))?;

    let secret = bytes.iter().fold(String::new(), |mut secret, byte| {
        // Writing to a `String` cannot fail.
        let _ = write!(secret, "{byte:02x}");

        secret
    });

    Ok(secret)
}
