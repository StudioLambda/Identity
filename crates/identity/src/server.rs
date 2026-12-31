//! The HTTP server: its shared state, its routes and how it starts and stops.
//!
//! [`router`] builds every route from a [`State`] and wraps it in [`middleware`], and is public so tests call it with no
//! socket. [`serve`] binds the listen address, serves the router, and on SIGTERM or
//! Ctrl-C stops accepting, lets requests in flight finish for up to [`DRAIN_TIMEOUT`], and
//! returns. [`run`] wraps it with the life of the store. [`init_logs`] sends structured logs to standard output, one JSON object a line.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use axum::extract;
use axum::http;
use axum::routing;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::api;
use crate::authorize;
use crate::bootstrap;
use crate::brand;
use crate::cleanup;
use crate::config;
use crate::consent;
use crate::cors;
use crate::deliver;
use crate::device;
use crate::document;
use crate::exchange;
use crate::factor;
use crate::federation;
use crate::forgot;
use crate::introspect;
use crate::key;
use crate::limiter;
use crate::link;
use crate::login;
use crate::logout;
use crate::mail;
use crate::mailbox;
use crate::metric;
use crate::oauth;
use crate::outbound;
use crate::page;
use crate::password;
use crate::reseal;
use crate::sign_up;
use crate::store;
use crate::userinfo;

pub mod middleware;

/// How long requests in flight may take to finish after a shutdown signal.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the server waits before it tries failed migrations again.
const MIGRATION_RETRY_PAUSE: Duration = Duration::from_secs(1);

/// The result of starting or running the server.
pub type Result<T> = std::result::Result<T, Error>;

/// Why the server could not start or stopped with a failure.
///
/// # Examples
///
/// ```
/// use identity::server;
///
/// fn describe(error: &server::Error) -> &'static str {
///     match error {
///         server::Error::Bind(_) => "the listen address is taken or not allowed",
///         server::Error::Serve(_) => "the server stopped with an I/O failure",
///         server::Error::Signal(_) => "the signal handler could not be installed",
///         server::Error::Store(_) => "the store could not be opened or closed",
///         server::Error::Key(_) => "the first signing keys could not be created",
///         server::Error::Bootstrap(_) => "the first administrator could not be created",
///     }
/// }
/// # let _ = describe;
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The listen address could not be bound.
    #[error(transparent)]
    Bind(#[from] BindError),

    /// The server failed while accepting connections.
    #[error("serving requests")]
    Serve(#[source] std::io::Error),

    /// The handler for SIGTERM could not be installed.
    #[error("installing the shutdown signal handler")]
    Signal(#[source] std::io::Error),

    /// The embedded store could not be opened or closed.
    #[error(transparent)]
    Store(#[from] store::Error),

    /// The first signing keys could not be created.
    #[error(transparent)]
    Key(#[from] key::Error),

    /// The first administrator could not be created.
    #[error(transparent)]
    Bootstrap(#[from] bootstrap::Error),
}

/// A listen address that could not be bound, and the reason the system gave.
///
/// # Examples
///
/// ```
/// use identity::server;
///
/// let source = std::io::Error::from(std::io::ErrorKind::AddrInUse);
/// let error = server::BindError { address: "127.0.0.1:8080".parse().unwrap(), source };
///
/// assert_eq!(error.to_string(), "listening on 127.0.0.1:8080");
/// ```
#[derive(Debug, thiserror::Error)]
#[error("listening on {address}")]
pub struct BindError {
    /// The address from [`config::Settings::listen`].
    pub address: SocketAddr,

    /// What the operating system reported.
    #[source]
    pub source: std::io::Error,
}

/// What every request handler can reach: the settings and the store.
///
/// It is created once at start and cloned per request, which only copies pointers. Nothing
/// in it is a global, so two servers in one process, as in the tests, never share state.
///
/// # Examples
///
/// ```no_run
/// use identity::config;
/// use identity::server;
/// use identity::store;
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let settings = config::Settings::from_env()?;
/// let store = store::Store::open(&settings).await?;
/// let state = server::State::new(settings, store);
///
/// println!("issuer: {}", state.settings().issuer);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct State {
    /// The settings of this instance, shared by every clone.
    settings: Arc<config::Settings>,

    /// The embedded store of this instance.
    store: store::Store,

    /// The signing keys in memory, shared by every clone.
    keys: key::Cache,

    /// The password hasher, whose limit every clone shares.
    passwords: password::Hasher,

    /// The one way to call other servers.
    outbound: outbound::Client,

    /// What the providers say about themselves.
    providers: federation::Directory,

    /// Sends email, when the settings have a mail server.
    mailer: mail::Mailer,

    /// The requests of each client address, or `None` when they are not limited.
    limiter: Option<limiter::Limiter>,

    /// Limits how many documents of clients one address has this instance read.
    documents: limiter::Limiter,

    /// When each device that waits for a login last asked.
    polls: device::Polls,

    /// What this instance counts, shared by every clone.
    metrics: metric::Registry,
}

/// Provides construction of the state and access to its parts.
impl State {
    /// Creates the state of one server from its settings and its open store.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(settings: identity::config::Settings) -> Result<(), identity::store::Error> {
    /// let store = identity::store::Store::open(&settings).await?;
    /// let state = identity::server::State::new(settings, store);
    /// # let _ = state;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(settings: config::Settings, store: store::Store) -> Self {
        let settings = Arc::new(settings);
        let keys = key::Cache::new();
        let passwords = password::Hasher::new(settings.password_cost.clone());
        let per_minute = NonZeroU32::new(settings.address_request_limit);
        let outbound = outbound::Client::new(&settings.outbound_networks);
        let mailer = mail::Mailer::new(settings.mail_server.clone(), &settings.issuer);

        Self {
            settings,
            store,
            keys,
            passwords,
            outbound,
            providers: federation::Directory::default(),
            mailer,
            limiter: per_minute.map(limiter::Limiter::new),
            documents: limiter::Limiter::new(document::READS_PER_MINUTE),
            polls: device::Polls::default(),
            metrics: metric::Registry::new(),
        }
    }

    /// Replaces the key cache with one that is shared or already filled.
    ///
    /// A new state starts with an empty cache, which [`run`] fills. A test that builds
    /// many routers over one store passes the cache it filled once.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(settings: identity::config::Settings) -> Result<(), Box<dyn std::error::Error>> {
    /// use identity::key;
    /// use identity::server;
    ///
    /// let store = identity::store::Store::open(&settings).await?;
    /// let keys = key::Cache::new();
    ///
    /// keys.refresh(&store, &settings.master_key).await?;
    ///
    /// let state = server::State::new(settings, store).with_keys(keys);
    /// # let _ = state;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_keys(mut self, keys: key::Cache) -> Self {
        self.keys = keys;

        self
    }

    /// Returns the settings this server was started with.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(state: &identity::server::State) {
    /// println!("listening on {}", state.settings().listen);
    /// # }
    /// ```
    pub fn settings(&self) -> &config::Settings {
        &self.settings
    }

    /// Returns the embedded store of this instance.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(state: &identity::server::State) {
    /// let ready = state.store().readiness().await.is_ok();
    /// # let _ = ready;
    /// # }
    /// ```
    pub fn store(&self) -> &store::Store {
        &self.store
    }

    /// Returns the signing keys this instance holds in memory.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(state: &identity::server::State) {
    /// let snapshot = state.keys().snapshot();
    ///
    /// println!("{} signing keys", snapshot.keys().len());
    /// # }
    /// ```
    pub fn keys(&self) -> &key::Cache {
        &self.keys
    }

    /// Returns the password hasher of this instance.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(state: &identity::server::State) -> Result<(), identity::password::Error> {
    /// let hash = state.passwords().hash("correct horse battery staple").await?;
    /// # let _ = hash;
    /// # Ok(())
    /// # }
    /// ```
    pub fn passwords(&self) -> &password::Hasher {
        &self.passwords
    }

    /// Returns what sends the email of this deployment.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(state: identity::server::State) {
    /// if state.mailer().is_on() {
    ///     println!("people can reset their password");
    /// }
    /// # }
    /// ```
    pub fn mailer(&self) -> &mail::Mailer {
        &self.mailer
    }

    /// Returns the client that every call to another server goes through.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(state: identity::server::State) {
    /// assert!(!state.outbound().allows_http());
    /// # }
    /// ```
    pub fn outbound(&self) -> &outbound::Client {
        &self.outbound
    }

    /// Returns what the providers say about themselves, as this instance read it.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(state: &identity::server::State) {
    /// let directory = state.providers();
    /// # let _ = directory;
    /// # }
    /// ```
    pub fn providers(&self) -> &federation::Directory {
        &self.providers
    }

    /// Returns the limiter of the documents of clients that one address has us read.
    pub(crate) fn documents(&self) -> &limiter::Limiter {
        &self.documents
    }

    /// Returns the limiter of requests per address, or `None` when the settings turn it
    /// off.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(state: &identity::server::State) {
    /// if let Some(limiter) = state.limiter() {
    ///     println!("{} addresses remembered", limiter.tracked());
    /// }
    /// # }
    /// ```
    pub fn limiter(&self) -> Option<&limiter::Limiter> {
        self.limiter.as_ref()
    }

    /// Returns when each device that waits for a login last asked this instance.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(state: &identity::server::State) {
    /// println!("{} devices wait", state.polls().tracked());
    /// # }
    /// ```
    pub fn polls(&self) -> &device::Polls {
        &self.polls
    }

    /// Returns the counts of this instance.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn run(state: &identity::server::State) {
    /// println!("{}", state.metrics().render());
    /// # }
    /// ```
    pub fn metrics(&self) -> &metric::Registry {
        &self.metrics
    }
}

/// Builds every route of the server.
///
/// Tests send requests straight into the returned router with `tower::ServiceExt::oneshot`,
/// so no HTTP socket is opened.
///
/// # Examples
///
/// ```no_run
/// # fn run(state: identity::server::State) {
/// let router = identity::server::router(state);
/// # let _ = router;
/// # }
/// ```
pub fn router(state: State) -> axum::Router {
    let settings = state.settings.clone();
    let limited = axum::middleware::from_fn_with_state(state.clone(), limiter::limit);
    let measured = axum::middleware::from_fn_with_state(state.metrics.clone(), metric::measure);
    let shared = axum::middleware::from_fn_with_state(state.clone(), cors::share);

    let routes = axum::Router::new()
        .route("/healthz", routing::get(healthz))
        .route("/readyz", routing::get(readyz))
        .merge(metric::routes())
        .merge(oauth::routes())
        .merge(page::routes())
        .merge(brand::routes())
        .merge(login::routes())
        .merge(link::routes())
        .merge(mailbox::routes())
        .merge(sign_up::routes())
        .merge(forgot::routes())
        .merge(authorize::routes())
        .merge(exchange::routes())
        .merge(factor::routes())
        .merge(consent::routes())
        .merge(device::page::routes())
        .merge(userinfo::routes())
        .merge(introspect::routes())
        .merge(logout::routes())
        .merge(console_routes(&settings))
        .merge(api::routes(&settings))
        .layer(shared)
        .layer(limited)
        .with_state(state);

    middleware::apply(routes, &settings).layer(measured)
}

/// Returns the routes of the management console, when this binary holds it and the settings
/// turn it on.
#[cfg(feature = "console")]
fn console_routes(settings: &config::Settings) -> axum::Router<State> {
    if !settings.console {
        return axum::Router::new();
    }

    crate::console::routes()
}

/// Returns no routes: this binary was built without the management console.
#[cfg(not(feature = "console"))]
fn console_routes(_settings: &config::Settings) -> axum::Router<State> {
    axum::Router::new()
}

/// Answers `GET /healthz`: the process is alive and its runtime answers.
///
/// It does no I/O on purpose, so a slow store never makes a platform restart a healthy
/// process. Whether the instance can serve is the job of the readiness probe.
async fn healthz() -> &'static str {
    "ok"
}

/// Answers `GET /readyz`: 200 while this instance can serve, 503 with the reason otherwise.
///
/// A platform sends requests only to instances that are ready, so an instance that is
/// migrating, that runs an older binary than the schema, or that lost its leader is left
/// alone until the reason clears.
async fn readyz(extract::State(state): extract::State<State>) -> (http::StatusCode, String) {
    if let Err(reason) = state.store().readiness().await {
        return (http::StatusCode::SERVICE_UNAVAILABLE, reason.to_string());
    }

    if !state.keys().snapshot().is_complete() {
        let reason = "the signing keys are not loaded yet".to_owned();

        return (http::StatusCode::SERVICE_UNAVAILABLE, reason);
    }

    (http::StatusCode::OK, "ready".to_owned())
}

/// Runs one instance from start to stop: opens the store, serves, then closes the store.
///
/// The HTTP server listens at once, so the liveness probe answers while the store looks for
/// its leader. The migrations and the first signing keys are made beside it, and the readiness probe turns 200 when they
/// are done. After a shutdown signal and the HTTP drain, the store hands leadership over
/// and closes.
///
/// # Errors
///
/// Returns [`Error::Store`] when the store cannot be opened or closed, and everything
/// [`serve`] returns.
///
/// # Examples
///
/// ```no_run
/// use identity::config;
/// use identity::server;
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let settings = config::Settings::from_env()?;
///
/// server::run(settings).await?;
/// # Ok(())
/// # }
/// ```
pub async fn run(settings: config::Settings) -> Result<()> {
    let started = std::time::Instant::now();
    let store = store::Store::open(&settings).await?;
    let state = State::new(settings, store.clone());
    let preparation = tokio::spawn(prepare(state.clone(), started));
    let served = serve(state).await;

    preparation.abort();
    store.close().await?;

    served
}

/// Brings the store to what this binary needs, trying again until it succeeds: the
/// migrations, the first signing keys, then the first administrator and the client of the
/// console when the settings ask for them. After that it keeps the key cache fresh, rotates the keys, removes expired rows and makes the calls to other servers, so it
/// only ends when [`run`] aborts it.
///
/// A failure here is usually a leader change in the middle, which the next try survives.
/// Until one succeeds the instance stays not ready, and the log says why.
async fn prepare(state: State, started: std::time::Instant) {
    while let Err(error) = prepare_once(&state).await {
        tracing::error!(error = %error, cause = ?std::error::Error::source(&error), "preparing the store failed, trying again");
        tokio::time::sleep(MIGRATION_RETRY_PAUSE).await;
    }

    let milliseconds = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    tracing::info!(milliseconds, "ready");

    let settings = &state.settings;
    let refresh = state.keys.keep_fresh(
        &state.store,
        &settings.master_key,
        settings.key_refresh_interval,
    );

    let rotation = key::keep_rotating(&state.store, settings);
    let cleanup = cleanup::keep_clean(&state.store, settings);

    let resealing = reseal::keep_resealing(&state);
    let calls = deliver::keep_delivering(&state);

    tokio::join!(refresh, rotation, cleanup, resealing, calls);
}

/// Applies the migrations, creates the first signing keys where none exist, loads the
/// keys into memory, and creates the first administrator and the first client where there
/// are none.
async fn prepare_once(state: &State) -> Result<()> {
    state.store.migrate().await?;
    key::ensure(&state.store, &state.settings.master_key).await?;
    state
        .keys
        .refresh(&state.store, &state.settings.master_key)
        .await?;
    bootstrap::run(&state.store, &state.settings, store::now()).await?;
    bootstrap::register_client(&state.store, &state.settings, store::now()).await?;
    bootstrap::register_console(&state.store, &state.settings, store::now()).await?;

    Ok(())
}

/// Serves requests on the listen address until a shutdown signal arrives.
///
/// On SIGTERM or Ctrl-C the server stops accepting connections and waits for the requests
/// in flight, for up to [`DRAIN_TIMEOUT`]. Requests still running after that are dropped,
/// so the process always exits in bounded time.
///
/// # Errors
///
/// Returns [`Error::Bind`] when the listen address cannot be bound, [`Error::Signal`] when
/// the signal handler cannot be installed, and [`Error::Serve`] when accepting connections
/// fails.
///
/// # Examples
///
/// ```no_run
/// use identity::config;
/// use identity::server;
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let settings = config::Settings::from_env()?;
/// let store = identity::store::Store::open(&settings).await?;
///
/// server::serve(server::State::new(settings, store)).await?;
/// # Ok(())
/// # }
/// ```
pub async fn serve(state: State) -> Result<()> {
    let address = state.settings().listen;
    let bind = tokio::net::TcpListener::bind(address).await;
    let listener = bind.map_err(|source| BindError { address, source })?;
    let local = listener.local_addr().map_err(Error::Serve)?;
    let mut terminate = terminate_signal()?;
    let (drain, mut draining) = tokio::sync::watch::channel(false);

    // The tests and operators read this line to learn the port when it was chosen by the system.
    tracing::info!(address = %local, "listening");

    let stop = async move {
        wait_for_shutdown(&mut terminate).await;
        tracing::info!("shutdown signal received, draining");

        // A send fails only when the receiver is gone, which means the server already stopped.
        let _ = drain.send(true);
    };

    // The connection tells every request which address opened it.
    let service = router(state).into_make_service_with_connect_info::<SocketAddr>();
    let server = axum::serve(listener, service).with_graceful_shutdown(stop);

    let deadline = async move {
        // An error means the sender was dropped without a signal: nothing to time, so wait forever.
        if draining.wait_for(|draining| *draining).await.is_err() {
            std::future::pending::<()>().await;
        }

        tokio::time::sleep(DRAIN_TIMEOUT).await;
    };

    tokio::select! {
        outcome = server => outcome.map_err(Error::Serve)?,
        () = deadline => tracing::warn!("drain deadline passed, dropping requests in flight"),
    }

    tracing::info!("stopped");

    Ok(())
}

/// Installs the handler for SIGTERM, the signal a platform sends to stop a container.
fn terminate_signal() -> Result<tokio::signal::unix::Signal> {
    let kind = tokio::signal::unix::SignalKind::terminate();

    tokio::signal::unix::signal(kind).map_err(Error::Signal)
}

/// Completes when SIGTERM or Ctrl-C arrives, whichever is first.
async fn wait_for_shutdown(terminate: &mut tokio::signal::unix::Signal) {
    tokio::select! {
        _ = terminate.recv() => {}
        // A failure to listen for Ctrl-C also ends the wait: stopping is the safe reaction.
        _ = tokio::signal::ctrl_c() => {}
    }
}

/// Sends logs to standard output as JSON lines, one object per event.
///
/// Identity logs at `info`. The store and its Raft library are chatty at that level, so
/// they are held to `warn`. Call it once, before anything logs. A second call does nothing,
/// which keeps tests that start several servers in one process simple.
///
/// # Examples
///
/// ```
/// identity::server::init_logs();
///
/// tracing::info!("ready");
/// ```
pub fn init_logs() {
    let targets = tracing_subscriber::filter::Targets::new()
        .with_default(tracing::Level::WARN)
        .with_target("identity", tracing::Level::INFO)
        // Whether a backup was taken and sent is something an operator has to see.
        .with_target("hiqlite::backup", tracing::Level::INFO)
        .with_target(
            "hiqlite::store::state_machine::sqlite::writer",
            tracing::Level::INFO,
        );

    let format = tracing_subscriber::fmt::layer().json().flatten_event(true);
    let subscriber = tracing_subscriber::registry().with(targets).with(format);

    // The only failure is a logger that is already set, and then that one keeps working.
    let _ = subscriber.try_init();
}
