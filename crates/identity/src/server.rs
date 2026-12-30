//! The HTTP server: its shared state, its routes and how it starts and stops.
//!
//! [`router`] builds every route from a [`State`], and is public so tests call it with no
//! socket. [`serve`] binds the listen address, serves the router, and on SIGTERM or
//! Ctrl-C stops accepting, lets requests in flight finish for up to [`DRAIN_TIMEOUT`], and
//! returns. [`init_logs`] sends structured logs to standard output, one JSON object a line.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::routing;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config;

/// How long requests in flight may take to finish after a shutdown signal.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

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

/// What every request handler can reach: the settings, and later the store and the keys.
///
/// It is created once at start and cloned per request, which only copies pointers. Nothing
/// in it is a global, so two servers in one process, as in the tests, never share state.
///
/// # Examples
///
/// ```
/// use identity::config;
/// use identity::server;
///
/// let settings = config::Settings::builder("data", "https://id.example.com")
///     .master_key(config::MasterKey::new([7; 32]))
///     .build()
///     .unwrap();
///
/// let state = server::State::new(settings);
///
/// assert_eq!(state.settings().issuer, "https://id.example.com");
/// ```
#[derive(Debug, Clone)]
pub struct State {
    /// The settings of this instance, shared by every clone.
    settings: Arc<config::Settings>,
}

/// Provides construction of the state and access to its parts.
impl State {
    /// Creates the state of one server from its settings.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    /// use identity::server;
    ///
    /// let settings = config::Settings::builder("data", "http://localhost:8080")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .build()
    ///     .unwrap();
    ///
    /// let state = server::State::new(settings);
    /// # let _ = state;
    /// ```
    pub fn new(settings: config::Settings) -> Self {
        let settings = Arc::new(settings);

        Self { settings }
    }

    /// Returns the settings this server was started with.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::config;
    /// use identity::server;
    ///
    /// let settings = config::Settings::builder("data", "http://localhost:8080")
    ///     .master_key(config::MasterKey::new([7; 32]))
    ///     .build()
    ///     .unwrap();
    ///
    /// let state = server::State::new(settings);
    ///
    /// assert_eq!(state.settings().listen, config::DEFAULT_LISTEN);
    /// ```
    pub fn settings(&self) -> &config::Settings {
        &self.settings
    }
}

/// Builds every route of the server.
///
/// Tests send requests straight into the returned router with `tower::ServiceExt::oneshot`,
/// so no socket is opened.
///
/// # Examples
///
/// ```
/// use identity::config;
/// use identity::server;
///
/// let settings = config::Settings::builder("data", "http://localhost:8080")
///     .master_key(config::MasterKey::new([7; 32]))
///     .build()
///     .unwrap();
///
/// let router = server::router(server::State::new(settings));
/// # let _ = router;
/// ```
pub fn router(state: State) -> axum::Router {
    axum::Router::new()
        .route("/healthz", routing::get(healthz))
        .with_state(state)
}

/// Answers `GET /healthz`: the process is alive and its runtime answers.
///
/// It does no I/O on purpose, so a slow store never makes a platform restart a healthy
/// process. Whether the instance can serve is the job of the readiness probe.
async fn healthz() -> &'static str {
    "ok"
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
///
/// server::serve(server::State::new(settings)).await?;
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

    let server = axum::serve(listener, router(state)).with_graceful_shutdown(stop);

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
        .with_target("identity", tracing::Level::INFO);

    let format = tracing_subscriber::fmt::layer().json().flatten_event(true);
    let subscriber = tracing_subscriber::registry().with(targets).with(format);

    // The only failure is a logger that is already set, and then that one keeps working.
    let _ = subscriber.try_init();
}
