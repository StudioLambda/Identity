//! Numbers for whoever runs an instance, in the text format Prometheus reads.
//!
//! [`Registry`] counts what happens on this instance since it started. [`measure`] wraps
//! every route and counts its requests, the login page and the token endpoint count their
//! own outcomes, and `GET /metrics` renders the counts together with a few values read at
//! that moment: the password hashes that run now, whether this instance leads, and whether
//! it is ready.
//!
//! Nothing here names a user, a client or an address. Every label has a small, fixed set of
//! values: a route is the pattern it was registered with, never the path of the request, so
//! nobody can fill the memory with made-up paths.
//!
//! The endpoint asks for no credentials, like the probes beside it. It is meant for the
//! private network, so the proxy in front of Identity should not pass it on.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::PoisonError;
use std::time::Duration;

use axum::extract;
use axum::http;
use axum::http::header;
use axum::middleware;
use axum::response;
use axum::routing;

use crate::client;
use crate::deliver;
use crate::reseal;
use crate::server;
use crate::store;

/// The path of the metrics.
pub const PATH: &str = "/metrics";

/// The route of a request that no handler matched.
const UNMATCHED: &str = "unmatched";

/// The media type of the Prometheus text format.
const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// The upper bounds of the duration buckets, in seconds. They tell a read from memory, a
/// replicated write and a password hash apart, and end at the default request timeout.
const BOUNDS: [f64; 10] = [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 10.0];

/// How an attempt to sign in with a password ended.
///
/// # Examples
///
/// ```
/// assert_eq!(identity::metric::Login::Succeeded.as_str(), "succeeded");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Login {
    /// A session started.
    Succeeded,

    /// The address or the password was wrong.
    Failed,

    /// The account has too many failed attempts, so the password was not looked at.
    Locked,
}

/// What became of a message that was sent by email.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Email {
    /// The mail server took it.
    Sent,

    /// It was given up.
    Failed,
}

/// Provides the label of each outcome.
impl Email {
    /// Every outcome, so that one that never happened shows as zero.
    const ALL: [Self; 2] = [Self::Sent, Self::Failed];

    /// Returns the value of the label.
    fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Failed => "failed",
        }
    }
}

/// What became of one try of a call to another server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Call {
    /// The receiver took it.
    Done,

    /// It is tried again later.
    Failed,

    /// It is not tried again.
    GivenUp,
}

/// Provides the label of each outcome.
impl Call {
    /// Every outcome, so that one that never happened shows as zero.
    const ALL: [Self; 3] = [Self::Done, Self::Failed, Self::GivenUp];

    /// Returns the value of the label.
    fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Failed => "failed",
            Self::GivenUp => "given_up",
        }
    }
}

/// Provides the label of an outcome.
impl Login {
    /// Every outcome, in the order they are rendered.
    const ALL: [Self; 3] = [Self::Succeeded, Self::Failed, Self::Locked];

    /// Returns the value of the `outcome` label.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::metric::Login::Locked.as_str(), "locked");
    /// ```
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Locked => "locked",
        }
    }
}

/// What tells one count of requests from another.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Request {
    /// The pattern the route was registered with, such as `/api/v1/users/{id}`.
    route: String,

    /// The method, or `OTHER` for one that HTTP does not define.
    method: &'static str,

    /// The status of the answer.
    status: u16,
}

/// How long the requests of one route took.
#[derive(Debug, Clone, Default)]
struct Durations {
    /// How many requests fell under each of [`BOUNDS`] and over the one before it.
    buckets: [u64; BOUNDS.len()],

    /// How many requests there were, the ones over the last bound included.
    count: u64,

    /// The time of all requests together.
    total: Duration,
}

/// Provides the recording of one duration.
impl Durations {
    /// Adds one request that took `elapsed`.
    fn record(&mut self, elapsed: Duration) {
        let seconds = elapsed.as_secs_f64();

        if let Some(index) = BOUNDS.iter().position(|bound| seconds <= *bound) {
            self.buckets[index] += 1;
        }

        self.count += 1;
        self.total += elapsed;
    }
}

/// Everything that is counted, behind the lock of a [`Registry`].
#[derive(Debug, Default)]
struct Counts {
    /// The requests, by route, method and status.
    requests: BTreeMap<Request, u64>,

    /// The durations, by route.
    durations: BTreeMap<String, Durations>,

    /// The logins, by outcome.
    logins: BTreeMap<Login, u64>,

    /// The answers of the token endpoint that carried tokens, by grant type.
    tokens: BTreeMap<&'static str, u64>,

    /// The messages by what became of them.
    emails: BTreeMap<Email, u64>,

    /// The tries of calls to other servers, by kind and by what became of them.
    calls: BTreeMap<(deliver::Kind, Call), u64>,

    /// The calls that wait, on the instance that leads.
    waiting: Option<deliver::Waiting>,

    /// What the last walk through the sealed values found, on the instance that leads and
    /// while the master key is changed.
    resealing: Option<reseal::Found>,
}

/// The counts of one instance. A clone shares them.
///
/// # Examples
///
/// ```
/// use identity::metric;
///
/// let registry = metric::Registry::new();
///
/// registry.count_login(metric::Login::Failed);
///
/// let text = registry.render();
///
/// assert!(text.contains(r#"identity_logins_total{outcome="failed"} 1"#));
/// ```
#[derive(Debug, Clone, Default)]
pub struct Registry {
    /// The counts. The lock is only ever held to add a number or to render them.
    counts: Arc<Mutex<Counts>>,
}

/// Provides counting and rendering.
impl Registry {
    /// Creates a registry where everything is zero.
    ///
    /// # Examples
    ///
    /// ```
    /// let registry = identity::metric::Registry::new();
    ///
    /// assert!(registry.render().contains(r#"identity_logins_total{outcome="locked"} 0"#));
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Counts one attempt to sign in with a password.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::metric;
    ///
    /// metric::Registry::new().count_login(metric::Login::Succeeded);
    /// ```
    pub fn count_login(&self, outcome: Login) {
        *self.lock().logins.entry(outcome).or_default() += 1;
    }

    /// Counts one answer of the token endpoint that carried tokens.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::client;
    /// use identity::metric;
    ///
    /// let registry = metric::Registry::new();
    ///
    /// registry.count_tokens(client::Grant::RefreshToken);
    ///
    /// assert!(registry.render().contains(r#"identity_tokens_issued_total{grant="refresh_token"} 1"#));
    /// ```
    pub fn count_tokens(&self, grant: client::Grant) {
        *self.lock().tokens.entry(grant.as_str()).or_default() += 1;
    }

    /// Notes what a walk through the sealed values found, or that this instance does not walk.
    pub(crate) fn set_under_other_key(&self, found: Option<reseal::Found>) {
        self.lock().resealing = found;
    }

    /// Counts what became of a message.
    pub(crate) fn count_email(&self, outcome: Email) {
        *self.lock().emails.entry(outcome).or_default() += 1;
    }

    /// Counts one try of a call to another server.
    pub(crate) fn count_call(&self, kind: deliver::Kind, outcome: Call) {
        *self.lock().calls.entry((kind, outcome)).or_default() += 1;
    }

    /// Notes how many calls wait, or that this instance makes none.
    pub(crate) fn set_waiting(&self, waiting: Option<deliver::Waiting>) {
        self.lock().waiting = waiting;
    }

    /// Counts one finished request and how long it took.
    fn count_request(&self, request: Request, elapsed: Duration) {
        let mut counts = self.lock();
        let durations = counts.durations.entry(request.route.clone()).or_default();

        durations.record(elapsed);

        *counts.requests.entry(request).or_default() += 1;
    }

    /// Returns the counts as Prometheus text.
    ///
    /// # Examples
    ///
    /// ```
    /// let text = identity::metric::Registry::new().render();
    ///
    /// assert!(text.starts_with("# HELP identity_http_requests_total "));
    /// ```
    pub fn render(&self) -> String {
        let counts = self.lock();
        let mut text = Text::default();

        text.requests(&counts.requests);
        text.durations(&counts.durations);

        let logins = "Attempts to sign in with a password.";

        text.family("identity_logins_total", "counter", logins);

        for outcome in Login::ALL {
            let count = counts.logins.get(&outcome).copied().unwrap_or_default();
            let labels = format!(r#"{{outcome="{}"}}"#, outcome.as_str());

            text.sample("identity_logins_total", &labels, count);
        }

        let tokens = "Answers of the token endpoint that carried tokens.";

        text.family("identity_tokens_issued_total", "counter", tokens);

        for grant in client::Grant::ALL.map(client::Grant::as_str) {
            let count = counts.tokens.get(grant).copied().unwrap_or_default();
            let labels = format!(r#"{{grant="{grant}"}}"#);

            text.sample("identity_tokens_issued_total", &labels, count);
        }

        let emails = "Messages sent by email.";

        text.family("identity_emails_total", "counter", emails);

        for outcome in Email::ALL {
            let count = counts.emails.get(&outcome).copied().unwrap_or_default();
            let labels = format!(r#"{{outcome="{}"}}"#, outcome.as_str());

            text.sample("identity_emails_total", &labels, count);
        }

        text.calls(&counts);

        if let Some(found) = counts.resealing {
            text.gauge(
                "identity_values_under_other_key",
                "Sealed values that the last walk found under the other master key.",
                found.under_other_key,
            );
        }

        text.0
    }

    /// Locks the counts. A thread that panicked with the lock left whole numbers behind, so
    /// they are still good.
    fn lock(&self) -> MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Prometheus text that is being written.
#[derive(Default)]
struct Text(String);

/// Provides the lines of the format.
impl Text {
    /// Writes the two lines that introduce a metric.
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        self.line(format_args!("# HELP {name} {help}"));
        self.line(format_args!("# TYPE {name} {kind}"));
    }

    /// Writes one value, with labels that are already in braces, or none.
    fn sample(&mut self, name: &str, labels: &str, value: impl std::fmt::Display) {
        self.line(format_args!("{name}{labels} {value}"));
    }

    /// Writes a metric that has one value and no labels.
    fn gauge(&mut self, name: &str, help: &str, value: impl std::fmt::Display) {
        self.family(name, "gauge", help);
        self.sample(name, "", value);
    }

    /// Writes the count of requests.
    fn requests(&mut self, requests: &BTreeMap<Request, u64>) {
        let name = "identity_http_requests_total";

        self.family(name, "counter", "Finished requests.");

        for (request, count) in requests {
            let Request {
                route,
                method,
                status,
            } = request;
            let labels = format!(r#"{{route="{route}",method="{method}",status="{status}"}}"#);

            self.sample(name, &labels, count);
        }
    }

    /// Writes the tries of calls to other servers, and what waits on the instance that leads.
    fn calls(&mut self, counts: &Counts) {
        let name = "identity_calls_total";

        self.family(name, "counter", "Tries of calls to other servers.");

        for kind in deliver::Kind::ALL {
            for outcome in Call::ALL {
                let count = counts.calls.get(&(kind, outcome)).copied();
                let (kind, outcome) = (kind.as_str(), outcome.as_str());
                let labels = format!(r#"{{kind="{kind}",outcome="{outcome}"}}"#);

                self.sample(name, &labels, count.unwrap_or_default());
            }
        }

        let Some(waiting) = counts.waiting else {
            return;
        };

        let oldest = waiting
            .oldest_try_at
            .map_or(0, |first| (store::now() - first).max(0));

        self.gauge(
            "identity_calls_waiting",
            "Calls to other servers that are still to be made.",
            waiting.count,
        );
        self.gauge(
            "identity_calls_oldest_seconds",
            "How long the oldest of them has been tried for.",
            oldest,
        );
    }

    /// Writes the durations of requests as a histogram, whose buckets each include the
    /// ones below.
    fn durations(&mut self, routes: &BTreeMap<String, Durations>) {
        let name = "identity_http_request_duration_seconds";
        let bucket = format!("{name}_bucket");

        self.family(name, "histogram", "How long requests took.");

        for (route, durations) in routes {
            let mut below = 0;

            for (bound, count) in BOUNDS.iter().zip(durations.buckets) {
                below += count;

                let labels = format!(r#"{{route="{route}",le="{bound}"}}"#);

                self.sample(&bucket, &labels, below);
            }

            let every = format!(r#"{{route="{route}",le="+Inf"}}"#);
            let labels = format!(r#"{{route="{route}"}}"#);
            let total = durations.total.as_secs_f64();

            self.sample(&bucket, &every, durations.count);
            self.sample(&format!("{name}_sum"), &labels, total);
            self.sample(&format!("{name}_count"), &labels, durations.count);
        }
    }

    /// Writes one line.
    fn line(&mut self, line: std::fmt::Arguments<'_>) {
        // Writing to a `String` cannot fail.
        let _ = writeln!(self.0, "{line}");
    }
}

/// Returns the route of the metrics.
///
/// # Examples
///
/// ```no_run
/// # fn run(state: identity::server::State) {
/// let router: axum::Router = identity::metric::routes().with_state(state);
/// # let _ = router;
/// # }
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new().route(PATH, routing::get(metrics))
}

/// Answers `GET /metrics` with the counts of this instance and its state right now.
async fn metrics(
    extract::State(state): extract::State<server::State>,
) -> impl response::IntoResponse {
    let mut text = Text(state.metrics().render());
    let leads = u8::from(state.store().is_leader().await);
    let ready = u8::from(state.store().readiness().await.is_ok());

    text.gauge(
        "identity_password_hashes_in_flight",
        "Password hashes that run now.",
        state.passwords().running(),
    );
    text.gauge(
        "identity_store_leader",
        "Whether this instance leads the cluster and orders its writes.",
        leads,
    );
    text.gauge(
        "identity_store_ready",
        "Whether the store of this instance is migrated and reaches a leader.",
        ready,
    );

    ([(header::CONTENT_TYPE, CONTENT_TYPE)], text.0)
}

/// Counts a request and its duration, whatever answers it.
///
/// It is the outermost layer of the router, so an answer that another layer gives, such as
/// a timeout or a body that is too large, is counted with its status.
///
/// # Examples
///
/// ```
/// use identity::metric;
///
/// let registry = metric::Registry::new();
/// let layer = axum::middleware::from_fn_with_state(registry, metric::measure);
/// let router: axum::Router = axum::Router::new().layer(layer);
/// # let _ = router;
/// ```
pub async fn measure(
    extract::State(registry): extract::State<Registry>,
    request: extract::Request,
    next: middleware::Next,
) -> response::Response {
    let matched = request.extensions().get::<extract::MatchedPath>();
    let route = matched.map_or(UNMATCHED, extract::MatchedPath::as_str);
    let route = route.to_owned();
    let method = method_label(request.method());
    let started = std::time::Instant::now();
    let response = next.run(request).await;
    let status = response.status().as_u16();

    let finished = Request {
        route,
        method,
        status,
    };

    registry.count_request(finished, started.elapsed());

    response
}

/// Returns the label of a method. A caller can send any word as a method, so the ones HTTP
/// does not define share a label.
fn method_label(method: &http::Method) -> &'static str {
    match *method {
        http::Method::GET => "GET",
        http::Method::HEAD => "HEAD",
        http::Method::POST => "POST",
        http::Method::PUT => "PUT",
        http::Method::PATCH => "PATCH",
        http::Method::DELETE => "DELETE",
        http::Method::OPTIONS => "OPTIONS",
        _ => "OTHER",
    }
}
