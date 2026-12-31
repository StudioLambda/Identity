//! Requests per client address, limited in the memory of each instance.
//!
//! The limit sheds a flood before it reaches a password hash or the store. It covers the
//! paths that do the most work for a stranger: `/login`, `/device`, `/oauth/device`,
//! `/oauth/token` and `/api`.
//! [`limit`] runs in front of every route and answers 429 with `Retry-After` when an
//! address has used up its share.
//!
//! **What the limit means.** Every instance counts on its own, so an address that reaches
//! all of them gets the setting times the number of instances. That is deliberate: a
//! count in the store would make each request of a flood a write that every instance
//! repeats. The limit that has to be exact, the one on guessing a password, is per
//! account and in the store: see [`crate::throttle`].
//!
//! **Whose address it is.** [`client_address`] believes `X-Forwarded-For` only as far as
//! [`config::Settings::trusted_proxies`] goes. Without that setting the address is the
//! one that opened the connection, and behind a proxy that is the proxy: then everyone
//! shares one limit. So a deployment behind a proxy has to set it.

use std::net::IpAddr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::time::Duration;

use axum::extract;
use axum::http;
use axum::http::header;
use axum::middleware;
use axum::response;
use axum::response::IntoResponse;
use governor::clock::Clock;

use crate::config;
use crate::device;
use crate::forgot;
use crate::login;
use crate::oauth;
use crate::page;
use crate::server;
use crate::sign_up;

/// The header in which each proxy adds the address it was called from.
const FORWARDED_FOR: &str = "x-forwarded-for";

/// The most addresses one instance remembers. It bounds the memory of the limiter to a
/// few megabytes, whatever a flood sends.
pub const MAX_ADDRESSES: usize = 65_536;

/// The limiter of the library, for one key per client network.
type Buckets = governor::DefaultKeyedRateLimiter<IpAddr>;

/// The address a request came from, which [`limit`] puts on every request it can tell it
/// for.
///
/// # Examples
///
/// ```
/// let caller = identity::limiter::Caller("203.0.113.7".parse().unwrap());
///
/// assert_eq!(caller.0.to_string(), "203.0.113.7");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller(pub IpAddr);

/// Counts requests per client network. A clone shares the counts.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
///
/// use identity::limiter;
///
/// let limiter = limiter::Limiter::new(NonZeroU32::new(1).unwrap());
/// let address = "203.0.113.7".parse().unwrap();
///
/// assert!(limiter.check(address).is_ok());
/// assert!(limiter.check(address).is_err());
/// ```
#[derive(Debug, Clone)]
pub struct Limiter {
    /// How many requests a network may send per minute, and at once after a pause.
    quota: governor::Quota,

    /// The counts, replaced as a whole when they grow past [`MAX_ADDRESSES`].
    buckets: Arc<Mutex<Buckets>>,
}

/// Provides the check of one request and the bound on memory.
impl Limiter {
    /// Creates a limiter that lets every network send `per_minute` requests a minute.
    /// They may come all at once: after that, one more is let through each time its part
    /// of the minute has passed.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    ///
    /// let limiter = identity::limiter::Limiter::new(NonZeroU32::new(600).unwrap());
    ///
    /// assert_eq!(limiter.tracked(), 0);
    /// ```
    pub fn new(per_minute: NonZeroU32) -> Self {
        let quota = governor::Quota::per_minute(per_minute);

        Self {
            quota,
            buckets: Arc::new(Mutex::new(governor::RateLimiter::hashmap(quota))),
        }
    }

    /// Counts a request from `address`.
    ///
    /// An IPv6 client usually holds a whole /64 network, so all of it is one count.
    ///
    /// # Errors
    ///
    /// Returns how long to wait when the network has used up its share. Such a request
    /// is not counted.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    ///
    /// let limiter = identity::limiter::Limiter::new(NonZeroU32::new(1).unwrap());
    ///
    /// assert!(limiter.check("2001:db8::1".parse().unwrap()).is_ok());
    /// assert!(limiter.check("2001:db8::2".parse().unwrap()).is_err());
    /// assert!(limiter.check("2001:db8:1::1".parse().unwrap()).is_ok());
    /// ```
    pub fn check(&self, address: IpAddr) -> Result<(), Duration> {
        // Nothing in here panics while it holds the lock, and a count is good either way.
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);

        if buckets.len() >= MAX_ADDRESSES {
            self.shrink(&mut buckets);
        }

        let decision = buckets.check_key(&network(address));

        decision.map_err(|refused| refused.wait_time_from(buckets.clock().now()))
    }

    /// Makes room: drops every network whose share is full again, and when most of them
    /// are still in use, forgets them all.
    ///
    /// Forgetting gives a flood from that many networks a new share once in a while. The
    /// alternatives are worse: to keep growing, or to refuse everyone who is new. Half
    /// of the room is free afterwards, so this scan is rare.
    fn shrink(&self, buckets: &mut Buckets) {
        buckets.retain_recent();

        if buckets.len() > MAX_ADDRESSES / 2 {
            tracing::warn!("requests come from too many addresses, starting their counts again");

            *buckets = governor::RateLimiter::hashmap(self.quota);
        }
    }

    /// Returns how many networks are remembered now, at most [`MAX_ADDRESSES`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    ///
    /// let limiter = identity::limiter::Limiter::new(NonZeroU32::new(5).unwrap());
    /// let _ = limiter.check("203.0.113.7".parse().unwrap());
    ///
    /// assert_eq!(limiter.tracked(), 1);
    /// ```
    pub fn tracked(&self) -> usize {
        let buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);

        buckets.len()
    }
}

/// Returns the part of an address that stands for one client: all of an IPv4 address, and
/// the first 64 bits of an IPv6 one.
pub(crate) fn network(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => address,
        IpAddr::V6(address) => {
            IpAddr::V6(Ipv6Addr::from_bits(address.to_bits() & (u128::MAX << 64)))
        }
    }
}

/// Returns the address of the client of a request, given `peer`, the address that opened
/// the connection.
///
/// When `peer` is not one of the trusted proxies, it is the client, and whatever
/// `X-Forwarded-For` says is ignored: anyone can send that header. When it is, the header
/// is read from its end, where the nearest proxy wrote, and the first address that is not
/// a trusted proxy is the client. What stands before it was written by the client itself.
///
/// An entry that is no address ends the reading: the last address a trusted proxy vouched
/// for is the best there is.
///
/// # Examples
///
/// ```
/// use axum::http;
/// use identity::limiter;
///
/// let proxies = ["10.0.0.0/8".parse().unwrap()];
/// let mut headers = http::HeaderMap::new();
///
/// headers.insert("x-forwarded-for", http::HeaderValue::from_static("1.1.1.1, 203.0.113.7"));
///
/// let proxied = limiter::client_address(&proxies, "10.0.0.2".parse().unwrap(), &headers);
/// let direct = limiter::client_address(&proxies, "198.51.100.9".parse().unwrap(), &headers);
///
/// assert_eq!(proxied.to_string(), "203.0.113.7");
/// assert_eq!(direct.to_string(), "198.51.100.9");
/// ```
pub fn client_address(
    trusted: &[config::Network],
    peer: IpAddr,
    headers: &http::HeaderMap,
) -> IpAddr {
    let is_trusted = |address: IpAddr| trusted.iter().any(|network| network.contains(address));
    let mut client = peer.to_canonical();

    let lines = headers.get_all(FORWARDED_FOR).iter().rev();
    let mut entries = lines.flat_map(|line| line.to_str().unwrap_or_default().rsplit(','));

    while is_trusted(client) {
        let Some(address) = entries.next().and_then(parse_address) else {
            break;
        };

        client = address;
    }

    client
}

/// The address of the client that sent a request, as text for a record of it. It is empty
/// when no address is known.
pub(crate) struct Address(pub(crate) String);

/// Reads the [`Caller`] that [`limit`] put on the request.
impl<S: Sync> extract::FromRequestParts<S> for Address {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut http::request::Parts,
        _: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> {
        std::future::ready(Ok(Self::of(parts)))
    }
}

/// Provides reading the address without an extractor.
impl Address {
    /// Returns the address of a request.
    pub(crate) fn of(parts: &http::request::Parts) -> Self {
        let caller = parts.extensions.get::<Caller>();

        Self(caller.map_or_default(|caller| caller.0.to_string()))
    }
}

/// Reads one entry of `X-Forwarded-For`: an address, which some proxies write with a port.
fn parse_address(entry: &str) -> Option<IpAddr> {
    let entry = entry.trim();
    let with_port = || entry.parse::<SocketAddr>().map(|address| address.ip());
    let address = entry.parse::<IpAddr>().or_else(|_| with_port()).ok()?;

    // An IPv4 client on an IPv6 socket is the same client, and the settings name it in IPv4.
    Some(address.to_canonical())
}

/// Tells whether `path` is `page` or one of the steps below it.
fn is_under(path: &str, page: &str) -> bool {
    path.strip_prefix(page)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Tells whether `path` is a page that the limit covers, which answers in words.
fn is_page(path: &str) -> bool {
    let is_form = path == forgot::PATH || path == sign_up::PATH;

    is_under(path, login::PATH) || is_under(path, device::page::PATH) || is_form
}

/// Tells whether the limit covers `path`.
fn covers(path: &str) -> bool {
    let protocol = [oauth::TOKEN_PATH, oauth::DEVICE_PATH];

    is_page(path) || protocol.contains(&path) || path.starts_with("/api/")
}

/// Finds out who sent a request, and refuses it when the address has used up its share.
///
/// The address goes on the request as a [`Caller`], for the handlers that record it. A
/// request with no connection behind it, as a test sends, has no address and no limit.
///
/// # Examples
///
/// ```no_run
/// # fn run(state: identity::server::State, routes: axum::Router) -> axum::Router {
/// let limited = axum::middleware::from_fn_with_state(state, identity::limiter::limit);
///
/// routes.layer(limited)
/// # }
/// ```
pub async fn limit(
    extract::State(state): extract::State<server::State>,
    mut request: extract::Request,
    next: middleware::Next,
) -> response::Response {
    let connection = request
        .extensions()
        .get::<extract::ConnectInfo<SocketAddr>>();

    let Some(peer) = connection.map(|connection| connection.0.ip()) else {
        return next.run(request).await;
    };

    let trusted = &state.settings().trusted_proxies;
    let address = client_address(trusted, peer, request.headers());
    let path = request.uri().path();

    if covers(path) {
        let checked = state
            .limiter()
            .map_or(Ok(()), |limiter| limiter.check(address));

        if let Err(wait) = checked {
            return refuse(path, wait);
        }
    }

    request.extensions_mut().insert(Caller(address));

    next.run(request).await
}

/// Builds the answer to a request over the limit: a page for a person, JSON for a client.
fn refuse(path: &str, wait: Duration) -> response::Response {
    let status = http::StatusCode::TOO_MANY_REQUESTS;

    // Rounded up: a client that waits the whole seconds it is told is let through.
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);

    let mut response = if is_page(path) {
        let message = "Too many requests came from your network. Wait a moment and try again.";

        page::notice(status, "Try again in a moment", message)
    } else {
        let body = serde_json::json!({
            "error": "temporarily_unavailable",
            "error_description": "too many requests from this address, see Retry-After",
        });

        (status, axum::Json(body)).into_response()
    };

    let retry_after = http::HeaderValue::from(seconds.max(1));

    response
        .headers_mut()
        .insert(header::RETRY_AFTER, retry_after);

    response
}
