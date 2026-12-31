//! Calls that Identity makes to other servers: one [`Client`] with the same limits for all.
//!
//! A server that calls an address somebody else wrote down can be made to call the machines
//! next to it, which trust it more than they trust the internet. So a call only connects to
//! a public address, or to one in [`config::Settings::outbound_networks`] when an
//! administrator chose it. The check is on the address of the connection itself, after the
//! name is resolved, so a name that changes its answer between two looks gains nothing.
//!
//! Every call has a limit on its time and on the size of its answer, follows no redirect,
//! keeps no cookie and takes no proxy from the environment.

use std::fmt;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;

use axum::http;
use rustls_platform_verifier::BuilderVerifierExt;

use crate::config;

/// The longest a call waits for a connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The longest a whole call may take, up to the last byte of the answer.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// The largest answer that is read when a [`Request`] sets no limit of its own, in bytes.
pub const DEFAULT_LARGEST: usize = 256 * 1024;

/// How the calls of this server introduce themselves. GitHub refuses a call without it.
const USER_AGENT: &str = "identity";

/// The networks of IPv4 that are not on the public internet, from the registry of IANA for
/// special purposes. Each is an address and the length of its prefix.
const RESERVED_V4: [(Ipv4Addr, u32); 14] = [
    (Ipv4Addr::UNSPECIFIED, 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    // Multicast, and everything after it that was never given out.
    (Ipv4Addr::new(224, 0, 0, 0), 3),
];

/// The networks inside the public part of IPv6 that are not public after all: protocol
/// assignments with Teredo, documentation, and 6to4, which wraps an address of IPv4.
const RESERVED_V6: [(Ipv6Addr, u32); 4] = [
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

/// The result of a call.
pub type Result<T> = std::result::Result<T, Error>;

/// Why a call did not bring an answer that can be used.
///
/// # Examples
///
/// ```
/// use identity::outbound;
///
/// let error = outbound::Error::Status(axum::http::StatusCode::NOT_FOUND);
///
/// assert_eq!(error.to_string(), "the server answered 404 Not Found");
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The address is not one that a call may go to, whatever it resolves to.
    #[error("the address {0}")]
    Address(&'static str),

    /// The name resolves only to addresses that this call may not reach.
    #[error("the address is in a private network that is not allowed")]
    Refused,

    /// No connection came about: no such name, nobody listening, or a bad certificate.
    #[error("connecting to the server")]
    Connect(#[source] reqwest::Error),

    /// The call took longer than [`TIMEOUT`].
    #[error("the server took too long")]
    Timeout,

    /// The answer is larger than the call allows.
    #[error("the answer is too large")]
    TooLarge,

    /// The server answered with a status that is not a success.
    #[error("the server answered {0}")]
    Status(http::StatusCode),

    /// The answer is not the JSON that was expected.
    #[error("the answer is not the expected JSON")]
    Json(#[source] serde_json::Error),

    /// The connection broke in the middle.
    #[error("calling the server")]
    Broken(#[source] reqwest::Error),

    /// The certificate authorities of this machine could not be read.
    #[error("reading the certificate authorities of this machine: {0}")]
    Setup(String),
}

/// Sorts what `reqwest` reports into what a caller can act on.
impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        if is_refusal(&error) {
            return Self::Refused;
        }

        if error.is_timeout() {
            return Self::Timeout;
        }

        if error.is_connect() {
            return Self::Connect(error);
        }

        Self::Broken(error)
    }
}

/// Tells whether [`Resolver`] is what stopped a call.
fn is_refusal(error: &reqwest::Error) -> bool {
    let first = std::error::Error::source(error);
    let mut causes = std::iter::successors(first, |cause| cause.source());

    causes.any(<dyn std::error::Error>::is::<Refusal>)
}

/// The error of a name with no address that the call may reach.
#[derive(Debug, thiserror::Error)]
#[error("no address of this name may be called")]
struct Refusal;

/// Who wrote down the address of a call, which decides how far it may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chooser {
    /// Someone who manages this deployment, and may name a machine of its own network.
    Administrator,

    /// Anyone at all, such as an app that says who it is with an address.
    Stranger,
}

/// A call to make, for [`Client::send`].
///
/// # Examples
///
/// ```
/// use identity::outbound;
///
/// let request = outbound::Request::get("https://accounts.example.com/keys")
///     .header(axum::http::header::ACCEPT, "application/json")
///     .largest(5 * 1024);
/// # let _ = request;
/// ```
#[derive(Clone)]
pub struct Request {
    /// The method, `GET` or `POST`.
    method: http::Method,

    /// The address as it was written down.
    address: String,

    /// Who wrote it down.
    chooser: Chooser,

    /// The headers besides those of the client.
    headers: Vec<(http::HeaderName, String)>,

    /// The body, empty for a `GET`.
    body: Vec<u8>,

    /// The largest answer to read, in bytes.
    largest: usize,
}

/// Provides building a call.
impl Request {
    /// Starts a call that reads.
    ///
    /// # Examples
    ///
    /// ```
    /// let request = identity::outbound::Request::get("https://example.com");
    /// # let _ = request;
    /// ```
    pub fn get(address: impl Into<String>) -> Self {
        Self::new(http::Method::GET, address, Vec::new())
    }

    /// Starts a call that posts a form.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::outbound;
    ///
    /// let fields = [("grant_type", "authorization_code")];
    /// let request = outbound::Request::post_form("https://example.com/token", &fields);
    /// # let _ = request;
    /// ```
    pub fn post_form(address: impl Into<String>, fields: &[(&str, &str)]) -> Self {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();

        Self::new(http::Method::POST, address, body.into_bytes()).header(
            http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
    }

    /// Starts a call that posts JSON which is already written, so a signature over it holds.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::outbound;
    ///
    /// let request = outbound::Request::post_json("https://example.com/hook", "{}");
    /// # let _ = request;
    /// ```
    pub fn post_json(address: impl Into<String>, json: impl Into<String>) -> Self {
        let body: String = json.into();

        Self::new(http::Method::POST, address, body.into_bytes())
            .header(http::header::CONTENT_TYPE, "application/json")
    }

    /// Starts a call with a method and a body.
    fn new(method: http::Method, address: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            method,
            address: address.into(),
            chooser: Chooser::Administrator,
            headers: Vec::new(),
            body,
            largest: DEFAULT_LARGEST,
        }
    }

    /// Adds a header.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::outbound;
    ///
    /// let request = outbound::Request::get("https://example.com")
    ///     .header(axum::http::header::AUTHORIZATION, "Bearer token");
    /// # let _ = request;
    /// ```
    #[must_use]
    pub fn header(mut self, name: http::HeaderName, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));

        self
    }

    /// Sets the largest answer to read, in bytes. The default is [`DEFAULT_LARGEST`].
    ///
    /// # Examples
    ///
    /// ```
    /// let request = identity::outbound::Request::get("https://example.com").largest(5 * 1024);
    /// # let _ = request;
    /// ```
    #[must_use]
    pub fn largest(mut self, bytes: usize) -> Self {
        self.largest = bytes;

        self
    }

    /// Says that nobody who manages this deployment chose the address. Such a call reaches
    /// public addresses alone, over HTTPS, whatever the settings allow for the others.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::outbound;
    ///
    /// let request = outbound::Request::get("https://app.example.com/client.json")
    ///     .chosen_by_stranger();
    /// # let _ = request;
    /// ```
    #[must_use]
    pub fn chosen_by_stranger(mut self) -> Self {
        self.chooser = Chooser::Stranger;

        self
    }
}

/// Prints where a call goes, without the headers and the body, which hold secrets.
impl fmt::Debug for Request {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Request")
            .field("method", &self.method)
            .field("address", &self.address)
            .field("chooser", &self.chooser)
            .finish_non_exhaustive()
    }
}

/// What a server answered, whatever its status.
///
/// # Examples
///
/// ```no_run
/// use identity::outbound;
///
/// # async fn run(client: &outbound::Client) -> outbound::Result<()> {
/// let request = outbound::Request::get("https://example.com/data.json");
/// let answer = client.send(request).await?.success()?;
/// let data: serde_json::Value = answer.json()?;
/// # let _ = data;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Answer {
    /// The status. A redirect is an answer like any other, because none is followed.
    pub status: http::StatusCode,

    /// The headers, such as those that say how long the answer stays good.
    pub headers: http::HeaderMap,

    /// The body, up to the limit of the request.
    pub body: Vec<u8>,
}

/// Provides the two usual ways to read an answer.
impl Answer {
    /// Returns the answer when its status is a success.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Status`] for every other status.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::outbound;
    ///
    /// let answer = outbound::Answer {
    ///     status: axum::http::StatusCode::FOUND,
    ///     headers: axum::http::HeaderMap::new(),
    ///     body: Vec::new(),
    /// };
    ///
    /// assert!(answer.success().is_err());
    /// ```
    pub fn success(self) -> Result<Self> {
        if !self.status.is_success() {
            return Err(Error::Status(self.status));
        }

        Ok(self)
    }

    /// Reads the body as JSON.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Json`] when it is not JSON, or not of the expected shape.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::outbound;
    ///
    /// let answer = outbound::Answer {
    ///     status: axum::http::StatusCode::OK,
    ///     headers: axum::http::HeaderMap::new(),
    ///     body: b"[1, 2]".to_vec(),
    /// };
    ///
    /// assert_eq!(answer.json::<Vec<u8>>()?, [1, 2]);
    /// # Ok::<(), outbound::Error>(())
    /// ```
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body).map_err(Error::Json)
    }
}

/// Which addresses the connections of a call may go to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// Public addresses alone, for an address that a stranger chose.
    Public,

    /// Public addresses and the networks of the settings, for `https`.
    PublicAndListed,

    /// The networks of the settings alone, for `http`, which nothing protects on the way.
    Listed,
}

/// Provides the rule for one address.
impl Reach {
    /// Tells whether a connection may go to `address`.
    fn allows(self, address: IpAddr, listed: &[config::Network]) -> bool {
        let is_listed = || is_in_any(listed, address);

        match self {
            Self::Public => is_public(address),
            Self::PublicAndListed => is_public(address) || is_listed(),
            Self::Listed => is_listed(),
        }
    }
}

/// Tells whether `address`, or the address of IPv4 that it wraps, is in one of the networks.
fn is_in_any(networks: &[config::Network], address: IpAddr) -> bool {
    networks
        .iter()
        .any(|network| network.contains(address) || network.contains(unwrapped(address)))
}

/// Returns the address of IPv4 inside one of IPv6 that only wraps it, as a connection would
/// end there. Any other address is returned as it is.
fn unwrapped(address: IpAddr) -> IpAddr {
    let IpAddr::V6(wrapper) = address else {
        return address;
    };

    // `64:ff9b::/96`, with which a network that has only IPv6 reaches one of IPv4.
    let is_translated = wrapper.segments()[..6] == [0x64, 0xff9b, 0, 0, 0, 0];

    if is_translated {
        let [.., first, second, third, fourth] = wrapper.octets();

        return Ipv4Addr::new(first, second, third, fourth).into();
    }

    wrapper.to_ipv4_mapped().map_or(address, IpAddr::from)
}

/// Tells whether an address is on the public internet.
///
/// # Examples
///
/// ```
/// use identity::outbound;
///
/// assert!(outbound::is_public("1.1.1.1".parse()?));
/// assert!(!outbound::is_public("169.254.169.254".parse()?));
/// assert!(!outbound::is_public("::ffff:10.0.0.1".parse()?));
/// # Ok::<(), std::net::AddrParseError>(())
/// ```
pub fn is_public(address: IpAddr) -> bool {
    match unwrapped(address) {
        IpAddr::V4(address) => !RESERVED_V4.iter().any(|&(network, prefix)| {
            let shift = 32 - prefix;

            address.to_bits() >> shift == network.to_bits() >> shift
        }),
        IpAddr::V6(address) => {
            // `2000::/3` is all that was given out for the public internet so far.
            let is_global = address.segments()[0] >> 13 == 1;

            let is_reserved = RESERVED_V6.iter().any(|&(network, prefix)| {
                let shift = 128 - prefix;

                address.to_bits() >> shift == network.to_bits() >> shift
            });

            is_global && !is_reserved
        }
    }
}

/// Checks an address that somebody wrote down, before it is stored or called, and returns it
/// parsed. Where it resolves to is only checked by the call.
///
/// `allows_http` says whether `http` can work at all, which it does for the networks of the
/// settings.
///
/// # Errors
///
/// Returns [`Error::Address`] with what is wrong with it.
///
/// # Examples
///
/// ```
/// use identity::outbound;
///
/// assert!(outbound::check("https://example.com/hook", false).is_ok());
/// assert!(outbound::check("http://example.com/hook", false).is_err());
/// assert!(outbound::check("https://user:password@example.com", false).is_err());
/// ```
pub fn check(address: &str, allows_http: bool) -> Result<url::Url> {
    let parsed = url::Url::parse(address).map_err(|_| Error::Address("is not a valid URL"))?;

    match parsed.scheme() {
        "https" => {}
        "http" if allows_http => {}
        _ => return Err(Error::Address("must start with https://")),
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::Address("must not hold a user name or a password"));
    }

    if parsed.fragment().is_some() {
        return Err(Error::Address("must not have a fragment"));
    }

    Ok(parsed)
}

/// Resolves names for the connections of one [`Reach`], and leaves out what it may not see.
struct Resolver {
    /// How far the calls may go.
    reach: Reach,

    /// The networks of the settings.
    listed: Arc<[config::Network]>,
}

/// Lets `reqwest` connect only to the addresses that pass.
impl reqwest::dns::Resolve for Resolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let reach = self.reach;
        let listed = Arc::clone(&self.listed);

        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;

            let allowed: Vec<SocketAddr> = found
                .filter(|address| reach.allows(address.ip(), &listed))
                .collect();

            if allowed.is_empty() {
                return Err(Refusal.into());
            }

            let addresses: reqwest::dns::Addrs = Box::new(allowed.into_iter());

            Ok(addresses)
        })
    }
}

/// The one way out: makes calls to other servers within the limits of this module.
///
/// It is cheap to create, because the certificate authorities are only read at the first
/// call. A clone shares the connections.
///
/// # Examples
///
/// ```no_run
/// use identity::outbound;
///
/// # async fn run() -> outbound::Result<()> {
/// let client = outbound::Client::new(&[]);
/// let answer = client.send(outbound::Request::get("https://example.com")).await?;
///
/// println!("{}", answer.status);
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Client {
    /// The networks that an administrator may name besides the public internet.
    listed: Arc<[config::Network]>,

    /// The connections, made at the first call.
    pools: Arc<OnceLock<Pools>>,
}

/// One client of `reqwest` for each [`Reach`], because each has a resolver of its own.
struct Pools {
    /// For [`Reach::Public`].
    public: reqwest::Client,

    /// For [`Reach::PublicAndListed`].
    public_and_listed: reqwest::Client,

    /// For [`Reach::Listed`].
    listed: reqwest::Client,
}

/// Provides making calls.
impl Client {
    /// Creates a client that may also reach `listed`, the private networks of the settings.
    ///
    /// # Examples
    ///
    /// ```
    /// let client = identity::outbound::Client::new(&["10.0.0.0/8".parse()?]);
    /// # let _ = client;
    /// # Ok::<(), identity::config::InvalidError>(())
    /// ```
    pub fn new(listed: &[config::Network]) -> Self {
        Self {
            listed: listed.into(),
            pools: Arc::new(OnceLock::new()),
        }
    }

    /// Tells whether an address with `http` can be called at all, for [`check`].
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(!identity::outbound::Client::new(&[]).allows_http());
    /// ```
    pub fn allows_http(&self) -> bool {
        !self.listed.is_empty()
    }

    /// Makes a call and reads its answer.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Address`] or [`Error::Refused`] when the call may not be made,
    /// [`Error::Connect`], [`Error::Timeout`] or [`Error::Broken`] when it got no answer,
    /// [`Error::TooLarge`] when the answer is over the limit, and [`Error::Setup`] when this
    /// machine has no certificate authorities.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use identity::outbound;
    ///
    /// # async fn run(client: &outbound::Client) -> outbound::Result<()> {
    /// let request = outbound::Request::post_json("https://example.com/hook", "{}");
    /// let answer = client.send(request).await?;
    ///
    /// println!("{}", answer.status);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn send(&self, request: Request) -> Result<Answer> {
        let is_stranger = request.chooser == Chooser::Stranger;
        let address = check(&request.address, self.allows_http() && !is_stranger)?;

        let reach = match (request.chooser, address.scheme()) {
            (Chooser::Stranger, _) => Reach::Public,
            (Chooser::Administrator, "http") => Reach::Listed,
            (Chooser::Administrator, _) => Reach::PublicAndListed,
        };

        self.check_literal(&address, reach)?;

        let mut call = self
            .pool(reach)?
            .request(request.method, address)
            .body(request.body);

        for (name, value) in request.headers {
            call = call.header(name, value);
        }

        let response = call.send().await?;

        read(response, request.largest).await
    }

    /// Refuses a private address that is written as numbers, which no resolver ever sees.
    fn check_literal(&self, address: &url::Url, reach: Reach) -> Result<()> {
        let literal: IpAddr = match address.host() {
            Some(url::Host::Ipv4(literal)) => literal.into(),
            Some(url::Host::Ipv6(literal)) => literal.into(),
            _ => return Ok(()),
        };

        if !reach.allows(literal, &self.listed) {
            return Err(Error::Refused);
        }

        Ok(())
    }

    /// Returns the connections for a reach, and makes them all at the first call.
    fn pool(&self, reach: Reach) -> Result<&reqwest::Client> {
        let pools = if let Some(pools) = self.pools.get() {
            pools
        } else {
            let made = self.make_pools()?;

            // Two first calls can both get here. One of the two is kept.
            self.pools.get_or_init(|| made)
        };

        Ok(match reach {
            Reach::Public => &pools.public,
            Reach::PublicAndListed => &pools.public_and_listed,
            Reach::Listed => &pools.listed,
        })
    }

    /// Reads the certificate authorities and makes the three clients.
    fn make_pools(&self) -> Result<Pools> {
        let setup = |error: rustls::Error| Error::Setup(error.to_string());

        #[expect(
            deprecated,
            reason = "ring is what the rest of Identity builds, and aws-lc would be a second one"
        )]
        let cryptography = Arc::new(rustls::crypto::ring::default_provider());

        let tls = rustls::ClientConfig::builder_with_provider(cryptography)
            .with_safe_default_protocol_versions()
            .map_err(setup)?
            .with_platform_verifier()
            .map_err(setup)?
            .with_no_client_auth();

        let make = |reach: Reach| {
            let resolver = Resolver {
                reach,
                listed: Arc::clone(&self.listed),
            };

            reqwest::Client::builder()
                .tls_backend_preconfigured(tls.clone())
                .dns_resolver(resolver)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .connect_timeout(CONNECT_TIMEOUT)
                .timeout(TIMEOUT)
                .user_agent(USER_AGENT)
                .build()
                .map_err(|error| Error::Setup(error.to_string()))
        };

        Ok(Pools {
            public: make(Reach::Public)?,
            public_and_listed: make(Reach::PublicAndListed)?,
            listed: make(Reach::Listed)?,
        })
    }
}

/// Prints the networks, and none of the connections.
impl fmt::Debug for Client {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Client")
            .field("listed", &self.listed)
            .finish_non_exhaustive()
    }
}

/// Reads an answer piece by piece, and stops as soon as it is over the limit.
async fn read(mut response: reqwest::Response, largest: usize) -> Result<Answer> {
    let status = response.status();
    let headers = response.headers().clone();
    let mut body = Vec::new();

    while let Some(piece) = response.chunk().await? {
        if body.len() + piece.len() > largest {
            return Err(Error::TooLarge);
        }

        body.extend_from_slice(&piece);
    }

    Ok(Answer {
        status,
        headers,
        body,
    })
}
