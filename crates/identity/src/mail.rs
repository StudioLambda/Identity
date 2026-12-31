//! Sending email: what Identity writes to people, and the server that takes it.
//!
//! It is optional. Without a [`Server`] in the settings, nothing here is ever sent, and
//! whoever calls the API delivers the links.
//!
//! A message is sent by the instance that needs it, and is never written to the store: it
//! holds a link, and the store keeps only digests of those. So a message that is on its way
//! when an instance stops is lost, and the person asks for another one.
//!
//! - [`Mailer::send`] sends one message and says how it went, for a caller that waits.
//! - [`send_later`] sends one after the answer went out, and tries again when the server
//!   has a bad moment. The pages that anyone can reach use it, because how long an answer
//!   takes must not tell whether an account exists.

use std::fmt;
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;

use lettre::AsyncTransport;
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::transport::smtp;

use crate::event;
use crate::limiter;
use crate::metric;
use crate::page;
use crate::quota;
use crate::server;

/// The longest that sending one message may take, from the connection to the last answer.
/// It is shorter than a request may take, so whoever waits hears why it failed.
pub const TIMEOUT: Duration = Duration::from_secs(8);

/// How long [`send_later`] waits before each further try.
const PAUSES: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(30)];

/// The connection to a mail server, with tokio.
type Transport = lettre::AsyncSmtpTransport<lettre::Tokio1Executor>;

/// The result of sending.
pub type Result<T> = std::result::Result<T, Error>;

/// Why a message was not sent.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The settings name no mail server.
    #[error("this deployment has no mail server in its settings")]
    Off,

    /// The recipient has an address that no mail server takes.
    #[error("the address cannot get email")]
    Address(#[from] lettre::address::AddressError),

    /// The message could not be written.
    #[error("writing the message")]
    Write(#[from] lettre::error::Error),

    /// The mail server could not be reached, or refused the message.
    #[error("the mail server did not take the message")]
    Server(#[from] smtp::Error),

    /// The mail server took longer than [`TIMEOUT`].
    #[error("the mail server took too long")]
    Timeout,
}

/// Provides the question of what to do next.
impl Error {
    /// Tells whether the same message can go through a moment later.
    fn is_worth_a_retry(&self) -> bool {
        match self {
            Self::Server(error) => !error.is_permanent(),
            Self::Timeout => true,
            Self::Off | Self::Address(_) | Self::Write(_) => false,
        }
    }
}

/// How a connection to a mail server is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protection {
    /// TLS from the first byte.
    Tls,

    /// A plain start, and TLS before anything that matters. Without it nothing is sent.
    StartTls,

    /// None, for a server on this machine or in a network that is trusted.
    None,
}

/// What is wrong with the settings of a mail server.
///
/// # Examples
///
/// ```
/// use identity::mail;
///
/// let error = mail::Server::new("mail.example.com", "id@example.com").unwrap_err();
///
/// assert!(matches!(error, mail::InvalidServer::Address));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidServer {
    /// The address of the server cannot be read.
    #[error("must be `smtps://` or `smtp://` and a host, with a port if it is not the usual one")]
    Address,

    /// The address of the server holds the password.
    #[error("must not hold a user name or a password, which have settings of their own")]
    Credentials,

    /// The sender cannot be read.
    #[error("must be an email address, such as `Example <id@example.com>`")]
    Sender,
}

/// A mail server that takes messages, and who they come from.
///
/// # Examples
///
/// ```
/// use identity::mail;
///
/// let server = mail::Server::new("smtp://mail.example.com:587", "Example <id@example.com>")?
///     .with_credentials("identity", "a password");
/// # let _ = server;
/// # Ok::<(), mail::InvalidServer>(())
/// ```
#[derive(Clone)]
pub struct Server {
    /// The host, as a name or an address.
    host: String,

    /// The port.
    port: u16,

    /// How the connection is protected.
    protection: Protection,

    /// The sender of every message.
    from: Mailbox,

    /// The user name and the password, for a server that asks.
    credentials: Option<smtp::authentication::Credentials>,
}

/// Provides building the settings of a mail server.
impl Server {
    /// Reads where the server is and who sends.
    ///
    /// `smtps://` is TLS from the start, on port 465. `smtp://` is STARTTLS on port 587,
    /// and a server that does not offer it gets nothing. This machine needs no TLS, and
    /// `?tls=none` at the end says the same about any other server.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidServer`] with what cannot be read.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::mail;
    ///
    /// assert!(mail::Server::new("smtps://mail.example.com", "id@example.com").is_ok());
    /// assert!(mail::Server::new("smtp://user:secret@mail.example.com", "a@b.c").is_err());
    /// ```
    pub fn new(address: &str, from: &str) -> std::result::Result<Self, InvalidServer> {
        let parsed = url::Url::parse(address).map_err(|_| InvalidServer::Address)?;
        let host = parsed.host_str().unwrap_or_default().to_owned();
        let has_path = !matches!(parsed.path(), "" | "/");

        if host.is_empty() || has_path {
            return Err(InvalidServer::Address);
        }

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(InvalidServer::Credentials);
        }

        let protection = match (parsed.scheme(), parsed.query()) {
            ("smtps", None) => Protection::Tls,
            ("smtp", None) if is_this_machine(&host) => Protection::None,
            ("smtp", None) => Protection::StartTls,
            ("smtp", Some("tls=none")) => Protection::None,
            _ => return Err(InvalidServer::Address),
        };

        let usual_port = match protection {
            Protection::Tls => smtp::SUBMISSIONS_PORT,
            Protection::StartTls | Protection::None => smtp::SUBMISSION_PORT,
        };

        Ok(Self {
            host,
            port: parsed.port().unwrap_or(usual_port),
            protection,
            from: from.parse().map_err(|_| InvalidServer::Sender)?,
            credentials: None,
        })
    }

    /// Sets the user name and the password that the server asks for.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::mail;
    ///
    /// let server = mail::Server::new("smtps://mail.example.com", "id@example.com")?
    ///     .with_credentials("identity", "a password");
    ///
    /// assert!(!format!("{server:?}").contains("a password"));
    /// # Ok::<(), mail::InvalidServer>(())
    /// ```
    #[must_use]
    pub fn with_credentials(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        let credentials = smtp::authentication::Credentials::new(username.into(), password.into());

        self.credentials = Some(credentials);

        self
    }

    /// Prepares the connection. It reads the certificate authorities, and connects to nothing.
    fn transport(&self) -> std::result::Result<Transport, smtp::Error> {
        let builder = match self.protection {
            Protection::Tls => Transport::relay(&self.host)?,
            Protection::StartTls => Transport::starttls_relay(&self.host)?,
            Protection::None => Transport::builder_dangerous(&self.host),
        };
        let builder = builder.port(self.port).timeout(Some(TIMEOUT));

        Ok(match &self.credentials {
            Some(credentials) => builder.credentials(credentials.clone()).build(),
            None => builder.build(),
        })
    }
}

/// Prints where a server is, without its credentials.
impl fmt::Debug for Server {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Server")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("protection", &self.protection)
            .finish_non_exhaustive()
    }
}

/// Tells whether a host is the machine Identity runs on, where nobody listens in between.
fn is_this_machine(host: &str) -> bool {
    let address = host.trim_start_matches('[').trim_end_matches(']');
    let is_loopback = address
        .parse::<std::net::IpAddr>()
        .is_ok_and(|address| address.is_loopback());

    host == "localhost" || is_loopback
}

/// What a message says. A link in it is a secret.
#[derive(Clone)]
pub(crate) enum Message {
    /// Someone has an account, and sets their first password behind the link.
    Invite(String),

    /// Someone forgot the password, and sets a new one behind the link.
    Recovery(String),

    /// A signed-in person says that this address is theirs, and confirms it behind the link.
    Confirm(String),

    /// The account moved to another address. It goes to the one before.
    AddressChanged,

    /// Someone asked for an account, and finishes it behind the link.
    SignUp(String),

    /// Someone asked for an account and has one. The link is the login.
    HasAccount(String),
}

/// The words of a message.
struct Words {
    /// The subject.
    subject: String,

    /// The text, with a line break after each line.
    text: String,
}

/// Provides the words of each message.
impl Message {
    /// Returns the name of the message in the audit log.
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Invite(_) => "invite",
            Self::Recovery(_) => "recovery",
            Self::Confirm(_) => "confirm",
            Self::AddressChanged => "address_changed",
            Self::SignUp(_) => "sign_up",
            Self::HasAccount(_) => "has_account",
        }
    }

    /// Writes the message for a deployment that people know as `site`.
    fn words(&self, site: &str) -> Words {
        match self {
            Self::Invite(link) => Words {
                subject: format!("Your account at {site}"),
                text: format!(
                    "You have an account at {site}.\n\n\
                    Open this link to choose your password:\n\n{link}\n\n\
                    It works once, in the next seven days.\n"
                ),
            },
            Self::Recovery(link) => Words {
                subject: format!("Set a new password at {site}"),
                text: format!(
                    "Someone asked to set a new password for your account at {site}.\n\n\
                    Open this link to choose it:\n\n{link}\n\n\
                    It works once, in the next hour. If you did not ask for it, you can ignore \
                    this message:\nyour password stays as it is.\n"
                ),
            },
            Self::Confirm(link) => Words {
                subject: format!("Confirm your address at {site}"),
                text: format!(
                    "Someone signed in at {site} says that this is their address.\n\n\
                    If it was you, open this link to confirm it:\n\n{link}\n\n\
                    It works once, in the next hour. If it was not you, ignore this message.\n"
                ),
            },
            Self::SignUp(link) => Words {
                subject: format!("Finish your account at {site}"),
                text: format!(
                    "Someone asked for an account at {site} with this address.\n\n\
                    If it was you, open this link to finish it:\n\n{link}\n\n\
                    It works once, in the next hour. If it was not you, ignore this message.\n"
                ),
            },
            Self::HasAccount(link) => Words {
                subject: format!("Your account at {site}"),
                text: format!(
                    "Someone asked for an account at {site} with this address, and you have one \
                    already.\n\nSign in here:\n\n{link}\n\n\
                    If you forgot your password, you can set a new one there. If it was not you, \
                    ignore this message.\n"
                ),
            },
            Self::AddressChanged => Words {
                subject: format!("Your address at {site} changed"),
                text: format!(
                    "Your account at {site} has another email address now, and this one no longer \
                    signs in.\n\nIf you did not change it, tell an administrator now.\n"
                ),
            },
        }
    }
}

/// Sends the messages of an instance. A clone shares the prepared connection.
///
/// # Examples
///
/// ```
/// use identity::mail;
///
/// let mailer = mail::Mailer::new(None, "https://id.example.com");
///
/// assert!(!mailer.is_on());
/// ```
#[derive(Debug, Clone)]
pub struct Mailer {
    /// The mail server, or `None` when the settings have none.
    server: Option<Arc<Server>>,

    /// The host of the issuer, which is what people see in the address bar.
    site: Arc<str>,

    /// The connection, prepared at the first message.
    transport: Arc<OnceLock<Transport>>,
}

/// Provides sending.
impl Mailer {
    /// Creates the mailer of a deployment.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::mail;
    ///
    /// let server = mail::Server::new("smtps://mail.example.com", "id@example.com")?;
    /// let mailer = mail::Mailer::new(Some(server), "https://id.example.com");
    ///
    /// assert!(mailer.is_on());
    /// # Ok::<(), mail::InvalidServer>(())
    /// ```
    pub fn new(server: Option<Server>, issuer: &str) -> Self {
        let site = issuer.split_once("://").map_or(issuer, |(_, site)| site);

        Self {
            server: server.map(Arc::new),
            site: site.into(),
            transport: Arc::new(OnceLock::new()),
        }
    }

    /// Tells whether this deployment sends email at all.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(!identity::mail::Mailer::new(None, "https://id.example.com").is_on());
    /// ```
    pub fn is_on(&self) -> bool {
        self.server.is_some()
    }

    /// Sends one message, and returns once the mail server took it.
    pub(crate) async fn send(&self, to: &str, message: &Message) -> Result<()> {
        let server = self.server.as_ref().ok_or(Error::Off)?;
        let words = message.words(&self.site);
        let host = self.site.split(':').next().unwrap_or_default();
        let id = format!("<{}@{host}>", uuid::Uuid::now_v7());

        let written = lettre::Message::builder()
            .from(server.from.clone())
            .to(Mailbox::new(None, to.parse()?))
            .message_id(Some(id))
            .subject(words.subject)
            .header(ContentType::TEXT_PLAIN)
            .body(words.text)?;

        let transport = self.transport(server)?;
        let sent = tokio::time::timeout(TIMEOUT, transport.send(written)).await;

        sent.map_err(|_| Error::Timeout)??;

        Ok(())
    }

    /// Returns the connection, and prepares it for the first message.
    fn transport(&self, server: &Server) -> Result<&Transport> {
        if let Some(transport) = self.transport.get() {
            return Ok(transport);
        }

        let prepared = server.transport()?;

        // Two first messages can both get here. One of the two is kept.
        Ok(self.transport.get_or_init(|| prepared))
    }
}

/// A message, to whom it goes, and what the audit log says about it.
pub(crate) struct Letter {
    /// The id of the user it is about, when there is one.
    pub(crate) user_id: Option<String>,

    /// The address it goes to.
    pub(crate) to: String,

    /// What it says.
    pub(crate) message: Message,
}

/// Sends a letter once, and records how it went.
pub(crate) async fn deliver(state: &server::State, letter: &Letter) -> Result<()> {
    let outcome = state.mailer().send(&letter.to, &letter.message).await;

    record(state, letter, outcome.as_ref().err()).await;

    outcome
}

/// Sends a letter after the caller has gone on, with a few tries, and records how it went.
pub(crate) async fn send_later(state: server::State, letter: Letter) {
    let mut outcome = state.mailer().send(&letter.to, &letter.message).await;

    for pause in PAUSES {
        if !outcome.as_ref().is_err_and(Error::is_worth_a_retry) {
            break;
        }

        tokio::time::sleep(pause).await;
        outcome = state.mailer().send(&letter.to, &letter.message).await;
    }

    record(&state, &letter, outcome.as_ref().err()).await;
}

/// Counts and records what became of a letter. What the mail server said goes to the log of
/// the instance alone, because it can repeat the address and names machines.
async fn record(state: &server::State, letter: &Letter, error: Option<&Error>) {
    let (kind, outcome) = match error {
        None => (event::Kind::EmailSent, metric::Email::Sent),
        Some(_) => (event::Kind::EmailFailed, metric::Email::Failed),
    };

    if let Some(error) = error {
        let cause = std::error::Error::source(error);

        tracing::warn!(error = %error, cause = ?cause, "sending an email failed");
    }

    state.metrics().count_email(outcome);

    let entry = event::Entry::new(kind).detail("message", letter.message.as_str());
    let entry = match &letter.user_id {
        Some(id) => entry.subject(id.as_str()),
        None => entry,
    };

    event::record(state.store(), entry).await;
}

/// Tells whether a network address may have one more message sent through the public pages.
/// An address of IPv6 counts with its whole `/64`, which one home or server has.
pub(crate) async fn may_ask(state: &server::State, address: &str, now: i64) -> quota::Result<bool> {
    let most = state.settings().email_limit;

    // A request with no connection behind it has no address and no limit.
    let Ok(address) = address.parse() else {
        return Ok(true);
    };

    if most == 0 {
        return Ok(true);
    }

    let key = format!("email-from:{}", limiter::network(address));
    let hourly = quota::Quota {
        most,
        window: Duration::from_hours(1),
    };

    quota::take(state.store(), &key, hourly, now).await
}

/// The page for someone whose network address asked for too many messages.
pub(crate) fn asked_too_often() -> axum::response::Response {
    page::notice(
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        "Try again later",
        "Too many messages were asked for from your network. Wait an hour, or ask an administrator.",
    )
}
