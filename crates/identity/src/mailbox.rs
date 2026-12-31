//! Proving that a person reads an address, and moving their account to it.
//!
//! - [`issue`] makes a link for one address of one user. It goes there by email and is shown
//!   to nobody, not even to the caller of the API.
//! - [`confirm`] makes that address the verified one of the user, in one step that only one
//!   request can win.
//! - [`routes`] serves `GET, POST /email/{token}`, the page behind the link. It has a button,
//!   because mail scanners open every link in a message.

use std::time::Duration;

use axum::extract;
use axum::http;
use axum::response::IntoResponse;
use axum::routing;
use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::config;
use crate::event;
use crate::limiter;
use crate::mail;
use crate::page;
use crate::secret;
use crate::server;
use crate::session;
use crate::store;
use crate::user;

/// What the path of every link starts with. The token follows.
pub(crate) const PATH_PREFIX: &str = "/email/";

/// How long a link can be used: one hour, because the person is waiting for it.
pub const TTL: Duration = Duration::from_hours(1);

/// Why a link could not be issued, read or confirmed.
///
/// # Examples
///
/// ```
/// use identity::mailbox;
/// use identity::secret;
///
/// let error = mailbox::Error::from(secret::Error::Malformed);
///
/// assert!(matches!(error, mailbox::Error::Secret(_)));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The system gave no random bytes for a token.
    #[error(transparent)]
    Secret(#[from] secret::Error),

    /// The store refused a statement or could not be reached.
    #[error("reading or writing the link of an address")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// A link that can still be used.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, token: &str) -> Result<(), identity::mailbox::Error> {
/// let found = identity::mailbox::find(store, token, identity::store::now()).await?;
///
/// if let Some(link) = found {
///     println!("{} is the address of user {}", link.email, link.user_id);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The user who asked for it.
    pub user_id: String,

    /// The address it was sent to.
    pub email: String,

    /// The address of the user when it was sent.
    pub replaces: String,

    /// The moment it stops working, in Unix seconds.
    pub expires_at: i64,
}

/// Provides what follows from the two addresses.
impl Link {
    /// Tells whether the account moves to another address, and not only proves its own.
    ///
    /// # Examples
    ///
    /// ```
    /// let link = identity::mailbox::Link {
    ///     user_id: "1".to_owned(),
    ///     email: "ada@example.com".to_owned(),
    ///     replaces: "ada@example.com".to_owned(),
    ///     expires_at: 0,
    /// };
    ///
    /// assert!(!link.is_a_move());
    /// ```
    pub fn is_a_move(&self) -> bool {
        self.email != self.replaces
    }
}

/// Reads a link from a row of `user_id, email, replaces, expires_at`.
impl From<&mut hiqlite::Row<'_>> for Link {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            user_id: row.get("user_id"),
            email: row.get("email"),
            replaces: row.get("replaces"),
            expires_at: row.get("expires_at"),
        }
    }
}

/// Makes a link that proves `email` for the user of a session, and closes the one before it.
/// The address must be normalized, see [`user::normalize_email`].
///
/// # Errors
///
/// Returns [`Error::Secret`] when the system has no randomness, and [`Error::Store`] when the
/// write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(
/// #     store: &identity::store::Store,
/// #     user: &identity::user::User,
/// #     session: &identity::session::Session,
/// # ) -> Result<(), identity::mailbox::Error> {
/// use identity::mailbox;
///
/// let now = identity::store::now();
/// let token = mailbox::issue(store, user, session, "new@example.com", now).await?;
/// # let _ = token;
/// # Ok(())
/// # }
/// ```
pub async fn issue(
    store: &store::Store,
    user: &user::User,
    session: &session::Session,
    email: &str,
    now: i64,
) -> Result<secret::Token> {
    let token = secret::Token::generate()?;
    let lifetime = i64::try_from(TTL.as_secs()).unwrap_or(i64::MAX);
    let close = sql!("DELETE FROM mailbox_links WHERE user_id = ?1");

    let insert = sql!(
        "INSERT INTO mailbox_links
            (token_digest, user_id, email, replaces, session_id, expires_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
    );

    let parameters = params!(
        token.digest().to_hex(),
        user.id.clone(),
        email.to_owned(),
        user.email.clone(),
        session.id.clone(),
        now.saturating_add(lifetime)
    );

    let batch = vec![(close, params!(user.id.clone())), (insert, parameters)];

    run(store, batch).await?;

    Ok(token)
}

/// Returns the link with the given token, when it can still be used.
///
/// The local copy answers first, and a miss is asked again through the leader.
///
/// # Errors
///
/// Returns [`Error::Store`] when a read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::mailbox::Error> {
/// let found = identity::mailbox::find(store, "not a token", identity::store::now()).await?;
///
/// assert_eq!(found, None);
/// # Ok(())
/// # }
/// ```
pub async fn find(store: &store::Store, token: &str, now: i64) -> Result<Option<Link>> {
    if token.len() != secret::TOKEN_LENGTH {
        return Ok(None);
    }

    let digest = secret::Digest::of(token).to_hex();

    let query = sql!(
        "SELECT user_id, email, replaces, expires_at FROM mailbox_links WHERE token_digest = ?1"
    );

    let local = store
        .client()
        .query_map_optional(query, params!(digest.clone()))
        .await;

    let found: Option<Link> = match local.map_err(Error::Store)? {
        Some(link) => Some(link),
        None => store
            .client()
            .query_consistent_map(query, params!(digest), hiqlite::ReadPolicy::ReadIndex)
            .await
            .map_err(Error::Store)?
            .into_iter()
            .next(),
    };

    Ok(found.filter(|link| now < link.expires_at))
}

/// Makes the address of a link the verified address of its user, and uses the link up.
/// Returns whether this call was the one that did it.
///
/// It does nothing when the link was used or has expired, when the user has another address
/// than at the time it was sent, when somebody else has taken the address since, or when the
/// user is disabled.
///
/// When the account moves to another address, every session but the one that asked ends, and
/// so does a link that sets the password, which may lie in the old mailbox.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, token: &str) -> Result<(), identity::mailbox::Error> {
/// if !identity::mailbox::confirm(store, token, identity::store::now()).await? {
///     println!("the link does not work any more");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn confirm(store: &store::Store, token: &str, now: i64) -> Result<bool> {
    let digest = secret::Digest::of(token).to_hex();

    let set_address = sql!(
        "UPDATE users
        SET email = (SELECT email FROM mailbox_links WHERE token_digest = ?1),
            email_verified = 1,
            updated_at = ?2
        WHERE disabled_at IS NULL
            AND (id, email) = (
                SELECT user_id, replaces FROM mailbox_links
                WHERE token_digest = ?1 AND expires_at > ?2
            )
            AND NOT EXISTS (
                SELECT 1 FROM users AS other
                JOIN mailbox_links ON mailbox_links.email = other.email
                WHERE mailbox_links.token_digest = ?1 AND other.id != users.id
            )"
    );

    // From here on, a user with the new address is one whose move just worked.
    let end_sessions = sql!(
        "DELETE FROM sessions
        WHERE EXISTS (
            SELECT 1 FROM mailbox_links JOIN users ON users.id = mailbox_links.user_id
            WHERE mailbox_links.token_digest = ?1
                AND mailbox_links.expires_at > ?2
                AND mailbox_links.email != mailbox_links.replaces
                AND mailbox_links.email = users.email
                AND users.id = sessions.user_id
                AND mailbox_links.session_id != sessions.id
        )"
    );

    let end_links = sql!(
        "DELETE FROM links
        WHERE used_at IS NULL AND EXISTS (
            SELECT 1 FROM mailbox_links JOIN users ON users.id = mailbox_links.user_id
            WHERE mailbox_links.token_digest = ?1
                AND mailbox_links.expires_at > ?2
                AND mailbox_links.email != mailbox_links.replaces
                AND mailbox_links.email = users.email
                AND users.id = links.user_id
        )"
    );

    let use_up = sql!("DELETE FROM mailbox_links WHERE token_digest = ?1");

    let batch = vec![
        (set_address, params!(digest.clone(), now)),
        (end_sessions, params!(digest.clone(), now)),
        (end_links, params!(digest.clone(), now)),
        (use_up, params!(digest)),
    ];

    let changed = run(store, batch).await?;

    Ok(changed.first() == Some(&1))
}

/// Runs a batch, and returns how many rows each statement changed.
async fn run(
    store: &store::Store,
    batch: Vec<(impl Into<std::borrow::Cow<'static, str>>, hiqlite::Params)>,
) -> Result<Vec<usize>> {
    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;

    outcomes
        .into_iter()
        .collect::<std::result::Result<_, _>>()
        .map_err(Error::Store)
}

/// Returns the address of a link, for the message that carries it.
pub(crate) fn url(settings: &config::Settings, token: &secret::Token) -> String {
    format!("{}{PATH_PREFIX}{}", settings.issuer, token.expose())
}

/// The page with the button.
#[derive(serde::Serialize)]
struct ConfirmEmailPage<'a> {
    /// The value of the hidden CSRF field.
    csrf: &'a str,

    /// The address of the link itself, which the form posts back to.
    action: &'a str,

    /// The name of the person whose account it is, or nothing.
    name: &'a str,

    /// The address that is confirmed.
    email: &'a str,
}

/// The fields of the form.
#[derive(serde::Deserialize)]
struct Form {
    /// The hidden CSRF field.
    #[serde(default)]
    csrf: String,
}

/// Returns the route of the links, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::mailbox::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new().route("/email/{token}", routing::get(show).post(submit))
}

/// Builds the page for a link that cannot be used, whatever the reason.
fn gone() -> axum::response::Response {
    page::notice(
        http::StatusCode::NOT_FOUND,
        "This link does not work",
        "It was used or has expired. Ask for a new one on your account page.",
    )
}

/// Answers `GET /email/{token}`: the button, or the page that says the link does not work.
async fn show(
    extract::State(state): extract::State<server::State>,
    extract::Path(token): extract::Path<String>,
    headers: http::HeaderMap,
) -> std::result::Result<axum::response::Response, page::Error> {
    let Some(link) = find(state.store(), &token, store::now()).await? else {
        return Ok(gone());
    };

    let Some(user) = user::find(state.store(), &link.user_id).await? else {
        return Ok(gone());
    };

    let csrf = page::Csrf::issue(state.settings(), &headers)?;
    let action = format!("{PATH_PREFIX}{token}");
    let form = ConfirmEmailPage {
        csrf: csrf.field(),
        action: &action,
        name: &user.name,
        email: &link.email,
    };

    Ok(csrf.attach(page::show(http::StatusCode::OK, "confirm-email", &form)?))
}

/// Answers `POST /email/{token}`: confirms the address, and tells the old one about a move.
async fn submit(
    extract::State(state): extract::State<server::State>,
    extract::Path(token): extract::Path<String>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<Form>,
) -> std::result::Result<axum::response::Response, page::Error> {
    if let Err(refusal) = page::check_post(state.settings(), &headers, &form.csrf) {
        return Ok(refusal.into_response());
    }

    let now = store::now();

    let Some(link) = find(state.store(), &token, now).await? else {
        return Ok(gone());
    };

    if !confirm(state.store(), &token, now).await? {
        return Ok(gone());
    }

    let fields = if link.is_a_move() {
        vec!["email", "email_verified"]
    } else {
        vec!["email_verified"]
    };

    let entry = event::Entry::new(event::Kind::UserUpdated)
        .actor(link.user_id.as_str())
        .subject(link.user_id.as_str())
        .address(address)
        .detail("fields", fields)
        .detail("link", true);

    event::record(state.store(), entry).await;

    if link.is_a_move() {
        let notice = mail::Letter {
            user_id: Some(link.user_id),
            to: link.replaces,
            message: mail::Message::AddressChanged,
        };

        // Nobody waits for the notice.
        tokio::spawn(mail::send_later(state, notice));
    }

    Ok(page::notice(
        http::StatusCode::OK,
        "Your address is confirmed",
        "Use it the next time you sign in.",
    ))
}
