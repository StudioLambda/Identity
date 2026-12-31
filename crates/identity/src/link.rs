//! One-time links that let a user set a password.
//!
//! An administrator asks the API for a link: an invite for a new user, or a recovery link for
//! one who lost their password. They deliver it, or Identity sends it by email.
//!
//! - [`issue`] makes a link for a user, and [`url`] is the address to hand over.
//! - [`find`] tells whether a link can still be used.
//! - [`redeem`] sets the password and uses the link up, in one step that only one
//!   request can win.
//! - [`routes`] serves `GET, POST /link/{token}`, the page with the form.
//!
//! The token in the link is a secret, so only its digest is stored.

use std::time::Duration;

use axum::extract;
use axum::http;
use axum::routing;
use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::config;
use crate::event;
use crate::limiter;
use crate::login;
use crate::page;
use crate::password;
use crate::provider;
use crate::secret;
use crate::server;
use crate::store;
use crate::totp;
use crate::user;

/// The path every link starts with. The token follows it.
pub const PATH_PREFIX: &str = "/link/";

/// How long an invite can be used: seven days, enough to survive a weekend in an inbox.
pub const INVITE_TTL: Duration = Duration::from_hours(7 * 24);

/// How long a recovery link can be used: one hour, because the person is waiting for it.
pub const RECOVERY_TTL: Duration = Duration::from_hours(1);

/// Why a link could not be issued, read or redeemed.
///
/// # Examples
///
/// ```
/// use identity::link;
/// use identity::secret;
///
/// let error = link::Error::from(secret::Error::Malformed);
///
/// assert!(matches!(error, link::Error::Secret(_)));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The system gave no random bytes for a token.
    #[error(transparent)]
    Secret(#[from] secret::Error),

    /// The store refused a statement or could not be reached.
    #[error("reading or writing a link")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// What a link is for. It decides how long the link lasts.
///
/// # Examples
///
/// ```
/// use identity::link;
///
/// assert_eq!(link::Purpose::Invite.as_str(), "invite");
/// assert_eq!(link::Purpose::parse("recovery"), Some(link::Purpose::Recovery));
/// assert_eq!(link::Purpose::parse("other"), None);
/// ```
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[schema(
    as = LinkPurpose,
    rename_all = "snake_case",
    description = "`invite` for a new user, good for seven days. `recovery` for one who forgot the \
        password, good for an hour."
)]
pub enum Purpose {
    /// The first password of a new user.
    Invite,

    /// A new password for a user who lost theirs.
    Recovery,
}

/// Provides the stored name of a purpose and how long its links last.
impl Purpose {
    /// Returns the name the purpose has in the store and in the API.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::link::Purpose::Recovery.as_str(), "recovery");
    /// ```
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Invite => "invite",
            Self::Recovery => "recovery",
        }
    }

    /// Returns the purpose with the given stored name, or `None`.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::link;
    ///
    /// assert_eq!(link::Purpose::parse("invite"), Some(link::Purpose::Invite));
    /// ```
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "invite" => Some(Self::Invite),
            "recovery" => Some(Self::Recovery),
            _ => None,
        }
    }

    /// Returns how long a link of this purpose can be used.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::link;
    ///
    /// assert_eq!(link::Purpose::Invite.ttl(), link::INVITE_TTL);
    /// ```
    pub fn ttl(self) -> Duration {
        match self {
            Self::Invite => INVITE_TTL,
            Self::Recovery => RECOVERY_TTL,
        }
    }
}

/// A link that can still be used, as the store holds it.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, token: &str) -> Result<(), identity::link::Error> {
/// let found = identity::link::find(store, token, identity::store::now()).await?;
///
/// if let Some(link) = found {
///     println!("for user {} until {}", link.user_id, link.expires_at);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The user whose password the link sets.
    pub user_id: String,

    /// What the link is for.
    pub purpose: Purpose,

    /// The moment the link stops working, in Unix seconds.
    pub expires_at: i64,
}

/// Reads a link from a row of `user_id, purpose, expires_at`.
impl From<&mut hiqlite::Row<'_>> for Link {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        let purpose: String = row.get("purpose");

        Self {
            user_id: row.get("user_id"),
            // The table only accepts the two names. Anything else reads as the purpose
            // with the shorter life.
            purpose: Purpose::parse(&purpose).unwrap_or(Purpose::Recovery),
            expires_at: row.get("expires_at"),
        }
    }
}

/// A link that was just made. This is the only moment its token exists in the clear.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, settings: &identity::config::Settings, user_id: &str)
/// # -> Result<(), identity::link::Error> {
/// use identity::link;
///
/// let issued = link::issue(store, user_id, link::Purpose::Invite, identity::store::now()).await?;
///
/// println!("{}", link::url(settings, issued.token.expose()));
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Issued {
    /// The secret that goes into the link.
    pub token: secret::Token,

    /// The moment the link stops working, in Unix seconds.
    pub expires_at: i64,
}

/// Returns the address of a link, for the caller to deliver.
///
/// # Examples
///
/// ```
/// use identity::config;
/// use identity::link;
///
/// let settings = config::Settings::builder("data", "https://id.example.com")
///     .master_key(config::MasterKey::new([7; 32]))
///     .build()?;
///
/// assert_eq!(link::url(&settings, "abc"), "https://id.example.com/link/abc");
/// # Ok::<(), config::Error>(())
/// ```
pub fn url(settings: &config::Settings, token: &str) -> String {
    format!("{}{PATH_PREFIX}{token}", settings.issuer)
}

/// Makes a link for a user, and closes every link the user had open.
///
/// A user has one open link at most, so a link that went to the wrong place stops working
/// as soon as another one is issued.
///
/// # Errors
///
/// Returns [`Error::Secret`] when the system has no randomness, and [`Error::Store`] when
/// the write fails, which includes a user that does not exist.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, user_id: &str) -> Result<(), identity::link::Error> {
/// use identity::link;
///
/// let issued = link::issue(store, user_id, link::Purpose::Recovery, identity::store::now()).await?;
///
/// assert_eq!(issued.token.expose().len(), identity::secret::TOKEN_LENGTH);
/// # Ok(())
/// # }
/// ```
pub async fn issue(
    store: &store::Store,
    user_id: &str,
    purpose: Purpose,
    now: i64,
) -> Result<Issued> {
    insert(store, user_id, purpose, None, now).await
}

/// Makes a link that Identity sends to the address of the user. Using it proves that the
/// user reads that address, which a link that somebody else saw does not.
pub(crate) async fn issue_by_email(
    store: &store::Store,
    user: &user::User,
    purpose: Purpose,
    now: i64,
) -> Result<Issued> {
    insert(store, &user.id, purpose, Some(&user.email), now).await
}

/// Takes back a link that could not be delivered.
pub(crate) async fn withdraw(store: &store::Store, token: &secret::Token) -> Result<()> {
    let delete = sql!("DELETE FROM links WHERE token_digest = ?1");
    let deleted = store
        .client()
        .execute(delete, params!(token.digest().to_hex()))
        .await;

    deleted.map(|_| ()).map_err(Error::Store)
}

/// Writes a new link and removes the open ones of the user.
async fn insert(
    store: &store::Store,
    user_id: &str,
    purpose: Purpose,
    emailed_to: Option<&str>,
    now: i64,
) -> Result<Issued> {
    let token = secret::Token::generate()?;
    let lifetime = i64::try_from(purpose.ttl().as_secs()).unwrap_or(i64::MAX);
    let expires_at = now.saturating_add(lifetime);
    let close = sql!("DELETE FROM links WHERE user_id = ?1 AND used_at IS NULL");

    let insert = sql!(
        "INSERT INTO links (token_digest, user_id, purpose, created_at, expires_at, emailed_to)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
    );

    let parameters = params!(
        token.digest().to_hex(),
        user_id.to_owned(),
        purpose.as_str(),
        now,
        expires_at,
        emailed_to.map(str::to_owned)
    );

    let batch = vec![(close, params!(user_id.to_owned())), (insert, parameters)];

    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;

    for outcome in outcomes {
        outcome.map_err(Error::Store)?;
    }

    Ok(Issued { token, expires_at })
}

/// Returns the link with the given token, when it can still be used: it exists, it has
/// not set a password yet, and it has not expired.
///
/// The local copy answers first. It can trail a link that another instance just issued,
/// so a miss is asked again through the leader before the answer is no.
///
/// # Errors
///
/// Returns [`Error::Store`] when a read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::link::Error> {
/// let found = identity::link::find(store, "not a token", identity::store::now()).await?;
///
/// assert_eq!(found, None);
/// # Ok(())
/// # }
/// ```
pub async fn find(store: &store::Store, token: &str, now: i64) -> Result<Option<Link>> {
    // Every real token has this length. Anything else is not worth a read through the leader.
    if token.len() != secret::TOKEN_LENGTH {
        return Ok(None);
    }

    let digest = secret::Digest::of(token).to_hex();

    let query = sql!(
        "SELECT user_id, purpose, expires_at FROM links
        WHERE token_digest = ?1 AND used_at IS NULL"
    );

    let local = store
        .client()
        .query_map_optional(query, params!(digest.clone()))
        .await;

    let found: Option<Link> = match local.map_err(Error::Store)? {
        Some(link) => Some(link),
        None => read_through_leader(store, digest).await?,
    };

    Ok(found.filter(|link| now < link.expires_at))
}

/// Reads an unused link through the leader, which has seen every write.
async fn read_through_leader(store: &store::Store, digest: String) -> Result<Option<Link>> {
    let query = sql!(
        "SELECT user_id, purpose, expires_at FROM links
        WHERE token_digest = ?1 AND used_at IS NULL"
    );

    let rows: Vec<Link> = store
        .client()
        .query_consistent_map(query, params!(digest), hiqlite::ReadPolicy::ReadIndex)
        .await
        .map_err(Error::Store)?;

    Ok(rows.into_iter().next())
}

/// Sets the password of the user of a link and uses the link up. Returns whether this
/// call was the one that did it.
///
/// It is one batch in the Raft log, where the leader applies statements one at a time,
/// so of any number of calls with one token, on any instances, exactly one returns
/// `true`. Each statement carries the condition itself, that the link is unused and not
/// expired: the password, then the sessions of the user and their open change of address,
/// which all end, then the link.
/// The link is marked last, so the statements before it still see it open.
///
/// A provider that is not trusted with addresses can have made the account for somebody who does
/// not own the address. When the link went there, and is the first proof of who does, whatever
/// that person signs in with ends: the accounts at providers and the passkeys. An authenticator
/// app stays, because it lets nobody in on its own.
///
/// The sessions end for an invite too. A user who gets one has none, and if they do,
/// whoever holds them should not outlive the new password.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, token: &str, hash: &str)
/// # -> Result<(), identity::link::Error> {
/// let redeemed = identity::link::redeem(store, token, hash, identity::store::now()).await?;
///
/// if !redeemed {
///     println!("the link was used already, or has expired");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn redeem(
    store: &store::Store,
    token: &str,
    password_hash: &str,
    now: i64,
) -> Result<bool> {
    let digest = secret::Digest::of(token).to_hex();

    let end_connections = sql!(
        "DELETE FROM connections
        WHERE user_id = (
            SELECT users.id FROM links JOIN users ON users.id = links.user_id
            WHERE token_digest = ?2 AND used_at IS NULL AND expires_at > ?1
                AND email = emailed_to AND email_verified = 0 AND is_claimed = 1
        )"
    );

    let end_passkeys = sql!(
        "DELETE FROM passkeys
        WHERE user_id = (
            SELECT users.id FROM links JOIN users ON users.id = links.user_id
            WHERE token_digest = ?2 AND used_at IS NULL AND expires_at > ?1
                AND email = emailed_to AND email_verified = 0 AND is_claimed = 1
        )"
    );

    let set_password = sql!(
        "UPDATE users
        SET password_hash = ?3, updated_at = ?1,
            email_verified = CASE
                WHEN email = (SELECT emailed_to FROM links WHERE token_digest = ?2) THEN 1
                ELSE email_verified
            END
        WHERE id = (
            SELECT user_id FROM links
            WHERE token_digest = ?2 AND used_at IS NULL AND expires_at > ?1
        )"
    );

    let end_sessions = sql!(
        "DELETE FROM sessions
        WHERE user_id = (
            SELECT user_id FROM links
            WHERE token_digest = ?2 AND used_at IS NULL AND expires_at > ?1
        )"
    );

    let end_moves = sql!(
        "DELETE FROM mailbox_links
        WHERE user_id = (
            SELECT user_id FROM links
            WHERE token_digest = ?2 AND used_at IS NULL AND expires_at > ?1
        )"
    );

    let use_up = sql!(
        "UPDATE links SET used_at = ?1
        WHERE token_digest = ?2 AND used_at IS NULL AND expires_at > ?1"
    );

    // The first two look at the address before the password marks it as proven.
    let batch = vec![
        (end_connections, params!(now, digest.clone())),
        (end_passkeys, params!(now, digest.clone())),
        (
            set_password,
            params!(now, digest.clone(), password_hash.to_owned()),
        ),
        (end_sessions, params!(now, digest.clone())),
        (end_moves, params!(now, digest.clone())),
        (use_up, params!(now, digest)),
    ];

    let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;
    let used = outcomes
        .into_iter()
        .next_back()
        .transpose()
        .map_err(Error::Store)?;

    Ok(used == Some(1))
}

/// The form that sets a password.
#[derive(serde::Serialize)]
struct SetPasswordPage<'a> {
    /// The name of the person, or nothing.
    name: &'a str,

    /// What is wrong with the password of the last try, if anything.
    error: Option<&'a str>,

    /// The value of the hidden CSRF field.
    csrf: &'a str,

    /// The address of the link itself, which the form posts back to.
    action: &'a str,

    /// The fewest characters the password may have.
    minimum: usize,

    /// The address of the user, so that the person sees whose password this is.
    email: &'a str,

    /// The providers that can take the place of a password. Only an invite has them.
    providers: Vec<login::federated::Button>,
}

/// The fields of the set-password form.
#[derive(serde::Deserialize)]
struct Form {
    /// The hidden CSRF field.
    #[serde(default)]
    csrf: String,

    /// The password the person chose.
    #[serde(default)]
    password: String,
}

/// Returns the route of the links, for [`server::router`] to merge.
///
/// # Examples
///
/// ```
/// let routes = identity::link::routes();
/// # let _ = routes;
/// ```
pub fn routes() -> axum::Router<server::State> {
    axum::Router::new().route("/link/{token}", routing::get(show).post(submit))
}

/// Builds the page for a link that cannot be used. It says the same for a link that never
/// existed, one that was used and one that expired.
pub(crate) fn gone() -> axum::response::Response {
    let message = "It was used or has expired. Ask for a new one.";

    page::notice(
        http::StatusCode::NOT_FOUND,
        "This link does not work",
        message,
    )
}

/// Returns the user of a link and what it is for, when the link can be used.
async fn user_of(
    state: &server::State,
    token: &str,
) -> std::result::Result<Option<(user::User, Purpose)>, page::Error> {
    let Some(link) = find(state.store(), token, store::now()).await? else {
        return Ok(None);
    };

    let user = user::find(state.store(), &link.user_id).await?;

    Ok(user.map(|user| (user, link.purpose)))
}

/// Returns the buttons of the page. Whoever recovers an account has a way in already.
async fn buttons_of(
    store: &store::Store,
    purpose: Purpose,
    token: &str,
) -> provider::Result<Vec<login::federated::Button>> {
    match purpose {
        Purpose::Invite => login::federated::invite_buttons(store, token).await,
        Purpose::Recovery => Ok(Vec::new()),
    }
}

/// Answers `GET /link/{token}`: the form, or the page that says the link does not work.
async fn show(
    extract::State(state): extract::State<server::State>,
    extract::Path(token): extract::Path<String>,
    headers: http::HeaderMap,
) -> std::result::Result<axum::response::Response, page::Error> {
    let Some((user, purpose)) = user_of(&state, &token).await? else {
        return Ok(gone());
    };

    let has_factor = totp::is_required(state.store(), &user.id).await?;
    let csrf = page::Csrf::issue(state.settings(), &headers)?;
    let action = format!("{PATH_PREFIX}{token}");
    let form = SetPasswordPage {
        name: &user.name,
        error: None,
        csrf: csrf.field(),
        action: &action,
        minimum: password::min_length(has_factor),
        email: &user.email,
        providers: buttons_of(state.store(), purpose, &token).await?,
    };

    Ok(csrf.attach(page::show(http::StatusCode::OK, "set-password", &form)?))
}

/// Answers `POST /link/{token}`: checks the form and the new password, sets it and uses
/// the link up.
async fn submit(
    extract::State(state): extract::State<server::State>,
    extract::Path(token): extract::Path<String>,
    limiter::Address(address): limiter::Address,
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<Form>,
) -> std::result::Result<axum::response::Response, page::Error> {
    if let Err(refusal) = page::check_post(state.settings(), &headers, &form.csrf) {
        return Ok(axum::response::IntoResponse::into_response(refusal));
    }

    // The link is looked at before the password is hashed, so a link that does not work
    // costs no hash.
    let Some((user, purpose)) = user_of(&state, &token).await? else {
        return Ok(gone());
    };

    let has_factor = totp::is_required(state.store(), &user.id).await?;

    if let Err(weakness) = password::check(&form.password, has_factor) {
        let error = page::sentence(&weakness.to_string());
        let action = format!("{PATH_PREFIX}{token}");
        let page = SetPasswordPage {
            name: &user.name,
            error: Some(&error),
            csrf: &form.csrf,
            action: &action,
            minimum: password::min_length(has_factor),
            email: &user.email,
            providers: buttons_of(state.store(), purpose, &token).await?,
        };

        return page::show(
            http::StatusCode::UNPROCESSABLE_ENTITY,
            "set-password",
            &page,
        );
    }

    let hash = state.passwords().hash(&form.password).await?;

    if !redeem(state.store(), &token, &hash, store::now()).await? {
        return Ok(gone());
    }

    let entry = event::Entry::new(event::Kind::PasswordSet)
        .actor(user.id.as_str())
        .subject(user.id.as_str())
        .address(address)
        .detail("link", true);

    event::record(state.store(), entry).await;

    // The person signs in with the new password. The link itself signs nobody in, so a
    // second factor cannot be skipped with it.
    let message = "Sign in with it now.";
    let done = page::notice(http::StatusCode::OK, "Your password is set", message);

    Ok(done)
}
