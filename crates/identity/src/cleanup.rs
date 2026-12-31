//! Removing the rows that have expired.
//!
//! Authorization codes, the codes of devices, one-time links, sessions, refresh tokens, the challenges of passkeys
//! and the counts of failed logins all have an end, and events are kept for a time.
//! Nothing reads them after it, and nothing else removes them, so their tables would
//! grow forever.
//!
//! [`keep_clean`] runs on every instance and wakes once per
//! [`config::Settings::cleanup_interval`]. Only the instance that leads the cluster then
//! does the work, with [`run_once`]: one small `DELETE` after the other, each an entry of
//! its own in the Raft log, so that a login never waits behind a large one. When the
//! leader stops in the middle, nothing is lost: the next leader finds the same rows at
//! its next turn.
//!
//! A row is removed by the same rule that makes every reader refuse it, with the same
//! clock. A row that a reader would still accept is never touched.

use std::time::Duration;

use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::config;
use crate::document;
use crate::store;
use crate::throttle;

/// Why a cleanup stopped early.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, settings: &identity::config::Settings) {
/// use identity::cleanup;
///
/// let outcome = cleanup::run_once(store, settings, identity::store::now()).await;
///
/// if let Err(cleanup::Error::Store(cause)) = outcome {
///     println!("the store refused a delete: {cause}");
/// }
/// # }
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store refused a statement or could not be reached.
    #[error("removing expired rows")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// How many rows one cleanup removed from each table.
///
/// # Examples
///
/// ```
/// use identity::cleanup;
///
/// let removed = cleanup::Removed { sessions: 2, links: 1, ..cleanup::Removed::default() };
///
/// assert_eq!(removed.total(), 3);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Removed {
    /// Authorization codes past their expiry, used or not.
    pub authorization_codes: usize,

    /// One-time links past their expiry, used or not.
    pub links: usize,

    /// Sessions past their absolute end or their idle limit. The refresh tokens of a
    /// session go with it and are not counted.
    pub sessions: usize,

    /// Refresh tokens past their expiry, used or not.
    pub refresh_tokens: usize,

    /// Counts of failed logins that saw no failure for [`throttle::FORGET_AFTER`].
    pub throttles: usize,

    /// The events that are older than [`config::Settings::event_retention`].
    pub events: usize,

    /// Challenges for a passkey that nobody answered in time.
    pub passkey_ceremonies: usize,

    /// Counts of [`crate::quota`] whose window is over.
    pub quotas: usize,

    /// Logins of devices past their expiry, whatever became of them.
    pub device_codes: usize,

    /// Links that prove an address and were not used.
    pub mailbox_links: usize,

    /// Requests for an account that nobody finished.
    pub sign_ups: usize,

    /// Clients that nobody registered and nobody uses. One that an administrator changed stays.
    pub clients: usize,
}

/// Provides the sum, for the log.
impl Removed {
    /// Returns how many rows were removed in all.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::cleanup::Removed::default().total(), 0);
    /// ```
    pub fn total(&self) -> usize {
        let grants = self.authorization_codes + self.device_codes + self.refresh_tokens;

        let links = self.links + self.mailbox_links + self.sign_ups;
        let counts = self.throttles + self.quotas;
        let rows = links + counts + self.sessions + self.passkey_ceremonies;

        grants + rows + self.events + self.clients
    }
}

/// Removes every row that has expired at `now`, in statements of at most
/// [`config::Settings::cleanup_batch_size`] rows.
///
/// It is safe on any instance and at any time: two instances that run it at once only
/// find fewer rows each.
///
/// # Errors
///
/// Returns [`Error::Store`] when a statement fails. What was removed before stays removed.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, settings: &identity::config::Settings)
/// # -> Result<(), identity::cleanup::Error> {
/// let removed = identity::cleanup::run_once(store, settings, identity::store::now()).await?;
///
/// println!("{} expired rows removed", removed.total());
/// # Ok(())
/// # }
/// ```
pub async fn run_once(
    store: &store::Store,
    settings: &config::Settings,
    now: i64,
) -> Result<Removed> {
    let batch = i64::from(settings.cleanup_batch_size);
    let idle = i64::try_from(settings.session_idle_ttl.as_secs()).unwrap_or(i64::MAX);
    // A session is refused once it was last used this long ago: see `session`.
    let idle_since = now.saturating_sub(idle);

    let codes = sql!(
        "DELETE FROM authorization_codes WHERE code_digest IN
            (SELECT code_digest FROM authorization_codes WHERE expires_at <= ?1 LIMIT ?2)"
    );

    let devices = sql!(
        "DELETE FROM device_codes WHERE device_digest IN
            (SELECT device_digest FROM device_codes WHERE expires_at <= ?1 LIMIT ?2)"
    );

    let links = sql!(
        "DELETE FROM links WHERE token_digest IN
            (SELECT token_digest FROM links WHERE expires_at <= ?1 LIMIT ?2)"
    );

    let refresh_tokens = sql!(
        "DELETE FROM refresh_tokens WHERE token_digest IN
            (SELECT token_digest FROM refresh_tokens WHERE expires_at <= ?1 LIMIT ?2)"
    );

    let throttles = sql!(
        "DELETE FROM throttles WHERE key IN
            (SELECT key FROM throttles WHERE last_failure_at <= ?1 LIMIT ?2)"
    );

    let events = sql!(
        "DELETE FROM events WHERE id IN
            (SELECT id FROM events WHERE created_at <= ?1 LIMIT ?2)"
    );

    let passkey_ceremonies = sql!(
        "DELETE FROM passkey_ceremonies WHERE id IN
            (SELECT id FROM passkey_ceremonies WHERE expires_at <= ?1 LIMIT ?2)"
    );

    let mailbox_links = sql!(
        "DELETE FROM mailbox_links WHERE token_digest IN
            (SELECT token_digest FROM mailbox_links WHERE expires_at <= ?1 LIMIT ?2)"
    );

    let sign_ups = sql!(
        "DELETE FROM sign_ups WHERE token_digest IN
            (SELECT token_digest FROM sign_ups WHERE expires_at <= ?1 LIMIT ?2)"
    );

    let quotas = sql!(
        "DELETE FROM quotas WHERE key IN
            (SELECT key FROM quotas WHERE resets_at <= ?1 LIMIT ?2)"
    );

    let clients = sql!(
        "DELETE FROM clients WHERE id IN
            (SELECT id FROM clients WHERE document_expires_at IS NOT NULL AND last_used_at <= ?1
                AND restricted = 0 AND requires_second_factor = 0 LIMIT ?2)"
    );

    let unused_for = i64::try_from(document::FORGET_AFTER.as_secs()).unwrap_or(i64::MAX);
    let unused_since = now.saturating_sub(unused_for);

    let forget = i64::try_from(throttle::FORGET_AFTER.as_secs()).unwrap_or(i64::MAX);
    let forgotten = now.saturating_sub(forget);

    Ok(Removed {
        authorization_codes: drain(store, codes, || params!(now, batch), batch).await?,
        device_codes: drain(store, devices, || params!(now, batch), batch).await?,
        links: drain(store, links, || params!(now, batch), batch).await?,
        // The tokens first: the sessions that go next take theirs along in one statement,
        // and this keeps that statement small.
        refresh_tokens: drain(store, refresh_tokens, || params!(now, batch), batch).await?,
        sessions: drain_sessions(store, now, idle_since, batch).await?,
        throttles: drain(store, throttles, || params!(forgotten, batch), batch).await?,
        passkey_ceremonies: drain(store, passkey_ceremonies, || params!(now, batch), batch).await?,
        quotas: drain(store, quotas, || params!(now, batch), batch).await?,
        mailbox_links: drain(store, mailbox_links, || params!(now, batch), batch).await?,
        sign_ups: drain(store, sign_ups, || params!(now, batch), batch).await?,
        clients: drain(store, clients, || params!(unused_since, batch), batch).await?,
        events: match oldest_event(settings, now) {
            Some(oldest) => drain(store, events, || params!(oldest, batch), batch).await?,
            None => 0,
        },
    })
}

/// Returns the time of the newest event that is too old to keep, or `None` when events
/// are kept for good.
fn oldest_event(settings: &config::Settings, now: i64) -> Option<i64> {
    let retention = i64::try_from(settings.event_retention.as_secs()).unwrap_or(i64::MAX);

    (retention > 0).then(|| now.saturating_sub(retention))
}

/// Removes the sessions that have expired, and tells no client about it: one that was idle here
/// for a day must not sign the person out of an app that they are using.
///
/// The end of a session is told to the clients in `session_clients`, by a trigger. So their rows
/// go first, for the same sessions and in the same transaction.
async fn drain_sessions(
    store: &store::Store,
    now: i64,
    idle_since: i64,
    batch: i64,
) -> Result<usize> {
    let quiet = sql!(
        "DELETE FROM session_clients WHERE session_id IN
            (SELECT id FROM sessions WHERE expires_at <= ?1 OR last_seen_at <= ?3
            ORDER BY id LIMIT ?2)"
    );

    let sessions = sql!(
        "DELETE FROM sessions WHERE id IN
            (SELECT id FROM sessions WHERE expires_at <= ?1 OR last_seen_at <= ?3
            ORDER BY id LIMIT ?2)"
    );

    let full = usize::try_from(batch).unwrap_or(usize::MAX);
    let mut total = 0;

    loop {
        let parameters = || params!(now, batch, idle_since);
        let statements = vec![(quiet, parameters()), (sessions, parameters())];
        let outcomes = store.client().txn(statements).await.map_err(Error::Store)?;
        let removed = outcomes
            .into_iter()
            .nth(1)
            .transpose()
            .map_err(Error::Store)?
            .unwrap_or_default();

        total += removed;

        if removed < full {
            return Ok(total);
        }
    }
}

/// Runs one `DELETE` again and again until it finds less than a full batch, and returns
/// how many rows it removed in all.
async fn drain(
    store: &store::Store,
    statement: &'static str,
    parameters: impl Fn() -> hiqlite::Params,
    batch: i64,
) -> Result<usize> {
    let full = usize::try_from(batch).unwrap_or(usize::MAX);
    let mut total = 0;

    loop {
        let deleted = store.client().execute(statement, parameters()).await;
        let removed = deleted.map_err(Error::Store)?;

        total += removed;

        if removed < full {
            return Ok(total);
        }
    }
}

/// Removes expired rows once per [`config::Settings::cleanup_interval`], for as long as
/// it is polled, on the instance that leads the cluster. It never returns: the caller
/// drops it at shutdown.
///
/// A failure is logged and the next turn tries again. It is usually a leader change in
/// the middle, after which another instance takes over.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: identity::store::Store, settings: identity::config::Settings) {
/// tokio::spawn(async move { identity::cleanup::keep_clean(&store, &settings).await });
/// # }
/// ```
pub async fn keep_clean(store: &store::Store, settings: &config::Settings) {
    let mut turns = tokio::time::interval(settings.cleanup_interval.max(Duration::from_millis(1)));

    // A turn that was missed is not made up for: the next one removes what it would have.
    turns.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        turns.tick().await;

        if !store.is_leader().await {
            continue;
        }

        match run_once(store, settings, store::now()).await {
            Ok(removed) if removed.total() > 0 => tracing::info!(?removed, "removed expired rows"),
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(error = %error, cause = ?std::error::Error::source(&error), "removing expired rows failed, trying again later");
            }
        }
    }
}
