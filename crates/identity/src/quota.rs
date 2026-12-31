//! How often something may be done in a span of time, counted for the whole cluster.
//!
//! [`crate::limiter`] counts requests in the memory of each instance, which is fast and
//! forgets. This counts in the store, for what is rare and must not add up with the number
//! of instances, such as the messages that a stranger can have sent to somebody.

use std::time::Duration;

use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::store;

/// Why a use could not be counted.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store refused a statement or could not be reached.
    #[error("counting how often something was done")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// How often something may be done.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use identity::quota;
///
/// let hourly = quota::Quota { most: 3, window: Duration::from_hours(1) };
/// # let _ = hourly;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    /// The most uses in one window.
    pub most: u32,

    /// How long a count lasts, from its first use.
    pub window: Duration,
}

/// Counts one use of `key`, and tells whether it was within the quota.
///
/// A use over the quota changes nothing, so whoever keeps trying does not push the end of the
/// window further away.
///
/// # Errors
///
/// Returns [`Error::Store`] when the statement fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> identity::quota::Result<()> {
/// use std::time::Duration;
///
/// use identity::quota;
///
/// let hourly = quota::Quota { most: 3, window: Duration::from_hours(1) };
/// let is_allowed = quota::take(store, "email:user-1", hourly, identity::store::now()).await?;
/// # let _ = is_allowed;
/// # Ok(())
/// # }
/// ```
pub async fn take(store: &store::Store, key: &str, quota: Quota, now: i64) -> Result<bool> {
    let count = sql!(
        "INSERT INTO quotas (key, used, resets_at) SELECT ?1, 1, ?3 WHERE ?4 > 0
        ON CONFLICT (key) DO UPDATE SET
            used = CASE WHEN resets_at <= ?2 THEN 1 ELSE used + 1 END,
            resets_at = CASE WHEN resets_at <= ?2 THEN ?3 ELSE resets_at END
        WHERE resets_at <= ?2 OR used < ?4"
    );

    let window = i64::try_from(quota.window.as_secs()).unwrap_or(i64::MAX);
    let resets_at = now.saturating_add(window);
    let parameters = params!(key.to_owned(), now, resets_at, i64::from(quota.most));
    let written = store.client().execute(count, parameters).await;

    written.map(|rows| rows == 1).map_err(Error::Store)
}
