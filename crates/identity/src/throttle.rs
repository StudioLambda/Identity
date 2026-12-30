//! Failed logins per account, counted for the whole cluster.
//!
//! Guessing a password is slow because every failure is counted in the store, where
//! every instance sees it, and the count decides how long the account waits:
//!
//! | Failures in a row | Wait before the next try      |
//! | ----------------- | ----------------------------- |
//! | 1 to 4            | none                          |
//! | 5 to 9            | 2, 4, 8, 16 and 32 seconds    |
//! | 10 and more       | 15 minutes after each failure |
//!
//! So ten guesses are quick, and after that an attacker gets under a hundred a day,
//! while the owner of the account is never locked out for longer than a quarter of an
//! hour (NIST SP 800-63B asks for a limit well under 100 consecutive failures).
//!
//! - [`check`] says whether a try may be made now. It asks the leader, so a failure
//!   that another instance just counted is seen.
//! - [`fail`] counts a failure in one statement, so two instances that count at once
//!   both count.
//! - [`clear`] forgets the failures after a login that worked.
//!
//! A count that saw no failure for [`FORGET_AFTER`] starts again from one, and the
//! cleanup removes its row.
//!
//! The key is the address of the account, whether or not such an account exists: an
//! unknown address is throttled like a known one, so the waits tell nothing about who
//! has an account.

use std::time::Duration;

use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::store;

/// How many failures in a row cost no wait at all.
pub const FREE_FAILURES: i64 = 4;

/// From how many failures in a row the account is locked for [`LOCK`] after each one.
pub const LOCK_AFTER: i64 = 10;

/// How long a locked account waits after a failure.
pub const LOCK: Duration = Duration::from_mins(15);

/// How long after its last failure a count is forgotten.
pub const FORGET_AFTER: Duration = Duration::from_hours(24);

/// Why the failures of an account could not be read or written.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) {
/// use identity::throttle;
///
/// if let Err(throttle::Error::Store(cause)) = throttle::check(store, "ada@example.com", 0).await {
///     println!("the store failed: {cause}");
/// }
/// # }
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store refused a statement or could not be reached.
    #[error("reading or writing the failed logins of an account")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// Whether an account may try to sign in now.
///
/// # Examples
///
/// ```
/// use identity::throttle;
///
/// let gate = throttle::Gate::Open(throttle::Count { failures: 2, last_failure_at: 1_800_000_000 });
///
/// assert!(!gate.is_blocked());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// A try may be made. The count says how many failed before it.
    Open(Count),

    /// The account waits until this time, in Unix seconds. A try before it is refused
    /// without looking at the password, and is not counted.
    Blocked(i64),
}

/// Provides the question a login asks.
impl Gate {
    /// Tells whether the account has to wait.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(identity::throttle::Gate::Blocked(1_800_000_000).is_blocked());
    /// ```
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked(_))
    }
}

/// The failures of one account.
///
/// # Examples
///
/// ```
/// use identity::throttle;
///
/// let count = throttle::Count { failures: 5, last_failure_at: 1_800_000_000 };
///
/// assert_eq!(count.blocked_until(), 1_800_000_002);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Count {
    /// How many logins failed in a row.
    pub failures: i64,

    /// When the last of them failed, in Unix seconds.
    pub last_failure_at: i64,
}

/// Reads a count from a row with the columns `failures` and `last_failure_at`.
impl From<&mut hiqlite::Row<'_>> for Count {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            failures: row.get("failures"),
            last_failure_at: row.get("last_failure_at"),
        }
    }
}

/// Provides the schedule: what a count means for the next try.
impl Count {
    /// Returns the time, in Unix seconds, from which the account may try again.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::throttle;
    ///
    /// let free = throttle::Count { failures: 4, last_failure_at: 100 };
    /// let locked = throttle::Count { failures: 10, last_failure_at: 100 };
    ///
    /// assert_eq!(free.blocked_until(), 100);
    /// assert_eq!(locked.blocked_until(), 100 + 15 * 60);
    /// ```
    pub fn blocked_until(&self) -> i64 {
        self.last_failure_at.saturating_add(wait(self.failures))
    }

    /// Returns the count as it stands at `now`: itself, or nothing when its last failure
    /// is old enough to be forgotten.
    fn at(self, now: i64) -> Self {
        let forgotten = self.last_failure_at <= now.saturating_sub(seconds(FORGET_AFTER));

        if forgotten { Self::default() } else { self }
    }
}

/// Returns a duration in whole seconds.
fn seconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

/// Returns how many seconds an account waits after its `failures`th failure in a row.
fn wait(failures: i64) -> i64 {
    if failures <= FREE_FAILURES {
        return 0;
    }

    if failures >= LOCK_AFTER {
        return seconds(LOCK);
    }

    // 2, 4, 8, 16 and 32 seconds. The exponent is between 1 and 5 here.
    1 << (failures - FREE_FAILURES)
}

/// Tells whether the account `key` may try to sign in at `now`.
///
/// The leader answers, because the local copy can trail a failure that another instance
/// just counted, and a try that slips through is a free guess.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::throttle::Error> {
/// use identity::throttle;
///
/// if throttle::check(store, "ada@example.com", identity::store::now()).await?.is_blocked() {
///     println!("refuse, with the words of a wrong password");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn check(store: &store::Store, key: &str, now: i64) -> Result<Gate> {
    let query = sql!("SELECT failures, last_failure_at FROM throttles WHERE key = ?1");
    let policy = hiqlite::ReadPolicy::ReadIndex;
    let rows: Vec<Count> = store
        .client()
        .query_consistent_map(query, params!(key.to_owned()), policy)
        .await
        .map_err(Error::Store)?;
    let count = rows.first().copied().unwrap_or_default().at(now);
    let until = count.blocked_until();

    Ok(if now < until {
        Gate::Blocked(until)
    } else {
        Gate::Open(count)
    })
}

/// Counts a failed login of the account `key` at `now`, and returns the new count.
///
/// It is one statement, applied by the leader: failures counted on two instances at the
/// same moment are both counted. A count whose last failure is older than
/// [`FORGET_AFTER`] starts again from one.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::throttle::Error> {
/// use identity::throttle;
///
/// let count = throttle::fail(store, "ada@example.com", identity::store::now()).await?;
///
/// println!("{} failures, next try at {}", count.failures, count.blocked_until());
/// # Ok(())
/// # }
/// ```
pub async fn fail(store: &store::Store, key: &str, now: i64) -> Result<Count> {
    let upsert = sql!(
        "INSERT INTO throttles (key, failures, last_failure_at) VALUES (?1, 1, ?2)
        ON CONFLICT (key) DO UPDATE SET
            failures = CASE WHEN last_failure_at <= ?3 THEN 1 ELSE failures + 1 END,
            last_failure_at = ?2
        RETURNING failures, last_failure_at"
    );

    let forgotten_before = now.saturating_sub(seconds(FORGET_AFTER));
    let parameters = params!(key.to_owned(), now, forgotten_before);
    let rows: Vec<std::result::Result<Count, hiqlite::Error>> = store
        .client()
        .execute_returning_map(upsert, parameters)
        .await
        .map_err(Error::Store)?;
    let counted = rows.into_iter().next().transpose().map_err(Error::Store)?;

    // The statement always writes one row and returns it.
    Ok(counted.unwrap_or(Count {
        failures: 1,
        last_failure_at: now,
    }))
}

/// Forgets the failures of the account `key`, after a login that worked.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::throttle::Error> {
/// identity::throttle::clear(store, "ada@example.com").await?;
/// # Ok(())
/// # }
/// ```
pub async fn clear(store: &store::Store, key: &str) -> Result<()> {
    let delete = sql!("DELETE FROM throttles WHERE key = ?1");
    let deleted = store
        .client()
        .execute(delete, params!(key.to_owned()))
        .await;

    deleted.map(|_| ()).map_err(Error::Store)
}
