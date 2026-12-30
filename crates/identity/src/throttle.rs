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
//! - [`claim`] makes room for one try: it counts the try as failed before anyone looks at
//!   the password. Guesses that arrive together would all pass a count that only the
//!   failures before them had reached.
//! - [`release`] takes such a try back, when the password was right and the login goes on.
//! - [`clear`] forgets the failures after a login that worked.
//! - [`check`] and [`fail`] are the two steps of a claim. The first asks the leader, so a
//!   failure that another instance just counted is seen, and the second is one statement,
//!   so two instances that count at once both count.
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

/// The answer to a [`claim`].
///
/// # Examples
///
/// ```
/// use identity::throttle;
///
/// fn may_look_at_the_password(claim: &throttle::Claim) -> bool {
///     matches!(claim, throttle::Claim::Granted(_))
/// }
/// # let _ = may_look_at_the_password;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The try may be made, and it is counted as failed already.
    Granted(Ticket),

    /// Other tries came at the same moment and took the room there was. This one is
    /// counted, and the password must not be looked at.
    Crowded(Count),

    /// The account waits until this time, in Unix seconds. The try is not counted.
    Blocked(i64),
}

/// One try that was counted before it was made.
///
/// # Examples
///
/// ```
/// use identity::throttle;
///
/// let before = throttle::Count { failures: 1, last_failure_at: 1_800_000_000 };
/// let count = throttle::Count { failures: 2, last_failure_at: 1_800_000_060 };
/// let ticket = throttle::Ticket { before, count };
///
/// assert_eq!(ticket.count.failures, 2);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    /// The failures before this try.
    pub before: Count,

    /// The failures with this try.
    pub count: Count,
}

/// Provides the question whether other tries came at the same moment.
impl Ticket {
    /// Tells whether nothing was counted between the look at the count and this try.
    fn is_alone(&self) -> bool {
        self.count.failures == self.before.failures + 1
    }
}

/// Makes room for one try of the account `key` at `now`, by counting it as failed.
///
/// Tries that arrive together all read the same count, and then each gets a number of its
/// own. The free ones may go on. After those only the first may, so a burst gets no more
/// guesses than a queue.
///
/// The caller calls [`clear`] when the login is done, [`release`] when only its first step
/// is, and nothing when the password was wrong.
///
/// # Errors
///
/// Returns [`Error::Store`] when the read or the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store) -> Result<(), identity::throttle::Error> {
/// use identity::throttle;
///
/// let claim = throttle::claim(store, "ada@example.com", identity::store::now()).await?;
///
/// if let throttle::Claim::Granted(ticket) = claim {
///     println!("try number {}", ticket.count.failures);
/// }
/// # Ok(())
/// # }
/// ```
pub async fn claim(store: &store::Store, key: &str, now: i64) -> Result<Claim> {
    let before = match check(store, key, now).await? {
        Gate::Open(count) => count,
        Gate::Blocked(until) => return Ok(Claim::Blocked(until)),
    };
    let count = fail(store, key, now).await?;
    let ticket = Ticket { before, count };

    Ok(if count.failures <= FREE_FAILURES || ticket.is_alone() {
        Claim::Granted(ticket)
    } else {
        Claim::Crowded(count)
    })
}

/// Takes one try of the account `key` back, and leaves the failures before it as they were.
///
/// It does so only while nothing else was counted. Otherwise the try stays counted, since
/// taking it back could take the failure of someone else with it.
///
/// # Errors
///
/// Returns [`Error::Store`] when the write fails.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, ticket: &identity::throttle::Ticket)
/// # -> Result<(), identity::throttle::Error> {
/// // The password was right, and the code of the second factor comes next.
/// identity::throttle::release(store, "ada@example.com", ticket).await?;
/// # Ok(())
/// # }
/// ```
pub async fn release(store: &store::Store, key: &str, ticket: &Ticket) -> Result<()> {
    if !ticket.is_alone() {
        return Ok(());
    }

    let restore = sql!(
        "UPDATE throttles SET failures = ?2, last_failure_at = ?3
        WHERE key = ?1 AND failures = ?4 AND last_failure_at = ?5"
    );
    let parameters = params!(
        key.to_owned(),
        ticket.before.failures,
        ticket.before.last_failure_at,
        ticket.count.failures,
        ticket.count.last_failure_at
    );
    let restored = store.client().execute(restore, parameters).await;

    restored.map(|_| ()).map_err(Error::Store)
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
