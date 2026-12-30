//! Passwords: the rules a new one must meet, hashing, and checking one at login.
//!
//! - [`check`] is the policy of NIST SP 800-63B: length is what counts, there are no
//!   composition rules, and a password on the embedded list of common ones is refused.
//! - [`Hasher`] hashes with Argon2id into a PHC string, which carries its own salt and
//!   cost. Hashing is slow and memory-hungry on purpose, so it runs on the blocking pool
//!   and behind a semaphore: a burst of logins waits in line and cannot exhaust the
//!   memory of the instance.
//! - [`Hasher::verify`] costs one hash whether the user exists or not, so the time of a
//!   login says nothing about which addresses have an account.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use argon2::PasswordHasher;
use argon2::PasswordVerifier;

use crate::secret;

/// The shortest password accepted when it is the only factor: 15 characters, from NIST
/// SP 800-63B-4.
pub const MIN_LENGTH: usize = 15;

/// The shortest password accepted from a user who also has a second factor.
pub const MIN_LENGTH_WITH_SECOND_FACTOR: usize = 8;

/// The longest password accepted, in characters. NIST asks for at least 64. The limit
/// exists only so that one request cannot make the instance hash megabytes.
pub const MAX_LENGTH: usize = 256;

/// The embedded list of common passwords: one per line, lowercase, sorted. It is the
/// entries of at least eight characters of the `10k-most-common` list of the `SecLists`
/// project (MIT licence). Shorter ones can never pass the length rule.
const COMMON: &str = include_str!("../assets/common-passwords.txt");

/// The length of the random salt of a hash, in bytes: what the PHC string format
/// recommends.
const SALT_BYTES: usize = 16;

/// The result of hashing or verifying a password.
pub type Result<T> = std::result::Result<T, Error>;

/// Why a password could not be hashed or verified. A password that does not match is not
/// an error: see [`Verdict`].
///
/// # Examples
///
/// ```
/// use identity::password;
///
/// let error = password::Cost::new(1, 2, 1).unwrap_err();
///
/// assert!(matches!(error, password::Error::Cost(_)));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The cost parameters are outside what Argon2 accepts.
    #[error("the password hashing cost is not valid: {0}")]
    Cost(String),

    /// The system gave no random bytes for the salt.
    #[error("making a salt")]
    Salt(#[from] secret::Error),

    /// Argon2 failed, which with valid parameters means that memory ran out.
    #[error("hashing a password: {0}")]
    Hash(String),

    /// A stored hash is not a PHC string of Argon2.
    #[error("a stored password hash is malformed")]
    Malformed,

    /// The blocking task that hashes stopped before it finished.
    #[error("the password hashing task stopped")]
    Task(#[source] tokio::task::JoinError),
}

/// Why [`check`] refused a new password.
///
/// # Examples
///
/// ```
/// use identity::password;
///
/// let weakness = password::check("too short", false).unwrap_err();
///
/// assert_eq!(weakness, password::Weakness::TooShort(15));
/// assert_eq!(weakness.to_string(), "use at least 15 characters");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Weakness {
    /// The password has fewer characters than this minimum.
    TooShort(usize),

    /// The password has more than [`MAX_LENGTH`] characters.
    TooLong,

    /// The password is on the list of common passwords.
    Common,
}

/// Says what to do about it, in words for the person choosing the password.
impl fmt::Display for Weakness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort(minimum) => write!(formatter, "use at least {minimum} characters"),
            Self::TooLong => write!(formatter, "use at most {MAX_LENGTH} characters"),
            Self::Common => formatter.write_str("this password is too common, choose another"),
        }
    }
}

/// Checks a new password against the policy.
///
/// A password needs [`MIN_LENGTH`] characters, or [`MIN_LENGTH_WITH_SECOND_FACTOR`] when
/// the user has a second factor, and at most [`MAX_LENGTH`]. Characters are Unicode scalar
/// values, so every script and every emoji is welcome and counts as a person would count.
/// Nothing else is required: no digits, no symbols, no expiry.
///
/// # Errors
///
/// Returns the first [`Weakness`] found.
///
/// # Examples
///
/// ```
/// use identity::password;
///
/// assert!(password::check("correct horse battery staple", false).is_ok());
/// assert!(password::check("pässwörter-sind-toll", false).is_ok());
/// assert_eq!(password::check("Password1", true), Err(password::Weakness::Common));
/// ```
pub fn check(password: &str, has_second_factor: bool) -> std::result::Result<(), Weakness> {
    let length = password.chars().count();
    let minimum = min_length(has_second_factor);

    if length < minimum {
        return Err(Weakness::TooShort(minimum));
    }

    if length > MAX_LENGTH {
        return Err(Weakness::TooLong);
    }

    if is_common(password) {
        return Err(Weakness::Common);
    }

    Ok(())
}

/// Returns the fewest characters a password may have: [`MIN_LENGTH`], or
/// [`MIN_LENGTH_WITH_SECOND_FACTOR`] for a user whose logins need a code too.
///
/// # Examples
///
/// ```
/// use identity::password;
///
/// assert_eq!(password::min_length(false), 15);
/// assert_eq!(password::min_length(true), 8);
/// ```
pub fn min_length(has_second_factor: bool) -> usize {
    if has_second_factor {
        MIN_LENGTH_WITH_SECOND_FACTOR
    } else {
        MIN_LENGTH
    }
}

/// Tells whether a password is on the embedded list, whatever its case.
fn is_common(password: &str) -> bool {
    let lowered = password.to_lowercase();
    let entries: Vec<&str> = COMMON.lines().collect();

    entries.binary_search(&lowered.as_str()).is_ok()
}

/// How much work one hash is: the three cost parameters of Argon2id.
///
/// The default is the first choice of the OWASP password storage cheat sheet: 19 MiB of
/// memory, 2 passes, 1 thread. A stored hash made with less is reported by
/// [`Hasher::verify`], so that raising the cost upgrades every user at their next login.
///
/// # Examples
///
/// ```
/// use identity::password;
///
/// let cost = password::Cost::default();
///
/// assert_eq!(cost.memory_kib(), 19_456);
/// assert_eq!(cost.iterations(), 2);
/// assert_eq!(cost.parallelism(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cost(argon2::Params);

/// Provides the OWASP default.
impl Default for Cost {
    fn default() -> Self {
        Self(argon2::Params::default())
    }
}

/// Provides the constructor and the three parameters.
impl Cost {
    /// Builds a cost from the memory in KiB, the number of passes and the number of
    /// threads.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Cost`] when Argon2 refuses the values, such as less than 8 KiB of
    /// memory for each thread.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::password;
    ///
    /// let heavier = password::Cost::new(64 * 1024, 3, 1)?;
    ///
    /// assert_eq!(heavier.memory_kib(), 65_536);
    /// # Ok::<(), password::Error>(())
    /// ```
    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self> {
        let params = argon2::Params::new(memory_kib, iterations, parallelism, None);

        params
            .map(Self)
            .map_err(|error| Error::Cost(error.to_string()))
    }

    /// Returns the memory one hash uses, in KiB.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::password::Cost::default().memory_kib(), 19_456);
    /// ```
    pub fn memory_kib(&self) -> u32 {
        self.0.m_cost()
    }

    /// Returns the number of passes over the memory.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::password::Cost::default().iterations(), 2);
    /// ```
    pub fn iterations(&self) -> u32 {
        self.0.t_cost()
    }

    /// Returns the number of threads one hash is computed for.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::password::Cost::default().parallelism(), 1);
    /// ```
    pub fn parallelism(&self) -> u32 {
        self.0.p_cost()
    }

    /// Tells whether a hash made with `other` took less work than this cost asks for.
    fn exceeds(&self, other: &argon2::Params) -> bool {
        let weaker_memory = other.m_cost() < self.memory_kib();
        let weaker_time = other.t_cost() < self.iterations();

        weaker_memory || weaker_time || other.p_cost() != self.parallelism()
    }
}

/// What [`Hasher::verify`] found.
///
/// # Examples
///
/// ```
/// use identity::password;
///
/// assert!(password::Verdict::MatchNeedsRehash.is_match());
/// assert!(!password::Verdict::Mismatch.is_match());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The password is the right one.
    Match,

    /// The password is the right one, and its stored hash was made with a weaker cost or
    /// an older algorithm. The caller hashes the password again and stores the result.
    MatchNeedsRehash,

    /// The password is wrong, or there was no hash to compare it with.
    Mismatch,
}

/// Provides the one question most callers ask.
impl Verdict {
    /// Tells whether the password is the right one.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(identity::password::Verdict::Match.is_match());
    /// ```
    pub fn is_match(self) -> bool {
        self != Self::Mismatch
    }
}

/// Hashes and verifies passwords, a bounded number at a time.
///
/// A clone shares the limit. One hasher lives in the state of the server.
///
/// # Examples
///
/// ```
/// # tokio::runtime::Runtime::new().unwrap().block_on(async {
/// use identity::password;
///
/// let hasher = password::Hasher::new(password::Cost::new(8, 1, 1)?);
/// let hash = hasher.hash("correct horse battery staple").await?;
///
/// assert!(hash.starts_with("$argon2id$v=19$m=8,t=1,p=1$"));
/// assert!(hasher.verify("correct horse battery staple", Some(&hash)).await?.is_match());
/// assert!(!hasher.verify("another password", Some(&hash)).await?.is_match());
/// # Ok::<(), password::Error>(())
/// # }).unwrap();
/// ```
#[derive(Debug, Clone)]
pub struct Hasher {
    /// The cost of a new hash.
    cost: Cost,

    /// One permit for each hash that may run at once.
    permits: Arc<tokio::sync::Semaphore>,

    /// How many hashes are running right now.
    running: Arc<AtomicUsize>,

    /// A hash of a random password, made at the first login of an unknown user and
    /// verified against in place of the hash that user does not have.
    decoy: Arc<tokio::sync::OnceCell<String>>,
}

/// Provides creation, hashing and verifying.
impl Hasher {
    /// Creates a hasher that runs as many hashes at once as the machine has CPUs. More
    /// would not finish sooner, and each one holds its memory while it waits for a core.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::password;
    ///
    /// let hasher = password::Hasher::new(password::Cost::default());
    ///
    /// assert_eq!(hasher.running(), 0);
    /// ```
    pub fn new(cost: Cost) -> Self {
        let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);

        Self {
            cost,
            permits: Arc::new(tokio::sync::Semaphore::new(cpus)),
            running: Arc::new(AtomicUsize::new(0)),
            decoy: Arc::new(tokio::sync::OnceCell::new()),
        }
    }

    /// Replaces the number of hashes that may run at once.
    ///
    /// # Examples
    ///
    /// ```
    /// use identity::password;
    ///
    /// let hasher = password::Hasher::new(password::Cost::default()).with_concurrency(2);
    /// # let _ = hasher;
    /// ```
    #[must_use]
    pub fn with_concurrency(mut self, hashes: usize) -> Self {
        self.permits = Arc::new(tokio::sync::Semaphore::new(hashes.max(1)));

        self
    }

    /// Returns how many hashes are being computed at this moment.
    ///
    /// # Examples
    ///
    /// ```
    /// let hasher = identity::password::Hasher::new(identity::password::Cost::default());
    ///
    /// assert_eq!(hasher.running(), 0);
    /// ```
    pub fn running(&self) -> usize {
        self.running.load(Ordering::Relaxed)
    }

    /// Hashes a password with a new random salt and returns the PHC string to store.
    ///
    /// The policy is not applied here: [`check`] comes first, where a password is chosen.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Salt`] when the system has no randomness, [`Error::Hash`] when
    /// Argon2 fails, and [`Error::Task`] when the blocking task is cancelled.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(hasher: &identity::password::Hasher) -> Result<(), identity::password::Error> {
    /// let hash = hasher.hash("correct horse battery staple").await?;
    /// # let _ = hash;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn hash(&self, password: &str) -> Result<String> {
        let mut salt = [0_u8; SALT_BYTES];

        secret::random(&mut salt)?;

        let params = self.cost.0.clone();
        let password = zeroize::Zeroizing::new(password.to_owned());

        self.work(move || {
            let argon2 =
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
            let hashed = argon2.hash_password_with_salt(password.as_bytes(), &salt);

            hashed
                .map(|hash| hash.to_string())
                .map_err(|error| Error::Hash(error.to_string()))
        })
        .await
    }

    /// Checks a password against the stored hash of a user.
    ///
    /// `stored` is `None` for a user who does not exist or has no password. The password
    /// is then checked against a decoy hash, so the call costs the same and the verdict
    /// is [`Verdict::Mismatch`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Malformed`] when the stored hash is not a PHC string of Argon2,
    /// and the errors of [`Hasher::hash`] when the decoy cannot be made.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(hasher: &identity::password::Hasher, stored: Option<&str>)
    /// # -> Result<(), identity::password::Error> {
    /// use identity::password;
    ///
    /// match hasher.verify("what the user typed", stored).await? {
    ///     password::Verdict::Match => println!("signed in"),
    ///     password::Verdict::MatchNeedsRehash => println!("signed in, and the hash is upgraded"),
    ///     password::Verdict::Mismatch => println!("refused"),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn verify(&self, password: &str, stored: Option<&str>) -> Result<Verdict> {
        let Some(stored) = stored else {
            let decoy = self
                .decoy
                .get_or_try_init(|| self.make_decoy())
                .await?
                .clone();

            self.compare(password, decoy).await?;

            return Ok(Verdict::Mismatch);
        };

        let matched = self.compare(password, stored.to_owned()).await?;

        Ok(match matched {
            Some(true) => Verdict::MatchNeedsRehash,
            Some(false) => Verdict::Match,
            None => Verdict::Mismatch,
        })
    }

    /// Hashes a random password nobody knows, to stand in for a missing hash.
    async fn make_decoy(&self) -> Result<String> {
        let unknown = secret::Token::generate()?;

        self.hash(unknown.expose()).await
    }

    /// Compares a password with a PHC string. Returns `None` when they differ, and
    /// otherwise whether the hash is weaker than the cost of this hasher.
    async fn compare(&self, password: &str, stored: String) -> Result<Option<bool>> {
        let cost = self.cost.clone();
        let password = zeroize::Zeroizing::new(password.to_owned());

        self.work(move || {
            let hash = argon2::PasswordHash::new(&stored).map_err(|_| Error::Malformed)?;
            let params = argon2::Params::try_from(&hash).map_err(|_| Error::Malformed)?;
            let outdated = hash.algorithm.as_str() != "argon2id" || cost.exceeds(&params);

            // The verifier reads the algorithm and the cost from the hash itself.
            let verified = argon2::Argon2::default().verify_password(password.as_bytes(), &hash);

            Ok(verified.is_ok().then_some(outdated))
        })
        .await
    }

    /// Runs one hash computation on the blocking pool, once a permit is free.
    async fn work<T: Send + 'static>(
        &self,
        compute: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        // The semaphore is never closed, so acquiring only fails if that changes.
        let permit = self.permits.clone().acquire_owned().await;
        let running = self.running.clone();

        let task = tokio::task::spawn_blocking(move || {
            running.fetch_add(1, Ordering::Relaxed);

            let outcome = compute();

            running.fetch_sub(1, Ordering::Relaxed);
            drop(permit);

            outcome
        });

        task.await.map_err(Error::Task)?
    }
}
