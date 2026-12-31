//! What a backup is, where a copy of it goes, and how an instance is started from one.
//!
//! Hiqlite takes the backups: at every [`Schedule`] each instance writes a consistent copy of
//! the store to `state_machine/backups` in its data directory, and the instance that leads
//! also sends an encrypted copy to the [`Bucket`] when there is one. This module holds the
//! settings of that work, and [`Source`], which names the backup a cluster is restored from.
//!
//! A backup is only useful together with the master key it was taken under: the key seals the
//! signing keys inside the store, and the copy in the bucket is encrypted with a key derived
//! from it.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use sha2::Digest;

use crate::config;

/// The settings of the backups of one instance.
///
/// # Examples
///
/// ```
/// use identity::backup;
///
/// let plan = backup::Plan::default();
///
/// assert_eq!(plan.schedule, backup::Schedule::default());
/// assert!(plan.bucket.is_none());
/// ```
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// When a backup is taken.
    pub schedule: Schedule,

    /// How long a backup is kept, on the instance and in the bucket.
    pub retention: Retention,

    /// Where the instance that leads sends an encrypted copy, or `None` to keep the backups
    /// on the instances only.
    pub bucket: Option<Bucket>,
}

/// How long a backup is kept: 7 days unless set.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use identity::backup;
///
/// assert_eq!(backup::Retention::default().0, Duration::from_hours(7 * 24));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention(pub Duration);

/// Keeps a week of backups.
impl Default for Retention {
    fn default() -> Self {
        Self(Duration::from_hours(7 * 24))
    }
}

/// Text that is not a schedule. [`Schedule`] says what one looks like.
///
/// # Examples
///
/// ```
/// use identity::backup;
///
/// assert!("every night".parse::<backup::Schedule>().is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("must be five cron fields, such as `30 2 * * *`")]
pub struct ScheduleError;

/// When backups are taken: the five fields of cron, which are minute, hour, day of the
/// month, month and day of the week. The clock is the one of the container, which is UTC in
/// the published image. Write a day of the week by its name, such as `Sun`.
///
/// The default is half past two every night.
///
/// # Examples
///
/// ```
/// use identity::backup;
///
/// let hourly: backup::Schedule = "0 * * * *".parse()?;
///
/// assert_ne!(hourly, backup::Schedule::default());
/// # Ok::<(), backup::ScheduleError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule(String);

/// Takes a backup every night.
impl Default for Schedule {
    fn default() -> Self {
        Self("30 2 * * *".to_owned())
    }
}

/// Parses the five fields of a cron schedule.
impl FromStr for Schedule {
    type Err = ScheduleError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let fields = text.split_whitespace().collect::<Vec<_>>();

        let is_cron =
            |character: char| character.is_ascii_alphanumeric() || "*/,-".contains(character);

        if fields.len() != 5
            || !text
                .split_whitespace()
                .all(|field| field.chars().all(is_cron))
        {
            return Err(ScheduleError);
        }

        Ok(Self(fields.join(" ")))
    }
}

/// A bucket of a service that speaks the protocol of S3, and the key that opens it.
///
/// # Examples
///
/// ```
/// use identity::backup;
///
/// let bucket = backup::Bucket::new("https://s3.eu-west-1.amazonaws.com", "backups")
///     .with_region("eu-west-1")
///     .with_key("AKIAEXAMPLE", "a secret key");
///
/// assert_eq!(bucket.name, "backups");
/// assert!(!format!("{bucket:?}").contains("a secret key"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Bucket {
    /// The address of the service, without the name of the bucket.
    pub endpoint: String,

    /// The name of the bucket.
    pub name: String,

    /// The region requests are signed for. Services without regions accept any.
    pub region: String,

    /// The public half of the access key.
    pub access_key: String,

    /// The secret half of the access key.
    pub secret_key: String,
}

/// Provides the ways to describe a bucket.
impl Bucket {
    /// Names a bucket of a service, in the region `us-east-1` and with no key.
    ///
    /// # Examples
    ///
    /// ```
    /// let bucket = identity::backup::Bucket::new("http://minio:9000", "backups");
    ///
    /// assert_eq!(bucket.region, "us-east-1");
    /// ```
    pub fn new(endpoint: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            name: name.into(),
            region: "us-east-1".to_owned(),
            access_key: String::new(),
            secret_key: String::new(),
        }
    }

    /// Sets the region requests are signed for.
    ///
    /// # Examples
    ///
    /// ```
    /// let bucket = identity::backup::Bucket::new("http://minio:9000", "backups")
    ///     .with_region("eu-west-1");
    ///
    /// assert_eq!(bucket.region, "eu-west-1");
    /// ```
    #[must_use]
    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = region.into();

        self
    }

    /// Sets the two halves of the access key.
    ///
    /// # Examples
    ///
    /// ```
    /// let bucket = identity::backup::Bucket::new("http://minio:9000", "backups")
    ///     .with_key("public", "secret");
    ///
    /// assert_eq!(bucket.access_key, "public");
    /// ```
    #[must_use]
    pub fn with_key(mut self, access: impl Into<String>, secret: impl Into<String>) -> Self {
        self.access_key = access.into();
        self.secret_key = secret.into();

        self
    }

    /// Returns the client Hiqlite sends backups with, or `None` when the endpoint is not an
    /// address.
    ///
    /// Nothing is sent yet. A bucket that cannot be reached must not keep an instance from
    /// starting, so the first backup is what finds out, and it logs the failure.
    ///
    /// The bucket is named in the path of a request, not in its host, because every service
    /// understands that and only some give each bucket a host.
    fn to_hiqlite(&self) -> Option<hiqlite::s3::S3Config> {
        let endpoint = url::Url::parse(&self.endpoint).ok()?;
        let credentials = hiqlite::s3::Credentials {
            access_key_id: hiqlite::s3::AccessKeyId(self.access_key.clone()),
            access_key_secret: hiqlite::s3::AccessKeySecret(self.secret_key.clone()),
        };
        let options = hiqlite::s3::BucketOptions {
            path_style: true,
            list_objects_v2: true,
        };
        let region = hiqlite::s3::Region(self.region.clone());
        let bucket = hiqlite::s3::Bucket::new(
            endpoint,
            self.name.clone(),
            region,
            credentials,
            Some(options),
        );

        Some(hiqlite::s3::S3Config {
            bucket: bucket.ok()?,
        })
    }
}

/// Prints the bucket without the secret half of its key.
impl fmt::Debug for Bucket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Bucket")
            .field("endpoint", &self.endpoint)
            .field("name", &self.name)
            .field("region", &self.region)
            .field("access_key", &self.access_key)
            .finish_non_exhaustive()
    }
}

/// Text that names no backup. [`Source`] says what a name looks like.
///
/// # Examples
///
/// ```
/// use identity::backup;
///
/// assert!("yesterday".parse::<backup::Source>().is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("must be `file:` and a path, or `s3:` and the name of an object in the bucket")]
pub struct SourceError;

/// The backup an instance starts from, in place of what its data directory holds.
///
/// Every instance of the cluster gets the same source and starts at the same time: node 1
/// applies the backup and the others drop their data and join it. An instance that already
/// restored a source ignores it at the next start, so a crash and a restart are harmless.
///
/// # Examples
///
/// ```
/// use identity::backup;
///
/// let source: backup::Source = "file:/restore/backup_node_1_1767225600.sqlite".parse()?;
///
/// assert!(matches!(source, backup::Source::File(_)));
/// # Ok::<(), backup::SourceError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A backup file at this path. Only node 1 reads it.
    File(String),

    /// The name of an object in the [`Bucket`].
    Object(String),
}

/// Parses `file:<path>` or `s3:<object>`.
impl FromStr for Source {
    type Err = SourceError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.split_once(':') {
            Some(("file", path)) if !path.is_empty() => Ok(Self::File(path.to_owned())),
            Some(("s3", object)) if !object.is_empty() => Ok(Self::Object(object.to_owned())),
            _ => Err(SourceError),
        }
    }
}

/// Provides the form of a source that the store takes.
impl Source {
    /// Returns what Hiqlite restores from.
    pub(crate) fn to_hiqlite(&self) -> hiqlite::BackupSource {
        match self {
            Self::File(path) => hiqlite::BackupSource::File(path.clone()),
            Self::Object(name) => hiqlite::BackupSource::S3(name.clone()),
        }
    }
}

/// Provides the settings of a plan in the form the store takes.
impl Plan {
    /// Writes the plan into the configuration of a store node.
    ///
    /// # Errors
    ///
    /// Returns the error of Hiqlite when a field of the schedule is out of its range.
    pub(crate) async fn apply(
        &self,
        node: &mut hiqlite::NodeConfig,
        master_key: &config::MasterKey,
    ) -> Result<(), hiqlite::Error> {
        // Hiqlite takes a schedule only as text of its own configuration format, so this
        // writes one with nothing else of use in it, and keeps the schedule it turns into.
        let text = format!(
            "secret_raft = \"unused\"\nsecret_api = \"unused\"\nbackup_cron = \"0 {}\"\nbackup_keep_for = \"{}s\"",
            self.schedule.0,
            self.retention.0.as_secs(),
        );
        let table = text.parse().unwrap_or_default();
        let keys = Some(encryption_keys(master_key));
        let parsed = hiqlite::NodeConfig::from_toml_table(table, "backup", None, keys).await?;

        node.backup_config = parsed.backup_config;
        node.backup_keep_for_local = self.retention.0;
        node.enc_keys = parsed.enc_keys;
        node.s3_config = self
            .bucket
            .as_ref()
            .and_then(Bucket::to_hiqlite)
            .map(std::sync::Arc::new);

        Ok(())
    }
}

/// The name that every key had in the copies of version 0.1. It stands for the first key, so
/// such a copy is restored with its own key as the first.
const OLD_KEY_ID: &str = "master-1";

/// Separates the key of the backups from every other use of the master key.
const KEY_CONTEXT: &[u8] = b"identity backup encryption v1";

/// Returns the keys that encrypt and open the copies in the bucket.
///
/// The key is derived from the master key, so there is no second secret to keep, and the
/// master key itself never goes to another cipher. The copy names the key it was made with,
/// so one of the other master key opens too.
fn encryption_keys(master_key: &config::MasterKey) -> hiqlite::s3::EncKeys {
    let first = derive(master_key.bytes());
    let name = name_of(&first);
    let other = master_key.other_bytes().map(derive);
    let mut enc_keys = vec![
        (name.clone(), first.clone()),
        (OLD_KEY_ID.to_owned(), first),
    ];

    enc_keys.extend(other.map(|key| (name_of(&key), key)));

    hiqlite::s3::EncKeys {
        enc_key_active: name,
        enc_keys,
    }
}

/// Derives the key of the copies from the bytes of a master key.
fn derive(master_key: &[u8; 32]) -> Vec<u8> {
    let mut hasher = sha2::Sha256::new();

    hasher.update(KEY_CONTEXT);
    hasher.update(master_key);

    hasher.finalize().to_vec()
}

/// Returns the name of a key: the start of its digest, which tells nothing about the key.
/// Hiqlite takes at most 20 characters.
fn name_of(key: &[u8]) -> String {
    let digest = sha2::Sha256::digest(key);
    let start = digest
        .iter()
        .take(8)
        .fold(0_u64, |start, byte| start << 8 | u64::from(*byte));

    format!("key-{start:016x}")
}
