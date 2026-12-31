//! Changing the master key: sealing everything in the store again with the new one.
//!
//! While the settings have [`config::OTHER_MASTER_KEY`], every instance opens values of both
//! keys and seals with the first. The instance that leads walks through [`COLUMNS`] and seals
//! again what only the other key opens. It does so at every interval of the cleanup, because an
//! instance that was not restarted yet still seals with the key it has.
//!
//! Once a walk finds nothing after the last instance was restarted, the store does not need
//! the other key any more. The metric `identity_values_under_other_key` says so.

use std::time::Duration;

use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::config;
use crate::event;
use crate::key;
use crate::provider;
use crate::secret;
use crate::store;
use crate::totp;
use crate::webhook;

/// How many values are read, and written in one entry of the log, at a time. A login that
/// arrives meanwhile waits for one batch at most.
const BATCH: i64 = 200;

/// Why the values could not all be sealed again.
///
/// # Examples
///
/// ```
/// use identity::reseal;
/// use identity::secret;
///
/// let error = reseal::Error::from(secret::Error::Seal);
///
/// assert!(matches!(error, reseal::Error::Secret(_)));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A value could not be sealed.
    #[error(transparent)]
    Secret(#[from] secret::Error),

    /// The store refused a statement or could not be reached.
    #[error("sealing the values of the store again")]
    Store(#[source] hiqlite::Error),
}

/// The result of a function of this module.
pub type Result<T> = std::result::Result<T, Error>;

/// A column that holds sealed values.
struct Column {
    /// Its table and its name, as `table.column`.
    name: &'static str,

    /// Reads a page of `id` and `sealed` after an id, in the order of the ids.
    select: &'static str,

    /// Replaces the value of a row, while it still is the one that was read.
    update: &'static str,

    /// Returns the context that the value of a row is sealed under.
    context: fn(&str) -> String,
}

/// Every column that holds sealed values. A test fails when the schema has one that is not
/// here, because a value that is left out is lost with the old key.
const COLUMNS: [Column; 5] = [
    Column {
        name: "signing_keys.sealed_private_key",
        select: sql!(
            "SELECT id, sealed_private_key AS sealed FROM signing_keys
            WHERE id > ?1 ORDER BY id LIMIT ?2"
        ),
        update: sql!(
            "UPDATE signing_keys SET sealed_private_key = ?3
            WHERE id = ?1 AND sealed_private_key = ?2"
        ),
        context: key::seal_context,
    },
    Column {
        name: "totp_factors.sealed_secret",
        select: sql!(
            "SELECT user_id AS id, sealed_secret AS sealed FROM totp_factors
            WHERE user_id > ?1 ORDER BY user_id LIMIT ?2"
        ),
        update: sql!(
            "UPDATE totp_factors SET sealed_secret = ?3 WHERE user_id = ?1 AND sealed_secret = ?2"
        ),
        context: totp::context,
    },
    Column {
        name: "providers.sealed_client_secret",
        select: sql!(
            "SELECT id, sealed_client_secret AS sealed FROM providers
            WHERE id > ?1 ORDER BY id LIMIT ?2"
        ),
        update: sql!(
            "UPDATE providers SET sealed_client_secret = ?3
            WHERE id = ?1 AND sealed_client_secret = ?2"
        ),
        context: provider::seal_context,
    },
    Column {
        name: "webhooks.sealed_secret",
        select: sql!(
            "SELECT id, sealed_secret AS sealed FROM webhooks
            WHERE id > ?1 ORDER BY id LIMIT ?2"
        ),
        update: sql!("UPDATE webhooks SET sealed_secret = ?3 WHERE id = ?1 AND sealed_secret = ?2"),
        context: webhook::seal_context,
    },
    Column {
        name: "webhooks.sealed_old_secret",
        select: sql!(
            "SELECT id, sealed_old_secret AS sealed FROM webhooks
            WHERE id > ?1 AND sealed_old_secret IS NOT NULL ORDER BY id LIMIT ?2"
        ),
        update: sql!(
            "UPDATE webhooks SET sealed_old_secret = ?3 WHERE id = ?1 AND sealed_old_secret = ?2"
        ),
        context: webhook::seal_context,
    },
];

/// Returns the columns that are sealed again, as `table.column`.
///
/// # Examples
///
/// ```
/// let mut columns = identity::reseal::columns();
///
/// assert!(columns.any(|column| column == "totp_factors.sealed_secret"));
/// ```
pub fn columns() -> impl Iterator<Item = &'static str> {
    COLUMNS.iter().map(|column| column.name)
}

/// A sealed value and the id of its row.
struct Value {
    /// The id of the row.
    id: String,

    /// The value.
    sealed: Vec<u8>,
}

/// Reads a value from a row of `id, sealed`.
impl From<&mut hiqlite::Row<'_>> for Value {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            sealed: row.get("sealed"),
        }
    }
}

/// What a walk through the store found.
///
/// # Examples
///
/// ```
/// assert_eq!(identity::reseal::Found::default().under_other_key, 0);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Found {
    /// The values that only the other key opened. They were sealed again.
    pub under_other_key: usize,

    /// The values that neither key opens. They stay as they are.
    pub under_neither: usize,
}

/// Seals everything again that only the other master key opens.
///
/// A value that changes at the same moment keeps the change. Without another key in the
/// settings there is nothing to look for.
///
/// # Errors
///
/// Returns [`Error::Store`] when a statement fails, and [`Error::Secret`] when the system has
/// no randomness. What was sealed before stays so.
///
/// # Examples
///
/// ```no_run
/// # async fn run(store: &identity::store::Store, settings: &identity::config::Settings)
/// # -> Result<(), identity::reseal::Error> {
/// let found = identity::reseal::run_once(store, &settings.master_key).await?;
///
/// println!("{} values are under the new key now", found.under_other_key);
/// # Ok(())
/// # }
/// ```
pub async fn run_once(store: &store::Store, master_key: &config::MasterKey) -> Result<Found> {
    let mut found = Found::default();

    if !master_key.has_other() {
        return Ok(found);
    }

    for column in &COLUMNS {
        let mut after = String::new();

        while let Some(last) = walk(store, master_key, column, after, &mut found).await? {
            after = last;
        }
    }

    Ok(found)
}

/// Goes through one page of a column. Returns the last id of it, or `None` after the last
/// page.
async fn walk(
    store: &store::Store,
    master_key: &config::MasterKey,
    column: &Column,
    after: String,
    found: &mut Found,
) -> Result<Option<String>> {
    let page: Vec<Value> = store
        .client()
        .query_map(column.select, params!(after, BATCH))
        .await
        .map_err(Error::Store)?;

    let mut batch = Vec::new();

    for value in &page {
        let context = (column.context)(&value.id);

        if secret::opens_first(master_key, &context, &value.sealed) {
            continue;
        }

        let Ok(opened) = secret::open(master_key, &context, &value.sealed) else {
            tracing::warn!(column = column.name, id = %value.id, "neither master key opens this value");
            found.under_neither += 1;

            continue;
        };

        let sealed = secret::seal(master_key, &context, opened.expose())?;
        let parameters = params!(value.id.clone(), value.sealed.clone(), sealed);

        batch.push((column.update, parameters));
    }

    found.under_other_key += batch.len();

    if !batch.is_empty() {
        let outcomes = store.client().txn(batch).await.map_err(Error::Store)?;

        for outcome in outcomes {
            outcome.map_err(Error::Store)?;
        }
    }

    let is_full = i64::try_from(page.len()).is_ok_and(|length| length == BATCH);

    Ok(page
        .into_iter()
        .next_back()
        .map(|value| value.id)
        .filter(|_| is_full))
}

/// Runs [`run_once`] on the instance that leads, at the interval of the cleanup, for as long
/// as the future is polled. Without another key it ends at once.
///
/// # Examples
///
/// ```no_run
/// # async fn run(state: &identity::server::State) {
/// identity::reseal::keep_resealing(state).await;
/// # }
/// ```
pub async fn keep_resealing(state: &crate::server::State) {
    let (store, settings) = (state.store(), state.settings());

    if !settings.master_key.has_other() {
        return;
    }

    let mut turns = tokio::time::interval(settings.cleanup_interval.max(Duration::from_millis(1)));

    turns.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        turns.tick().await;

        if !store.is_leader().await {
            state.metrics().set_under_other_key(None);

            continue;
        }

        match run_once(store, &settings.master_key).await {
            Ok(found) => report(state, found).await,
            Err(error) => {
                tracing::warn!(error = %error, cause = ?std::error::Error::source(&error), "sealing with the new master key failed, trying again later");
            }
        }
    }
}

/// Tells the operator what a walk found: in the log, in the metrics and in the audit log.
async fn report(state: &crate::server::State, found: Found) {
    state.metrics().set_under_other_key(Some(found));

    if found.under_other_key == 0 {
        tracing::info!(
            under_neither = found.under_neither,
            "no value needs the other master key",
        );

        return;
    }

    tracing::info!(
        values = found.under_other_key,
        "sealed values again with the new master key",
    );

    let entry =
        event::Entry::new(event::Kind::SecretsResealed).detail("values", found.under_other_key);

    event::record(state.store(), entry).await;
}
