//! The queue of calls to other servers, which are made even when that server, or one of our
//! instances, is down for a while.
//!
//! A call that is still to be made is a row of `deliveries`. [`keep_delivering`] runs on every
//! instance, and only the one that leads the cluster makes calls. It claims a few rows by
//! moving their next try ahead, and makes their calls at once. When the leader stops in the
//! middle, the next one finds the same rows once that time has passed. So a call can be made
//! twice, and every [`Kind`] has something that the receiver knows a repeated one by.
//!
//! A row says what the call is about and not what it says. The request is made for each try,
//! by [`request_for`], so nothing in the table is a secret or can be out of date.
//!
//! [`verdict`] says what an answer means, and [`pause`] how long to wait after a failure.

use std::collections::HashMap;
use std::time::Duration;

use axum::http;
use hiqlite::macros::params;
use hiqlite::macros::sql;

use crate::logout;
use crate::metric;
use crate::outbound;
use crate::server;
use crate::store;
use crate::webhook;

/// How often the queue is looked at.
const INTERVAL: Duration = Duration::from_secs(1);

/// How many calls are made at once.
const AT_ONCE: usize = 16;

/// How many of them go to the same receiver, so that a slow one leaves room for the others.
const AT_ONCE_TO_ONE: usize = 4;

/// How long a call that was started stays with the instance that did, in seconds. It is well
/// over [`outbound::TIMEOUT`].
const LEASE: i64 = 60;

/// The wait after the first failure, in seconds. It doubles with each one that follows.
const FIRST_PAUSE: i64 = 10;

/// The longest wait that a failure leads to, in seconds.
const LONGEST_PAUSE: i64 = 15 * 60;

/// The largest answer that is read. Nothing in it is used.
const LARGEST_ANSWER: usize = 64 * 1024;

/// Everything that can go wrong with the queue itself.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store could not be read or written.
    #[error("reading or writing the queue of calls")]
    Store(#[source] hiqlite::Error),

    /// A webhook whose receiver is gone could not be turned off.
    #[error("turning off a webhook")]
    Webhook(#[from] webhook::Error),
}

/// The result of an operation on the queue.
pub type Result<T> = std::result::Result<T, Error>;

/// What a call is for.
///
/// # Examples
///
/// ```
/// use identity::deliver;
///
/// assert_eq!(deliver::Kind::parse("logout"), Some(deliver::Kind::Logout));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A client hears that a session has ended. It knows a repeated one by the `sid`.
    Logout,

    /// A webhook hears of an event. It knows a repeated one by the id of the event.
    Webhook,
}

/// Provides what differs between the kinds.
impl Kind {
    /// Every kind.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(identity::deliver::Kind::ALL.contains(&identity::deliver::Kind::Logout));
    /// ```
    pub const ALL: [Self; 2] = [Self::Logout, Self::Webhook];

    /// Returns the name in the store and in the metrics.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::deliver::Kind::Logout.as_str(), "logout");
    /// ```
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Logout => "logout",
            Self::Webhook => "webhook",
        }
    }

    /// Reads the name in the store.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(identity::deliver::Kind::parse("pigeon"), None);
    /// ```
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }

    /// Returns how long a call is tried for, in seconds.
    fn patience(self) -> i64 {
        match self {
            Self::Logout => 60 * 60,
            Self::Webhook => 24 * 60 * 60,
        }
    }

    /// Returns the one status that says never to try again.
    fn refusal(self) -> http::StatusCode {
        match self {
            // `OpenID` Connect Back-Channel Logout, section 2.8.
            Self::Logout => http::StatusCode::BAD_REQUEST,
            // Standard Webhooks: the receiver is gone for good.
            Self::Webhook => http::StatusCode::GONE,
        }
    }
}

/// A call that is being made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Delivery {
    /// The id of its row.
    id: String,

    /// What it is for, by name.
    kind: String,

    /// The id of whom it is for.
    pub(crate) receiver: String,

    /// What it is about.
    pub(crate) subject: String,

    /// The user it is about.
    pub(crate) user_id: Option<String>,

    /// How many times it was started, this one included.
    tries: i64,

    /// When it was tried first.
    first_try_at: i64,
}

/// Reads a claimed row.
impl From<&mut hiqlite::Row<'_>> for Delivery {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            kind: row.get("kind"),
            receiver: row.get("receiver"),
            subject: row.get("subject"),
            user_id: row.get("user_id"),
            tries: row.get("tries"),
            first_try_at: row.get("first_try_at"),
        }
    }
}

/// What an answer means for a call.
///
/// # Examples
///
/// ```
/// assert_ne!(identity::deliver::Verdict::Done, identity::deliver::Verdict::GiveUp);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The receiver took it.
    Done,

    /// Trying again would not help.
    GiveUp,

    /// It is tried again, after this many seconds at least when the receiver asked for a wait.
    Retry(Option<i64>),
}

/// Says what the answer of a receiver means.
///
/// # Examples
///
/// ```
/// use axum::http;
/// use identity::deliver;
///
/// let headers = http::HeaderMap::new();
/// let refused = deliver::verdict(deliver::Kind::Logout, http::StatusCode::BAD_REQUEST, &headers);
///
/// assert_eq!(refused, deliver::Verdict::GiveUp);
/// ```
pub fn verdict(kind: Kind, status: http::StatusCode, headers: &http::HeaderMap) -> Verdict {
    if status.is_success() {
        return Verdict::Done;
    }

    if status == kind.refusal() {
        return Verdict::GiveUp;
    }

    let asked = headers
        .get(http::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.parse().ok());

    Verdict::Retry(asked)
}

/// Returns how many seconds to wait after the failure number `tries`. `chance` moves it by up
/// to a quarter either way, so that calls that failed together do not come back together.
///
/// # Examples
///
/// ```
/// use identity::deliver;
///
/// // In the middle of the range of `chance` the wait is not moved.
/// assert_eq!(deliver::pause(1, 128), 10);
/// assert_eq!(deliver::pause(2, 128), 20);
/// assert_eq!(deliver::pause(50, 128), 15 * 60);
/// ```
pub fn pause(tries: i64, chance: u8) -> i64 {
    let doublings = u32::try_from(tries.clamp(1, 20) - 1).unwrap_or_default();
    let wait = (FIRST_PAUSE << doublings).min(LONGEST_PAUSE);

    wait + wait * (i64::from(chance) - 128) / 512
}

/// Makes the calls that are due, for as long as it is polled, on the instance that leads the
/// cluster. It never returns: the caller stops it by dropping it.
///
/// # Examples
///
/// ```no_run
/// # async fn run(state: identity::server::State) {
/// tokio::spawn(async move { identity::deliver::keep_delivering(&state).await });
/// # }
/// ```
pub async fn keep_delivering(state: &server::State) {
    let mut turns = tokio::time::interval(INTERVAL);
    let mut calls = Calls::default();

    // A turn that was missed is not made up for: the next one finds everything that is due.
    turns.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        // A call that ends makes room for the next one, without waiting for the turn.
        let is_turn = tokio::select! {
            _ = turns.tick() => true,
            Some(()) = calls.next() => false,
        };

        if !state.store().is_leader().await {
            state.metrics().set_waiting(None);

            continue;
        }

        // Counting reads every row, so it is not done after each call.
        if is_turn {
            measure(state).await;
        }

        if let Err(error) = calls.start_due(state).await {
            tracing::warn!(error = %error, cause = ?std::error::Error::source(&error), "looking for calls to make failed, trying again");
        }
    }
}

/// Counts the calls that wait, for the metrics. A failure leaves the counts from before.
async fn measure(state: &server::State) {
    match count_waiting(state.store()).await {
        Ok(waiting) => state.metrics().set_waiting(Some(waiting)),
        Err(error) => {
            tracing::warn!(error = %error, cause = ?std::error::Error::source(&error), "counting the calls that wait failed");
        }
    }
}

/// The calls that this instance makes right now.
#[derive(Default)]
struct Calls {
    /// The calls.
    running: tokio::task::JoinSet<()>,

    /// The receiver of each of them.
    receivers: HashMap<tokio::task::Id, String>,
}

/// Provides starting calls and waiting for them.
impl Calls {
    /// Waits for a call to end, or returns `None` when there is none.
    async fn next(&mut self) -> Option<()> {
        let ended = match self.running.join_next_with_id().await? {
            Ok((id, ())) => id,
            // It panicked, so its row comes back once the lease is over.
            Err(error) => error.id(),
        };

        self.receivers.remove(&ended);

        Some(())
    }

    /// Starts as many of the calls that are due as there is room for.
    async fn start_due(&mut self, state: &server::State) -> Result<()> {
        if self.running.len() >= AT_ONCE {
            return Ok(());
        }

        let now = store::now();

        let chosen = self.choose(&find_due(state.store(), now).await?);

        if chosen.is_empty() {
            return Ok(());
        }

        for delivery in claim(state.store(), &chosen, now).await? {
            let receiver = delivery.receiver.clone();
            let state = state.clone();
            let task = self
                .running
                .spawn(async move { attempt(&state, delivery).await });

            self.receivers.insert(task.id(), receiver);
        }

        Ok(())
    }

    /// Picks the calls to start out of those that are due, and returns their ids.
    fn choose(&self, due: &[Due]) -> Vec<String> {
        let mut counts: HashMap<&str, usize> = HashMap::new();
        let mut chosen = Vec::new();

        for receiver in self.receivers.values() {
            *counts.entry(receiver).or_default() += 1;
        }

        for one in due {
            let count = counts.entry(&one.receiver).or_default();

            if self.running.len() + chosen.len() < AT_ONCE && *count < AT_ONCE_TO_ONE {
                *count += 1;
                chosen.push(one.id.clone());
            }
        }

        chosen
    }
}

/// How many calls wait, for the metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Waiting {
    /// How many there are, the ones that are being made included.
    pub(crate) count: i64,

    /// When the one that has failed for the longest was tried first.
    pub(crate) oldest_try_at: Option<i64>,
}

/// Reads the counts.
impl From<&mut hiqlite::Row<'_>> for Waiting {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            count: row.get("count"),
            oldest_try_at: row.get("oldest_try_at"),
        }
    }
}

/// A call that is due, before it is claimed.
struct Due {
    /// The id of its row.
    id: String,

    /// Whom it is for.
    receiver: String,
}

/// Reads the two columns.
impl From<&mut hiqlite::Row<'_>> for Due {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self {
            id: row.get("id"),
            receiver: row.get("receiver"),
        }
    }
}

/// Returns the names of the kinds that this version makes, as a JSON list. During an update the
/// store can have others.
fn known_kinds() -> String {
    serde_json::json!(Kind::ALL.map(Kind::as_str)).to_string()
}

/// Counts the calls that wait. It reads the copy of this instance, so an idle one costs the
/// cluster nothing.
async fn count_waiting(store: &store::Store) -> Result<Waiting> {
    let query = sql!(
        "SELECT count(*) AS count, min(first_try_at) AS oldest_try_at FROM deliveries
        WHERE kind IN (SELECT value FROM json_each(?1))"
    );
    let read = store
        .client()
        .query_map_one(query, params!(known_kinds()))
        .await;

    read.map_err(Error::Store)
}

/// Finds the calls that are due, the ones that wait for longest first. No receiver has more
/// than it can use, so that one with thousands does not hide the others. It goes from one receiver
/// to the next in the index, so it takes no longer when thousands wait.
async fn find_due(store: &store::Store, now: i64) -> Result<Vec<Due>> {
    let query = sql!(
        "WITH RECURSIVE receivers (id) AS (
            SELECT min(receiver) FROM deliveries
            UNION ALL
            SELECT (SELECT min(receiver) FROM deliveries WHERE receiver > receivers.id)
            FROM receivers WHERE receivers.id IS NOT NULL
        )
        SELECT deliveries.id, deliveries.receiver FROM receivers
        JOIN deliveries ON deliveries.id IN (
            SELECT next.id FROM deliveries AS next
            WHERE next.receiver = receivers.id AND next.next_try_at <= ?1
                AND next.kind IN (SELECT value FROM json_each(?2))
            ORDER BY next.next_try_at, next.id LIMIT ?3
        )
        ORDER BY deliveries.next_try_at, deliveries.id LIMIT ?4"
    );
    let each = i64::try_from(AT_ONCE_TO_ONE).unwrap_or(i64::MAX);
    // Enough to fill every place when all that run now go to receivers of their own.
    let most = i64::try_from(AT_ONCE * (AT_ONCE_TO_ONE + 1)).unwrap_or(i64::MAX);
    let parameters = params!(now, known_kinds(), each, most);
    let read = store.client().query_map(query, parameters).await;

    read.map_err(Error::Store)
}

/// Takes calls for this instance, by moving their next try to the end of the lease. One that
/// another instance took in the meantime is left out.
async fn claim(store: &store::Store, ids: &[String], now: i64) -> Result<Vec<Delivery>> {
    let update = sql!(
        "UPDATE deliveries
        SET tries = tries + 1, first_try_at = coalesce(first_try_at, ?2), next_try_at = ?3
        WHERE id IN (SELECT value FROM json_each(?1)) AND next_try_at <= ?2
        RETURNING id, kind, receiver, subject, user_id, tries, first_try_at"
    );
    let ids = serde_json::json!(ids).to_string();
    let rows: Vec<std::result::Result<Delivery, hiqlite::Error>> = store
        .client()
        .execute_returning_map(update, params!(ids, now, now + LEASE))
        .await
        .map_err(Error::Store)?;

    rows.into_iter()
        .collect::<std::result::Result<_, _>>()
        .map_err(Error::Store)
}

/// Makes one call, and writes down what became of it.
async fn attempt(state: &server::State, delivery: Delivery) {
    // `claim` only takes the kinds that this version knows.
    let Some(kind) = Kind::parse(&delivery.kind) else {
        return;
    };

    let outcome = call(state, kind, &delivery).await;

    if let Err(error) = settle(state, kind, &delivery, outcome).await {
        // The row comes back once the lease is over, and the call is made again.
        tracing::warn!(error = %error, cause = ?std::error::Error::source(&error), id = delivery.id, "a call was made and could not be noted");
    }
}

/// What came of a call.
struct Outcome {
    /// What it means for the call.
    verdict: Verdict,

    /// The status of the answer, or `None` when there was none.
    status: Option<http::StatusCode>,
}

/// Provides the outcome without an answer.
impl Outcome {
    /// Says what it means that nobody answered.
    fn unanswered(verdict: Verdict) -> Self {
        Self {
            verdict,
            status: None,
        }
    }
}

/// Makes a call and says what its answer means. A call that has nobody to go to any more is
/// done.
async fn call(state: &server::State, kind: Kind, delivery: &Delivery) -> Outcome {
    let request = match request_for(state, kind, delivery).await {
        Ok(Some(request)) => request,
        Ok(None) => return Outcome::unanswered(Verdict::Done),
        Err(error) => {
            tracing::warn!(error = %error, cause = ?std::error::Error::source(&*error), id = delivery.id, "a call could not be prepared");

            return Outcome::unanswered(Verdict::Retry(None));
        }
    };

    match state.outbound().send(request.largest(LARGEST_ANSWER)).await {
        Ok(answer) => Outcome {
            verdict: verdict(kind, answer.status, &answer.headers),
            status: Some(answer.status),
        },
        Err(error) => {
            tracing::info!(error = %error, cause = ?std::error::Error::source(&error), id = delivery.id, "a call failed");

            Outcome::unanswered(Verdict::Retry(None))
        }
    }
}

/// Makes the request of a call from what is true now, or returns `None` when it has nobody to go
/// to any more.
async fn request_for(
    state: &server::State,
    kind: Kind,
    delivery: &Delivery,
) -> std::result::Result<Option<outbound::Request>, Box<dyn std::error::Error + Send + Sync>> {
    match kind {
        Kind::Logout => Ok(logout::notice(state, delivery).await?),
        Kind::Webhook => webhook::request(state, delivery).await,
    }
}

/// Removes a call that is over, or sets the time of its next try.
async fn settle(
    state: &server::State,
    kind: Kind,
    delivery: &Delivery,
    outcome: Outcome,
) -> Result<()> {
    let next = match outcome.verdict {
        Verdict::Done => {
            state.metrics().count_call(kind, metric::Call::Done);

            return write(state, kind, delivery, outcome.status, None).await;
        }
        Verdict::GiveUp => None,
        Verdict::Retry(asked) => next_try(kind, delivery, asked),
    };

    if next.is_some() {
        state.metrics().count_call(kind, metric::Call::Failed);
    } else {
        state.metrics().count_call(kind, metric::Call::GivenUp);

        tracing::warn!(
            kind = kind.as_str(),
            receiver = delivery.receiver,
            tries = delivery.tries,
            "gave up a call to another server",
        );
    }

    write(state, kind, delivery, outcome.status, next).await?;

    if kind == Kind::Webhook && outcome.verdict == Verdict::GiveUp {
        webhook::disable(state, &delivery.receiver).await?;
    }

    Ok(())
}

/// Returns when a call that failed is tried again, or `None` when it was tried for long enough.
fn next_try(kind: Kind, delivery: &Delivery, asked: Option<i64>) -> Option<i64> {
    let asked = asked.unwrap_or_default().clamp(0, LONGEST_PAUSE);
    // The last byte of the id is random, and nothing here is a secret.
    let chance = uuid::Uuid::now_v7().as_bytes()[15];
    let next = store::now() + pause(delivery.tries, chance).max(asked);

    (next <= delivery.first_try_at + kind.patience()).then_some(next)
}

/// Writes down what became of a call: the time of its next try, or `None` to remove it. A webhook
/// remembers how its last call went, in the same transaction.
async fn write(
    state: &server::State,
    kind: Kind,
    delivery: &Delivery,
    status: Option<http::StatusCode>,
    next: Option<i64>,
) -> Result<()> {
    let id = delivery.id.clone();

    let mut statements = vec![match next {
        Some(next) => (
            sql!("UPDATE deliveries SET next_try_at = ?2 WHERE id = ?1"),
            params!(id, next),
        ),
        None => (sql!("DELETE FROM deliveries WHERE id = ?1"), params!(id)),
    }];

    // One that succeeded without an answer had nobody to go to.
    if kind == Kind::Webhook && (status.is_some() || next.is_some()) {
        let status = status.map(|status| i64::from(status.as_u16()));
        let parameters = params!(delivery.receiver.clone(), store::now(), status);

        statements.push((webhook::NOTE_CALL, parameters));
    }

    let written = state.store().client().txn(statements).await;
    let results = written.map_err(Error::Store)?;

    results
        .into_iter()
        .try_for_each(|result| result.map(|_| ()))
        .map_err(Error::Store)
}
