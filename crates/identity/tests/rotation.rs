//! Key rotation on one node: what is due when, and what each step leaves in the table.
//!
//! Every test owns its store, because a rotation changes which key is active for all
//! who share one. Time is the `now` the test passes, so no test waits.

use identity::config;
use identity::key;
use identity::store;

mod common;

/// A day in seconds.
const DAY: i64 = 24 * 60 * 60;

/// A store of its own with its first keys, the settings it runs with, and its directory.
struct Fixture {
    /// Removed when the test ends.
    _directory: common::TempDir,

    /// The default test settings.
    settings: config::Settings,

    /// The migrated store.
    store: store::Store,

    /// The time the first keys were created.
    start: i64,
}

#[expect(
    clippy::unwrap_used,
    reason = "the fixture panics to fail the test that uses it"
)]
impl Fixture {
    /// Opens a store and creates its first keys.
    async fn new() -> Self {
        let directory = common::TempDir::new();
        let settings = common::settings(directory.path()).build().unwrap();
        let store = common::open_store(directory.path()).await;
        let start = store::now();

        key::ensure(&store, &settings.master_key).await.unwrap();

        Self {
            _directory: directory,
            settings,
            store,
            start,
        }
    }

    /// Performs what is due `seconds` after the first keys were created.
    async fn rotate_after(&self, seconds: i64) -> Vec<key::Step> {
        key::rotate(&self.store, &self.settings, self.start + seconds)
            .await
            .unwrap()
    }

    /// Returns the ids of the keys of `algorithm` in `state`.
    async fn ids(&self, algorithm: key::Algorithm, state: key::State) -> Vec<String> {
        let keys = key::load(&self.store, &self.settings.master_key)
            .await
            .unwrap();
        let wanted = |key: &key::Signing| key.algorithm == algorithm && key.state == state;

        keys.into_iter().filter(wanted).map(|key| key.id).collect()
    }
}

#[tokio::test]
async fn nothing_is_due_while_the_keys_are_young() {
    let fixture = Fixture::new().await;

    assert_eq!(fixture.rotate_after(0).await, []);
    assert_eq!(fixture.rotate_after(89 * DAY).await, []);
}

#[tokio::test]
async fn key_older_than_the_interval_gets_a_successor_that_waits() {
    let fixture = Fixture::new().await;
    let active = fixture.ids(key::Algorithm::Es256, key::State::Active).await;
    let steps = fixture.rotate_after(91 * DAY).await;
    let next = fixture.ids(key::Algorithm::Es256, key::State::Next).await;

    assert_eq!(steps.len(), 2);
    assert!(
        steps
            .iter()
            .all(|step| matches!(step, key::Step::Prepared(_)))
    );
    assert_eq!(next.len(), 1);
    assert_eq!(
        fixture.ids(key::Algorithm::Es256, key::State::Active).await,
        active
    );

    // The successor exists and is too young to sign: nothing more is due.
    assert_eq!(fixture.rotate_after(91 * DAY).await, []);
    assert_eq!(fixture.rotate_after(91 * DAY + 9 * 60).await, []);
}

#[tokio::test]
async fn successor_is_promoted_after_the_delay_and_the_old_key_retires() {
    let fixture = Fixture::new().await;
    let old = fixture.ids(key::Algorithm::Rs256, key::State::Active).await;

    fixture.rotate_after(91 * DAY).await;

    let next = fixture.ids(key::Algorithm::Rs256, key::State::Next).await;
    let steps = fixture.rotate_after(91 * DAY + 10 * 60).await;
    let promoted = key::Change {
        algorithm: key::Algorithm::Rs256,
        id: next[0].clone(),
    };

    assert_eq!(steps.len(), 2);
    assert!(steps.contains(&key::Step::Promoted(promoted)));
    assert_eq!(
        fixture.ids(key::Algorithm::Rs256, key::State::Active).await,
        next
    );
    assert_eq!(
        fixture
            .ids(key::Algorithm::Rs256, key::State::Retired)
            .await,
        old
    );
    assert_eq!(
        fixture.ids(key::Algorithm::Rs256, key::State::Next).await,
        [""; 0]
    );
}

#[tokio::test]
async fn retired_key_is_dropped_only_after_the_retirement_delay() {
    let fixture = Fixture::new().await;
    let old = fixture.ids(key::Algorithm::Es256, key::State::Active).await;
    let promotion = 91 * DAY + 10 * 60;

    fixture.rotate_after(91 * DAY).await;
    fixture.rotate_after(promotion).await;

    assert_eq!(fixture.rotate_after(promotion + 59 * 60).await, []);

    let steps = fixture.rotate_after(promotion + 60 * 60).await;
    let dropped = key::Change {
        algorithm: key::Algorithm::Es256,
        id: old[0].clone(),
    };

    assert_eq!(steps.len(), 2);
    assert!(steps.contains(&key::Step::Dropped(dropped)));
    assert_eq!(
        fixture
            .ids(key::Algorithm::Es256, key::State::Retired)
            .await,
        [""; 0]
    );
    assert_eq!(
        fixture
            .ids(key::Algorithm::Es256, key::State::Active)
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn prepare_starts_a_rotation_at_once_and_only_once() {
    let fixture = Fixture::new().await;
    let master_key = &fixture.settings.master_key;
    let first = key::prepare(&fixture.store, master_key, key::Algorithm::Es256)
        .await
        .unwrap();
    let second = key::prepare(&fixture.store, master_key, key::Algorithm::Es256)
        .await
        .unwrap();

    assert!(first.is_some());
    assert_eq!(second, None);
    assert_eq!(
        fixture.ids(key::Algorithm::Es256, key::State::Next).await,
        [first.unwrap()]
    );
    assert_eq!(
        fixture.ids(key::Algorithm::Rs256, key::State::Next).await,
        [""; 0]
    );
}

#[tokio::test]
async fn promotions_sent_at_once_leave_one_active_key() {
    let fixture = Fixture::new().await;

    fixture.rotate_after(91 * DAY).await;

    let racers = (0..8).map(|_| fixture.rotate_after(91 * DAY + 10 * 60));
    let outcomes = futures_util::future::join_all(racers).await;
    let promoted = |step: &&key::Step| matches!(step, key::Step::Promoted(_));
    let promotions = outcomes.iter().flatten().filter(promoted).count();

    // One winner per algorithm, and the losers report nothing.
    assert_eq!(promotions, 2);

    for algorithm in key::Algorithm::ALL {
        assert_eq!(fixture.ids(algorithm, key::State::Active).await.len(), 1);
        assert_eq!(fixture.ids(algorithm, key::State::Retired).await.len(), 1);
        assert_eq!(fixture.ids(algorithm, key::State::Next).await.len(), 0);
    }
}
