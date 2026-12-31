//! Changing the master key: on one instance, and on a cluster one restart at a time.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::time::Duration;

use hiqlite::macros::params;
use identity::config;
use identity::key;
use identity::reseal;
use identity::secret;
use identity::store;
use identity::totp;

use crate::common;

crate::harness![
    every_sealed_column_of_the_schema_is_sealed_again,
    values_are_sealed_again_with_the_first_key,
    value_that_neither_key_opens_is_left_alone,
    nothing_changes_without_another_key,
    instance_seals_again_on_its_own_and_says_so,
];

/// The longest a test waits for a node to see what another one wrote.
const DEADLINE: Duration = Duration::from_secs(20);

/// The key that the store starts with, which is the one of [`common::settings`].
fn old() -> config::MasterKey {
    config::MasterKey::new([7; 32])
}

/// The key it is changed to.
fn new() -> config::MasterKey {
    config::MasterKey::new([9; 32])
}

/// The change on a cluster of its own, because the others look for the old key.
pub fn trials() -> Vec<libtest_mimic::Trial> {
    common::cluster::group(&[(
        "reseal::cluster_changes_its_key_one_restart_at_a_time",
        cluster_changes_its_key_one_restart_at_a_time,
    )])
}

/// Signs in with the authenticator app, on an instance that has these keys.
async fn accepts(store: &store::Store, keys: &config::MasterKey, user: &common::Guarded) -> bool {
    let settings = common::settings("unused").master_key(keys.clone());
    let now = store::now();
    let code = common::totp_code(&user.secret, now);
    let id = &user.person.user.id;
    let accepted = totp::accept(store, &settings.build().unwrap(), id, &code, now).await;

    accepted.unwrap_or(false)
}

async fn every_sealed_column_of_the_schema_is_sealed_again(app: common::App) {
    let query = "SELECT tables.name || '.' || columns.name AS name
        FROM sqlite_schema AS tables, pragma_table_info(tables.name) AS columns
        WHERE tables.type = 'table' AND columns.name LIKE '%sealed%' ORDER BY 1";
    let mut rows = app
        .store
        .client()
        .query_raw(query, params!())
        .await
        .unwrap();
    let in_schema: Vec<String> = rows.iter_mut().map(|row| row.get("name")).collect();
    let mut listed: Vec<&str> = reseal::columns().collect();

    listed.sort_unstable();

    assert_eq!(in_schema, listed);
}

async fn values_are_sealed_again_with_the_first_key(_app: common::App) {
    let (app, _directory) = common::App::private().await;
    let first = common::guarded(&app.store).await;
    let second = common::guarded(&app.store).await;
    let keys = new().with_other(&old());
    let found = reseal::run_once(&app.store, &keys).await.unwrap();

    // Two signing keys and two apps.
    assert_eq!(found.under_other_key, 4);
    assert_eq!(found.under_neither, 0);
    assert_eq!(key::load(&app.store, &new()).await.unwrap().len(), 2);
    assert!(key::load(&app.store, &old()).await.is_err());
    assert!(accepts(&app.store, &new(), &first).await);
    assert!(!accepts(&app.store, &old(), &second).await);
    assert!(accepts(&app.store, &new(), &second).await);

    let again = reseal::run_once(&app.store, &keys).await.unwrap();

    assert_eq!(again, reseal::Found::default());
}

async fn value_that_neither_key_opens_is_left_alone(_app: common::App) {
    let (app, _directory) = common::App::private().await;
    let user = common::guarded(&app.store).await;
    let stranger = config::MasterKey::new([1; 32]);
    let keys = stranger.with_other(&new());
    let found = reseal::run_once(&app.store, &keys).await.unwrap();

    assert_eq!(found.under_other_key, 0);
    assert_eq!(found.under_neither, 3);
    assert!(accepts(&app.store, &old(), &user).await);
}

async fn nothing_changes_without_another_key(_app: common::App) {
    let (app, _directory) = common::App::private().await;
    let found = reseal::run_once(&app.store, &new()).await.unwrap();

    assert_eq!(found, reseal::Found::default());
    assert!(key::load(&app.store, &old()).await.is_ok());
}

async fn instance_seals_again_on_its_own_and_says_so(_app: common::App) {
    let (app, _directory) = common::App::private().await;
    let settings = common::settings("unused")
        .master_key(new().with_other(&old()))
        .cleanup_interval(Duration::from_millis(20))
        .build()
        .unwrap();
    let state = app.state(settings);
    let done = async {
        while !state
            .metrics()
            .render()
            .contains("identity_values_under_other_key 0")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };

    tokio::select! {
        () = reseal::keep_resealing(&state) => panic!("it stopped before the change was over"),
        done = tokio::time::timeout(DEADLINE, done) => done.unwrap(),
    }

    assert!(key::load(&app.store, &new()).await.is_ok());

    let query = "SELECT details FROM events WHERE kind = 'secrets_resealed'";
    let mut rows = app
        .store
        .client()
        .query_raw(query, params!())
        .await
        .unwrap();
    let details: Vec<String> = rows.iter_mut().map(|row| row.get("details")).collect();

    assert_eq!(details, [r#"{"values":2}"#]);
}

/// Has somebody set up an app on every node, and sign in on every other node.
fn assert_all_open_what_each_sealed(cluster: &common::cluster::Cluster) {
    for writer in &cluster.nodes {
        for reader in &cluster.nodes {
            let user = writer.block_on(common::guarded_with(writer.store(), writer.settings()));
            let keys = &reader.settings().master_key;

            common::poll("the app to be accepted", DEADLINE, || {
                reader
                    .block_on(accepts(reader.store(), keys, &user))
                    .then_some(())
            });
        }
    }
}

/// Gives every node these keys, one after the other. After each of them, all open what any of
/// them sealed.
///
/// A node reads its keys from its settings at every use, so it only restarts when that is what
/// the step is about: the leader changes too.
fn roll_out(cluster: &mut common::cluster::Cluster, keys: &config::MasterKey, restarts: bool) {
    for id in 1..=3 {
        let node = cluster.node(id);

        if restarts {
            node.stop();
        }

        node.set_master_key(keys.clone());

        if restarts {
            node.start();
            node.wait_until_ready();
        }

        assert_all_open_what_each_sealed(cluster);

        // Whichever leads walks through the store, with the keys that it has.
        for node in &cluster.nodes {
            let keys = &node.settings().master_key;

            node.block_on(async {
                if node.store().is_leader().await {
                    reseal::run_once(node.store(), keys).await.unwrap();
                }
            });
        }
    }
}

fn cluster_changes_its_key_one_restart_at_a_time(cluster: &mut common::cluster::Cluster) {
    let node = cluster.node(1);
    let early = node.block_on(async {
        key::ensure(node.store(), &old()).await.unwrap();

        common::guarded(node.store()).await
    });

    roll_out(cluster, &old().with_other(&new()), false);
    roll_out(cluster, &new().with_other(&old()), true);

    // A walk that finds nothing, after the last restart, is what the guide tells to wait for.
    let node = cluster.node(1);

    common::poll("nothing to need the old key", DEADLINE, || {
        let found = node.block_on(reseal::run_once(node.store(), &new().with_other(&old())));

        (found.unwrap() == reseal::Found::default()).then_some(())
    });

    roll_out(cluster, &new(), false);

    for node in &cluster.nodes {
        node.block_on(async {
            assert!(key::load(node.store(), &new()).await.is_ok());

            let refused = key::load(node.store(), &old()).await.unwrap_err();

            assert!(matches!(refused, key::Error::Secret(secret::Error::Open)));
        });
    }

    let node = cluster.node(3);

    assert!(node.block_on(accepts(node.store(), &new(), &early)));
}
