//! What three instances share: replication, a quorum, catching up and a rebuilt node.
//!
//! The tests share one cluster and stop its nodes, so they run one after the other. Each
//! leaves the cluster as it found it: three nodes, all ready.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::sync::Mutex;
use std::time::Duration;

use hiqlite::macros::params;

mod common;

/// The longest a write may hang before the test counts it as refused.
const REFUSAL_DEADLINE: Duration = Duration::from_secs(3);

/// The longest a test waits for a node to see a row another node wrote.
const REPLICATION_DEADLINE: Duration = Duration::from_secs(20);

/// The table the tests write to. It is theirs alone, so no migration creates it.
const CREATE: &str =
    "CREATE TABLE IF NOT EXISTS cluster_probe (id TEXT NOT NULL PRIMARY KEY) STRICT";

/// A test of this target: its name and the function that runs it on the shared cluster.
type Case = (&'static str, fn(&mut common::cluster::Cluster));

/// The tests, in the order they run.
const CASES: [Case; 5] = [
    (
        "nodes_that_start_together_create_one_active_key_per_algorithm",
        nodes_that_start_together_create_one_active_key_per_algorithm,
    ),
    (
        "row_written_through_one_node_is_read_through_the_others",
        row_written_through_one_node_is_read_through_the_others,
    ),
    (
        "cluster_accepts_writes_with_one_node_stopped_and_it_catches_up",
        cluster_accepts_writes_with_one_node_stopped_and_it_catches_up,
    ),
    (
        "cluster_refuses_writes_with_two_nodes_down",
        cluster_refuses_writes_with_two_nodes_down,
    ),
    (
        "node_started_on_an_empty_directory_copies_the_data",
        node_started_on_an_empty_directory_copies_the_data,
    ),
];

fn main() -> std::process::ExitCode {
    let mut arguments = libtest_mimic::Arguments::from_args();

    // The tests stop and start nodes of one cluster, so two of them cannot run at once.
    arguments.test_threads = Some(1);

    let cluster = std::sync::Arc::new(Mutex::new(common::cluster::Cluster::start()));

    let trials = CASES.map(|(name, run)| {
        let cluster = cluster.clone();

        libtest_mimic::Trial::test(name, move || {
            // A test that panicked poisons the lock. The next one still gets the cluster.
            let mut cluster = cluster
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            run(&mut cluster);

            Ok(())
        })
    });

    let conclusion = libtest_mimic::run(&arguments, trials.into());

    cluster
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .stop();

    conclusion.exit_code()
}

/// Writes a row with a new id through `node`, or returns `None` when the write is refused
/// or does not finish before the deadline.
fn write(node: &common::cluster::Node) -> Option<String> {
    let id = common::unique();

    let written = node.block_on(async {
        let client = node.store().client();
        let insert = client.execute(
            "INSERT INTO cluster_probe (id) VALUES ($1)",
            params!(id.clone()),
        );

        tokio::time::timeout(REFUSAL_DEADLINE, insert).await
    });

    matches!(written, Ok(Ok(1))).then_some(id)
}

/// Returns whether the local copy of `node` holds the row `id`.
fn has(node: &common::cluster::Node, id: &str) -> bool {
    let rows = node.block_on(async {
        let client = node.store().client();

        client
            .query_raw(
                "SELECT id FROM cluster_probe WHERE id = $1",
                params!(id.to_owned()),
            )
            .await
    });

    rows.is_ok_and(|rows| rows.len() == 1)
}

/// Polls until the local copy of `node` holds the row `id`.
fn wait_for_row(node: &common::cluster::Node, id: &str) {
    common::poll("the row to replicate", REPLICATION_DEADLINE, || {
        has(node, id).then_some(())
    });
}

/// Creates the probe table, which every test needs and any of them may run first.
fn create_table(cluster: &mut common::cluster::Cluster) {
    let node = cluster.node(1);

    node.block_on(node.store().client().execute(CREATE, params!()))
        .unwrap();
}

fn row_written_through_one_node_is_read_through_the_others(cluster: &mut common::cluster::Cluster) {
    create_table(cluster);

    for writer in 1..=3 {
        let id = write(cluster.node(writer)).unwrap();

        for reader in 1..=3 {
            wait_for_row(cluster.node(reader), &id);
        }
    }
}

fn cluster_accepts_writes_with_one_node_stopped_and_it_catches_up(
    cluster: &mut common::cluster::Cluster,
) {
    create_table(cluster);
    cluster.node(3).stop();

    let id = write(cluster.node(1)).unwrap();

    wait_for_row(cluster.node(2), &id);

    cluster.node(3).start();
    cluster.node(3).wait_until_ready();
    wait_for_row(cluster.node(3), &id);
}

fn cluster_refuses_writes_with_two_nodes_down(cluster: &mut common::cluster::Cluster) {
    create_table(cluster);
    cluster.node(2).kill();
    cluster.node(3).kill();

    assert_eq!(write(cluster.node(1)), None);

    cluster.node(2).start();
    cluster.node(3).start();
    cluster
        .nodes
        .iter()
        .for_each(common::cluster::Node::wait_until_ready);

    let id = write(cluster.node(1)).unwrap();

    wait_for_row(cluster.node(2), &id);
    wait_for_row(cluster.node(3), &id);
}

fn node_started_on_an_empty_directory_copies_the_data(cluster: &mut common::cluster::Cluster) {
    create_table(cluster);

    let id = write(cluster.node(1)).unwrap();

    cluster.node(3).kill();
    cluster.node(3).wipe();
    cluster.node(3).start();
    cluster.node(3).wait_until_ready();
    wait_for_row(cluster.node(3), &id);
}

fn nodes_that_start_together_create_one_active_key_per_algorithm(
    cluster: &mut common::cluster::Cluster,
) {
    let master_key = identity::config::MasterKey::new([7; 32]);

    // Every node reads an empty table, makes its own pairs and races the others to insert.
    std::thread::scope(|scope| {
        for node in &cluster.nodes {
            let master_key = &master_key;

            scope.spawn(move || {
                node.block_on(identity::key::ensure(node.store(), master_key))
                    .unwrap();
            });
        }
    });

    let first = active_keys(cluster.node(1), &master_key);

    assert_eq!(first.len(), 2);
    assert_ne!(first[0].1, first[1].1);

    for id in 2..=3 {
        let node = cluster.node(id);

        common::poll("the keys to replicate", REPLICATION_DEADLINE, || {
            (active_keys(node, &master_key) == first).then_some(())
        });
    }
}

/// Returns the id and the algorithm of every key in the local copy of `node`, after
/// checking that each one is active.
fn active_keys(
    node: &common::cluster::Node,
    master_key: &identity::config::MasterKey,
) -> Vec<(String, identity::key::Algorithm)> {
    let keys = node
        .block_on(identity::key::load(node.store(), master_key))
        .unwrap();

    keys.into_iter()
        .map(|key| {
            assert_eq!(key.state, identity::key::State::Active);

            (key.id, key.algorithm)
        })
        .collect()
}
