//! What three instances share: replication, a quorum, catching up and a rebuilt node.
//!
//! The tests stop and start nodes, so those of one group take turns on its cluster. Each
//! leaves three nodes, all ready.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::time::Duration;

use axum::http;
use hiqlite::macros::params;
use serde_json::json;

use crate::common;

/// The longest a write may hang before the test counts it as refused.
const REFUSAL_DEADLINE: Duration = Duration::from_secs(3);

/// The longest a test waits for a node to see a row another node wrote.
const REPLICATION_DEADLINE: Duration = Duration::from_secs(20);

/// The table the tests write to. It is theirs alone, so no migration creates it.
const CREATE: &str =
    "CREATE TABLE IF NOT EXISTS cluster_probe (id TEXT NOT NULL PRIMARY KEY) STRICT";

/// Makes one group of tests out of their names.
macro_rules! group {
    ($($test:ident),* $(,)?) => {
        common::cluster::group(&[$((
            concat!(module_path!(), "::", stringify!($test)),
            $test,
        )),*])
    };
}

/// The tests of this module, in groups that run at once, each on a cluster of its own.
///
/// A test goes to the group that takes the least time. One that destroys its cluster gets a
/// group of its own.
pub fn trials() -> Vec<libtest_mimic::Trial> {
    let groups = [
        // Only the first test makes keys, so it finds the empty table it needs whenever it runs.
        group![
            nodes_that_start_together_create_one_active_key_per_algorithm,
            nodes_that_start_together_create_one_administrator_and_one_link,
            session_started_on_one_node_is_accepted_by_the_others_at_once,
            row_written_through_one_node_is_read_through_the_others,
            code_redeemed_on_every_node_at_once_has_one_winner,
            refresh_token_rotated_on_every_node_at_once_has_one_successor,
            node_that_knows_a_client_knows_its_api,
            device_asks_approves_and_waits_on_three_nodes,
            client_that_one_node_read_about_is_known_on_the_others,
            passkey_ceremonies_started_on_one_node_finish_on_another,
            link_used_on_two_nodes_at_once_sets_one_password,
            failed_logins_counted_on_every_node_are_one_count,
            cluster_refuses_writes_with_two_nodes_down,
            node_started_on_an_empty_directory_copies_the_data
        ],
        // These move the keys on by a time of their own, or never look at them.
        group![
            token_signed_at_any_point_of_a_rotation_verifies_on_every_node,
            promotions_started_on_two_nodes_leave_one_active_key,
            expired_rows_are_removed_also_when_the_leader_stops_halfway,
            calls_to_other_servers_are_made_also_when_the_leader_stops_halfway,
            every_event_is_told_after_a_receiver_was_down_and_the_leader_stopped,
            no_token_goes_unrecorded_while_the_leader_changes
        ],
        // The rotation goes on after its test, so no other test here looks at a key.
        group![
            scheduled_rotation_goes_on_through_a_change_of_leader,
            cluster_accepts_writes_with_one_node_stopped_and_it_catches_up
        ],
    ];

    groups.into_iter().flatten().collect()
}

/// Writes a row with a new id through `node`, or returns `None` when the write is refused
/// or does not finish before the deadline.
fn write(node: &common::cluster::Node) -> Option<String> {
    let id = common::unique();

    let written = node.block_on(async {
        let client = node.store().client();
        let insert = client.execute(
            "INSERT INTO cluster_probe (id) VALUES (?1)",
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
                "SELECT id FROM cluster_probe WHERE id = ?1",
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

    // The stopped node can have been the leader, and there is no write during the election.
    let id = common::poll(
        "the two nodes to accept a write",
        REPLICATION_DEADLINE,
        || write(cluster.node(1)),
    );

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

/// The key caches of the three nodes, each refreshed only when the test says so, as a
/// running instance refreshes on its own clock.
struct Caches([identity::key::Cache; 3]);

impl Caches {
    /// Creates three caches and fills them.
    fn new(cluster: &mut common::cluster::Cluster) -> Self {
        let caches = Self(std::array::from_fn(|_| identity::key::Cache::new()));

        caches.refresh(cluster, &[1, 2, 3]);

        caches
    }

    /// Makes the caches of `nodes` read the table again, once it holds what node 1 holds.
    fn refresh(&self, cluster: &mut common::cluster::Cluster, nodes: &[usize]) {
        let expected = table(cluster.node(1));

        for &id in nodes {
            let node = cluster.node(id);

            common::poll("the keys to replicate", REPLICATION_DEADLINE, || {
                (table(node) == expected).then_some(())
            });

            let master_key = &node.settings().master_key;

            node.block_on(self.0[id - 1].refresh(node.store(), master_key))
                .unwrap();
        }
    }

    /// Signs a token on every node with the key it believes active, and verifies each
    /// token with the keys every node publishes.
    fn assert_every_token_verifies_everywhere(&self, moment: &str) {
        for (signer, cache) in self.0.iter().enumerate() {
            let snapshot = cache.snapshot();
            let key = snapshot.active(identity::key::Algorithm::Es256).unwrap();
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);

            header.kid = Some(key.id.clone());

            let claims = serde_json::json!({ "sub": "someone", "exp": 4_000_000_000_u64 });
            let token = jsonwebtoken::encode(&header, &claims, &key.encoding).unwrap();

            for (verifier, cache) in self.0.iter().enumerate() {
                let published = cache.snapshot();
                let found = published.find(&key.id).unwrap_or_else(|| {
                    panic!(
                        "{moment}: node {} does not publish the key node {} signs with",
                        verifier + 1,
                        signer + 1
                    )
                });

                let validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
                let verified =
                    jsonwebtoken::decode::<serde_json::Value>(&token, &found.decoding, &validation);

                assert!(verified.is_ok(), "{moment}: {verified:?}");
            }
        }
    }
}

/// Returns the id and the state of every key in the local copy of `node`.
fn table(node: &common::cluster::Node) -> Vec<(String, identity::key::State)> {
    let master_key = &node.settings().master_key;
    let keys = node
        .block_on(identity::key::load(node.store(), master_key))
        .unwrap();

    keys.into_iter().map(|key| (key.id, key.state)).collect()
}

/// Performs what is due on `node` at `now` and returns the steps.
fn rotate(node: &common::cluster::Node, now: i64) -> Vec<identity::key::Step> {
    node.block_on(identity::key::rotate(node.store(), node.settings(), now))
        .unwrap()
}

/// Returns a time at which every key of the cluster is old enough to be rotated.
///
/// An earlier test may have rotated at a time of its own, far from the clock, so the
/// time is counted from the newest key in the table.
fn rotation_time(cluster: &mut common::cluster::Cluster) -> i64 {
    let node = cluster.node(1);
    let master_key = &node.settings().master_key;

    node.block_on(identity::key::ensure(node.store(), master_key))
        .unwrap();

    let keys = node
        .block_on(identity::key::load(node.store(), master_key))
        .unwrap();
    let newest = keys
        .iter()
        .filter_map(|key| key.activated_at)
        .max()
        .unwrap();

    newest + 91 * 24 * 60 * 60
}

fn token_signed_at_any_point_of_a_rotation_verifies_on_every_node(
    cluster: &mut common::cluster::Cluster,
) {
    let start = rotation_time(cluster);
    let caches = Caches::new(cluster);

    caches.assert_every_token_verifies_everywhere("before the rotation");

    // Step 1 on node 1: the successors are published. No cache has seen them yet.
    assert_eq!(rotate(cluster.node(1), start).len(), 2);
    caches.assert_every_token_verifies_everywhere("after the preparation, before any refresh");

    // The promotion delay is longer than a refresh: every instance has read the new keys.
    caches.refresh(cluster, &[1, 2, 3]);
    caches.assert_every_token_verifies_everywhere("after the preparation");

    // Step 2 on node 2. Only node 2 has refreshed: it signs with the new key, the others
    // with the old one, and both are published everywhere.
    assert_eq!(rotate(cluster.node(2), start + 10 * 60).len(), 2);
    caches.refresh(cluster, &[2]);
    caches.assert_every_token_verifies_everywhere("after the promotion, one node refreshed");

    caches.refresh(cluster, &[1, 3]);
    caches.assert_every_token_verifies_everywhere("after the promotion");

    // Step 3 on node 3, once the last token of the old keys has expired.
    assert_eq!(rotate(cluster.node(3), start + 10 * 60 + 60 * 60).len(), 2);
    caches.refresh(cluster, &[1, 2, 3]);
    caches.assert_every_token_verifies_everywhere("after the drop");

    assert_eq!(table(cluster.node(1)).len(), 2);
}

fn promotions_started_on_two_nodes_leave_one_active_key(cluster: &mut common::cluster::Cluster) {
    let start = rotation_time(cluster);

    assert_eq!(rotate(cluster.node(1), start).len(), 2);

    let expected = table(cluster.node(1));

    for id in 2..=3 {
        let node = cluster.node(id);

        common::poll("the new keys to replicate", REPLICATION_DEADLINE, || {
            (table(node) == expected).then_some(())
        });
    }

    let promoted = std::thread::scope(|scope| {
        let racers: Vec<_> = cluster.nodes[1..]
            .iter()
            .map(|node| scope.spawn(move || rotate(node, start + 10 * 60)))
            .collect();

        racers
            .into_iter()
            .flat_map(|racer| racer.join().unwrap())
            .count()
    });

    // Two algorithms, one winner each: the node that lost reports nothing.
    assert_eq!(promoted, 2);

    // A node reads its own copy, which can trail the promotion another node won.
    let node = cluster.node(2);
    let states = common::poll("the promotions to replicate", REPLICATION_DEADLINE, || {
        let states: Vec<identity::key::State> =
            table(node).into_iter().map(|(_, state)| state).collect();

        (!states.contains(&identity::key::State::Next)).then_some(states)
    });
    let count = |wanted| states.iter().filter(|&&state| state == wanted).count();

    assert_eq!(count(identity::key::State::Active), 2);
    assert_eq!(count(identity::key::State::Retired), 2);

    // Leave the table as the other tests expect it: only active keys.
    rotate(cluster.node(1), start + 10 * 60 + 60 * 60);
}

fn session_started_on_one_node_is_accepted_by_the_others_at_once(
    cluster: &mut common::cluster::Cluster,
) {
    let now = identity::store::now();

    // Many rounds, so that some lookups arrive before the row has reached the local copy
    // of the node that is asked, and the read through the leader has to answer.
    for round in 0..40 {
        let writer = round % 3 + 1;
        let node = cluster.node(writer);
        let draft = identity::user::Draft::new(common::unique_email());
        let user = node
            .block_on(identity::user::create(node.store(), &draft, now))
            .unwrap();
        let login = identity::session::Login::new(user.id, ["pwd"]);
        let started = node
            .block_on(identity::session::start(
                node.store(),
                node.settings(),
                &login,
                now,
            ))
            .unwrap();

        for reader in (1..=3).filter(|&id| id != writer) {
            let node = cluster.node(reader);
            let found = node
                .block_on(identity::session::find(
                    node.store(),
                    node.settings(),
                    started.token.expose(),
                    now,
                ))
                .unwrap();

            assert_eq!(
                found.as_ref(),
                Some(&started.session),
                "node {reader}, round {round}"
            );
        }
    }
}

fn link_used_on_two_nodes_at_once_sets_one_password(cluster: &mut common::cluster::Cluster) {
    let now = identity::store::now();

    // Many rounds, because one race proves little.
    for round in 0..20 {
        let writer = cluster.node(round % 3 + 1);
        let draft = identity::user::Draft::new(common::unique_email());
        let user = writer
            .block_on(identity::user::create(writer.store(), &draft, now))
            .unwrap();
        let purpose = identity::link::Purpose::Invite;
        let issued = writer
            .block_on(identity::link::issue(
                writer.store(),
                &user.id,
                purpose,
                now,
            ))
            .unwrap();
        let token = issued.token.expose();

        let outcomes: Vec<(String, bool)> = std::thread::scope(|scope| {
            let racers: Vec<_> = cluster
                .nodes
                .iter()
                .enumerate()
                .map(|(index, node)| {
                    scope.spawn(move || {
                        let hash = format!("hash of node {index}");
                        let redeem = identity::link::redeem(node.store(), token, &hash, now);
                        let won = node.block_on(redeem).unwrap();

                        (hash, won)
                    })
                })
                .collect();

            racers
                .into_iter()
                .map(|racer| racer.join().unwrap())
                .collect()
        });

        let winners: Vec<&String> = outcomes
            .iter()
            .filter_map(|(hash, won)| won.then_some(hash))
            .collect();

        assert_eq!(winners.len(), 1, "round {round}: {outcomes:?}");

        // The password that is stored is the one of the winner, on every node.
        for node in &cluster.nodes {
            let stored = common::poll("the password to replicate", REPLICATION_DEADLINE, || {
                let found = node
                    .block_on(identity::user::find_credentials(node.store(), &user.email))
                    .unwrap();

                found.and_then(|credentials| credentials.password_hash)
            });

            assert_eq!(&stored, winners[0], "round {round}");
        }
    }
}

/// Returns the one number a counting query finds in the copy of a node.
fn count(node: &common::cluster::Node, query: &'static str) -> i64 {
    let rows = node
        .block_on(node.store().client().query_raw(query, hiqlite::params!()))
        .unwrap();

    rows.into_iter().next().unwrap().get("count")
}

fn nodes_that_start_together_create_one_administrator_and_one_link(
    cluster: &mut common::cluster::Cluster,
) {
    let now = identity::store::now();

    // What every instance does at its start, on all three at once.
    let invites: Vec<identity::bootstrap::Invite> = std::thread::scope(|scope| {
        let starters: Vec<_> = cluster
            .nodes
            .iter()
            .map(|node| {
                scope.spawn(move || {
                    let run = identity::bootstrap::run(node.store(), node.settings(), now);

                    node.block_on(run).unwrap()
                })
            })
            .collect();

        starters
            .into_iter()
            .filter_map(|starter| starter.join().unwrap())
            .collect()
    });

    assert_eq!(invites.len(), 1, "{invites:?}");
    assert_eq!(invites[0].email, common::cluster::BOOTSTRAP_EMAIL);

    let members = "SELECT COUNT(*) AS count FROM group_members
        JOIN groups ON groups.id = group_members.group_id WHERE groups.name = 'admins'";
    let users = "SELECT COUNT(*) AS count FROM users WHERE email = 'first-admin@example.com'";
    let links = "SELECT COUNT(*) AS count FROM links
        JOIN users ON users.id = links.user_id
        WHERE users.email = 'first-admin@example.com' AND links.used_at IS NULL";

    for node in &cluster.nodes {
        common::poll(
            "the administrator to replicate",
            REPLICATION_DEADLINE,
            || (count(node, members) == 1).then_some(()),
        );

        assert_eq!(count(node, users), 1);
        assert_eq!(count(node, links), 1);
    }

    // The link that was logged is the one in the store, and a later start makes nothing.
    let node = cluster.node(2);
    let token = invites[0].link.rsplit('/').next().unwrap();
    let found = node.block_on(identity::link::find(node.store(), token, now));
    let again = node.block_on(identity::bootstrap::run(node.store(), node.settings(), now));

    assert!(found.unwrap().is_some());
    assert_eq!(again.unwrap(), None);
    assert_eq!(count(node, links), 1);
}

fn code_redeemed_on_every_node_at_once_has_one_winner(cluster: &mut common::cluster::Cluster) {
    let now = identity::store::now();
    let setup = cluster.node(1);
    let client = setup.block_on(common::web_client(setup.store())).client;
    let person = setup.block_on(common::person(setup.store()));

    // Many rounds, because one race proves little.
    for round in 0..20 {
        let writer = cluster.node(round % 3 + 1);
        let session = writer
            .block_on(common::session_of(writer.store(), &person.user.id))
            .session;

        let approval = identity::grant::Approval {
            client_id: client.id.clone(),
            user_id: person.user.id.clone(),
            session_id: session.id,
            redirect_uri: common::REDIRECT_URI.to_owned(),
            scope: "openid".to_owned(),
            nonce: None,
            code_challenge: common::pkce().challenge,
            api_id: None,
        };

        let issue = identity::grant::issue_code(writer.store(), writer.settings(), &approval, now);
        let code = writer.block_on(issue).unwrap();
        let code = code.expose();
        let client_id = client.id.as_str();

        let outcomes: Vec<identity::grant::Redemption> = std::thread::scope(|scope| {
            let racers: Vec<_> = cluster
                .nodes
                .iter()
                .map(|node| {
                    scope.spawn(move || {
                        let redeem =
                            identity::grant::redeem_code(node.store(), code, client_id, now);

                        node.block_on(redeem).unwrap()
                    })
                })
                .collect();

            racers
                .into_iter()
                .map(|racer| racer.join().unwrap())
                .collect()
        });

        let is_redeemed = |outcome: &&identity::grant::Redemption| {
            matches!(outcome, identity::grant::Redemption::Redeemed(_))
        };
        let is_reused = |outcome: &&identity::grant::Redemption| {
            matches!(outcome, identity::grant::Redemption::Reused(_))
        };

        // One wins, and the losers learn that the code was used, not that it never existed.
        assert_eq!(
            outcomes.iter().filter(is_redeemed).count(),
            1,
            "round {round}: {outcomes:?}"
        );
        assert_eq!(
            outcomes.iter().filter(is_reused).count(),
            2,
            "round {round}: {outcomes:?}"
        );
    }
}

fn refresh_token_rotated_on_every_node_at_once_has_one_successor(
    cluster: &mut common::cluster::Cluster,
) {
    let now = identity::store::now();
    let setup = cluster.node(1);
    let client = setup.block_on(common::web_client(setup.store())).client;
    let person = setup.block_on(common::person(setup.store()));
    let session = setup
        .block_on(common::session_of(setup.store(), &person.user.id))
        .session;

    let approval = identity::grant::Approval {
        client_id: client.id.clone(),
        user_id: person.user.id,
        session_id: session.id,
        redirect_uri: common::REDIRECT_URI.to_owned(),
        scope: "openid".to_owned(),
        nonce: None,
        code_challenge: common::pkce().challenge,
        api_id: None,
    };

    let issue = identity::grant::issue_code(setup.store(), setup.settings(), &approval, now);
    let code = setup.block_on(issue).unwrap();
    let redeem = identity::grant::redeem_code(setup.store(), code.expose(), &client.id, now);

    let identity::grant::Redemption::Redeemed(granted) = setup.block_on(redeem).unwrap() else {
        panic!("the code was not redeemed");
    };

    let origin = granted.origin();
    let first = identity::grant::issue_refresh(setup.store(), &origin, now + 3600, now);
    let mut current = setup.block_on(first).unwrap().unwrap();

    // A chain of rotations, each one raced by all three nodes.
    for round in 0..20 {
        let presented = current.expose();

        let successors: Vec<identity::secret::Token> = std::thread::scope(|scope| {
            let racers: Vec<_> = cluster
                .nodes
                .iter()
                .map(|node| {
                    scope.spawn(move || {
                        let rotate = identity::grant::rotate_refresh(
                            node.store(),
                            presented,
                            now + 3600,
                            now,
                        );

                        node.block_on(rotate).unwrap()
                    })
                })
                .collect();

            racers
                .into_iter()
                .filter_map(|racer| racer.join().unwrap())
                .collect()
        });

        assert_eq!(successors.len(), 1, "round {round}");

        current = successors.into_iter().next().unwrap();
    }

    // The last successor is a token any node finds, with the grant of the login.
    let node = cluster.node(3);
    let find = identity::grant::find_refresh(node.store(), current.expose(), &client.id);
    let found = node.block_on(find).unwrap().unwrap();

    assert_eq!(found.family_id, granted.id);
    assert_eq!(found.rotated_at, None);
}

fn device_asks_approves_and_waits_on_three_nodes(cluster: &mut common::cluster::Cluster) {
    let [first, second, third] = &cluster.nodes[..] else {
        panic!("a cluster has three nodes");
    };
    let client = first.block_on(common::device_client(first.store()));
    let person = first.block_on(common::person(first.store()));
    let started = first.block_on(common::session_of(first.store(), &person.user.id));
    let asked = first.router();
    let codes = first.block_on(common::device_codes(&asked, &client.id, "openid"));
    let router = second.router();
    let mut browser = common::Browser::new(router.clone());

    // The address of each browser has to be the issuer, which is the same on every node.
    browser.set_cookie("identity", started.token.expose());

    let code = codes["user_code"].as_str().unwrap();
    let answer = second.block_on(common::decide_device(&mut browser, code, "approve"));

    assert!(answer.status().is_success());

    // The third node hears of the approval a moment later.
    let keys = third.block_on(common::load_keys(third.store()));
    let state = identity::server::State::new(third.settings().clone(), third.store().clone());
    let router = identity::server::router(state.with_keys(keys));
    let device_code = codes["device_code"].as_str().unwrap();
    let tokens = common::poll("the tokens", REPLICATION_DEADLINE, || {
        let asked = common::poll_device(&router, &client.id, device_code);
        let answer = third.block_on(asked);

        answer["access_token"].is_string().then_some(answer)
    });

    assert!(tokens["refresh_token"].is_string());
}

/// A login of a client that nobody registered starts on one node, and its token request reaches
/// another at once.
fn client_that_one_node_read_about_is_known_on_the_others(cluster: &mut common::cluster::Cluster) {
    let answer = |uri: axum::http::Uri, headers: axum::http::HeaderMap| async move {
        let host = headers["host"].to_str().unwrap();

        axum::Json(serde_json::json!({
            "client_id": format!("http://{host}{uri}"),
            "redirect_uris": [common::REDIRECT_URI],
        }))
    };
    let settings = common::settings("unused")
        .outbound_network(common::LOOPBACK.parse().unwrap())
        .client_host("127.0.0.1")
        .build()
        .unwrap();
    let first = cluster.node(1);
    let tool = first.block_on(common::listen(axum::Router::new().fallback(answer)));
    let state = identity::server::State::new(settings, first.store().clone());
    let router = identity::server::router(state);

    // Many rounds, because one race proves little.
    for round in 0..20 {
        let id = format!("{tool}/{round}.json");
        let url = common::authorize_url(&id, &common::pkce().challenge, &[]);
        let first = cluster.node(1);
        let response = first.block_on(common::get(&router, &url));

        assert!(response.status().is_redirection());

        let other = cluster.node(round % 2 + 2);
        let found = other.block_on(identity::client::find(other.store(), &id));

        assert!(found.unwrap().is_some());
    }
}

fn node_that_knows_a_client_knows_its_api(cluster: &mut common::cluster::Cluster) {
    let now = identity::store::now();

    // Many rounds, because one race proves little.
    for round in 0..20 {
        let writer = round % 3 + 1;
        let node = cluster.node(writer);
        let name = common::unique();
        let draft = identity::resource::Draft {
            identifier: format!("https://{name}.example.com"),
            name: "Orders".to_owned(),
            scopes: vec![identity::resource::Scope {
                name: format!("{name}:read"),
                description: "See your orders".to_owned(),
                groups: None,
            }],
            client_id: None,
            allows_unregistered: false,
        };
        let created = identity::resource::create(node.store(), "https://id.test", &draft, now);
        let api = node.block_on(created).unwrap();
        let app = identity::client::Draft::new("Shop", identity::client::Kind::Public)
            .redirect_uri(common::REDIRECT_URI)
            .scope(api.scopes[0].name.as_str())
            .grant(identity::client::Grant::AuthorizationCode);
        let created = identity::client::create(node.store(), &app, now);
        let app = node.block_on(created).unwrap().client;
        let more = [
            ("scope", api.scopes[0].name.as_str()),
            ("resource", api.identifier.as_str()),
        ];
        let url = common::authorize_url(&app.id, &common::pkce().challenge, &more);

        for reader in (1..=3).filter(|&id| id != writer) {
            let node = cluster.node(reader);
            let router = node.router();

            // The log is applied in order, so a node that has heard of the client knows its API
            // too. The only other answer is the page that says it has not heard of the client.
            let location = common::poll("the client", REPLICATION_DEADLINE, || {
                let ask = common::get(&router, &url);
                let answer = node.block_on(ask);

                answer.headers().get("location").cloned()
            });

            assert!(
                location.to_str().unwrap().starts_with("/login"),
                "node {reader}, round {round}: {location:?}"
            );
        }
    }
}

/// Counts the authorization codes of a client in the copy of a node.
fn codes_of(node: &common::cluster::Node, client_id: &str) -> i64 {
    let query = "SELECT COUNT(*) AS count FROM authorization_codes WHERE client_id = $1";
    let parameters = hiqlite::params!(client_id.to_owned());
    let rows = node
        .block_on(node.store().client().query_raw(query, parameters))
        .unwrap();

    rows.into_iter().next().unwrap().get("count")
}

/// Issues `amount` authorization codes through a node, as they were issued at `now`.
fn issue_codes(
    node: &common::cluster::Node,
    approval: &identity::grant::Approval,
    amount: usize,
    now: i64,
) {
    for _ in 0..amount {
        // A write fails while the cluster elects a leader, as a request would.
        common::poll("a code to be issued", REPLICATION_DEADLINE, || {
            let issued = identity::grant::issue_code(node.store(), node.settings(), approval, now);

            node.block_on(issued).ok()
        });
    }
}

/// Starts the cleanup on a node, as every instance runs it, with a short interval and
/// statements of three rows. It ends with the runtime of the node.
fn start_cleanup(node: &common::cluster::Node) {
    let store = node.store().clone();
    let mut settings = node.settings().clone();

    settings.cleanup_interval = Duration::from_millis(50);
    settings.cleanup_batch_size = 3;

    node.block_on(async {
        tokio::spawn(async move { identity::cleanup::keep_clean(&store, &settings).await });
    });
}

/// Returns the index of the node that leads the cluster.
fn leader_of(cluster: &common::cluster::Cluster) -> usize {
    common::poll("a node to lead", REPLICATION_DEADLINE, || {
        cluster
            .nodes
            .iter()
            .position(|node| node.block_on(node.store().is_leader()))
    })
}

fn expired_rows_are_removed_also_when_the_leader_stops_halfway(
    cluster: &mut common::cluster::Cluster,
) {
    let now = identity::store::now();
    let setup = cluster.node(1);
    let client = setup.block_on(common::web_client(setup.store())).client;
    let person = setup.block_on(common::person(setup.store()));
    let started = setup.block_on(common::session_of(setup.store(), &person.user.id));
    let approval = identity::grant::Approval {
        client_id: client.id.clone(),
        user_id: person.user.id,
        session_id: started.session.id,
        redirect_uri: common::REDIRECT_URI.to_owned(),
        scope: "openid".to_owned(),
        nonce: None,
        code_challenge: common::pkce().challenge,
        api_id: None,
    };

    // Sixty codes that expired long ago, and one that is good for a minute.
    issue_codes(setup, &approval, 60, now - 1_000);
    issue_codes(setup, &approval, 1, now);

    cluster.nodes.iter().for_each(start_cleanup);

    let leader = leader_of(cluster);

    // The leader has begun. It is stopped in the middle, when it was quick enough to be.
    common::poll("the cleanup to begin", REPLICATION_DEADLINE, || {
        (codes_of(&cluster.nodes[leader], &client.id) < 61).then_some(())
    });
    cluster.nodes[leader].stop();

    // More rows expire after the leader is gone, so the work of its successor is certain.
    let survivor = (leader + 1) % cluster.nodes.len();

    issue_codes(&cluster.nodes[survivor], &approval, 20, now - 1_000);

    for (index, node) in cluster.nodes.iter().enumerate() {
        if index == leader {
            continue;
        }

        common::poll(
            "the expired codes to be removed",
            REPLICATION_DEADLINE,
            || (codes_of(node, &client.id) == 1).then_some(()),
        );
    }

    // The node that led comes back, takes up the chore again, and agrees with the others.
    cluster.nodes[leader].start();
    cluster.nodes[leader].wait_until_ready();
    start_cleanup(&cluster.nodes[leader]);

    common::poll(
        "the restarted node to catch up",
        REPLICATION_DEADLINE,
        || (codes_of(&cluster.nodes[leader], &client.id) == 1).then_some(()),
    );
}

/// Starts the rotation schedule on a node, as every instance runs it, with a key that
/// signs for two seconds, is published for one before that, and stays for three after
/// it, long enough to be seen retired. It ends with the runtime of the node.
fn start_rotation(node: &common::cluster::Node) {
    let store = node.store().clone();
    let mut settings = node.settings().clone();

    settings.key_refresh_interval = Duration::from_millis(100);
    settings.key_rotation_interval = Duration::from_secs(2);
    settings.key_promotion_delay = Duration::from_secs(1);
    settings.key_retirement_delay = Duration::from_secs(3);

    node.block_on(async {
        tokio::spawn(async move { identity::key::keep_rotating(&store, &settings).await });
    });
}

/// Returns the state of the key `id` in the copy of a node, or `None` when it is gone,
/// after checking that exactly one key of every algorithm is active there.
fn state_of(node: &common::cluster::Node, id: &str) -> Option<identity::key::State> {
    let master_key = &node.settings().master_key;
    let keys = node
        .block_on(identity::key::load(node.store(), master_key))
        .unwrap();

    for algorithm in identity::key::Algorithm::ALL {
        let active = keys
            .iter()
            .filter(|key| key.algorithm == algorithm && key.state == identity::key::State::Active);

        assert_eq!(active.count(), 1, "{algorithm:?}");
    }

    keys.into_iter()
        .find(|key| key.id == id)
        .map(|key| key.state)
}

/// The id of a signing key, read from a row.
struct KeyId(String);

impl From<&mut hiqlite::Row<'_>> for KeyId {
    fn from(row: &mut hiqlite::Row<'_>) -> Self {
        Self(row.get("id"))
    }
}

fn scheduled_rotation_goes_on_through_a_change_of_leader(cluster: &mut common::cluster::Cluster) {
    // Earlier tests rotated at times of their own, far from the clock. The schedule reads
    // the clock, so it gets keys that were made now.
    let setup = cluster.node(1);
    let master_key = setup.settings().master_key.clone();
    let emptied = setup
        .store()
        .client()
        .execute("DELETE FROM signing_keys", hiqlite::params!());

    setup.block_on(emptied).unwrap();

    // The copy of the node may still show the old keys, and then nothing is made. The
    // leader has the new keys before any copy does, so it names the first one.
    let newest = "SELECT id FROM signing_keys WHERE algorithm = 'ES256' AND state = 'active'";
    let first = common::poll("the new keys to be made", REPLICATION_DEADLINE, || {
        setup
            .block_on(identity::key::ensure(setup.store(), &master_key))
            .unwrap();

        let policy = hiqlite::ReadPolicy::ReadIndex;
        let read = setup
            .store()
            .client()
            .query_consistent_map(newest, hiqlite::params!(), policy);
        let found: Vec<KeyId> = setup.block_on(read).unwrap();

        found.into_iter().next().map(|key| key.0)
    });

    // A copy that has the new key has the delete before it too: both came in order.
    for node in &cluster.nodes {
        common::poll("the new keys to replicate", REPLICATION_DEADLINE, || {
            let keys = node.block_on(identity::key::load(node.store(), &master_key));

            keys.unwrap()
                .iter()
                .any(|key| key.id == first)
                .then_some(())
        });
    }

    cluster.nodes.iter().for_each(start_rotation);

    let leader = leader_of(cluster);
    let watcher = (leader + 1) % cluster.nodes.len();
    let next_of = |node: &common::cluster::Node| {
        let keys = node.block_on(identity::key::load(node.store(), &master_key));
        let waiting = |key: &identity::key::Signing| {
            key.algorithm == identity::key::Algorithm::Es256
                && key.state == identity::key::State::Next
        };

        keys.unwrap().into_iter().find(waiting).map(|key| key.id)
    };

    // The leader publishes the successor: `next`. Then it stops, in the middle.
    let second = common::poll(
        "the successor to be published",
        REPLICATION_DEADLINE,
        || {
            assert_eq!(
                state_of(&cluster.nodes[watcher], &first),
                Some(identity::key::State::Active)
            );

            next_of(&cluster.nodes[watcher])
        },
    );

    cluster.nodes[leader].stop();

    // The new leader goes on: the successor signs and the first key retires, at once.
    let retired = common::poll("the successor to sign", REPLICATION_DEADLINE, || {
        let state = state_of(&cluster.nodes[watcher], &second);
        let promoted = state == Some(identity::key::State::Active);

        promoted.then(|| state_of(&cluster.nodes[watcher], &first))
    });

    assert_eq!(retired, Some(identity::key::State::Retired));

    // And the first key is dropped, while one key signs at every look.
    common::poll("the first key to be dropped", REPLICATION_DEADLINE, || {
        state_of(&cluster.nodes[watcher], &first)
            .is_none()
            .then_some(())
    });

    cluster.nodes[leader].start();
    cluster.nodes[leader].wait_until_ready();
}

fn failed_logins_counted_on_every_node_are_one_count(cluster: &mut common::cluster::Cluster) {
    let key = common::unique_email();
    let now = identity::store::now();
    let mut seen = Vec::new();

    // Failures alternate between the nodes, with no wait for replication in between.
    for round in 0..12 {
        let node = &cluster.nodes[round % cluster.nodes.len()];
        let gate = node.block_on(identity::throttle::check(node.store(), &key, now + 3_600));

        // Every node sees every failure so far before it counts its own.
        assert!(
            matches!(gate.unwrap(), identity::throttle::Gate::Open(count) if count.failures == i64::try_from(round).unwrap()),
            "round {round}"
        );

        let counted = node.block_on(identity::throttle::fail(node.store(), &key, now));

        seen.push(counted.unwrap().failures);
    }

    assert_eq!(seen, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);

    // The account is locked on every node at once.
    for node in &cluster.nodes {
        let gate = node.block_on(identity::throttle::check(node.store(), &key, now));

        assert_eq!(gate.unwrap(), identity::throttle::Gate::Blocked(now + 900));
    }
}

fn passkey_ceremonies_started_on_one_node_finish_on_another(
    cluster: &mut common::cluster::Cluster,
) {
    use identity::passkey;

    let now = identity::store::now();
    let [first, second, third] = &cluster.nodes[..] else {
        panic!("the cluster has three nodes");
    };
    let draft = identity::user::Draft::new(common::unique_email());
    let user = first
        .block_on(identity::user::create(first.store(), &draft, now))
        .unwrap();

    // Each step runs on the next node, with no wait in between.
    let started = passkey::start_registration(first.store(), first.settings(), &user, now);
    let ceremony = first.block_on(started).unwrap();
    let (mut device, credential) =
        common::authenticator::Authenticator::register(&ceremony.options);
    let answer = passkey::Answer::new(ceremony.id, credential);
    let (store, settings) = (second.store(), second.settings());
    let finished = passkey::finish_registration(store, settings, &user.id, "Phone", answer, now);
    let registered = second.block_on(finished).unwrap();

    assert!(matches!(registered, passkey::Registered::Added(_)));

    let ceremony = third
        .block_on(passkey::start_login(third.store(), third.settings(), now))
        .unwrap();
    let credential = device.sign(&ceremony.options);
    let answer = passkey::Answer::new(ceremony.id, credential);

    // The answer reaches every node at once, and signs in on one.
    let logins: Vec<Option<passkey::Login>> = std::thread::scope(|scope| {
        let racers: Vec<_> = [first, second, third]
            .into_iter()
            .map(|node| {
                let answer = answer.clone();

                scope.spawn(move || {
                    let login = passkey::finish_login(node.store(), node.settings(), answer, now);

                    node.block_on(login).unwrap()
                })
            })
            .collect();

        racers
            .into_iter()
            .map(|racer| racer.join().unwrap())
            .collect()
    });
    let signed_in: Vec<passkey::Login> = logins.into_iter().flatten().collect();

    assert_eq!(signed_in.len(), 1);
    assert_eq!(signed_in[0].user_id, user.id);
}

/// Makes the calls to other servers on a node, as `server::run` does.
fn start_calls(node: &common::cluster::Node) {
    let mut settings = node.settings().clone();

    settings.outbound_networks = vec!["127.0.0.0/8".parse().unwrap()];

    let store = node.store().clone();

    node.block_on(async {
        let keys = common::load_keys(&store).await;
        let state = identity::server::State::new(settings, store).with_keys(keys);

        tokio::spawn(async move { identity::deliver::keep_delivering(&state).await });
    });
}

fn calls_to_other_servers_are_made_also_when_the_leader_stops_halfway(
    cluster: &mut common::cluster::Cluster,
) {
    let now = identity::store::now();
    let setup = cluster.node(1);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel::<String>();
    // Slow enough that the leader is stopped with most of the calls still to be made.
    let router = axum::Router::new().route(
        "/ended",
        axum::routing::post(async move |body: String| {
            tokio::time::sleep(Duration::from_millis(50)).await;
            sender.send(body).unwrap();
        }),
    );
    let address = format!("{}/ended", runtime.block_on(common::listen(router)));
    let client = setup.block_on(common::web_client(setup.store())).client;
    let person = setup.block_on(common::person(setup.store()));
    let changes = identity::client::Changes {
        backchannel_logout_uri: identity::change::Field::Set(address),
        ..identity::client::Changes::default()
    };

    setup
        .block_on(identity::client::update(
            setup.store(),
            &client.id,
            &changes,
            now,
        ))
        .unwrap();

    let mut ended: Vec<String> = Vec::new();

    for _ in 0..30 {
        let started = setup.block_on(common::session_of(setup.store(), &person.user.id));
        let approval = identity::grant::Approval {
            client_id: client.id.clone(),
            user_id: person.user.id.clone(),
            session_id: started.session.id.clone(),
            redirect_uri: common::REDIRECT_URI.to_owned(),
            scope: "openid".to_owned(),
            nonce: None,
            code_challenge: common::pkce().challenge,
            api_id: None,
        };

        issue_codes(setup, &approval, 1, now);
        ended.push(started.session.id);
    }

    let revoke = identity::session::revoke_all(setup.store(), &person.user.id);

    assert_eq!(setup.block_on(revoke).unwrap(), ended.len());

    cluster.nodes.iter().for_each(start_calls);

    let leader = leader_of(cluster);
    let mut told = std::collections::HashSet::new();
    let mut note = |body: String| {
        let token = body.strip_prefix("logout_token=").unwrap();

        told.insert(
            common::jwt_part(token, 1)["sid"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    };

    note(receiver.recv_timeout(REPLICATION_DEADLINE).unwrap());
    cluster.nodes[leader].stop();

    // The ones that the leader had in hand come back when its lease ends, in a minute. No test
    // waits that long, so the clock of those rows is moved.
    let survivor = &cluster.nodes[(leader + 1) % cluster.nodes.len()];
    let hurry = "UPDATE deliveries SET next_try_at = 0 WHERE receiver = ?1 AND next_try_at > 0";

    common::poll("a new leader", REPLICATION_DEADLINE, || {
        let update = survivor
            .store()
            .client()
            .execute(hurry, params!(client.id.clone()));

        survivor.block_on(update).ok()
    });
    common::poll("every call to be made", REPLICATION_DEADLINE, || {
        receiver.try_iter().for_each(&mut note);

        let query = "SELECT id FROM deliveries WHERE receiver = ?1";
        let waiting = survivor
            .store()
            .client()
            .query_raw(query, params!(client.id.clone()));

        (survivor.block_on(waiting).ok()?.is_empty()).then_some(())
    });
    receiver.try_iter().for_each(&mut note);

    assert_eq!(told, ended.into_iter().collect());

    // The node that led comes back for the tests after this one.
    cluster.nodes[leader].start();
    cluster.nodes[leader].wait_until_ready();
}

fn every_event_is_told_after_a_receiver_was_down_and_the_leader_stopped(
    cluster: &mut common::cluster::Cluster,
) {
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;

    let is_up = std::sync::Arc::new(AtomicBool::new(false));
    let was_called = is_up.clone();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel::<(bool, String)>();
    let router = axum::Router::new().route(
        "/hook",
        axum::routing::post(async move |headers: http::HeaderMap| {
            let is_up = was_called.load(Ordering::SeqCst);
            let id = headers["webhook-id"].to_str().unwrap().to_owned();

            sender.send((is_up, id)).unwrap();

            if is_up {
                http::StatusCode::NO_CONTENT
            } else {
                http::StatusCode::SERVICE_UNAVAILABLE
            }
        }),
    );
    let address = format!("{}/hook", runtime.block_on(common::listen(router)));
    let setup = cluster.node(1);

    // The administrator makes the events through the API, as anyone would.
    let (id, events) = setup.block_on(async {
        let app = common::App {
            store: setup.store().clone(),
            keys: common::load_keys(setup.store()).await,
        };
        let network = "127.0.0.0/8".parse().unwrap();
        let api = common::Api {
            router: app.router_with(|settings| settings.outbound_network(network)),
            ..common::manager(&app).await
        };
        let new = json!({ "name": "Chat", "address": address, "events": ["webhook_updated"] });
        let created = common::json(api.send("POST", "/webhooks", new).await).await;
        let id = created["webhook"]["id"].as_str().unwrap().to_owned();
        let path = format!("/webhooks/{id}");

        for number in 0..20 {
            let name = json!({ "name": format!("Chat {number}") });

            api.send("PATCH", &path, name).await;
        }

        let query = format!("/events?kind=webhook_updated&subject={id}&limit=100");
        let events = api.get(&query).await;
        let ids = events["data"].as_array().unwrap().iter();
        let ids: std::collections::HashSet<String> = ids
            .map(|event| event["id"].as_str().unwrap().to_owned())
            .collect();

        (id, ids)
    });

    assert_eq!(events.len(), 20);

    cluster.nodes.iter().for_each(start_calls);

    let leader = leader_of(cluster);

    // It was called while it was down, and then the leader stops.
    receiver.recv_timeout(REPLICATION_DEADLINE).unwrap();
    cluster.nodes[leader].stop();
    is_up.store(true, Ordering::SeqCst);

    let survivor = &cluster.nodes[(leader + 1) % cluster.nodes.len()];
    let mut told = std::collections::HashSet::new();
    let hurry = "UPDATE deliveries SET next_try_at = 0 WHERE receiver = ?1 AND next_try_at > 0";

    common::poll("every event to be told", REPLICATION_DEADLINE, || {
        let arrived = receiver.try_iter().filter(|(is_up, _)| *is_up);

        told.extend(arrived.map(|(_, id)| id));

        // Nobody waits for the pauses and the lease of the stopped leader.
        let update = survivor
            .store()
            .client()
            .execute(hurry, params!(id.clone()));

        let _ = survivor.block_on(update);

        (told == events).then_some(())
    });

    cluster.nodes[leader].start();
    cluster.nodes[leader].wait_until_ready();
}

fn no_token_goes_unrecorded_while_the_leader_changes(cluster: &mut common::cluster::Cluster) {
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;

    let leader = leader_of(cluster);
    let survivor = (leader + 1) % cluster.nodes.len();
    let is_over = std::sync::Arc::new(AtomicBool::new(false));
    let ends = is_over.clone();
    let node = &cluster.nodes[survivor];
    let store = node.store().clone();

    // A machine asks for one token after the other. None of them needs a write but the event.
    let (client_id, asking) = node.block_on(async {
        let app = common::App {
            keys: common::load_keys(&store).await,
            store,
        };
        let created = common::machine(&app.store).await;
        let id = created.client.id.clone();
        let secret = created.secret.unwrap().expose().to_owned();
        let router = app.router();

        let asking = tokio::spawn(async move {
            let fields = [("grant_type", "client_credentials")];
            let auth = common::ClientAuth::Basic(&created.client.id, &secret);
            let mut issued = 0_usize;

            while !ends.load(Ordering::SeqCst) {
                let answer = common::post_form(&router, "/oauth/token", &auth, &fields).await;

                issued += usize::from(answer.status() == http::StatusCode::OK);
            }

            issued
        });

        (id, asking)
    });

    cluster.nodes[leader].stop();

    common::poll("a new leader", REPLICATION_DEADLINE, || {
        let mut others = cluster.nodes.iter().enumerate();

        others
            .any(|(index, node)| index != leader && node.block_on(node.store().is_leader()))
            .then_some(())
    });

    let survivor = &cluster.nodes[survivor];

    is_over.store(true, Ordering::SeqCst);

    let issued = survivor.block_on(asking).unwrap();
    let count = "SELECT id FROM events WHERE subject = ?1 AND kind = 'tokens_granted'";

    assert!(issued > 0);

    common::poll("every token to be recorded", REPLICATION_DEADLINE, || {
        let query = survivor
            .store()
            .client()
            .query_raw(count, params!(client_id.clone()));
        let events = survivor.block_on(query).unwrap().len();

        (events == issued).then_some(())
    });

    cluster.nodes[leader].start();
    cluster.nodes[leader].wait_until_ready();
}
