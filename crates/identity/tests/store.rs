//! The embedded store: start, migrations, the readiness probe and restarts.

use std::time::Duration;
use std::time::Instant;

use axum::http;
use hiqlite::macros::params;
use identity::store;

mod common;

/// The longest a test waits for the binary to become ready.
const DEADLINE: Duration = Duration::from_secs(20);

/// The plan's target for a single node that starts on existing data.
const READY_TARGET: Duration = Duration::from_millis(100);

/// Waits until the binary at `address` answers 200 on `/readyz`.
fn wait_until_ready(address: &str) {
    common::poll("the binary to be ready", DEADLINE, || {
        let answer = common::http_get(address, "/readyz")?;

        (answer.status == 200).then_some(())
    });
}

#[tokio::test]
async fn single_node_on_an_empty_directory_is_ready() {
    let directory = common::TempDir::new();
    let store = common::open_store(directory.path()).await;

    assert_eq!(store.readiness().await, Ok(()));

    let response = common::get(&common::router(&store), "/readyz").await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(common::text(response).await, "ready");
}

#[tokio::test]
async fn store_is_not_ready_before_its_migrations() {
    let directory = common::TempDir::new();
    let settings = common::settings(directory.path()).build().unwrap();
    let store = store::Store::open(&settings).await.unwrap();

    assert_eq!(store.readiness().await, Err(store::NotReady::Migrating));

    let response = common::get(&common::router(&store), "/readyz").await;

    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        common::text(response).await,
        "the migrations have not finished"
    );
}

#[tokio::test]
async fn single_node_keeps_its_data_and_is_ready_fast_after_a_restart() {
    let directory = common::TempDir::new();
    let first = common::open_store(directory.path()).await;
    let create = "CREATE TABLE restart_probe (id INTEGER PRIMARY KEY) STRICT";

    first.client().execute(create, params!()).await.unwrap();
    first
        .client()
        .execute("INSERT INTO restart_probe (id) VALUES (7)", params!())
        .await
        .unwrap();
    first.close().await.unwrap();

    let started = Instant::now();
    let second = common::open_store(directory.path()).await;
    let ready = second.readiness().await;
    let elapsed = started.elapsed();

    assert_eq!(ready, Ok(()));
    assert!(
        elapsed < READY_TARGET,
        "ready after {elapsed:?}, the target is {READY_TARGET:?}"
    );

    let rows = second
        .client()
        .query_raw("SELECT id FROM restart_probe", params!())
        .await
        .unwrap();

    assert_eq!(rows.len(), 1);
}

#[tokio::test]
async fn binary_older_than_the_schema_stays_not_ready_and_says_why() {
    let directory = common::TempDir::new();
    let first = common::open_store(directory.path()).await;
    let newer =
        "INSERT INTO _migrations (id, name, ts, hash) VALUES (900, 'from_a_newer_release', 0, 'x')";

    first.client().execute(newer, params!()).await.unwrap();
    first.close().await.unwrap();

    let second = common::open_store(directory.path()).await;
    let reason = second.readiness().await.unwrap_err();

    assert_eq!(
        reason,
        store::SchemaAhead {
            applied: 900,
            known: 1
        }
        .into()
    );

    let response = common::get(&common::router(&second), "/readyz").await;

    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        common::text(response)
            .await
            .contains("update this instance")
    );
}

#[test]
fn binary_is_ready_again_after_a_restart_and_after_a_kill() {
    let directory = common::TempDir::new();

    let (first, address) = common::start_binary(directory.path());
    wait_until_ready(&address);
    common::signal(&first, "KILL");
    drop(first);

    let (second, address) = common::start_binary(directory.path());
    wait_until_ready(&address);
    common::signal(&second, "TERM");
    drop(second);

    let (_third, address) = common::start_binary(directory.path());
    wait_until_ready(&address);
}
