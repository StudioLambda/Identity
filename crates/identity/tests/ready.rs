//! How fast an instance is ready. It is a program of its own because it measures time: Cargo
//! runs one program after the other, so no other test takes the processor meanwhile.

#![allow(clippy::unwrap_used, reason = "a test panics to fail")]

use std::time::Duration;
use std::time::Instant;

use hiqlite::macros::params;

mod common;

/// The plan's target for a single node that starts on existing data.
const READY_TARGET: Duration = Duration::from_millis(100);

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
