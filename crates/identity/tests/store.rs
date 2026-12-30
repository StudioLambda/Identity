//! The embedded store: start, migrations, the readiness probe and restarts.

use std::time::Duration;
use std::time::Instant;

use axum::http;
use hiqlite::macros::params;
use identity::store;

mod common;

/// The plan's target for a single node that starts on existing data.
const READY_TARGET: Duration = Duration::from_millis(100);

/// Builds a router over a store that is not shared with other tests.
async fn router(store: &store::Store) -> axum::Router {
    let app = common::App {
        store: store.clone(),
        keys: common::load_keys(store).await,
    };

    app.router()
}

#[tokio::test]
async fn single_node_on_an_empty_directory_is_ready() {
    let directory = common::TempDir::new();
    let store = common::open_store(directory.path()).await;

    assert_eq!(store.readiness().await, Ok(()));

    let response = common::get(&router(&store).await, "/readyz").await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(common::text(response).await, "ready");
}

#[tokio::test]
async fn store_is_not_ready_before_its_migrations() {
    let directory = common::TempDir::new();
    let settings = common::settings(directory.path()).build().unwrap();
    let store = store::Store::open(&settings).await.unwrap();

    assert_eq!(store.readiness().await, Err(store::NotReady::Migrating));

    // No key can exist before the migrations, so this router has the empty cache of a
    // server that just started.
    let state = identity::server::State::new(settings, store.clone());
    let response = common::get(&identity::server::router(state), "/readyz").await;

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

    let store::NotReady::SchemaAhead(ahead) = reason else {
        panic!("not ready for another reason: {reason}");
    };

    assert_eq!(ahead.applied, 900);
    assert!(ahead.known < 900);

    let response = common::get(&router(&second).await, "/readyz").await;

    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        common::text(response)
            .await
            .contains("update this instance")
    );
}
