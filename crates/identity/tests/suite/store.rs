//! The embedded store: start, migrations, the readiness probe and restarts.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use hiqlite::macros::params;
use identity::store;

use crate::common;

crate::harness![
    single_node_on_an_empty_directory_is_ready,
    store_is_not_ready_before_its_migrations,
    binary_older_than_the_schema_stays_not_ready_and_says_why
];

/// Builds a router over a store that is not shared with other tests.
async fn router(store: &store::Store) -> axum::Router {
    let app = common::App {
        store: store.clone(),
        keys: common::load_keys(store).await,
    };

    app.router()
}

async fn single_node_on_an_empty_directory_is_ready(_app: common::App) {
    let directory = common::TempDir::new();
    let store = common::open_store(directory.path()).await;

    assert_eq!(store.readiness().await, Ok(()));

    let response = common::get(&router(&store).await, "/readyz").await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(common::text(response).await, "ready");
}

async fn store_is_not_ready_before_its_migrations(_app: common::App) {
    let directory = common::TempDir::new();
    common::assign_ports(directory.path());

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

async fn binary_older_than_the_schema_stays_not_ready_and_says_why(_app: common::App) {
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
