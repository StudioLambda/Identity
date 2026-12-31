//! Backups: taking one, sending it to a bucket and starting a node or a cluster from it.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use axum::body::Body;
use axum::extract;
use axum::http;
use axum::response::IntoResponse;
use identity::backup;
use identity::config;
use identity::key;
use identity::reseal;
use identity::store;
use identity::user;
use tower::ServiceExt;

use crate::common;

crate::harness![
    node_is_restored_from_the_encrypted_copy_in_a_bucket,
    store_does_not_open_with_a_schedule_out_of_range,
];

/// The longest a test waits for a backup to be written or sent.
const DEADLINE: Duration = Duration::from_secs(20);

/// The two recoveries, each on a cluster of its own, because they destroy it.
pub fn trials() -> Vec<libtest_mimic::Trial> {
    let cases: [common::cluster::Case; 2] = [
        (
            "backup::cluster_that_lost_every_volume_is_restored_from_a_backup",
            cluster_that_lost_every_volume_is_restored_from_a_backup,
        ),
        (
            "backup::cluster_that_lost_two_volumes_is_rebuilt_from_the_survivor",
            cluster_that_lost_two_volumes_is_rebuilt_from_the_survivor,
        ),
    ];

    cases
        .iter()
        .flat_map(|case| common::cluster::group(std::slice::from_ref(case)))
        .collect()
}

/// What a test knows about the data before the backup, to find it again after the restore.
struct Before {
    /// A signed-in user, a client and the browser of the user.
    scene: common::Scene,

    /// The answer of the token endpoint to the login of the user.
    tokens: serde_json::Value,

    /// The ids of the published signing keys.
    keys: serde_json::Value,
}

/// Signs a user in through a new client, and notes what the restore must bring back.
async fn fill(app: &common::App) -> Before {
    let mut scene = common::scene_with(app, &[]).await;
    let tokens = common::tokens_of(app, &scene).await;
    let keys = published_keys(app).await;

    // A browser holds the store it talks to, and would keep a stopped node from ending.
    scene.browser = common::Browser::new(axum::Router::new());

    Before {
        scene,
        tokens,
        keys,
    }
}

/// Reads the key set apps verify tokens with.
async fn published_keys(app: &common::App) -> serde_json::Value {
    let request = http::Request::get(identity::oauth::JWKS_PATH)
        .body(Body::empty())
        .unwrap();

    common::json(app.router().oneshot(request).await.unwrap()).await
}

/// Checks that the user, the client and the keys are there, that the token from before the
/// restore is accepted, that its refresh token works, and that the user can sign in.
async fn assert_restored(app: &common::App, before: &Before) {
    let person = &before.scene.person;
    let access_token = before.tokens["access_token"].as_str().unwrap();
    let refresh_token = before.tokens["refresh_token"].as_str().unwrap();

    assert_eq!(published_keys(app).await, before.keys);

    let request = http::Request::get(identity::oauth::USERINFO_PATH)
        .header("authorization", format!("Bearer {access_token}"))
        .body(Body::empty())
        .unwrap();
    let info = common::json(app.router().oneshot(request).await.unwrap()).await;

    assert_eq!(info["sub"], person.user.id.as_str());

    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    let refreshed = common::token_request(app, &before.scene, &fields).await;

    assert_eq!(refreshed.status(), http::StatusCode::OK);

    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get("/login").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let form = [
        ("csrf", csrf.as_str()),
        ("email", person.user.email.as_str()),
        ("password", person.password.as_str()),
    ];
    let answer = browser.post("/login", &form).await;

    assert_eq!(answer.status(), http::StatusCode::SEE_OTHER);
    assert!(browser.cookie("identity").is_some());
}

/// Returns an app over a store, with the signing keys the store holds.
///
/// A follower may read its copy before the keys it has just made are in it, so this reads
/// again until there is one for each algorithm.
async fn app_over(store: &store::Store) -> common::App {
    let complete = async {
        loop {
            let app = common::App {
                store: store.clone(),
                keys: common::load_keys(store).await,
            };

            if published_keys(&app).await["keys"].as_array().unwrap().len() == 2 {
                return app;
            }

            tokio::task::yield_now().await;
        }
    };

    tokio::time::timeout(DEADLINE, complete).await.unwrap()
}

/// Waits for the backup in a data directory and returns its path.
fn backup_in(data_dir: &Path) -> PathBuf {
    let directory = data_dir.join("state_machine/backups");

    common::poll("the backup to be written", DEADLINE, || {
        std::fs::read_dir(&directory)
            .ok()?
            .filter_map(|entry| Some(entry.ok()?.path()))
            .find(|path| path.extension().is_some_and(|kind| kind == "sqlite"))
    })
}

/// The objects a [`bucket`] holds, by name.
type Objects = Arc<Mutex<HashMap<String, Vec<u8>>>>;

/// Answers the few requests of the S3 protocol that a backup and a restore send.
async fn object(
    extract::State(objects): extract::State<Objects>,
    method: http::Method,
    extract::Path((_, name)): extract::Path<(String, String)>,
    body: axum::body::Bytes,
) -> http::Response<Body> {
    let mut objects = objects.lock().unwrap();

    if method == http::Method::PUT {
        objects.insert(name, body.to_vec());

        return http::StatusCode::OK.into_response();
    }

    objects.get(&name).map_or_else(
        || http::StatusCode::NOT_FOUND.into_response(),
        |bytes| bytes.clone().into_response(),
    )
}

/// Serves a bucket on a loopback port, and returns its settings and what it holds.
async fn bucket() -> (backup::Bucket, Objects) {
    let objects = Objects::default();
    let router = axum::Router::new()
        .route("/{bucket}/{name}", axum::routing::any(object))
        .with_state(objects.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());

    tokio::spawn(async move { axum::serve(listener, router).await });

    let bucket = backup::Bucket::new(endpoint, "backups").with_key("access", "secret");

    (bucket, objects)
}

fn cluster_that_lost_every_volume_is_restored_from_a_backup(
    cluster: &mut common::cluster::Cluster,
) {
    let node = cluster.node(1);
    let before = node.block_on(async {
        let app = app_over(node.store()).await;
        let before = fill(&app).await;

        app.store.client().backup().await.unwrap();

        before
    });

    // The copy is all that survives: `restore` removes the three data directories.
    let written = backup_in(&cluster.path().join("node-1"));
    let copy = cluster.path().join("copy.sqlite");

    std::fs::copy(written, &copy).unwrap();
    cluster.restore(&backup::Source::File(copy.display().to_string()));

    for node in &cluster.nodes {
        node.block_on(async {
            let id = &before.scene.person.user.id;

            assert!(user::find(node.store(), id).await.unwrap().is_some());
        });
    }

    let node = cluster.node(2);

    node.block_on(async {
        assert_restored(&app_over(node.store()).await, &before).await;
    });

    // The setting is still there at the next start, and must not undo what came after.
    let later = node.block_on(common::person(node.store()));

    node.stop();
    node.start();
    node.wait_until_ready();

    let found = node.block_on(user::find(node.store(), &later.user.id));

    assert!(found.unwrap().is_some());
}

fn cluster_that_lost_two_volumes_is_rebuilt_from_the_survivor(
    cluster: &mut common::cluster::Cluster,
) {
    let node = cluster.node(2);
    let before = node.block_on(async { fill(&app_over(node.store()).await).await });
    let id = &before.scene.person.user.id;

    for node in &cluster.nodes {
        common::poll("the user to replicate", DEADLINE, || {
            node.block_on(user::find(node.store(), id)).unwrap()
        });
    }

    // Nodes 1 and 2 are gone. Node 3 alone has no majority, so it is told to forget its
    // peers: it starts as a single node, on its own data.
    cluster.stop();

    let survivor = cluster.path().join("node-3");
    let reset = [("HQL_DANGER_RAFT_STATE_RESET", "true")];
    let started = common::start_binary_with(&survivor, &reset);

    drop(started);

    let copy = cluster.path().join("copy.sqlite");

    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let store = common::open_store(&survivor).await;

        store.client().backup().await.unwrap();
        std::fs::copy(backup_in(&survivor), &copy).unwrap();
        store.close().await.unwrap();
    });

    cluster.restore(&backup::Source::File(copy.display().to_string()));

    let node = cluster.node(1);

    node.block_on(async {
        assert_restored(&app_over(node.store()).await, &before).await;
    });
}

async fn node_is_restored_from_the_encrypted_copy_in_a_bucket(_app: common::App) {
    let (bucket, objects) = bucket().await;
    let plan = backup::Plan {
        bucket: Some(bucket),
        ..backup::Plan::default()
    };
    let first = common::TempDir::new();
    let settings = common::settings(first.path()).backup(plan.clone());
    let store = store::Store::open(&settings.build().unwrap())
        .await
        .unwrap();

    store.migrate().await.unwrap();

    let before = fill(&app_over(&store).await).await;

    store.client().backup().await.unwrap();

    let name = common::poll("the copy to arrive in the bucket", DEADLINE, || {
        objects.lock().unwrap().keys().next().cloned()
    });
    let sent = objects.lock().unwrap()[&name].clone();
    let is_readable = |text: &[u8]| sent.windows(text.len()).any(|part| part == text);

    assert!(!is_readable(b"SQLite format 3"));
    assert!(!is_readable(before.scene.person.user.email.as_bytes()));

    store.close().await.unwrap();

    let second = common::TempDir::new();
    let new = config::MasterKey::new([9; 32]);
    let keys = new.clone().with_other(&config::MasterKey::new([7; 32]));

    // The master key was changed since. The one of the copy is the other one now.
    let settings = common::settings(second.path())
        .master_key(keys.clone())
        .backup(plan)
        .restore(backup::Source::Object(name));
    let restored = store::Store::open(&settings.build().unwrap())
        .await
        .unwrap();

    restored.migrate().await.unwrap();
    assert_restored(&app_over(&restored).await, &before).await;

    let found = reseal::run_once(&restored, &keys).await.unwrap();

    assert_ne!(found.under_other_key, 0);
    assert!(key::load(&restored, &new).await.is_ok());
}

async fn store_does_not_open_with_a_schedule_out_of_range(_app: common::App) {
    let directory = common::TempDir::new();
    let plan = backup::Plan {
        schedule: "99 2 * * *".parse().unwrap(),
        ..backup::Plan::default()
    };
    let settings = common::settings(directory.path()).backup(plan);
    let opened = store::Store::open(&settings.build().unwrap()).await;

    assert!(matches!(opened, Err(store::Error::Start(_))));
}
