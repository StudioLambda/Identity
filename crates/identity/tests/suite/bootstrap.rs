//! The first administrator: made once, with a link that sets their password.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::bootstrap;
use identity::client;
use identity::config;
use identity::link;
use identity::store;
use identity::user;

use crate::common;

// The store of this target starts with no administrator, and only the first test makes
// one. The second never does, so the two can run at once.
crate::harness![
    first_start_creates_one_administrator_whose_link_sets_a_password,
    start_without_the_setting_creates_nobody,
    start_with_a_client_secret_registers_the_first_client_once,
    start_with_the_console_registers_its_client_once,
];

/// The password the administrator sets.
const PASSWORD: &str = "four quiet words together";

/// Settings that name a first administrator.
fn settings(email: &str) -> config::Settings {
    common::settings("unused")
        .bootstrap_email(email)
        .build()
        .unwrap()
}

async fn first_start_creates_one_administrator_whose_link_sets_a_password(_app: common::App) {
    // An administrator any other test made would leave nothing to create.
    let (app, _directory) = common::App::private().await;

    let now = store::now();
    let email = common::unique_email();
    let invite = bootstrap::run(&app.store, &settings(&email), now)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(invite.email, email);
    assert!(invite.link.starts_with("http://localhost:8080/link/"));

    let admin = user::find_by_email(&app.store, &email)
        .await
        .unwrap()
        .unwrap();

    assert!(
        user::is_member(&app.store, user::ADMINS, &admin.id)
            .await
            .unwrap()
    );
    assert!(!admin.has_password);

    // A restart, and a start with another address, make nobody and no second link.
    let other = common::unique_email();

    assert_eq!(
        bootstrap::run(&app.store, &settings(&email), now)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        bootstrap::run(&app.store, &settings(&other), now)
            .await
            .unwrap(),
        None
    );
    assert_eq!(user::find_by_email(&app.store, &other).await.unwrap(), None);

    // The link from the log sets a password, and the password signs in.
    let path = invite.link.trim_start_matches("http://localhost:8080");
    let token = path.trim_start_matches(link::PATH_PREFIX);
    let found = link::find(&app.store, token, now).await.unwrap().unwrap();

    assert_eq!(found.user_id, admin.id);
    assert_eq!(found.purpose, link::Purpose::Invite);

    let mut browser = common::Browser::new(app.router());
    let csrf = common::hidden_field(&common::text(browser.get(path).await).await, "csrf");
    let set = browser
        .post(path, &[("csrf", csrf.as_str()), ("password", PASSWORD)])
        .await;

    assert_eq!(set.status(), http::StatusCode::OK);

    let fields = [
        ("csrf", csrf.as_str()),
        ("email", email.as_str()),
        ("password", PASSWORD),
    ];
    let signed_in = browser.post("/login", &fields).await;

    assert_eq!(signed_in.status(), http::StatusCode::SEE_OTHER);
    assert!(browser.cookie("identity").is_some());
}

async fn start_without_the_setting_creates_nobody(app: common::App) {
    let settings = common::settings("unused").build().unwrap();

    assert_eq!(settings.bootstrap_email, None);
    assert_eq!(
        bootstrap::run(&app.store, &settings, store::now())
            .await
            .unwrap(),
        None
    );
}

async fn start_with_a_client_secret_registers_the_first_client_once(app: common::App) {
    let now = store::now();
    let register = async |settings: config::Builder| {
        let settings = settings.build().unwrap();

        bootstrap::register_client(&app.store, &settings, now)
            .await
            .unwrap()
    };
    let settings = || common::settings("unused");
    let (first, second) = (
        "the first secret of the first client",
        "another secret that comes too late",
    );

    assert!(!register(settings()).await);

    let started = tokio::join!(
        register(settings().bootstrap_client_secret(first)),
        register(settings().bootstrap_client_secret(first)),
    );

    assert!(started.0 ^ started.1);
    assert!(!register(settings().bootstrap_client_secret(second)).await);

    let found = client::find(&app.store, bootstrap::CLIENT_ID).await;
    let found = found.unwrap().unwrap();

    assert!(found.verify_secret(first, store::now()));
    assert!(!found.verify_secret(second, store::now()));
    assert_eq!(found.scopes, ["identity:manage"]);
    assert_eq!(found.grants, [client::Grant::ClientCredentials]);
}

async fn start_with_the_console_registers_its_client_once(app: common::App) {
    let now = store::now();
    let off = common::settings("unused").build().unwrap();
    let on = common::settings("unused").console(true).build().unwrap();
    let register = async |settings| {
        bootstrap::register_console(&app.store, settings, now)
            .await
            .unwrap()
    };

    assert!(!register(&off).await);
    assert!(register(&on).await);
    assert!(!register(&on).await);

    let console = client::find(&app.store, bootstrap::CONSOLE_CLIENT_ID)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(console.kind, client::Kind::Public);
    assert!(console.trusted);
    assert!(console.allows_redirect("http://localhost:8080/console/"));
    assert!(console.allows_post_logout_redirect("http://localhost:8080/console/"));
    assert!(console.allows_scope("identity:manage"));
}
