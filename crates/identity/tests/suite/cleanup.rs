//! The cleanup of expired rows. Every test has a store of its own, because a cleanup
//! removes what any test let expire.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test is its own documentation, and it panics to fail"
)]

use std::time::Duration;

use identity::cleanup;
use identity::config;
use identity::grant;
use identity::link;
use identity::passkey;
use identity::quota;
use identity::session;
use identity::store;
use identity::throttle;

use crate::common;

crate::harness![
    code_is_removed_at_its_expiry_and_not_before,
    link_is_removed_at_its_expiry_and_not_before,
    refresh_token_is_removed_at_its_expiry_and_not_before,
    session_is_removed_at_its_end_and_not_before,
    session_is_removed_at_its_idle_limit_and_not_before,
    session_takes_its_refresh_tokens_along,
    used_rows_stay_until_they_expire,
    more_rows_than_a_batch_are_all_removed,
    rows_of_now_are_never_removed,
    single_node_leads_and_cleans_in_the_background,
    failed_login_count_is_removed_when_it_is_forgotten_and_not_before,
    unanswered_passkey_challenges_are_removed,
    a_quota_is_removed_once_its_window_is_over,
    device_codes_are_removed_at_their_expiry_and_not_before,
];

/// A store that one test has to itself.
struct Private {
    /// The migrated single-node store.
    store: store::Store,

    /// Removed, with the data of the store, when the test ends.
    _directory: common::TempDir,
}

impl Private {
    /// Opens a store in a new directory.
    async fn open() -> Self {
        let directory = common::TempDir::new();
        let store = common::open_store(directory.path()).await;

        Self {
            store,
            _directory: directory,
        }
    }
}

/// A day in seconds.
const DAY: i64 = 86_400;

/// Returns the settings of the tests, which remove `batch` rows per statement.
fn settings(batch: u32) -> config::Settings {
    common::settings("unused")
        .cleanup_batch_size(batch)
        .build()
        .unwrap()
}

/// Counts the rows of `table` whose `column` is `value`.
async fn count(store: &store::Store, table: &str, column: &str, value: &str) -> i64 {
    let query = format!("SELECT COUNT(*) AS count FROM {table} WHERE {column} = $1");
    let rows = store
        .client()
        .query_raw(query, hiqlite::params!(value.to_owned()))
        .await
        .unwrap();

    rows.into_iter().next().unwrap().get("count")
}

/// What a test needs to make rows: a client, a user, and a session of the user that is
/// good now.
#[expect(
    clippy::struct_field_names,
    reason = "three ids of three different things"
)]
struct Owner {
    client_id: String,
    user_id: String,
    session_id: String,
}

async fn owner(app: &Private) -> Owner {
    let client = common::web_client(&app.store).await.client;
    let person = common::person(&app.store).await;
    let started = common::session_of(&app.store, &person.user.id).await;

    Owner {
        client_id: client.id,
        user_id: person.user.id,
        session_id: started.session.id,
    }
}

/// Issues an authorization code at `now` and returns it.
async fn code(app: &Private, owner: &Owner, now: i64) -> String {
    let approval = grant::Approval {
        client_id: owner.client_id.clone(),
        user_id: owner.user_id.clone(),
        session_id: owner.session_id.clone(),
        redirect_uri: common::REDIRECT_URI.to_owned(),
        scope: "openid".to_owned(),
        nonce: None,
        code_challenge: common::pkce().challenge,
        api_id: None,
    };
    let issued = grant::issue_code(&app.store, &settings(500), &approval, now)
        .await
        .unwrap();

    issued.expose().to_owned()
}

/// Issues a refresh token that expires at `expires_at`, and returns it.
async fn refresh_token(app: &Private, owner: &Owner, expires_at: i64) -> String {
    let now = store::now();
    let code = code(app, owner, now).await;
    let redeemed = grant::redeem_code(&app.store, &code, &owner.client_id, now)
        .await
        .unwrap();

    let grant::Redemption::Redeemed(granted) = redeemed else {
        panic!("the code was not redeemed: {redeemed:?}");
    };

    let issued = grant::issue_refresh(&app.store, &granted.origin(), expires_at, now)
        .await
        .unwrap()
        .unwrap();

    issued.expose().to_owned()
}

/// Runs a cleanup as it would have run at `now`.
async fn clean(app: &Private, settings: &config::Settings, now: i64) {
    cleanup::run_once(&app.store, settings, now).await.unwrap();
}

async fn code_is_removed_at_its_expiry_and_not_before(_app: common::App) {
    let app = Private::open().await;
    let owner = owner(&app).await;
    let issued_at = store::now() - 1_000;
    let expires_at = issued_at + 60;

    code(&app, &owner, issued_at).await;
    clean(&app, &settings(500), expires_at - 1).await;

    assert_eq!(
        count(
            &app.store,
            "authorization_codes",
            "client_id",
            &owner.client_id
        )
        .await,
        1
    );

    clean(&app, &settings(500), expires_at).await;

    assert_eq!(
        count(
            &app.store,
            "authorization_codes",
            "client_id",
            &owner.client_id
        )
        .await,
        0
    );
}

async fn link_is_removed_at_its_expiry_and_not_before(_app: common::App) {
    let app = Private::open().await;
    let owner = owner(&app).await;
    let issued_at = store::now() - 30 * DAY;
    let expires_at = issued_at + i64::try_from(link::INVITE_TTL.as_secs()).unwrap();

    link::issue(&app.store, &owner.user_id, link::Purpose::Invite, issued_at)
        .await
        .unwrap();
    clean(&app, &settings(500), expires_at - 1).await;

    assert_eq!(
        count(&app.store, "links", "user_id", &owner.user_id).await,
        1
    );

    clean(&app, &settings(500), expires_at).await;

    assert_eq!(
        count(&app.store, "links", "user_id", &owner.user_id).await,
        0
    );
}

async fn refresh_token_is_removed_at_its_expiry_and_not_before(_app: common::App) {
    let app = Private::open().await;
    let owner = owner(&app).await;
    let expires_at = store::now() - 100;

    refresh_token(&app, &owner, expires_at).await;
    clean(&app, &settings(500), expires_at - 1).await;

    assert_eq!(
        count(&app.store, "refresh_tokens", "client_id", &owner.client_id).await,
        1
    );

    clean(&app, &settings(500), expires_at).await;

    assert_eq!(
        count(&app.store, "refresh_tokens", "client_id", &owner.client_id).await,
        0
    );
    // The session of the token is still good, and stays.
    assert_eq!(
        count(&app.store, "sessions", "id", &owner.session_id).await,
        1
    );
}

async fn session_is_removed_at_its_end_and_not_before(_app: common::App) {
    let app = Private::open().await;
    let person = common::person(&app.store).await;
    let life = Duration::from_hours(14 * 24);
    // The idle limit is as long as the life, so only the end of the session counts here.
    let settings = common::settings("unused")
        .session_ttl(life)
        .session_idle_ttl(life)
        .build()
        .unwrap();
    let started_at = store::now() - 20 * DAY;
    let expires_at = started_at + 14 * DAY;
    let login = session::Login::new(person.user.id.clone(), ["pwd"]);

    session::start(&app.store, &settings, &login, started_at)
        .await
        .unwrap();
    clean(&app, &settings, expires_at - 1).await;

    assert_eq!(
        count(&app.store, "sessions", "user_id", &person.user.id).await,
        1
    );

    clean(&app, &settings, expires_at).await;

    assert_eq!(
        count(&app.store, "sessions", "user_id", &person.user.id).await,
        0
    );
}

async fn session_is_removed_at_its_idle_limit_and_not_before(_app: common::App) {
    let app = Private::open().await;
    let person = common::person(&app.store).await;
    let settings = settings(500);
    let started_at = store::now() - 3 * DAY;
    let idle_end = started_at + i64::try_from(settings.session_idle_ttl.as_secs()).unwrap();
    let login = session::Login::new(person.user.id.clone(), ["pwd"]);
    let started = session::start(&app.store, &settings, &login, started_at)
        .await
        .unwrap();

    clean(&app, &settings, idle_end - 1).await;

    // The cleanup and the readers agree on the second a session ends.
    assert!(
        session::get(&app.store, &settings, &started.session.id, idle_end - 1)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        session::get(&app.store, &settings, &started.session.id, idle_end)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        count(&app.store, "sessions", "user_id", &person.user.id).await,
        1
    );

    clean(&app, &settings, idle_end).await;

    assert_eq!(
        count(&app.store, "sessions", "user_id", &person.user.id).await,
        0
    );
}

async fn session_takes_its_refresh_tokens_along(_app: common::App) {
    let app = Private::open().await;
    let client = common::web_client(&app.store).await.client;
    let person = common::person(&app.store).await;
    let settings = settings(500);
    let started_at = store::now() - 3 * DAY;
    let login = session::Login::new(person.user.id.clone(), ["pwd"]);
    let started = session::start(&app.store, &settings, &login, started_at)
        .await
        .unwrap();
    let owner = Owner {
        client_id: client.id,
        user_id: person.user.id,
        session_id: started.session.id,
    };

    // The token itself has not expired. Its session has, and no reader accepts it.
    refresh_token(&app, &owner, store::now() + DAY).await;
    clean(&app, &settings, store::now()).await;

    assert_eq!(
        count(&app.store, "sessions", "id", &owner.session_id).await,
        0
    );
    assert_eq!(
        count(&app.store, "refresh_tokens", "client_id", &owner.client_id).await,
        0
    );
}

async fn used_rows_stay_until_they_expire(_app: common::App) {
    let app = Private::open().await;
    let owner = owner(&app).await;
    let now = store::now();
    let first = refresh_token(&app, &owner, now + DAY).await;
    let rotated = grant::rotate_refresh(&app.store, &first, now + DAY, now).await;

    clean(&app, &settings(500), now).await;

    // A used code and a used token are how a second use is told apart from a stranger.
    assert!(rotated.unwrap().is_some());
    assert_eq!(
        count(
            &app.store,
            "authorization_codes",
            "client_id",
            &owner.client_id
        )
        .await,
        1
    );
    assert_eq!(
        count(&app.store, "refresh_tokens", "client_id", &owner.client_id).await,
        2
    );
}

async fn more_rows_than_a_batch_are_all_removed(_app: common::App) {
    let app = Private::open().await;
    let owner = owner(&app).await;
    let issued_at = store::now() - 1_000;

    for _ in 0..7 {
        code(&app, &owner, issued_at).await;
    }

    // One that is still good, among them.
    code(&app, &owner, store::now()).await;
    clean(&app, &settings(2), store::now()).await;

    assert_eq!(
        count(
            &app.store,
            "authorization_codes",
            "client_id",
            &owner.client_id
        )
        .await,
        1
    );
}

async fn rows_of_now_are_never_removed(_app: common::App) {
    let app = Private::open().await;
    let owner = owner(&app).await;
    let now = store::now();

    code(&app, &owner, now).await;
    refresh_token(&app, &owner, now + 1).await;
    link::issue(&app.store, &owner.user_id, link::Purpose::Recovery, now)
        .await
        .unwrap();

    for batch in [1, 500] {
        clean(&app, &settings(batch), now).await;
    }

    assert_eq!(
        count(
            &app.store,
            "authorization_codes",
            "client_id",
            &owner.client_id
        )
        .await,
        2
    );
    assert_eq!(
        count(&app.store, "refresh_tokens", "client_id", &owner.client_id).await,
        1
    );
    assert_eq!(
        count(&app.store, "links", "user_id", &owner.user_id).await,
        1
    );
    assert_eq!(
        count(&app.store, "sessions", "id", &owner.session_id).await,
        1
    );
}

async fn single_node_leads_and_cleans_in_the_background(_app: common::App) {
    let app = Private::open().await;
    let owner = owner(&app).await;
    let settings = common::settings("unused")
        .cleanup_interval(Duration::from_millis(20))
        .build()
        .unwrap();
    let store = app.store.clone();
    let task = tokio::spawn(async move { cleanup::keep_clean(&store, &settings).await });

    assert!(app.store.is_leader().await);

    code(&app, &owner, store::now() - 1_000).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    while count(
        &app.store,
        "authorization_codes",
        "client_id",
        &owner.client_id,
    )
    .await
        > 0
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the code was never removed"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    task.abort();
}

async fn failed_login_count_is_removed_when_it_is_forgotten_and_not_before(_app: common::App) {
    let app = Private::open().await;
    let failed_at = store::now() - 3 * DAY;
    let forgotten_at = failed_at + i64::try_from(throttle::FORGET_AFTER.as_secs()).unwrap();

    throttle::fail(&app.store, "ada@example.com", failed_at)
        .await
        .unwrap();
    clean(&app, &settings(500), forgotten_at - 1).await;

    assert_eq!(
        count(&app.store, "throttles", "key", "ada@example.com").await,
        1
    );

    clean(&app, &settings(500), forgotten_at).await;

    assert_eq!(
        count(&app.store, "throttles", "key", "ada@example.com").await,
        0
    );
}

async fn unanswered_passkey_challenges_are_removed(_app: common::App) {
    let app = Private::open().await;
    let settings = settings(1);
    let now = store::now();
    let first = passkey::start_login(&app.store, &settings, now)
        .await
        .unwrap();
    let second = passkey::start_login(&app.store, &settings, now)
        .await
        .unwrap();
    let later = passkey::start_login(&app.store, &settings, now + 1)
        .await
        .unwrap();

    clean(&app, &settings, first.expires_at).await;

    for (ceremony, left) in [(first, 0), (second, 0), (later, 1)] {
        let rows = count(&app.store, "passkey_ceremonies", "id", &ceremony.id).await;

        assert_eq!(rows, left);
    }
}

async fn device_codes_are_removed_at_their_expiry_and_not_before(_app: common::App) {
    let app = Private::open().await;
    let server = identity::server::State::new(settings(1), app.store.clone());
    let router = identity::server::router(server);
    let client = common::device_client(&app.store).await;

    common::device_codes(&router, &client.id, "openid").await;

    let now = store::now();

    for (at, left) in [(now + 60, 1), (now + DAY, 0)] {
        clean(&app, &settings(1), at).await;

        let rows = count(&app.store, "device_codes", "client_id", &client.id).await;

        assert_eq!(rows, left);
    }
}

async fn a_quota_is_removed_once_its_window_is_over(_app: common::App) {
    let app = Private::open().await;
    let now = store::now();
    let hourly = quota::Quota {
        most: 1,
        window: Duration::from_hours(1),
    };

    assert!(quota::take(&app.store, "a", hourly, now).await.unwrap());
    assert!(!quota::take(&app.store, "a", hourly, now).await.unwrap());

    let early = cleanup::run_once(&app.store, &settings(500), now + 3_599)
        .await
        .unwrap();
    let late = cleanup::run_once(&app.store, &settings(500), now + 3_600)
        .await
        .unwrap();

    assert_eq!((early.quotas, late.quotas), (0, 1));
    assert!(quota::take(&app.store, "a", hourly, now).await.unwrap());
}
