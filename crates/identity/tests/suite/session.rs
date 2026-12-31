//! Sessions: starting one, finding it again, its limits and its cookie.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::time::Duration;

use axum::http;
use hiqlite::macros::params;
use identity::config;
use identity::secret;
use identity::session;
use identity::store;
use identity::user;

use crate::common;

crate::harness![
    started_session_is_found_by_its_cookie_value,
    table_never_holds_the_cookie_value,
    every_login_gets_a_new_id_and_a_new_value,
    login_of_the_same_user_goes_on_with_the_session,
    login_of_another_user_does_not_take_a_session_over,
    login_does_not_outrun_a_new_password,
    login_does_not_outrun_a_disabled_account,
    value_that_is_not_a_session_finds_nothing,
    session_ends_at_its_expiry,
    session_ends_after_the_idle_limit,
    use_is_recorded_at_most_once_a_minute,
    revoked_session_is_refused_at_once,
    revoking_all_ends_the_sessions_of_one_user_only,
    deleting_the_user_ends_its_sessions,
    list_shows_the_live_sessions_newest_first,
    long_user_agent_is_cut_at_a_character,
    cookie_is_host_only_and_secure_over_tls,
    cookie_without_tls_has_no_prefix_and_no_secure,
    cookie_is_read_among_others,
];

const NOW: i64 = 1_800_000_000;

const DAY: i64 = 24 * 60 * 60;

fn settings() -> config::Settings {
    common::settings("unused").build().unwrap()
}

/// Creates a user and starts a session for it at [`NOW`].
async fn start(app: &common::App) -> session::Started {
    let draft = user::Draft::new(common::unique_email());
    let created = user::create(&app.store, &draft, NOW).await.unwrap();
    let login = session::Login::new(created.id, ["pwd"])
        .user_agent("a browser")
        .address("203.0.113.7");

    session::start(&app.store, &settings(), &login, NOW)
        .await
        .unwrap()
}

/// Looks a cookie value up at `now`.
async fn find(app: &common::App, started: &session::Started, now: i64) -> Option<session::Session> {
    session::find(&app.store, &settings(), started.token.expose(), now)
        .await
        .unwrap()
}

async fn started_session_is_found_by_its_cookie_value(app: common::App) {
    let started = start(&app).await;
    let found = find(&app, &started, NOW + 5).await.unwrap();

    assert_eq!(found, started.session);
    assert_eq!(found.amr, ["pwd"]);
    assert_eq!(found.created_at, NOW);
    assert_eq!(found.expires_at, NOW + 14 * DAY);
    assert_eq!(found.user_agent, "a browser");
    assert_eq!(found.address, "203.0.113.7");
    assert_eq!(
        uuid::Uuid::parse_str(&found.id).unwrap().get_version_num(),
        7
    );
}

async fn table_never_holds_the_cookie_value(app: common::App) {
    let started = start(&app).await;
    let query =
        "SELECT id, token_digest, user_id, amr, user_agent, address FROM sessions WHERE id = ?1";
    let mut rows = app
        .store
        .client()
        .query_raw(query, params!(started.session.id.clone()))
        .await
        .unwrap();
    let row = &mut rows[0];

    // Reading a column takes it out of the row, so each one is read once.
    for column in [
        "id",
        "token_digest",
        "user_id",
        "amr",
        "user_agent",
        "address",
    ] {
        let stored: String = row.get(column);

        assert!(
            !stored.contains(started.token.expose()),
            "`{column}` holds the cookie value"
        );

        if column == "token_digest" {
            assert_eq!(stored, secret::Digest::of(started.token.expose()).to_hex());
        }
    }
}

async fn every_login_gets_a_new_id_and_a_new_value(app: common::App) {
    let first = start(&app).await;
    let login = session::Login::new(first.session.user_id.clone(), ["pwd"]);
    let second = session::start(&app.store, &settings(), &login, NOW)
        .await
        .unwrap();

    assert_ne!(first.session.id, second.session.id);
    assert_ne!(first.token.expose(), second.token.expose());
    assert!(find(&app, &first, NOW).await.is_some());
    assert!(find(&app, &second, NOW).await.is_some());
}

async fn login_of_the_same_user_goes_on_with_the_session(app: common::App) {
    let first = start(&app).await;
    let user_id = first.session.user_id.as_str();
    let strong = session::Login::new(user_id, ["pwd", "otp", "mfa"]).continues(&first.session.id);
    let later = NOW + 60;
    let second = session::start(&app.store, &settings(), &strong, later).await;
    let second = second.unwrap();

    assert_eq!(second.session.id, first.session.id);
    assert_eq!(find(&app, &second, later).await.unwrap(), second.session);
    assert_eq!(second.session.created_at, later);
    assert!(find(&app, &first, later).await.is_none());

    // A weaker login does not keep the methods of the one before it.
    let weak = session::Login::new(user_id, ["pwd"]).continues(&first.session.id);
    let third = session::start(&app.store, &settings(), &weak, later).await;
    let third = find(&app, &third.unwrap(), later).await.unwrap();

    assert!(!third.has_second_factor());

    // One that has ended is not brought back.
    session::revoke(&app.store, &first.session.id)
        .await
        .unwrap();

    let fourth = session::start(&app.store, &settings(), &weak, later).await;

    assert_ne!(fourth.unwrap().session.id, first.session.id);
}

async fn login_of_another_user_does_not_take_a_session_over(app: common::App) {
    let first = start(&app).await;
    let other = common::person(&app.store).await;
    let login = session::Login::new(other.user.id, ["pwd"]).continues(&first.session.id);
    let second = session::start(&app.store, &settings(), &login, NOW).await;

    assert_ne!(second.unwrap().session.id, first.session.id);
    assert!(find(&app, &first, NOW).await.is_some());
}

async fn login_does_not_outrun_a_new_password(app: common::App) {
    let person = common::person(&app.store).await;
    let id = &person.user.id;
    let login = |hash: &str| session::Login::new(id.as_str(), ["pwd"]).password_hash(hash);

    user::set_password_hash(&app.store, id, "the new hash", NOW)
        .await
        .unwrap();

    let old = session::start(&app.store, &settings(), &login("the old hash"), NOW).await;
    let new = session::start(&app.store, &settings(), &login("the new hash"), NOW).await;

    assert!(matches!(old, Err(session::Error::Outdated)));
    assert!(new.is_ok());
}

async fn login_does_not_outrun_a_disabled_account(app: common::App) {
    let person = common::person(&app.store).await;
    let login = session::Login::new(person.user.id.as_str(), ["passkey"]);

    user::set_disabled(&app.store, &person.user.id, true, NOW)
        .await
        .unwrap();

    let started = session::start(&app.store, &settings(), &login, NOW).await;

    assert!(matches!(started, Err(session::Error::Outdated)));
}

async fn value_that_is_not_a_session_finds_nothing(app: common::App) {
    let never_issued = secret::Token::generate().unwrap();

    for value in ["", "short", never_issued.expose()] {
        let found = session::find(&app.store, &settings(), value, NOW)
            .await
            .unwrap();

        assert_eq!(found, None, "{value:?}");
    }
}

async fn session_ends_at_its_expiry(app: common::App) {
    let started = start(&app).await;
    let mut now = NOW;

    // Used every twelve hours, so only the absolute limit can end it.
    while now + DAY / 2 < NOW + 14 * DAY {
        now += DAY / 2;

        assert!(find(&app, &started, now).await.is_some());
    }

    assert!(find(&app, &started, NOW + 14 * DAY - 1).await.is_some());
    assert_eq!(find(&app, &started, NOW + 14 * DAY).await, None);
}

async fn session_ends_after_the_idle_limit(app: common::App) {
    let started = start(&app).await;

    assert!(find(&app, &started, NOW + DAY - 1).await.is_some());

    // The use a second before the limit counted, so the limit moved with it.
    assert!(find(&app, &started, NOW + 2 * DAY - 2).await.is_some());
    assert_eq!(find(&app, &started, NOW + 3 * DAY - 2).await, None);
}

async fn use_is_recorded_at_most_once_a_minute(app: common::App) {
    let started = start(&app).await;

    assert_eq!(
        find(&app, &started, NOW + 59).await.unwrap().last_seen_at,
        NOW
    );
    assert_eq!(
        find(&app, &started, NOW + 60).await.unwrap().last_seen_at,
        NOW + 60
    );
    assert_eq!(
        find(&app, &started, NOW + 100).await.unwrap().last_seen_at,
        NOW + 60
    );

    let listed = listed(&app, &started.session.user_id, NOW).await;

    assert_eq!(listed[0].last_seen_at, NOW + 60);
}

async fn revoked_session_is_refused_at_once(app: common::App) {
    let started = start(&app).await;

    assert!(
        session::revoke(&app.store, &started.session.id)
            .await
            .unwrap()
    );
    assert_eq!(find(&app, &started, NOW).await, None);
    assert!(
        !session::revoke(&app.store, &started.session.id)
            .await
            .unwrap()
    );
}

async fn revoking_all_ends_the_sessions_of_one_user_only(app: common::App) {
    let first = start(&app).await;
    let other = start(&app).await;
    let login = session::Login::new(first.session.user_id.clone(), ["pwd"]);
    let second = session::start(&app.store, &settings(), &login, NOW)
        .await
        .unwrap();

    assert_eq!(
        session::revoke_all(&app.store, &first.session.user_id)
            .await
            .unwrap(),
        2
    );
    assert_eq!(find(&app, &first, NOW).await, None);
    assert_eq!(find(&app, &second, NOW).await, None);
    assert!(find(&app, &other, NOW).await.is_some());
}

async fn deleting_the_user_ends_its_sessions(app: common::App) {
    let started = start(&app).await;

    assert!(
        user::delete(&app.store, &started.session.user_id)
            .await
            .unwrap()
    );
    assert_eq!(find(&app, &started, NOW).await, None);
}

/// Returns the first sessions a list shows at `now`.
async fn listed(app: &common::App, user_id: &str, now: i64) -> Vec<session::Session> {
    let page = store::Page::first(10);

    session::list(&app.store, &settings(), user_id, &page, now)
        .await
        .unwrap()
}

async fn list_shows_the_live_sessions_newest_first(app: common::App) {
    let first = start(&app).await;
    let user_id = first.session.user_id.clone();
    let login = session::Login::new(user_id.clone(), ["pwd", "otp", "mfa"]);
    let second = session::start(&app.store, &settings(), &login, NOW + 10)
        .await
        .unwrap();
    let both = listed(&app, &user_id, NOW + 10).await;
    // By then the first one was not used for a day.
    let later = listed(&app, &user_id, NOW + DAY + 5).await;

    assert_eq!(both, [second.session.clone(), first.session]);
    assert_eq!(both[0].amr, ["pwd", "otp", "mfa"]);
    assert_eq!(later, [second.session]);
}

async fn long_user_agent_is_cut_at_a_character(app: common::App) {
    let draft = user::Draft::new(common::unique_email());
    let created = user::create(&app.store, &draft, NOW).await.unwrap();

    // 255 bytes of ASCII, then a two-byte character across the limit of 256.
    let user_agent = format!("{}é and more", "a".repeat(255));
    let login = session::Login::new(created.id, ["pwd"]).user_agent(user_agent);
    let started = session::start(&app.store, &settings(), &login, NOW)
        .await
        .unwrap();

    assert_eq!(started.session.user_agent, "a".repeat(255));
}

async fn cookie_is_host_only_and_secure_over_tls(_app: common::App) {
    let builder = config::Settings::builder("unused", "https://id.example.com");
    let settings = builder
        .master_key(config::MasterKey::new([7; 32]))
        .session_ttl(Duration::from_hours(1))
        .session_idle_ttl(Duration::from_mins(10))
        .build()
        .unwrap();
    let token = secret::Token::generate().unwrap();
    let cookie = session::cookie(&settings, &token);
    let expected = format!(
        "__Host-identity={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600; Secure",
        token.expose()
    );

    assert_eq!(cookie, expected);
    assert!(!cookie.contains("Domain"));
    assert_eq!(
        session::clear_cookie(&settings),
        "__Host-identity=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure"
    );
}

async fn cookie_without_tls_has_no_prefix_and_no_secure(_app: common::App) {
    let token = secret::Token::generate().unwrap();
    let cookie = session::cookie(&settings(), &token);

    assert!(cookie.starts_with("identity="));
    assert!(cookie.contains("HttpOnly"));
    assert!(!cookie.contains("Secure"));
    assert_eq!(session::cookie_name(&settings()), "identity");
}

async fn cookie_is_read_among_others(_app: common::App) {
    let mut headers = http::HeaderMap::new();

    headers.append(
        http::header::COOKIE,
        http::HeaderValue::from_static("theme=dark; identity=first"),
    );
    headers.append(
        http::header::COOKIE,
        http::HeaderValue::from_static("__Host-identity=second"),
    );

    assert_eq!(session::read_cookie(&headers, "identity"), Some("first"));
    assert_eq!(
        session::read_cookie(&headers, "__Host-identity"),
        Some("second")
    );
    assert_eq!(session::read_cookie(&headers, "theme"), Some("dark"));
    assert_eq!(session::read_cookie(&headers, "dentity"), None);
    assert_eq!(
        session::read_cookie(&http::HeaderMap::new(), "identity"),
        None
    );
}
