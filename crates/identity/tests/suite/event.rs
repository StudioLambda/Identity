//! The audit log: what is recorded, and how it is read.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::net::SocketAddr;
use std::time::Duration;

use axum::body::Body;
use axum::extract;
use axum::http;
use hiqlite::macros::params;
use identity::cleanup;
use identity::client;
use identity::store;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    login_and_its_tokens_are_recorded,
    refresh_is_not_recorded,
    failed_logins_and_the_lock_are_recorded,
    login_succeeds_only_after_the_code,
    factor_that_comes_and_goes_is_recorded,
    failed_login_never_repeats_what_was_typed,
    reused_refresh_token_is_recorded,
    consent_is_recorded,
    logout_is_recorded,
    machine_that_gets_a_token_is_recorded,
    changes_of_users_are_recorded,
    changes_of_groups_are_recorded,
    changes_of_clients_are_recorded,
    changes_of_an_account_are_recorded,
    key_rotation_is_recorded,
    event_names_the_address_of_the_request,
    events_are_filtered_and_paged,
    filter_that_cannot_be_read_is_a_problem,
    names_are_the_ones_of_now_and_end_with_their_owner,
    failed_write_does_not_fail_a_login,
    old_events_are_removed,
    zero_keeps_events_for_good,
];

/// Returns the events about a subject, the oldest first.
async fn about(api: &common::Api, subject: &str) -> Vec<Value> {
    let list = api
        .get(&format!("/events?limit=200&subject={subject}"))
        .await;
    let mut events = list["data"].as_array().unwrap().clone();

    events.reverse();

    events
}

/// Returns the kinds of events.
fn kinds(events: &[Value]) -> Vec<&str> {
    let kinds = events.iter().map(|event| event["kind"].as_str().unwrap());

    kinds.collect()
}

/// Returns the only event of a kind.
fn only<'a>(events: &'a [Value], kind: &str) -> &'a Value {
    let mut found = events.iter().filter(|event| event["kind"] == kind);
    let first = found.next().unwrap_or_else(|| panic!("no {kind}"));

    assert!(found.next().is_none(), "more than one {kind}");

    first
}

/// Posts the login form.
async fn sign_in(app: &common::App, email: &str, password: &str) -> http::StatusCode {
    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get("/login").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", email),
        ("password", password),
    ];

    browser.post("/login", &fields).await.status()
}

/// Sends a request that has to succeed, and returns the JSON, or `Null` when there is none.
async fn done(api: &common::Api, method: &str, path: &str, body: Value) -> Value {
    let response = api.send(method, path, body).await;

    assert!(response.status().is_success(), "{method} {path}");

    let text = common::text(response).await;

    serde_json::from_str(&text).unwrap_or_default()
}

/// The id of the caller, which is the `sub` of its token.
fn caller(api: &common::Api) -> String {
    let claims = common::jwt_part(&api.token, 1);

    claims["sub"].as_str().unwrap().to_owned()
}

async fn login_and_its_tokens_are_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let person = common::person(&app.store).await;
    let status = sign_in(&app, &person.user.email, &person.password).await;

    assert_eq!(status, http::StatusCode::SEE_OTHER);

    let events = about(&api, &person.user.id).await;
    let login = only(&events, "login_succeeded");

    assert_eq!(login["actor"], person.user.id);
    assert!(login["details"]["session_id"].is_string());
    assert!(login["created_at"].as_str().unwrap().ends_with('Z'));

    let scene = common::scene_with(&app, &[]).await;

    common::tokens_of(&app, &scene).await;

    let events = about(&api, &scene.person.user.id).await;
    let granted = only(&events, "tokens_granted");

    assert_eq!(granted["actor"], scene.client.id);
    assert_eq!(granted["details"]["grant"], "authorization_code");
    assert_eq!(granted["details"]["scope"], "openid");
}

async fn refresh_is_not_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let scene = common::scene_with(&app, &[]).await;
    let tokens = common::tokens_of(&app, &scene).await;
    let before = about(&api, &scene.person.user.id).await.len();
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let fields = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
    let response = common::token_request(&app, &scene, &fields).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(about(&api, &scene.person.user.id).await.len(), before);
}

async fn failed_logins_and_the_lock_are_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let person = common::person(&app.store).await;

    // Nine failures, the last long enough ago that the account need not wait.
    let earlier = store::now() - 3_600;

    for _ in 0..9 {
        identity::throttle::fail(&app.store, &person.user.email, earlier)
            .await
            .unwrap();
    }

    let status = sign_in(&app, &person.user.email, "not the password").await;

    assert_eq!(status, http::StatusCode::UNAUTHORIZED);

    let events = about(&api, &person.user.id).await;

    assert_eq!(only(&events, "login_failed")["actor"], Value::Null);
    assert_eq!(only(&events, "account_locked")["actor"], Value::Null);
}

async fn login_succeeds_only_after_the_code(app: common::App) {
    let api = common::manager(&app).await;
    let guarded = common::guarded(&app.store).await;
    let person = &guarded.person;
    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get("/login").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", person.user.email.as_str()),
        ("password", person.password.as_str()),
    ];

    browser.post("/login", &fields).await;

    let events = about(&api, &person.user.id).await;

    assert_eq!(events, Vec::<Value>::new());

    let wrong = common::totp_code(&guarded.secret, store::now() - 3_600);
    let right = common::totp_code(&guarded.secret, store::now());

    for code in [wrong, right] {
        let page = common::text(browser.get("/login/totp").await).await;
        let csrf = common::hidden_field(&page, "csrf");

        browser
            .post("/login/totp", &[("csrf", &csrf), ("code", &code)])
            .await;
    }

    let events = about(&api, &person.user.id).await;

    assert_eq!(kinds(&events), ["login_failed", "login_succeeded"]);
}

async fn factor_that_comes_and_goes_is_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let (own, scene) = common::signed_in_api(&app, false).await;
    let proof = json!({ "current_password": scene.person.password });
    let setup = done(&own, "POST", "/account/totp", proof.clone()).await;
    let code = common::totp_code(setup["secret"].as_str().unwrap(), store::now());

    done(
        &own,
        "POST",
        "/account/totp/confirm",
        json!({ "code": code }),
    )
    .await;
    done(&own, "POST", "/account/totp/remove", proof).await;

    let events = about(&api, &scene.person.user.id).await;

    for kind in ["factor_added", "factor_removed"] {
        let event = only(&events, kind);

        assert_eq!(event["actor"], scene.person.user.id);
        assert_eq!(event["details"], json!({ "factor": "totp" }));
    }
}

async fn failed_login_never_repeats_what_was_typed(app: common::App) {
    let api = common::manager(&app).await;
    let typed = format!("{}@in-the-wrong-field", common::unique());

    sign_in(&app, &typed, &typed).await;

    let events = api.get("/events?kind=login_failed&limit=200").await;

    assert_ne!(events["data"], json!([]));
    assert!(!events.to_string().contains(&typed));
}

async fn reused_refresh_token_is_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let scene = common::scene_with(&app, &[]).await;
    let tokens = common::tokens_of(&app, &scene).await;
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let fields = [("grant_type", "refresh_token"), ("refresh_token", refresh)];

    common::token_request(&app, &scene, &fields).await;
    common::token_request(&app, &scene, &fields).await;

    let events = about(&api, &scene.person.user.id).await;

    assert_eq!(only(&events, "refresh_reused")["actor"], scene.client.id);
}

async fn consent_is_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let draft = client::Draft::new("Asks first", client::Kind::Confidential)
        .scope("openid")
        .redirect_uri(common::REDIRECT_URI)
        .grant(client::Grant::AuthorizationCode);
    let client = client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
        .client;
    let (mut browser, person) = common::signed_in_browser(&app).await;
    let address = common::authorize_url(&client.id, &common::pkce().challenge, &[]);
    let asked = browser.get(&address).await;
    let location = asked.headers()["location"].to_str().unwrap().to_owned();
    let page = common::text(browser.get(&location).await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let return_to = common::hidden_field(&page, "return_to");
    let fields = [
        ("csrf", csrf.as_str()),
        ("return_to", return_to.as_str()),
        ("decision", "approve"),
    ];

    browser.post("/consent", &fields).await;

    let events = about(&api, &client.id).await;
    let granted = only(&events, "consent_granted");

    assert_eq!(granted["actor"], person.user.id);
    assert_eq!(granted["details"]["scopes"], json!(["openid"]));
}

async fn logout_is_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let mut scene = common::scene_with(&app, &[]).await;
    let tokens = common::tokens_of(&app, &scene).await;
    let hint = tokens["id_token"].as_str().unwrap();

    scene
        .browser
        .get(&format!("/oauth/logout?id_token_hint={hint}"))
        .await;

    let events = about(&api, &scene.person.user.id).await;

    assert_eq!(only(&events, "logged_out")["actor"], scene.person.user.id);
}

async fn machine_that_gets_a_token_is_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let id = caller(&api);
    let events = about(&api, &id).await;
    let granted = only(&events, "tokens_granted");

    assert_eq!(granted["actor"], id);
    assert_eq!(granted["details"]["grant"], "client_credentials");
}

async fn changes_of_users_are_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let body = json!({ "email": common::unique_email() });
    let user = done(&api, "POST", "/users", body).await;
    let id = user["id"].as_str().unwrap();
    let path = format!("/users/{id}");
    let session = common::session_of(&app.store, id).await.session.id;
    let new_address = common::unique_email();
    let changes = json!({ "email": new_address, "disabled": false });
    let links = format!("{path}/links");
    let one_session = format!("{path}/sessions/{session}");
    let link = done(&api, "POST", &links, json!({ "purpose": "recovery" })).await;

    done(&api, "PATCH", &path, changes).await;
    done(&api, "DELETE", &one_session, Value::Null).await;
    done(&api, "DELETE", &format!("{path}/sessions"), Value::Null).await;
    done(&api, "DELETE", &path, Value::Null).await;

    let events = about(&api, id).await;
    let text = Value::from(events.clone()).to_string();
    let token = link["url"].as_str().unwrap().rsplit('/').next().unwrap();

    assert_eq!(
        kinds(&events),
        [
            "user_created",
            "link_issued",
            "user_updated",
            "session_revoked",
            "session_revoked",
            "user_deleted"
        ]
    );
    assert!(events.iter().all(|event| event["actor"] == caller(&api)));
    assert_eq!(events[1]["details"]["purpose"], "recovery");
    assert_eq!(events[2]["details"]["fields"], json!(["email", "disabled"]));
    assert_eq!(events[3]["details"]["session_id"], session);
    // A change says which fields it had, and no event has the link.
    assert!(!text.contains(&new_address));
    assert!(!text.contains(token));
}

async fn changes_of_groups_are_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let person = common::person(&app.store).await;
    let name = common::unique();
    let group = done(&api, "POST", "/groups", json!({ "name": name })).await;
    let id = group["id"].as_str().unwrap();
    let path = format!("/groups/{id}");
    let member = format!("{path}/members/{}", person.user.id);

    done(&api, "PUT", &member, Value::Null).await;
    done(&api, "DELETE", &member, Value::Null).await;
    done(&api, "PATCH", &path, json!({ "name": common::unique() })).await;
    done(&api, "DELETE", &path, Value::Null).await;

    let events = about(&api, id).await;

    assert_eq!(
        kinds(&events),
        [
            "group_created",
            "member_added",
            "member_removed",
            "group_updated",
            "group_deleted"
        ]
    );
    assert_eq!(events[0]["details"]["name"], name);
    assert_eq!(events[1]["details"]["user_id"], person.user.id);
    assert_eq!(events[2]["details"]["user_id"], person.user.id);
}

async fn changes_of_clients_are_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let body = json!({
        "name": "Machine",
        "kind": "confidential",
        "scopes": ["identity:manage"],
        "grants": ["client_credentials"],
    });
    let created = done(&api, "POST", "/clients", body).await;
    let id = created["client"]["id"].as_str().unwrap();
    let path = format!("/clients/{id}");
    let secret = format!("{path}/secret");
    let rotated = done(&api, "POST", &secret, Value::Null).await;

    done(&api, "PATCH", &path, json!({ "name": "Robot" })).await;
    done(&api, "DELETE", &path, Value::Null).await;

    let events = about(&api, id).await;
    let text = Value::from(events.clone()).to_string();

    assert_eq!(
        kinds(&events),
        [
            "client_created",
            "client_secret_rotated",
            "client_updated",
            "client_deleted"
        ]
    );
    assert!(!text.contains(created["secret"].as_str().unwrap()));
    assert!(!text.contains(rotated["secret"].as_str().unwrap()));
}

async fn changes_of_an_account_are_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let (person, scene) = common::signed_in_api(&app, false).await;
    let id = &scene.person.user.id;
    let password = json!({
        "current_password": scene.person.password,
        "new_password": "a brand new password to use",
    });
    let wrong = json!({
        "current_password": scene.person.password,
        "new_password": "yet another password to use",
    });

    done(&person, "PATCH", "/account", json!({ "name": "Ada King" })).await;
    done(&person, "POST", "/account/password", password).await;
    person.problem("POST", "/account/password", wrong).await;
    done(&person, "DELETE", "/account/sessions", Value::Null).await;

    let events = about(&api, id).await;

    for kind in ["user_updated", "password_set", "session_revoked"] {
        assert_eq!(only(&events, kind)["actor"], id.as_str());
    }

    assert_eq!(only(&events, "login_failed")["actor"], Value::Null);
    assert!(
        !Value::from(events.clone())
            .to_string()
            .contains("password to use")
    );
}

async fn key_rotation_is_recorded(_app: common::App) {
    let (app, _directory) = common::App::private().await;
    let api = common::manager(&app).await;

    done(&api, "POST", "/keys/rotate", Value::Null).await;

    let events = api.get("/events?kind=key_prepared").await;
    let entries = events["data"].as_array().unwrap();

    // One for each algorithm.
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["actor"], caller(&api));
}

async fn event_names_the_address_of_the_request(app: common::App) {
    let api = common::manager(&app).await;
    let peer: SocketAddr = "203.0.113.7:40000".parse().unwrap();
    let request = http::Request::post("/api/v1/groups")
        .header("authorization", format!("Bearer {}", api.token))
        .header("content-type", "application/json")
        .extension(extract::ConnectInfo(peer))
        .body(Body::from(json!({ "name": common::unique() }).to_string()))
        .unwrap();
    let group = common::json(common::send(&api.router, request).await).await;
    let events = about(&api, group["id"].as_str().unwrap()).await;

    assert_eq!(events[0]["address"], "203.0.113.7");
}

async fn events_are_filtered_and_paged(app: common::App) {
    let api = common::manager(&app).await;
    let id = caller(&api);
    let mut created = Vec::new();

    for _ in 0..3 {
        let body = json!({ "name": common::unique() });
        let group = done(&api, "POST", "/groups", body).await;

        created.push(group["id"].clone());
    }

    let path = format!("/events?actor={id}&kind=group_created&limit=2");
    let first = api.get(&path).await;
    let after = first["next"].as_str().unwrap();
    let second = api.get(&format!("{path}&after={after}")).await;

    // The newest first.
    assert_eq!(first["data"][0]["subject"], created[2]);
    assert_eq!(first["data"][1]["subject"], created[1]);
    assert_eq!(second["data"][0]["subject"], created[0]);
    assert_eq!(second["next"], Value::Null);

    let past = api.get(&format!("{path}&until=2020-01-01T00:00:00Z")).await;
    let present = api
        .get(&format!("{path}&since=2020-01-01T00:00:00%2B02:00"))
        .await;

    assert_eq!(past["data"], json!([]));
    assert_eq!(present["data"], first["data"]);
}

async fn names_are_the_ones_of_now_and_end_with_their_owner(app: common::App) {
    let api = common::manager(&app).await;
    let (email, name) = (common::unique_email(), common::unique());
    let user = done(&api, "POST", "/users", json!({ "email": email })).await;
    let group = done(&api, "POST", "/groups", json!({ "name": common::unique() })).await;
    let (user, group) = (user["id"].as_str().unwrap(), group["id"].as_str().unwrap());

    done(
        &api,
        "PATCH",
        &format!("/groups/{group}"),
        json!({ "name": name }),
    )
    .await;

    let created = &about(&api, user).await[0];

    assert_eq!(created["actor_name"], "Provisioning");
    assert_eq!(created["subject_name"], email);
    assert_eq!(about(&api, group).await[0]["subject_name"], name);

    done(&api, "DELETE", &format!("/users/{user}"), Value::Null).await;

    assert_eq!(about(&api, user).await[0]["subject_name"], Value::Null);
}

async fn filter_that_cannot_be_read_is_a_problem(app: common::App) {
    let api = common::manager(&app).await;
    let refused = api
        .problem("GET", "/events?since=yesterday", Value::Null)
        .await;

    assert_eq!(refused.0, "malformed");
}

async fn failed_write_does_not_fail_a_login(_app: common::App) {
    let (app, _directory) = common::App::private().await;
    let person = common::person(&app.store).await;

    app.store
        .client()
        .execute("DROP TABLE events", params!())
        .await
        .unwrap();

    let status = sign_in(&app, &person.user.email, &person.password).await;

    assert_eq!(status, http::StatusCode::SEE_OTHER);
}

/// Records one event, runs the cleanup as if `days` had
/// passed, with events kept for `retention`, and returns how many are left.
async fn left_after(days: i64, retention: Duration) -> usize {
    let (app, _directory) = common::App::private().await;
    let api = common::manager(&app).await;
    let settings = common::settings("unused")
        .event_retention(retention)
        .build()
        .unwrap();
    let later = store::now() + days * 86_400;

    cleanup::run_once(&app.store, &settings, later)
        .await
        .unwrap();

    about(&api, &caller(&api)).await.len()
}

async fn old_events_are_removed(_app: common::App) {
    let retention = Duration::from_hours(24 * 90);

    assert_eq!(left_after(89, retention).await, 1);
    assert_eq!(left_after(91, retention).await, 0);
}

async fn zero_keeps_events_for_good(_app: common::App) {
    assert_eq!(left_after(10_000, Duration::ZERO).await, 1);
}
