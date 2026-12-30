//! What signed-in users do for themselves over the management API.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::link;
use identity::session;
use identity::store;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    account_shows_its_user,
    name_can_change_and_the_address_cannot,
    password_changes_and_ends_the_other_sessions,
    password_change_closes_an_open_link,
    wrong_current_password_changes_nothing,
    wrong_current_password_is_throttled_like_a_login,
    weak_new_password_names_its_field,
    sessions_are_listed_newest_first_in_pages,
    session_of_the_user_can_be_ended,
    session_of_someone_else_is_not_found,
    other_sessions_end_and_this_one_stays,
];

/// The status of a change that has nothing to say.
const DONE: http::StatusCode = http::StatusCode::NO_CONTENT;

/// Tells whether a session is still good.
async fn is_alive(app: &common::App, id: &str) -> bool {
    let settings = common::settings("unused").build().unwrap();

    session::get(&app.store, &settings, id, store::now())
        .await
        .unwrap()
        .is_some()
}

/// Builds the body of a password change.
fn password_change(current: &str, new: &str) -> Value {
    json!({ "current_password": current, "new_password": new })
}

async fn account_shows_its_user(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, true).await;
    let account = api.get("/account").await;
    let user = scene.person.user;

    assert_eq!(account["id"], user.id);
    assert_eq!(account["email"], user.email);
    assert_eq!(account["name"], "Ada Lovelace");
    assert_eq!(account["has_password"], true);
    assert_eq!(account["has_totp"], false);
    assert_eq!(account["groups"], json!(["admins"]));

    let created_at = account["created_at"].as_str().unwrap();

    assert_eq!(created_at.len(), "2026-12-30T10:00:00Z".len());
    assert!(created_at.ends_with('Z'));
}

async fn name_can_change_and_the_address_cannot(app: common::App) {
    let (api, _) = common::signed_in_api(&app, false).await;
    let response = api
        .send("PATCH", "/account", json!({ "name": "Ada King" }))
        .await;

    assert_eq!(common::json(response).await["name"], "Ada King");
    assert_eq!(api.get("/account").await["name"], "Ada King");

    let address = json!({ "email": "other@example.com" });

    assert_eq!(
        api.problem("PATCH", "/account", address).await.0,
        "malformed"
    );

    // An empty change is one that changes nothing.
    let empty = api.send("PATCH", "/account", json!({})).await;

    assert_eq!(common::json(empty).await["name"], "Ada King");
}

async fn password_changes_and_ends_the_other_sessions(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let person = &scene.person;
    let other = common::session_of(&app.store, &person.user.id).await;
    let new = "a brand new password to use";
    let body = password_change(&person.password, new);
    let changed = api.send("POST", "/account/password", body).await;

    assert_eq!(changed.status(), DONE);
    assert!(!is_alive(&app, &other.session.id).await);
    assert!(api.get("/account").await["id"].is_string());

    // The new password is the current one now, and the old one is not.
    let again = password_change(new, "yet another password to use");
    let old = password_change(&person.password, new);

    assert_eq!(
        api.send("POST", "/account/password", again).await.status(),
        DONE
    );
    assert_eq!(
        api.problem("POST", "/account/password", old).await.0,
        "invalid"
    );
}

async fn password_change_closes_an_open_link(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let (id, now) = (&scene.person.user.id, store::now());
    let issued = link::issue(&app.store, id, link::Purpose::Recovery, now)
        .await
        .unwrap();
    let body = password_change(&scene.person.password, "a brand new password to use");

    assert_eq!(
        api.send("POST", "/account/password", body).await.status(),
        DONE
    );

    let found = link::find(&app.store, issued.token.expose(), now).await;

    assert_eq!(found.unwrap(), None);
}

async fn wrong_current_password_changes_nothing(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let other = common::session_of(&app.store, &scene.person.user.id).await;
    let body = password_change("not the password at all", "a brand new password to use");
    let (kind, problem) = api.problem("POST", "/account/password", body).await;

    assert_eq!(kind, "invalid");
    assert_eq!(problem["errors"][0]["field"], "current_password");
    assert!(is_alive(&app, &other.session.id).await);
}

async fn wrong_current_password_is_throttled_like_a_login(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let wrong = || password_change("not the password at all", "a brand new password to use");

    // The first tries are free. After them even the right password has to wait.
    for _ in 0..5 {
        api.problem("POST", "/account/password", wrong()).await;
    }

    let right = password_change(&scene.person.password, "a brand new password to use");
    let refused = api.send("POST", "/account/password", right).await;

    assert!(refused.headers().contains_key("retry-after"));
    assert_eq!(common::problem_of(refused).await.0, "throttled");
}

async fn weak_new_password_names_its_field(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let body = password_change(&scene.person.password, "short");
    let (kind, problem) = api.problem("POST", "/account/password", body).await;

    assert_eq!(kind, "invalid");
    assert_eq!(problem["errors"][0]["field"], "new_password");
}

async fn sessions_are_listed_newest_first_in_pages(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let user_id = &scene.person.user.id;
    let own = common::session_in(&app, &scene.browser).await.id;
    let second = common::session_of(&app.store, user_id).await.session.id;
    let third = common::session_of(&app.store, user_id).await.session.id;
    let first_page = api.get("/account/sessions?limit=2").await;

    assert_eq!(first_page["data"][0]["id"], third);
    assert_eq!(first_page["data"][1]["id"], second);
    assert_eq!(first_page["data"][0]["current"], false);

    let next = first_page["next"].as_str().unwrap();
    let path = format!("/account/sessions?limit=2&after={next}");
    let last_page = api.get(&path).await;

    assert_eq!(last_page["data"].as_array().unwrap().len(), 1);
    assert_eq!(last_page["data"][0]["id"], own);
    assert_eq!(last_page["data"][0]["current"], true);
    assert_eq!(last_page["next"], Value::Null);

    // A page that is full and the last one says so.
    assert_eq!(
        api.get("/account/sessions?limit=3").await["next"],
        Value::Null
    );
}

async fn session_of_the_user_can_be_ended(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let other = common::session_of(&app.store, &scene.person.user.id).await;
    let path = format!("/account/sessions/{}", other.session.id);

    assert_eq!(api.send("DELETE", &path, Value::Null).await.status(), DONE);
    assert!(!is_alive(&app, &other.session.id).await);
    assert_eq!(
        api.problem("DELETE", &path, Value::Null).await.0,
        "not-found"
    );
}

async fn session_of_someone_else_is_not_found(app: common::App) {
    let (api, _) = common::signed_in_api(&app, true).await;
    let stranger = common::person(&app.store).await;
    let theirs = common::session_of(&app.store, &stranger.user.id).await;
    let path = format!("/account/sessions/{}", theirs.session.id);

    assert_eq!(
        api.problem("DELETE", &path, Value::Null).await.0,
        "not-found"
    );
    assert!(is_alive(&app, &theirs.session.id).await);
}

async fn other_sessions_end_and_this_one_stays(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let other = common::session_of(&app.store, &scene.person.user.id).await;
    let ended = api.send("DELETE", "/account/sessions", Value::Null).await;

    assert_eq!(ended.status(), DONE);
    assert!(!is_alive(&app, &other.session.id).await);
    assert_eq!(
        api.get("/account/sessions").await["data"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}
