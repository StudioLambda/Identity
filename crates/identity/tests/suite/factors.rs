//! Adding and removing an authenticator app over the management API, and what an
//! administrator does with the factors of others.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::password;
use identity::store;
use identity::totp;
use identity::user;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    app_is_added_in_two_steps,
    app_needs_the_current_password,
    wrong_code_does_not_confirm,
    confirming_without_an_app_is_a_conflict,
    second_app_is_a_conflict,
    app_is_removed_with_the_password,
    missing_app_cannot_be_removed,
    short_password_keeps_the_app,
    password_may_be_shorter_with_an_app,
    administrator_sees_every_factor,
    administrator_removes_an_app,
    administrator_removes_the_last_passkey,
    factors_of_nobody_are_not_found,
    factors_need_an_administrator,
];

/// Starts to add an app and returns the answer.
async fn start(api: &common::Api, person: &common::Person) -> Value {
    let body = json!({ "current_password": person.password });
    let response = api.send("POST", "/account/totp", body).await;

    assert_eq!(response.status(), http::StatusCode::CREATED);
    assert_eq!(response.headers()["cache-control"], "no-store");

    common::json(response).await
}

/// Adds an app and returns the recovery codes.
async fn add(api: &common::Api, person: &common::Person) -> Vec<Value> {
    let setup = start(api, person).await;
    let code = common::totp_code(setup["secret"].as_str().unwrap(), store::now());
    let response = api
        .send("POST", "/account/totp/confirm", json!({ "code": code }))
        .await;

    assert_eq!(response.status(), http::StatusCode::OK);

    common::json(response).await["recovery_codes"]
        .as_array()
        .unwrap()
        .clone()
}

/// Gives a user another password, past the policy.
async fn set_password(app: &common::App, user_id: &str, password: &str) {
    let hash = password::Hasher::new(common::cheap_password_cost())
        .hash(password)
        .await
        .unwrap();

    user::set_password_hash(&app.store, user_id, &hash, store::now())
        .await
        .unwrap();
}

async fn app_is_added_in_two_steps(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let setup = start(&api, &scene.person).await;
    let uri = setup["otpauth_uri"].as_str().unwrap();

    assert!(uri.contains(setup["secret"].as_str().unwrap()));
    assert_eq!(api.get("/account").await["has_totp"], false);

    let codes = add(&api, &scene.person).await;
    let account = api.get("/account").await;

    assert_eq!(codes.len(), 10);
    assert_eq!(account["has_totp"], true);
    assert_eq!(account["recovery_codes_left"], 10);
}

async fn app_needs_the_current_password(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;

    add(&api, &scene.person).await;

    for path in ["/account/totp", "/account/totp/remove"] {
        for body in [json!({}), json!({ "current_password": "not the password" })] {
            let (kind, problem) = api.problem("POST", path, body).await;

            assert_eq!(kind, "invalid", "{path}");
            assert_eq!(problem["errors"][0]["field"], "current_password");
        }
    }

    assert_eq!(api.get("/account").await["has_totp"], true);
}

async fn wrong_code_does_not_confirm(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let setup = start(&api, &scene.person).await;
    let old = common::totp_code(setup["secret"].as_str().unwrap(), store::now() - 3600);
    let (kind, problem) = api
        .problem("POST", "/account/totp/confirm", json!({ "code": old }))
        .await;

    assert_eq!(kind, "invalid");
    assert_eq!(problem["errors"][0]["field"], "code");
    assert_eq!(api.get("/account").await["has_totp"], false);
}

async fn confirming_without_an_app_is_a_conflict(app: common::App) {
    let (api, _) = common::signed_in_api(&app, false).await;
    let (kind, _) = api
        .problem("POST", "/account/totp/confirm", json!({ "code": "123456" }))
        .await;

    assert_eq!(kind, "conflict");
}

async fn second_app_is_a_conflict(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;

    add(&api, &scene.person).await;

    let body = json!({ "current_password": scene.person.password });

    assert_eq!(
        api.problem("POST", "/account/totp", body).await.0,
        "conflict"
    );
}

async fn app_is_removed_with_the_password(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;

    add(&api, &scene.person).await;

    let body = json!({ "current_password": scene.person.password });
    let removed = api.send("POST", "/account/totp/remove", body).await;
    let account = api.get("/account").await;

    assert_eq!(removed.status(), http::StatusCode::NO_CONTENT);
    assert_eq!(account["has_totp"], false);
    assert_eq!(account["recovery_codes_left"], 0);
}

async fn missing_app_cannot_be_removed(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let body = json!({ "current_password": scene.person.password });

    assert_eq!(
        api.problem("POST", "/account/totp/remove", body).await.0,
        "not-found"
    );
}

async fn short_password_keeps_the_app(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let user_id = &scene.person.user.id;

    add(&api, &scene.person).await;
    set_password(&app, user_id, "vexing-owl").await;

    let body = json!({ "current_password": "vexing-owl" });
    let (kind, problem) = api.problem("POST", "/account/totp/remove", body).await;

    assert_eq!(kind, "invalid");
    assert_eq!(problem["errors"][0]["field"], "current_password");
    assert!(totp::is_required(&app.store, user_id).await.unwrap());
}

async fn password_may_be_shorter_with_an_app(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let body = json!({
        "current_password": scene.person.password,
        "new_password": "vexing-owl",
    });
    let (kind, _) = api.problem("POST", "/account/password", body.clone()).await;

    assert_eq!(kind, "invalid");

    add(&api, &scene.person).await;

    let changed = api.send("POST", "/account/password", body).await;

    assert_eq!(changed.status(), http::StatusCode::NO_CONTENT);
}

/// Removes a factor as an administrator and returns the status.
async fn remove_factor(api: &common::Api, user_id: &str, factor_id: &str) -> http::StatusCode {
    let path = format!("/users/{user_id}/factors/{factor_id}");

    api.send("DELETE", &path, Value::Null).await.status()
}

/// Returns the factors of a user, as an administrator sees them.
async fn factors_of(api: &common::Api, user_id: &str) -> Vec<Value> {
    let list = api.get(&format!("/users/{user_id}/factors")).await;

    list["data"].as_array().unwrap().clone()
}

async fn administrator_sees_every_factor(app: common::App) {
    let api = common::manager(&app).await;
    let (own, scene) = common::signed_in_api(&app, false).await;
    let user = &scene.person.user;

    common::add_passkey(&app.store, user, false).await;
    start(&own, &scene.person).await;

    // An app that no code proved is no factor yet.
    assert_eq!(factors_of(&api, &user.id).await.len(), 1);

    add(&own, &scene.person).await;

    let factors = factors_of(&api, &user.id).await;

    assert_eq!(factors.len(), 2);
    assert_eq!(factors[0]["kind"], "passkey");
    assert_eq!(factors[0]["name"], "Phone");
    assert_eq!(factors[1]["kind"], "totp");
    assert_eq!(factors[1]["name"], "");
}

async fn administrator_removes_an_app(app: common::App) {
    let api = common::manager(&app).await;
    let user = common::guarded(&app.store).await.person.user;
    let factors = factors_of(&api, &user.id).await;
    let id = factors[0]["id"].as_str().unwrap();
    let removed = remove_factor(&api, &user.id, id).await;

    assert_eq!(removed, http::StatusCode::NO_CONTENT);
    assert!(!totp::is_required(&app.store, &user.id).await.unwrap());

    let again = remove_factor(&api, &user.id, id).await;

    assert_eq!(again, http::StatusCode::NOT_FOUND);

    let path = format!("/events?kind=factor_removed&subject={}", user.id);
    let events = api.get(&path).await;

    assert_eq!(events["data"].as_array().unwrap().len(), 1);
    assert_eq!(events["data"][0]["details"], json!({ "factor": "totp" }));
    assert_ne!(events["data"][0]["actor"], user.id);
}

async fn administrator_removes_the_last_passkey(app: common::App) {
    let api = common::manager(&app).await;
    let new = user::Draft::new(common::unique_email());
    let user = user::create(&app.store, &new, store::now()).await.unwrap();

    common::add_passkey(&app.store, &user, false).await;

    let factors = factors_of(&api, &user.id).await;
    let id = factors[0]["id"].as_str().unwrap();
    let removed = remove_factor(&api, &user.id, id).await;

    assert_eq!(removed, http::StatusCode::NO_CONTENT);
    assert_eq!(factors_of(&api, &user.id).await, Vec::<Value>::new());
}

async fn factors_of_nobody_are_not_found(app: common::App) {
    let api = common::manager(&app).await;
    let guarded = common::guarded(&app.store).await;
    let factors = factors_of(&api, &guarded.person.user.id).await;
    let id = factors[0]["id"].as_str().unwrap();
    let other = common::person(&app.store).await.user;
    let (kind, _) = api
        .problem("GET", "/users/nobody/factors", Value::Null)
        .await;

    assert_eq!(kind, "not-found");
    assert_eq!(
        remove_factor(&api, &other.id, id).await,
        http::StatusCode::NOT_FOUND
    );
    assert_eq!(factors_of(&api, &guarded.person.user.id).await.len(), 1);
}

async fn factors_need_an_administrator(app: common::App) {
    let (own, scene) = common::signed_in_api(&app, false).await;
    let path = format!("/users/{}/factors", scene.person.user.id);

    for (method, path) in [("GET", path.clone()), ("DELETE", format!("{path}/any"))] {
        let response = own.send(method, &path, Value::Null).await;

        assert_eq!(response.status(), http::StatusCode::FORBIDDEN, "{method}");
    }
}
