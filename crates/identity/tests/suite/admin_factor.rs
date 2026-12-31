//! Administrators need a login with a second factor to manage Identity, and a way to add
//! their first one.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::store;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    password_alone_does_not_manage,
    setting_lets_a_password_alone_manage,
    login_with_a_passkey_manages,
    first_app_lets_the_same_login_manage,
    first_passkey_lets_the_same_login_manage,
    password_alone_changes_no_factor_an_administrator_has,
    password_alone_changes_the_factors_of_anyone_else,
    other_logins_stay_without_a_second_factor,
];

/// The kind of the problem that asks for a second factor.
const REQUIRED: &str = "second-factor-required";

/// Signs in a new administrator with a password alone.
async fn weak_admin(app: &common::App) -> (common::Api, common::Scene) {
    let scene = common::console_scene_with(app, true, &["pwd"]).await;

    (common::api_of(app, &scene).await, scene)
}

/// Returns the body that proves the password of a scene.
fn proof(scene: &common::Scene) -> Value {
    json!({ "current_password": scene.person.password })
}

/// Tells whether the account says that it needs a second factor.
async fn is_asked(api: &common::Api) -> bool {
    api.get("/account").await["needs_second_factor"]
        .as_bool()
        .unwrap()
}

/// Adds an authenticator app and expects it to work.
async fn add_app(api: &common::Api, scene: &common::Scene) {
    let started = api.send("POST", "/account/totp", proof(scene)).await;
    let setup = common::json(started).await;
    let code = common::totp_code(setup["secret"].as_str().unwrap(), store::now());
    let body = json!({ "code": code });
    let confirmed = api.send("POST", "/account/totp/confirm", body).await;

    assert_eq!(confirmed.status(), http::StatusCode::OK);
}

async fn password_alone_does_not_manage(app: common::App) {
    let (api, _) = weak_admin(&app).await;

    for path in ["/keys", "/users", "/events"] {
        let (kind, problem) = api.problem("GET", path, Value::Null).await;

        assert_eq!(kind, REQUIRED, "{path}");
        assert_eq!(problem["status"], 403);
    }

    assert!(is_asked(&api).await);
}

async fn setting_lets_a_password_alone_manage(app: common::App) {
    let (api, _) = weak_admin(&app).await;
    let relaxed = common::Api {
        router: app.router_with(|builder| builder.admin_second_factor(false)),
        ..api
    };

    assert!(relaxed.get("/keys").await["data"].is_array());
    assert!(!is_asked(&relaxed).await);
}

async fn login_with_a_passkey_manages(app: common::App) {
    let scene = common::console_scene_with(&app, true, &["hwk", "mfa"]).await;
    let api = common::api_of(&app, &scene).await;

    assert!(api.get("/keys").await["data"].is_array());
    assert!(!is_asked(&api).await);
}

async fn first_app_lets_the_same_login_manage(app: common::App) {
    let (api, scene) = weak_admin(&app).await;

    add_app(&api, &scene).await;

    assert!(api.get("/keys").await["data"].is_array());
    assert!(!is_asked(&api).await);

    let session = common::session_in(&app, &scene.browser).await;

    assert_eq!(session.amr, ["pwd", "otp", "mfa"]);
}

async fn first_passkey_lets_the_same_login_manage(app: common::App) {
    let (api, scene) = weak_admin(&app).await;
    let path = "/account/passkeys/registrations";
    let registration = common::json(api.send("POST", path, proof(&scene)).await).await;
    let (_, credential) = common::authenticator::Authenticator::register(&registration["options"]);
    let new = json!({
        "registration_id": registration["id"],
        "name": "Laptop",
        "credential": credential,
    });
    let added = api.send("POST", "/account/passkeys", new).await;

    assert_eq!(added.status(), http::StatusCode::CREATED);
    assert!(api.get("/keys").await["data"].is_array());

    let session = common::session_in(&app, &scene.browser).await;

    assert_eq!(session.amr, ["pwd", "mfa"]);
}

async fn password_alone_changes_no_factor_an_administrator_has(app: common::App) {
    let (api, scene) = weak_admin(&app).await;
    let started = api.send("POST", "/account/totp", proof(&scene)).await;
    let setup = common::json(started).await;

    // The passkey comes in while the app waits, so finishing is refused as well as starting.
    common::add_passkey(&app.store, &scene.person.user, false).await;

    let passkeys = api.get("/account/passkeys").await;
    let passkey = format!(
        "/account/passkeys/{}",
        passkeys["data"][0]["id"].as_str().unwrap()
    );
    let code = common::totp_code(setup["secret"].as_str().unwrap(), store::now());
    let new = json!({ "registration_id": "any", "name": "Mine", "credential": {} });
    let changes = [
        ("POST", "/account/totp", proof(&scene)),
        ("POST", "/account/totp/confirm", json!({ "code": code })),
        ("POST", "/account/totp/remove", proof(&scene)),
        ("POST", "/account/passkeys/registrations", proof(&scene)),
        ("POST", "/account/passkeys", new),
        ("DELETE", passkey.as_str(), Value::Null),
    ];

    for (method, path, body) in changes {
        assert_eq!(
            api.problem(method, path, body).await.0,
            REQUIRED,
            "{method} {path}"
        );
    }

    assert!(is_asked(&api).await);
}

async fn password_alone_changes_the_factors_of_anyone_else(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;

    common::add_passkey(&app.store, &scene.person.user, false).await;
    add_app(&api, &scene).await;

    assert!(!is_asked(&api).await);
}

async fn other_logins_stay_without_a_second_factor(app: common::App) {
    let (api, scene) = weak_admin(&app).await;
    let other = common::session_of(&app.store, &scene.person.user.id).await;

    add_app(&api, &scene).await;

    let sessions = api.get("/account/sessions").await;
    let sessions = sessions["data"].as_array().unwrap();
    let found = sessions
        .iter()
        .find(|session| session["id"] == other.session.id.as_str())
        .unwrap();

    assert_eq!(found["amr"], json!(["pwd"]));
}
