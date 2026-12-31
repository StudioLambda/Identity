//! What every route of the management API shares: who may call it, its errors, its pages,
//! cross-origin requests and its contract. The routes of the keys are here too.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::body::Body;
use axum::http;
use identity::client;
use identity::key;
use identity::store;
use identity::token;
use identity::user;
use serde_json::Value;
use serde_json::json;

use crate::common;
use crate::common::contract;

crate::harness![
    contract_is_served_without_a_token,
    contract_is_not_there_when_the_settings_leave_it_off,
    request_without_a_token_is_refused,
    session_cookie_alone_is_refused,
    expired_token_is_refused,
    token_for_another_audience_is_refused,
    token_without_the_scope_is_refused,
    client_manages_with_its_own_token,
    client_that_lost_the_scope_is_refused_at_once,
    administrator_manages_with_a_login,
    login_of_anyone_else_goes_on_without_the_scope,
    removed_administrator_is_refused_at_once_and_loses_the_scope,
    client_for_itself_has_no_account,
    disabled_user_is_refused_at_once,
    errors_outside_the_handlers_are_problems_too,
    body_that_does_not_fit_is_a_problem,
    page_size_is_held_to_its_limits,
    preflight_of_a_registered_origin_is_answered,
    preflight_of_a_listed_origin_is_answered,
    unknown_origin_gets_no_cors_headers,
    pages_are_never_shared_with_another_origin,
    answer_to_a_registered_origin_can_be_read,
    keys_are_the_ones_jwks_publishes,
    rotation_publishes_successors_once,
];

/// Sends a request for the keys, a route for administrators, with the given headers.
async fn get_keys(app: &common::App, headers: &[(&str, &str)]) -> http::Response<Body> {
    let mut request = http::Request::get("/api/v1/keys");

    for (name, value) in headers {
        request = request.header(*name, *value);
    }

    common::send(&app.router(), request.body(Body::empty()).unwrap()).await
}

/// Signs an access token with the keys of the test, after `change` had its way with it.
fn signed(app: &common::App, change: impl FnOnce(&mut token::AccessClaims)) -> String {
    let issuer = common::settings("unused").build().unwrap().issuer;
    let now = store::now();
    let mut claims = token::AccessClaims {
        iss: issuer.clone(),
        sub: "tester".to_owned(),
        aud: issuer,
        client_id: "tester".to_owned(),
        scope: "identity:manage".to_owned(),
        iat: now,
        exp: now + 300,
        jti: common::unique(),
        sid: None,
        groups: None,
        act: None,
    };

    change(&mut claims);

    token::sign_access(&app.keys.snapshot(), key::Algorithm::Es256, &claims).unwrap()
}

async fn contract_is_served_without_a_token(app: common::App) {
    let response = common::get(&app.router(), "/api/v1/openapi.json").await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(common::json(response).await, contract::contract());
}

async fn contract_is_not_there_when_the_settings_leave_it_off(app: common::App) {
    let router = app.router_with(|builder| builder.openapi(false));
    let response = common::get(&router, "/api/v1/openapi.json").await;

    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
}

async fn request_without_a_token_is_refused(app: common::App) {
    let response = get_keys(&app, &[]).await;

    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()["www-authenticate"], "Bearer");
    assert_eq!(common::problem_of(response).await.0, "unauthenticated");
}

async fn session_cookie_alone_is_refused(app: common::App) {
    let (browser, person) = common::signed_in_browser(&app).await;
    let cookie = format!("identity={}", browser.cookie("identity").unwrap());

    user::add_member(&app.store, user::ADMINS, &person.user.id, store::now())
        .await
        .unwrap();

    let response = get_keys(&app, &[("cookie", &cookie)]).await;

    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
}

async fn expired_token_is_refused(app: common::App) {
    let bearer = format!(
        "Bearer {}",
        signed(&app, |claims| claims.exp = store::now())
    );
    let response = get_keys(&app, &[("authorization", &bearer)]).await;

    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers()["www-authenticate"],
        r#"Bearer error="invalid_token""#
    );
}

async fn token_for_another_audience_is_refused(app: common::App) {
    let other =
        |claims: &mut token::AccessClaims| "https://api.example.com".clone_into(&mut claims.aud);
    let bearer = format!("Bearer {}", signed(&app, other));
    let response = get_keys(&app, &[("authorization", &bearer)]).await;

    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
}

async fn token_without_the_scope_is_refused(app: common::App) {
    let (api, _) = common::signed_in_api(&app, false).await;
    let response = api.send("GET", "/keys", Value::Null).await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    assert_eq!(
        response.headers()["www-authenticate"],
        r#"Bearer error="insufficient_scope", scope="identity:manage""#
    );
    assert_eq!(common::problem_of(response).await.0, "forbidden");
}

async fn client_manages_with_its_own_token(app: common::App) {
    let keys = common::manager(&app).await.get("/keys").await;

    assert!(keys["data"].as_array().unwrap().len() >= 2);
    assert_eq!(keys["next"], Value::Null);
}

async fn client_that_lost_the_scope_is_refused_at_once(app: common::App) {
    let api = common::manager(&app).await;
    let id = common::jwt_part(&api.token, 1)["client_id"].clone();
    let changes = client::Changes {
        scopes: Some(vec!["identity:account".to_owned()]),
        ..client::Changes::default()
    };

    client::update(&app.store, id.as_str().unwrap(), &changes, store::now())
        .await
        .unwrap();

    assert_eq!(
        api.problem("GET", "/keys", Value::Null).await.0,
        "forbidden"
    );
}

async fn administrator_manages_with_a_login(app: common::App) {
    let (api, _) = common::signed_in_api(&app, true).await;
    let scope = common::jwt_part(&api.token, 1)["scope"].clone();

    assert_eq!(scope, common::CONSOLE_SCOPE);
    assert!(api.get("/keys").await["data"].is_array());
}

async fn login_of_anyone_else_goes_on_without_the_scope(app: common::App) {
    let scene = common::console_scene(&app, false).await;
    let tokens = common::tokens_of(&app, &scene).await;
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let fields = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
    let refreshed = common::json(common::token_request(&app, &scene, &fields).await).await;
    let expected = "openid profile email identity:account";

    assert_eq!(tokens["scope"], expected);
    assert_eq!(refreshed["scope"], expected);
}

async fn removed_administrator_is_refused_at_once_and_loses_the_scope(app: common::App) {
    let scene = common::console_scene(&app, true).await;
    let tokens = common::tokens_of(&app, &scene).await;
    let api = common::Api {
        router: app.router(),
        token: tokens["access_token"].as_str().unwrap().to_owned(),
    };

    user::remove_member(&app.store, user::ADMINS, &scene.person.user.id)
        .await
        .unwrap();

    assert_eq!(
        api.problem("GET", "/keys", Value::Null).await.0,
        "forbidden"
    );

    let refresh = tokens["refresh_token"].as_str().unwrap();
    let fields = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
    let refreshed = common::json(common::token_request(&app, &scene, &fields).await).await;

    assert_eq!(refreshed["scope"], "openid profile email identity:account");
}

async fn client_for_itself_has_no_account(app: common::App) {
    let api = common::manager(&app).await;

    assert_eq!(
        api.problem("GET", "/account", Value::Null).await.0,
        "forbidden"
    );
}

async fn disabled_user_is_refused_at_once(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, true).await;

    user::set_disabled(&app.store, &scene.person.user.id, true, store::now())
        .await
        .unwrap();

    for path in ["/keys", "/account"] {
        let refused = api.problem("GET", path, Value::Null).await;

        assert_eq!(refused.0, "unauthenticated");
    }
}

async fn errors_outside_the_handlers_are_problems_too(app: common::App) {
    let api = common::manager(&app).await;
    let unknown = api.problem("GET", "/nothing", Value::Null).await;
    let method = api.send("DELETE", "/keys", Value::Null).await;

    assert_eq!(unknown.0, "not-found");
    assert_eq!(method.headers()["allow"], "GET,HEAD");
    assert_eq!(common::problem_of(method).await.0, "method-not-allowed");

    let (person, _) = common::signed_in_api(&app, false).await;
    let small = common::Api {
        router: app.router_with(|builder| builder.request_body_limit(10)),
        ..person
    };
    let body = json!({ "name": "longer than ten bytes" });

    assert_eq!(
        small.problem("PATCH", "/account", body).await.0,
        "too-large"
    );
}

async fn body_that_does_not_fit_is_a_problem(app: common::App) {
    let (api, _) = common::signed_in_api(&app, false).await;
    let unfit = [
        json!({ "nickname": "Ada" }),
        json!({ "name": 1 }),
        json!({ "name": null }),
        json!("a text"),
        Value::Null,
    ];

    for body in unfit {
        let refused = api.problem("PATCH", "/account", body).await;

        assert_eq!(refused.0, "malformed");
        assert!(refused.1["detail"].is_string());
    }

    let long = json!({ "name": "a".repeat(201) });
    let (kind, problem) = api.problem("PATCH", "/account", long).await;

    assert_eq!(kind, "invalid");
    assert_eq!(problem["errors"][0]["field"], "name");
}

async fn page_size_is_held_to_its_limits(app: common::App) {
    let (api, _) = common::signed_in_api(&app, false).await;

    for limit in ["0", "201", "-1", "many"] {
        let path = format!("/account/sessions?limit={limit}");

        assert_eq!(api.problem("GET", &path, Value::Null).await.0, "malformed");
    }

    assert!(api.get("/account/sessions?limit=200").await["data"].is_array());
}

/// Sends the preflight a browser sends before a call from `origin`.
async fn preflight(router: &axum::Router, origin: &str, path: &str) -> http::Response<Body> {
    let request = http::Request::options(path)
        .header("origin", origin)
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "authorization")
        .body(Body::empty())
        .unwrap();

    common::send(router, request).await
}

/// Registers a client whose application runs on a new origin, and returns the origin.
async fn registered_origin(app: &common::App) -> String {
    let origin = format!("https://{}.example.com", common::unique());
    let draft = client::Draft::new("Browser app", client::Kind::Public)
        .redirect_uri(format!("{origin}/callback"))
        .scope("openid")
        .grant(client::Grant::AuthorizationCode);

    client::create(&app.store, &draft, store::now())
        .await
        .unwrap();

    origin
}

async fn preflight_of_a_registered_origin_is_answered(app: common::App) {
    let origin = registered_origin(&app).await;

    for path in ["/oauth/token", "/oauth/userinfo", "/api/v1/account"] {
        let response = preflight(&app.router(), &origin, path).await;
        let headers = response.headers();

        assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
        assert_eq!(headers["access-control-allow-origin"], origin.as_str());
        assert_eq!(
            headers["access-control-allow-headers"],
            "authorization, content-type"
        );
        assert_eq!(headers["vary"], "origin");
        assert!(!headers.contains_key("access-control-allow-credentials"));
    }
}

async fn preflight_of_a_listed_origin_is_answered(app: common::App) {
    let origin = "https://admin.example.com";
    let router = app.router_with(|builder| builder.cors_origin(origin));
    let response = preflight(&router, origin, "/api/v1/users").await;

    assert_eq!(response.headers()["access-control-allow-origin"], origin);
}

async fn unknown_origin_gets_no_cors_headers(app: common::App) {
    let registered = registered_origin(&app).await;
    let longer = format!("{registered}.evil.example");
    let shorter = registered.replace(".com", ".co");
    let plain = registered.replace("https:", "http:");
    let origins = ["https://evil.example", "null", &longer, &shorter, &plain];

    for origin in origins {
        let response = preflight(&app.router(), origin, "/oauth/token").await;
        let names = response.headers().keys().map(http::HeaderName::as_str);

        assert_eq!(
            names
                .filter(|name| name.starts_with("access-control"))
                .count(),
            0,
            "{origin}"
        );
    }
}

async fn pages_are_never_shared_with_another_origin(app: common::App) {
    let origin = registered_origin(&app).await;

    for path in ["/login", "/consent", "/oauth/authorize", "/oauth/logout"] {
        let response = preflight(&app.router(), &origin, path).await;

        assert!(
            !response
                .headers()
                .contains_key("access-control-allow-origin"),
            "{path}"
        );
    }
}

async fn answer_to_a_registered_origin_can_be_read(app: common::App) {
    let origin = registered_origin(&app).await;
    let response = get_keys(&app, &[("origin", &origin)]).await;

    // A refusal can be read too, or the application would not know why.
    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers()["access-control-allow-origin"],
        origin.as_str()
    );
    assert_eq!(
        response.headers()["access-control-expose-headers"],
        "www-authenticate, retry-after, x-request-id"
    );
}

/// Returns the values of one field of every entry.
fn column<'a>(entries: &'a Value, field: &str) -> Vec<&'a str> {
    let entries = entries.as_array().unwrap().iter();

    entries
        .map(|entry| entry[field].as_str().unwrap())
        .collect()
}

async fn keys_are_the_ones_jwks_publishes(app: common::App) {
    let api = common::manager(&app).await;

    // A rotation of another test may come in between.
    let mut same = false;

    for _ in 0..20 {
        let keys = api.get("/keys").await;
        let jwks = common::json(common::get(&api.router, "/oauth/jwks").await).await;

        same = column(&keys["data"], "id") == column(&jwks["keys"], "kid");

        if same {
            assert_eq!(
                keys["data"][0]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                [
                    "activated_at",
                    "algorithm",
                    "created_at",
                    "id",
                    "retired_at",
                    "state"
                ]
            );

            break;
        }
    }

    assert!(same);
}

async fn rotation_publishes_successors_once(app: common::App) {
    let api = common::manager(&app).await;
    let first = common::json(api.send("POST", "/keys/rotate", Value::Null).await).await;
    let second = common::json(api.send("POST", "/keys/rotate", Value::Null).await).await;
    let next = column(&first["data"], "state")
        .into_iter()
        .filter(|state| *state == "next")
        .count();

    // One for each algorithm, and asking again changes nothing.
    assert_eq!(next, 2);
    assert_eq!(first, second);
}
