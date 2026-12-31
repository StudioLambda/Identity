//! The `UserInfo` endpoint and the claims each scope releases.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::body::Body;
use axum::http;
use identity::client;
use identity::session;
use identity::store;
use identity::token;
use identity::user;
use identity::userinfo;

use crate::common;

crate::harness![
    openid_alone_gives_only_the_subject,
    profile_gives_the_name_and_when_it_changed,
    email_gives_the_address_and_whether_it_is_proven,
    groups_gives_the_names_of_the_groups,
    every_scope_gives_every_claim,
    id_token_carries_the_same_claims,
    subject_is_the_same_in_the_id_token_and_userinfo,
    answer_follows_the_user_as_it_is_now,
    post_is_answered_like_get,
    answer_is_never_cached,
    request_without_a_token_is_challenged,
    token_that_is_not_ours_is_refused,
    token_without_openid_is_refused,
    token_of_a_machine_is_refused,
    token_of_an_ended_session_is_refused,
    token_of_a_disabled_user_is_refused,
    refreshed_id_token_carries_the_claims_too,
    claims_of_a_scope_list_skip_what_was_not_granted,
];

/// Signs a user in with `scope` and returns the scene with the answer of the token endpoint.
async fn login(app: &common::App, scope: &str) -> (common::Scene, serde_json::Value) {
    let scene = common::scene_with(app, &[("scope", scope)]).await;
    let tokens = common::tokens_of(app, &scene).await;

    (scene, tokens)
}

/// Gives the user of a scene a name and two groups.
async fn describe(app: &common::App, scene: &common::Scene) {
    let changes = user::Changes {
        name: Some("Ada Lovelace".to_owned()),
        email_verified: Some(true),
        ..user::Changes::default()
    };
    let id = &scene.person.user.id;

    user::update(&app.store, id, &changes, 1_800_000_000)
        .await
        .unwrap()
        .unwrap();

    for prefix in ["writers", "editors"] {
        let name = format!("{prefix}-{}", common::unique());

        user::create_group(&app.store, &name, store::now())
            .await
            .unwrap();
        user::add_member(&app.store, &name, id, store::now())
            .await
            .unwrap();
    }
}

/// Asks `UserInfo` with a value for the `Authorization` header.
async fn ask(
    app: &common::App,
    method: http::Method,
    authorization: Option<&str>,
) -> http::Response<Body> {
    let mut request = http::Request::builder()
        .method(method)
        .uri("/oauth/userinfo");

    if let Some(value) = authorization {
        request = request.header(http::header::AUTHORIZATION, value);
    }

    common::send(&app.router(), request.body(Body::empty()).unwrap()).await
}

/// Asks `UserInfo` with the access token of an answer and returns the claims.
async fn claims_for(app: &common::App, tokens: &serde_json::Value) -> serde_json::Value {
    let bearer = format!("Bearer {}", tokens["access_token"].as_str().unwrap());
    let response = ask(app, http::Method::GET, Some(&bearer)).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/json");

    common::json(response).await
}

/// Returns the names of the members of a JSON object, sorted.
fn names(object: &serde_json::Value) -> Vec<&str> {
    let mut names: Vec<&str> = object
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();

    names.sort_unstable();

    names
}

/// Asserts that a response refuses the token as RFC 6750 says.
fn assert_refused(response: &http::Response<Body>, status: http::StatusCode, error: &str) {
    let challenge = response.headers()["www-authenticate"].to_str().unwrap();

    assert_eq!(response.status(), status);
    assert!(
        challenge.starts_with(&format!(r#"Bearer error="{error}""#)),
        "{challenge}"
    );
    assert_eq!(response.headers()["cache-control"], "no-store");
}

async fn openid_alone_gives_only_the_subject(app: common::App) {
    let (scene, tokens) = login(&app, "openid").await;

    describe(&app, &scene).await;

    let claims = claims_for(&app, &tokens).await;

    assert_eq!(names(&claims), ["sub"]);
    assert_eq!(claims["sub"], scene.person.user.id);
}

async fn profile_gives_the_name_and_when_it_changed(app: common::App) {
    let (scene, tokens) = login(&app, "openid profile").await;

    describe(&app, &scene).await;

    let claims = claims_for(&app, &tokens).await;

    assert_eq!(names(&claims), ["name", "sub", "updated_at"]);
    assert_eq!(claims["name"], "Ada Lovelace");
    assert_eq!(claims["updated_at"], 1_800_000_000);
}

async fn email_gives_the_address_and_whether_it_is_proven(app: common::App) {
    let (scene, tokens) = login(&app, "openid email").await;
    let before = claims_for(&app, &tokens).await;

    describe(&app, &scene).await;

    let after = claims_for(&app, &tokens).await;

    assert_eq!(names(&before), ["email", "email_verified", "sub"]);
    assert_eq!(before["email"], scene.person.user.email);
    assert_eq!(before["email_verified"], false);
    assert_eq!(after["email_verified"], true);
}

async fn groups_gives_the_names_of_the_groups(app: common::App) {
    let (scene, tokens) = login(&app, "openid groups").await;
    let before = claims_for(&app, &tokens).await;

    describe(&app, &scene).await;

    let after = claims_for(&app, &tokens).await;
    let groups: Vec<&str> = after["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();

    assert_eq!(names(&before), ["groups", "sub"]);
    // A user in no group has an empty list, not a missing claim.
    assert_eq!(before["groups"], serde_json::json!([]));
    assert_eq!(groups.len(), 2);
    assert!(groups.iter().any(|name| name.starts_with("writers-")));
    assert!(groups.iter().any(|name| name.starts_with("editors-")));
}

async fn every_scope_gives_every_claim(app: common::App) {
    let (_scene, tokens) = login(&app, "openid profile email groups offline_access").await;
    let claims = claims_for(&app, &tokens).await;

    assert_eq!(
        names(&claims),
        [
            "email",
            "email_verified",
            "groups",
            "name",
            "sub",
            "updated_at"
        ]
    );
}

async fn id_token_carries_the_same_claims(app: common::App) {
    let scene = common::scene_with(&app, &[("scope", "openid profile email groups")]).await;

    describe(&app, &scene).await;

    let tokens = common::tokens_of(&app, &scene).await;
    let id = common::jwt_part(tokens["id_token"].as_str().unwrap(), 1);
    let claims = claims_for(&app, &tokens).await;

    for name in names(&claims) {
        assert_eq!(id[name], claims[name], "{name}");
    }

    assert_eq!(id["name"], "Ada Lovelace");

    // And a narrower login leaves the rest out of the ID token.
    let (_scene, narrow) = login(&app, "openid email").await;
    let id = common::jwt_part(narrow["id_token"].as_str().unwrap(), 1);

    assert!(id.get("email").is_some());

    for absent in ["name", "updated_at", "groups"] {
        assert!(id.get(absent).is_none(), "{absent}");
    }
}

async fn subject_is_the_same_in_the_id_token_and_userinfo(app: common::App) {
    let (scene, tokens) = login(&app, "openid").await;
    let id = common::jwt_part(tokens["id_token"].as_str().unwrap(), 1);
    let access = common::jwt_part(tokens["access_token"].as_str().unwrap(), 1);
    let claims = claims_for(&app, &tokens).await;

    assert_eq!(id["sub"], claims["sub"]);
    assert_eq!(access["sub"], claims["sub"]);
    assert_eq!(claims["sub"], scene.person.user.id);
}

async fn answer_follows_the_user_as_it_is_now(app: common::App) {
    let (scene, tokens) = login(&app, "openid profile").await;
    let before = claims_for(&app, &tokens).await;

    describe(&app, &scene).await;

    let after = claims_for(&app, &tokens).await;

    assert_eq!(before["name"], scene.person.user.name);
    assert_eq!(after["name"], "Ada Lovelace");
}

async fn post_is_answered_like_get(app: common::App) {
    let (scene, tokens) = login(&app, "openid email").await;
    let bearer = format!("bearer {}", tokens["access_token"].as_str().unwrap());
    let response = ask(&app, http::Method::POST, Some(&bearer)).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        common::json(response).await["email"],
        scene.person.user.email
    );
}

async fn answer_is_never_cached(app: common::App) {
    let (_scene, tokens) = login(&app, "openid").await;
    let bearer = format!("Bearer {}", tokens["access_token"].as_str().unwrap());
    let response = ask(&app, http::Method::GET, Some(&bearer)).await;

    assert_eq!(response.headers()["cache-control"], "no-store");
}

async fn request_without_a_token_is_challenged(app: common::App) {
    for authorization in [
        None,
        Some("Bearer"),
        Some("Bearer "),
        Some("Basic dXNlcjpwYXNz"),
    ] {
        let response = ask(&app, http::Method::GET, authorization).await;

        assert_eq!(
            response.status(),
            http::StatusCode::UNAUTHORIZED,
            "{authorization:?}"
        );
        assert_eq!(response.headers()["www-authenticate"], "Bearer");
    }
}

async fn token_that_is_not_ours_is_refused(app: common::App) {
    let (_scene, tokens) = login(&app, "openid").await;
    let access = tokens["access_token"].as_str().unwrap();
    let (rest, signature) = access.rsplit_once('.').unwrap();
    let flipped = if signature.starts_with('A') { "B" } else { "A" };
    let forged = format!("Bearer {rest}.{flipped}{}", &signature[1..]);
    let id_token = format!("Bearer {}", tokens["id_token"].as_str().unwrap());

    for authorization in ["Bearer not-a-token", forged.as_str(), id_token.as_str()] {
        let response = ask(&app, http::Method::GET, Some(authorization)).await;

        assert_refused(&response, http::StatusCode::UNAUTHORIZED, "invalid_token");
    }
}

async fn token_without_openid_is_refused(app: common::App) {
    let (scene, tokens) = login(&app, "openid profile email").await;
    let issued = common::jwt_part(tokens["access_token"].as_str().unwrap(), 1);
    let mut claims: token::AccessClaims = serde_json::from_value(issued).unwrap();

    // The same token of the same login, without the one scope.
    claims.scope = String::from("profile email");

    let signed = token::sign_access(
        &app.keys.snapshot(),
        scene.client.signing_algorithm,
        &claims,
    );
    let bearer = format!("Bearer {}", signed.unwrap());
    let response = ask(&app, http::Method::GET, Some(&bearer)).await;

    assert_refused(&response, http::StatusCode::FORBIDDEN, "insufficient_scope");
}

async fn token_of_a_machine_is_refused(app: common::App) {
    let draft = client::Draft::new("Worker", client::Kind::Confidential)
        .scope("openid")
        .grant(client::Grant::ClientCredentials);
    let machine = client::create(&app.store, &draft, store::now())
        .await
        .unwrap();
    let secret = machine.secret.unwrap();
    let auth = common::ClientAuth::Basic(&machine.client.id, secret.expose());
    let fields = [("grant_type", "client_credentials")];
    let answer = common::post_form(&app.router(), "/oauth/token", &auth, &fields).await;
    let tokens = common::json(answer).await;
    let bearer = format!("Bearer {}", tokens["access_token"].as_str().unwrap());
    let response = ask(&app, http::Method::GET, Some(&bearer)).await;

    // The token is about a client, and no user stands behind it.
    assert_refused(&response, http::StatusCode::UNAUTHORIZED, "invalid_token");
}

async fn token_of_an_ended_session_is_refused(app: common::App) {
    let (scene, tokens) = login(&app, "openid").await;
    let current = common::session_in(&app, &scene.browser).await;

    claims_for(&app, &tokens).await;
    session::revoke(&app.store, &current.id).await.unwrap();

    let bearer = format!("Bearer {}", tokens["access_token"].as_str().unwrap());
    let response = ask(&app, http::Method::GET, Some(&bearer)).await;

    assert_refused(&response, http::StatusCode::UNAUTHORIZED, "invalid_token");
}

async fn token_of_a_disabled_user_is_refused(app: common::App) {
    let (scene, tokens) = login(&app, "openid").await;

    user::set_disabled(&app.store, &scene.person.user.id, true, store::now())
        .await
        .unwrap();

    let bearer = format!("Bearer {}", tokens["access_token"].as_str().unwrap());
    let response = ask(&app, http::Method::GET, Some(&bearer)).await;

    assert_refused(&response, http::StatusCode::UNAUTHORIZED, "invalid_token");
}

async fn refreshed_id_token_carries_the_claims_too(app: common::App) {
    let (scene, tokens) = login(&app, "openid email").await;
    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
    ];
    let response = common::token_request(&app, &scene, &fields).await;
    let refreshed = common::json(response).await;
    let id = common::jwt_part(refreshed["id_token"].as_str().unwrap(), 1);

    assert_eq!(id["email"], scene.person.user.email);
    assert_eq!(id["sub"], scene.person.user.id);
}

async fn claims_of_a_scope_list_skip_what_was_not_granted(app: common::App) {
    let person = common::person(&app.store).await;
    let none = userinfo::Claims::of(&app.store, &person.user, "", "wiki")
        .await
        .unwrap();
    // A scope matches whole, never as a part of another.
    let near = userinfo::Claims::of(&app.store, &person.user, "emails profiles group", "wiki")
        .await
        .unwrap();
    let all = userinfo::Claims::of(&app.store, &person.user, "groups email profile", "wiki")
        .await
        .unwrap();

    let only_subject = userinfo::Claims {
        sub: person.user.id.clone(),
        ..userinfo::Claims::default()
    };

    assert_eq!(none, only_subject);
    assert_eq!(near, only_subject);
    assert_eq!(all.email.as_deref(), Some(person.user.email.as_str()));
    assert_eq!(all.email_verified, Some(false));
    assert_eq!(all.name.as_deref(), Some(person.user.name.as_str()));
    assert_eq!(all.updated_at, Some(person.user.updated_at));
    assert_eq!(all.groups, Some(Vec::new()));
}
