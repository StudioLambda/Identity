//! The revocation and introspection endpoints.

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

use crate::common;

crate::harness![
    revoked_refresh_token_no_longer_refreshes,
    revoking_ends_every_token_of_the_login,
    revoking_a_used_token_ends_the_family_too,
    revoking_an_unknown_token_answers_ok,
    revoking_the_token_of_another_client_changes_nothing,
    revoking_an_access_token_says_it_cannot_be_done,
    revoke_needs_a_token_and_a_client,
    public_client_revokes_by_naming_itself,
    access_token_is_active_with_its_claims,
    access_token_of_a_revoked_session_is_inactive,
    access_token_of_a_disabled_user_is_inactive,
    expired_or_forged_access_token_is_inactive,
    machine_token_is_active_while_the_machine_exists,
    refresh_token_is_active_until_it_is_used,
    refresh_token_is_inactive_for_another_client,
    refresh_token_of_a_revoked_session_is_inactive,
    unknown_token_is_inactive,
    introspect_needs_a_client_that_proves_itself,
    public_client_cannot_introspect,
    introspect_needs_a_token,
    answers_are_never_cached,
];

/// Signs a user in and returns the scene with the answer of the token endpoint.
async fn login(app: &common::App) -> (common::Scene, serde_json::Value) {
    let scene = common::scene_with(app, &[("scope", "openid email")]).await;
    let tokens = common::tokens_of(app, &scene).await;

    (scene, tokens)
}

/// Registers a resource server: a confidential client that only asks about tokens.
async fn resource_server(app: &common::App) -> client::Created {
    let draft = client::Draft::new("Billing API", client::Kind::Confidential)
        .scope("identity:account")
        .grant(client::Grant::ClientCredentials);

    client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
}

/// Posts a form to an endpoint as a confidential client.
async fn post_as(
    app: &common::App,
    path: &str,
    who: &client::Created,
    fields: &[(&str, &str)],
) -> http::Response<Body> {
    let secret = who.secret.as_ref().unwrap().expose();
    let auth = common::ClientAuth::Basic(&who.client.id, secret);

    common::post_form(&app.router(), path, &auth, fields).await
}

/// Posts a form to an endpoint as the client of a scene.
async fn post(
    app: &common::App,
    path: &str,
    scene: &common::Scene,
    fields: &[(&str, &str)],
) -> http::Response<Body> {
    let auth = common::ClientAuth::Basic(&scene.client.id, &scene.secret);

    common::post_form(&app.router(), path, &auth, fields).await
}

/// Asks a resource server's question about a token and returns the verdict.
async fn verdict(app: &common::App, who: &client::Created, presented: &str) -> serde_json::Value {
    let response = post_as(app, "/oauth/introspect", who, &[("token", presented)]).await;

    assert_eq!(response.status(), http::StatusCode::OK);

    common::json(response).await
}

/// Asserts that a verdict says no, and nothing else.
fn assert_inactive(verdict: &serde_json::Value) {
    assert_eq!(*verdict, serde_json::json!({ "active": false }));
}

/// Tries to refresh with a token and returns the status.
async fn refresh(app: &common::App, scene: &common::Scene, presented: &str) -> http::StatusCode {
    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", presented),
    ];

    common::token_request(app, scene, &fields).await.status()
}

/// Returns a member of an answer as text.
fn text_of<'a>(tokens: &'a serde_json::Value, name: &str) -> &'a str {
    tokens[name].as_str().unwrap()
}

async fn revoked_refresh_token_no_longer_refreshes(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let presented = text_of(&tokens, "refresh_token");
    let response = post(&app, "/oauth/revoke", &scene, &[("token", presented)]).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(common::text(response).await, "");
    assert_eq!(
        refresh(&app, &scene, presented).await,
        http::StatusCode::BAD_REQUEST
    );
}

async fn revoking_ends_every_token_of_the_login(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let first = text_of(&tokens, "refresh_token");
    let fields = [("grant_type", "refresh_token"), ("refresh_token", first)];
    let refreshed = common::json(common::token_request(&app, &scene, &fields).await).await;
    let second = text_of(&refreshed, "refresh_token");
    let hinted = [("token", second), ("token_type_hint", "refresh_token")];

    assert_eq!(
        post(&app, "/oauth/revoke", &scene, &hinted).await.status(),
        http::StatusCode::OK
    );
    assert_eq!(
        refresh(&app, &scene, second).await,
        http::StatusCode::BAD_REQUEST
    );

    // The session is not the client's to end: the person is still signed in.
    let current = common::session_in(&app, &scene.browser).await;

    assert_eq!(current.user_id, scene.person.user.id);
}

async fn revoking_a_used_token_ends_the_family_too(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let first = text_of(&tokens, "refresh_token");
    let fields = [("grant_type", "refresh_token"), ("refresh_token", first)];
    let refreshed = common::json(common::token_request(&app, &scene, &fields).await).await;
    // A wrong hint is only a hint.
    let hinted = [("token", first), ("token_type_hint", "access_token")];

    assert_eq!(
        post(&app, "/oauth/revoke", &scene, &hinted).await.status(),
        http::StatusCode::OK
    );
    assert_eq!(
        refresh(&app, &scene, text_of(&refreshed, "refresh_token")).await,
        http::StatusCode::BAD_REQUEST
    );
}

async fn revoking_an_unknown_token_answers_ok(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let unknown = "a".repeat(43);

    for presented in [
        "nothing",
        unknown.as_str(),
        "a.b.c",
        text_of(&tokens, "id_token"),
    ] {
        let response = post(&app, "/oauth/revoke", &scene, &[("token", presented)]).await;

        assert_eq!(response.status(), http::StatusCode::OK, "{presented}");
    }

    // Twice is as good as once.
    let presented = text_of(&tokens, "refresh_token");

    for _ in 0..2 {
        let response = post(&app, "/oauth/revoke", &scene, &[("token", presented)]).await;

        assert_eq!(response.status(), http::StatusCode::OK);
    }
}

async fn revoking_the_token_of_another_client_changes_nothing(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let other = resource_server(&app).await;
    let presented = text_of(&tokens, "refresh_token");
    let response = post_as(&app, "/oauth/revoke", &other, &[("token", presented)]).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(refresh(&app, &scene, presented).await, http::StatusCode::OK);
}

async fn revoking_an_access_token_says_it_cannot_be_done(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let presented = text_of(&tokens, "access_token");
    let response = post(&app, "/oauth/revoke", &scene, &[("token", presented)]).await;

    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
    assert_eq!(
        common::json(response).await["error"],
        "unsupported_token_type"
    );
    assert_eq!(
        refresh(&app, &scene, text_of(&tokens, "refresh_token")).await,
        http::StatusCode::OK
    );
}

async fn revoke_needs_a_token_and_a_client(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let presented = text_of(&tokens, "refresh_token");
    let missing = post(&app, "/oauth/revoke", &scene, &[]).await;
    let empty = post(&app, "/oauth/revoke", &scene, &[("token", "")]).await;
    let twice = post(
        &app,
        "/oauth/revoke",
        &scene,
        &[("token", presented), ("token", presented)],
    )
    .await;
    let wrong = common::ClientAuth::Basic(&scene.client.id, "not the secret");
    let unproven = common::post_form(
        &app.router(),
        "/oauth/revoke",
        &wrong,
        &[("token", presented)],
    )
    .await;
    let nobody = common::ClientAuth::Form;
    let unnamed = common::post_form(
        &app.router(),
        "/oauth/revoke",
        &nobody,
        &[("token", presented)],
    )
    .await;

    for response in [missing, empty, twice] {
        assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
        assert_eq!(common::json(response).await["error"], "invalid_request");
    }

    assert_eq!(unproven.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(common::json(unproven).await["error"], "invalid_client");
    assert_ne!(unnamed.status(), http::StatusCode::OK);
    assert_eq!(refresh(&app, &scene, presented).await, http::StatusCode::OK);
}

async fn public_client_revokes_by_naming_itself(app: common::App) {
    let draft = client::Draft::new("Phone app", client::Kind::Public)
        .trusted(true)
        .redirect_uri(common::REDIRECT_URI)
        .scope("openid")
        .grant(client::Grant::AuthorizationCode)
        .grant(client::Grant::RefreshToken);
    let app_client = client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
        .client;
    let (mut browser, _person) = common::signed_in_browser(&app).await;
    let pkce = common::pkce();
    let code = common::code_for(&mut browser, &app_client.id, &pkce.challenge, &[]).await;
    let nobody = common::ClientAuth::Form;
    let trade = [
        ("grant_type", "authorization_code"),
        ("client_id", app_client.id.as_str()),
        ("code", code.as_str()),
        ("redirect_uri", common::REDIRECT_URI),
        ("code_verifier", pkce.verifier.as_str()),
    ];
    let tokens =
        common::json(common::post_form(&app.router(), "/oauth/token", &nobody, &trade).await).await;
    let presented = text_of(&tokens, "refresh_token");
    let fields = [("client_id", app_client.id.as_str()), ("token", presented)];
    let response = common::post_form(&app.router(), "/oauth/revoke", &nobody, &fields).await;
    let again = [
        ("grant_type", "refresh_token"),
        ("client_id", app_client.id.as_str()),
        ("refresh_token", presented),
    ];
    let refreshed = common::post_form(&app.router(), "/oauth/token", &nobody, &again).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(refreshed.status(), http::StatusCode::BAD_REQUEST);
}

async fn access_token_is_active_with_its_claims(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let server = resource_server(&app).await;
    let presented = text_of(&tokens, "access_token");
    let claims = common::jwt_part(presented, 1);
    let verdict = verdict(&app, &server, presented).await;

    assert_eq!(verdict["active"], true);
    assert_eq!(verdict["token_type"], "Bearer");
    assert_eq!(verdict["scope"], "openid email");
    assert_eq!(verdict["client_id"], scene.client.id);
    assert_eq!(verdict["sub"], scene.person.user.id);
    assert_eq!(verdict["iss"], "http://localhost:8080");
    assert_eq!(verdict["aud"], "http://localhost:8080");

    for name in ["exp", "iat", "jti", "sid"] {
        assert_eq!(verdict[name], claims[name], "{name}");
    }
}

async fn access_token_of_a_revoked_session_is_inactive(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let server = resource_server(&app).await;
    let presented = text_of(&tokens, "access_token");
    let current = common::session_in(&app, &scene.browser).await;

    assert_eq!(verdict(&app, &server, presented).await["active"], true);

    session::revoke(&app.store, &current.id).await.unwrap();

    assert_inactive(&verdict(&app, &server, presented).await);
}

async fn access_token_of_a_disabled_user_is_inactive(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let server = resource_server(&app).await;

    user::set_disabled(&app.store, &scene.person.user.id, true, store::now())
        .await
        .unwrap();

    assert_inactive(&verdict(&app, &server, text_of(&tokens, "access_token")).await);
}

async fn expired_or_forged_access_token_is_inactive(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let server = resource_server(&app).await;
    let presented = text_of(&tokens, "access_token");
    let mut claims: token::AccessClaims =
        serde_json::from_value(common::jwt_part(presented, 1)).unwrap();

    claims.exp = store::now() - 1;

    let expired = token::sign_access(
        &app.keys.snapshot(),
        scene.client.signing_algorithm,
        &claims,
    )
    .unwrap();
    let (rest, signature) = presented.rsplit_once('.').unwrap();
    let flipped = if signature.starts_with('A') { "B" } else { "A" };
    let forged = format!("{rest}.{flipped}{}", &signature[1..]);

    assert_inactive(&verdict(&app, &server, &expired).await);
    assert_inactive(&verdict(&app, &server, &forged).await);
    assert_inactive(&verdict(&app, &server, text_of(&tokens, "id_token")).await);
}

async fn machine_token_is_active_while_the_machine_exists(app: common::App) {
    let machine = resource_server(&app).await;
    let server = resource_server(&app).await;
    let answer = post_as(
        &app,
        "/oauth/token",
        &machine,
        &[("grant_type", "client_credentials")],
    )
    .await;
    let tokens = common::json(answer).await;
    let presented = text_of(&tokens, "access_token");
    let before = verdict(&app, &server, presented).await;

    assert_eq!(before["active"], true);
    assert_eq!(before["sub"], machine.client.id);
    assert_eq!(before["scope"], "identity:account");
    assert!(before.get("sid").is_none());

    client::delete(&app.store, &machine.client.id)
        .await
        .unwrap();

    assert_inactive(&verdict(&app, &server, presented).await);
}

async fn refresh_token_is_active_until_it_is_used(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let presented = text_of(&tokens, "refresh_token");
    let response = post(&app, "/oauth/introspect", &scene, &[("token", presented)]).await;
    let before = common::json(response).await;

    assert_eq!(before["active"], true);
    assert_eq!(before["token_type"], "refresh_token");
    assert_eq!(before["scope"], "openid email");
    assert_eq!(before["client_id"], scene.client.id);
    assert_eq!(before["sub"], scene.person.user.id);
    assert!(before["exp"].as_i64().unwrap() > store::now());

    assert_eq!(refresh(&app, &scene, presented).await, http::StatusCode::OK);

    let after = post(&app, "/oauth/introspect", &scene, &[("token", presented)]).await;

    assert_inactive(&common::json(after).await);
}

async fn refresh_token_is_inactive_for_another_client(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let server = resource_server(&app).await;
    let presented = text_of(&tokens, "refresh_token");

    assert_inactive(&verdict(&app, &server, presented).await);
    // Asking did not use it up.
    assert_eq!(refresh(&app, &scene, presented).await, http::StatusCode::OK);
}

async fn refresh_token_of_a_revoked_session_is_inactive(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let current = common::session_in(&app, &scene.browser).await;

    session::revoke(&app.store, &current.id).await.unwrap();

    let presented = text_of(&tokens, "refresh_token");
    let response = post(&app, "/oauth/introspect", &scene, &[("token", presented)]).await;

    assert_inactive(&common::json(response).await);
}

async fn unknown_token_is_inactive(app: common::App) {
    let server = resource_server(&app).await;
    let unknown = "a".repeat(43);

    for presented in ["nothing", unknown.as_str(), "a.b.c"] {
        assert_inactive(&verdict(&app, &server, presented).await);
    }
}

async fn introspect_needs_a_client_that_proves_itself(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let presented = text_of(&tokens, "access_token");
    let fields = [("token", presented)];
    let nobody = common::post_form(
        &app.router(),
        "/oauth/introspect",
        &common::ClientAuth::Form,
        &fields,
    )
    .await;
    let wrong = common::ClientAuth::Basic(&scene.client.id, "not the secret");
    let unproven = common::post_form(&app.router(), "/oauth/introspect", &wrong, &fields).await;
    let stranger = common::ClientAuth::Basic("no-such-client", "a secret");
    let unknown = common::post_form(&app.router(), "/oauth/introspect", &stranger, &fields).await;

    assert_ne!(nobody.status(), http::StatusCode::OK);
    assert!(common::json(nobody).await.get("active").is_none());

    for response in [unproven, unknown] {
        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()["www-authenticate"],
            r#"Basic realm="identity""#
        );

        let body = common::json(response).await;

        assert_eq!(body["error"], "invalid_client");
        assert!(body.get("active").is_none());
    }
}

async fn public_client_cannot_introspect(app: common::App) {
    let (_scene, tokens) = login(&app).await;
    let draft = client::Draft::new("Phone app", client::Kind::Public)
        .redirect_uri(common::REDIRECT_URI)
        .scope("openid")
        .grant(client::Grant::AuthorizationCode);
    let public = client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
        .client;
    let fields = [
        ("client_id", public.id.as_str()),
        ("token", text_of(&tokens, "access_token")),
    ];
    let response = common::post_form(
        &app.router(),
        "/oauth/introspect",
        &common::ClientAuth::Form,
        &fields,
    )
    .await;

    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);

    let body = common::json(response).await;

    assert_eq!(body["error"], "invalid_client");
    assert!(body.get("active").is_none());
}

async fn introspect_needs_a_token(app: common::App) {
    let server = resource_server(&app).await;

    for fields in [&[][..], &[("token", "")][..]] {
        let response = post_as(&app, "/oauth/introspect", &server, fields).await;

        assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
        assert_eq!(common::json(response).await["error"], "invalid_request");
    }
}

async fn answers_are_never_cached(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let fields = [("token", text_of(&tokens, "access_token"))];
    let judged = post(&app, "/oauth/introspect", &scene, &fields).await;
    let refused = post(&app, "/oauth/introspect", &scene, &[]).await;
    let ended = post(
        &app,
        "/oauth/revoke",
        &scene,
        &[("token", text_of(&tokens, "refresh_token"))],
    )
    .await;

    for response in [judged, refused, ended] {
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
}
