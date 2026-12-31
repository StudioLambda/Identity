//! Refresh tokens: rotation, reuse detection, and their tie to the session.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::time::Duration;

use axum::http;
use identity::client;
use identity::grant;
use identity::session;
use identity::store;
use identity::token;
use identity::user;

use crate::common;

crate::harness![
    client_without_the_refresh_grant_gets_no_refresh_token,
    refresh_gives_new_tokens_and_a_new_refresh_token,
    refreshed_tokens_belong_to_the_same_login,
    refresh_token_is_stored_as_a_digest,
    used_token_ends_the_whole_family,
    two_refreshes_at_once_have_one_winner,
    code_presented_twice_ends_the_family,
    refresh_may_ask_for_fewer_scopes,
    refresh_may_not_ask_for_more_scopes,
    token_of_another_client_is_refused_and_keeps_working,
    unknown_and_missing_tokens_are_refused,
    revoked_session_ends_the_family,
    disabled_user_cannot_refresh,
    scope_taken_from_the_client_is_gone_at_the_next_refresh,
    refresh_token_never_outlives_its_session,
    refresh_token_expires_after_the_idle_limit,
    refresh_counts_as_a_use_of_the_session,
    public_client_refreshes_without_a_secret,
];

/// A login whose code was traded: the scene and the answer of the token endpoint.
async fn traded(app: &common::App) -> (common::Scene, serde_json::Value) {
    let scene = common::scene_with(app, &[("scope", "openid email profile")]).await;
    let tokens = common::tokens_of(app, &scene).await;

    (scene, tokens)
}

/// Sends a refresh request for a scene.
async fn refresh(
    app: &common::App,
    scene: &common::Scene,
    token: &str,
) -> http::Response<axum::body::Body> {
    let fields = [("grant_type", "refresh_token"), ("refresh_token", token)];

    common::token_request(app, scene, &fields).await
}

/// Sends a refresh request that must succeed, and returns the answer.
async fn refreshed(app: &common::App, scene: &common::Scene, token: &str) -> serde_json::Value {
    let response = refresh(app, scene, token).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");

    common::json(response).await
}

/// Asserts that a response is an OAuth error with status 400.
async fn assert_error(response: http::Response<axum::body::Body>, error: &str) {
    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);

    let body = common::json(response).await;

    assert_eq!(body["error"], error, "{body}");
}

/// Returns the refresh token of an answer.
fn refresh_token(tokens: &serde_json::Value) -> &str {
    tokens["refresh_token"].as_str().unwrap()
}

async fn client_without_the_refresh_grant_gets_no_refresh_token(app: common::App) {
    let created = common::web_client(&app.store).await;
    let changes = client::Changes {
        grants: Some(vec![client::Grant::AuthorizationCode]),
        ..client::Changes::default()
    };

    client::update(&app.store, &created.client.id, &changes, store::now())
        .await
        .unwrap()
        .unwrap();

    let (mut browser, person) = common::signed_in_browser(&app).await;
    let pkce = common::pkce();
    // Asking for `offline_access` does not help: the client is not registered to refresh.
    let more = [("scope", "openid offline_access")];
    let code = common::code_for(&mut browser, &created.client.id, &pkce.challenge, &more).await;
    let scene = common::Scene {
        client: created.client,
        secret: created.secret.unwrap().expose().to_owned(),
        person,
        browser,
        pkce,
        code,
    };
    let tokens = common::tokens_of(&app, &scene).await;

    assert!(tokens.get("refresh_token").is_none());

    let response = refresh(&app, &scene, "anything").await;

    assert_error(response, "unauthorized_client").await;
}

async fn refresh_gives_new_tokens_and_a_new_refresh_token(app: common::App) {
    let (scene, first) = traded(&app).await;
    let second = refreshed(&app, &scene, refresh_token(&first)).await;
    let third = refreshed(&app, &scene, refresh_token(&second)).await;

    assert_eq!(second["token_type"], "Bearer");
    assert_eq!(second["expires_in"], 300);
    assert_eq!(second["scope"], "openid email profile");
    assert_ne!(second["access_token"], first["access_token"]);
    assert_ne!(refresh_token(&second), refresh_token(&first));
    assert_ne!(refresh_token(&third), refresh_token(&second));
    assert_eq!(refresh_token(&second).len(), identity::secret::TOKEN_LENGTH);
}

async fn refreshed_tokens_belong_to_the_same_login(app: common::App) {
    let scene = common::scene_with(&app, &[("nonce", "n-0S6_WzA2Mj")]).await;
    let first = common::tokens_of(&app, &scene).await;
    let second = refreshed(&app, &scene, refresh_token(&first)).await;
    let before = common::jwt_part(first["id_token"].as_str().unwrap(), 1);
    let after = common::jwt_part(second["id_token"].as_str().unwrap(), 1);
    let access_token = second["access_token"].as_str().unwrap();
    let expected = token::Expected {
        issuer: "http://localhost:8080",
        audience: Some("http://localhost:8080"),
        now: store::now(),
    };
    let access = token::verify_access(&app.keys.snapshot(), &expected, access_token).unwrap();

    for claim in ["iss", "sub", "aud", "auth_time", "amr", "sid"] {
        assert_eq!(after[claim], before[claim], "{claim}");
    }

    // The nonce ties an ID token to one login request, and a refresh is not one.
    assert_eq!(before["nonce"], "n-0S6_WzA2Mj");
    assert!(after.get("nonce").is_none());
    assert_eq!(after["at_hash"], token::access_token_hash(access_token));
    assert_eq!(access.sub, scene.person.user.id);
    assert_eq!(access.client_id, scene.client.id);
    assert_eq!(access.sid.as_deref(), after["sid"].as_str());
}

async fn refresh_token_is_stored_as_a_digest(app: common::App) {
    let (scene, tokens) = traded(&app).await;
    let presented = refresh_token(&tokens);
    let found = grant::find_refresh(&app.store, presented, &scene.client.id)
        .await
        .unwrap()
        .unwrap();
    let by_digest = identity::secret::Digest::of(presented).to_hex();

    assert_eq!(found.user_id, scene.person.user.id);
    assert_eq!(found.scope, "openid email profile");
    assert_eq!(found.rotated_at, None);
    // The digest is what is stored, and it is not a token.
    assert_eq!(
        grant::find_refresh(&app.store, &by_digest, &scene.client.id)
            .await
            .unwrap(),
        None
    );
}

async fn used_token_ends_the_whole_family(app: common::App) {
    let (scene, first) = traded(&app).await;
    let second = refreshed(&app, &scene, refresh_token(&first)).await;
    let third = refreshed(&app, &scene, refresh_token(&second)).await;

    // The first token is presented again: by a thief, or by a client that lost track.
    assert_error(
        refresh(&app, &scene, refresh_token(&first)).await,
        "invalid_grant",
    )
    .await;

    // Nobody can tell which, so the newest token of the family is dead too.
    assert_error(
        refresh(&app, &scene, refresh_token(&third)).await,
        "invalid_grant",
    )
    .await;
    assert_error(
        refresh(&app, &scene, refresh_token(&second)).await,
        "invalid_grant",
    )
    .await;
}

async fn two_refreshes_at_once_have_one_winner(app: common::App) {
    let (scene, first) = traded(&app).await;
    let token = refresh_token(&first);
    let (one, other) = tokio::join!(refresh(&app, &scene, token), refresh(&app, &scene, token));
    let statuses = [one.status(), other.status()];
    let winners = statuses
        .iter()
        .filter(|status| **status == http::StatusCode::OK)
        .count();
    let losers = statuses
        .iter()
        .filter(|status| **status == http::StatusCode::BAD_REQUEST)
        .count();

    assert_eq!((winners, losers), (1, 1), "{statuses:?}");
}

async fn code_presented_twice_ends_the_family(app: common::App) {
    let (scene, first) = traded(&app).await;
    let fields = [
        ("grant_type", "authorization_code"),
        ("code", scene.code.as_str()),
        ("redirect_uri", common::REDIRECT_URI),
        ("code_verifier", scene.pkce.verifier.as_str()),
    ];

    assert_error(
        common::token_request(&app, &scene, &fields).await,
        "invalid_grant",
    )
    .await;
    assert_error(
        refresh(&app, &scene, refresh_token(&first)).await,
        "invalid_grant",
    )
    .await;
}

async fn refresh_may_ask_for_fewer_scopes(app: common::App) {
    let (scene, first) = traded(&app).await;
    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token(&first)),
        ("scope", "openid email"),
    ];
    let narrowed = common::json(common::token_request(&app, &scene, &fields).await).await;
    let access = common::jwt_part(narrowed["access_token"].as_str().unwrap(), 1);

    assert_eq!(narrowed["scope"], "openid email");
    assert_eq!(access["scope"], "openid email");

    // The family keeps what the login granted.
    let full = refreshed(&app, &scene, refresh_token(&narrowed)).await;

    assert_eq!(full["scope"], "openid email profile");
}

async fn refresh_may_not_ask_for_more_scopes(app: common::App) {
    let (scene, first) = traded(&app).await;
    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token(&first)),
        ("scope", "openid groups"),
    ];

    assert_error(
        common::token_request(&app, &scene, &fields).await,
        "invalid_scope",
    )
    .await;

    // The refused request did not use the token up.
    refreshed(&app, &scene, refresh_token(&first)).await;
}

async fn token_of_another_client_is_refused_and_keeps_working(app: common::App) {
    let (scene, first) = traded(&app).await;
    let thief = common::web_client(&app.store).await;
    let auth = common::ClientAuth::Basic(&thief.client.id, thief.secret.as_ref().unwrap().expose());
    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token(&first)),
    ];
    let stolen = common::post_form(&app.router(), "/oauth/token", &auth, &fields).await;

    assert_error(stolen, "invalid_grant").await;
    refreshed(&app, &scene, refresh_token(&first)).await;
}

async fn unknown_and_missing_tokens_are_refused(app: common::App) {
    let (scene, _) = traded(&app).await;
    let never_issued = identity::secret::Token::generate().unwrap();

    for token in ["short", never_issued.expose()] {
        assert_error(refresh(&app, &scene, token).await, "invalid_grant").await;
    }

    let fields = [("grant_type", "refresh_token")];

    assert_error(
        common::token_request(&app, &scene, &fields).await,
        "invalid_request",
    )
    .await;
}

async fn revoked_session_ends_the_family(app: common::App) {
    let (scene, first) = traded(&app).await;
    let current = common::session_in(&app, &scene.browser).await;

    session::revoke(&app.store, &current.id).await.unwrap();

    assert_error(
        refresh(&app, &scene, refresh_token(&first)).await,
        "invalid_grant",
    )
    .await;

    let found = grant::find_refresh(&app.store, refresh_token(&first), &scene.client.id)
        .await
        .unwrap();

    assert_eq!(found, None);
}

async fn disabled_user_cannot_refresh(app: common::App) {
    let (scene, first) = traded(&app).await;

    user::set_disabled(&app.store, &scene.person.user.id, true, store::now())
        .await
        .unwrap();

    assert_error(
        refresh(&app, &scene, refresh_token(&first)).await,
        "invalid_grant",
    )
    .await;
}

async fn scope_taken_from_the_client_is_gone_at_the_next_refresh(app: common::App) {
    let (scene, first) = traded(&app).await;
    let changes = client::Changes {
        scopes: Some(vec!["openid".to_owned(), "profile".to_owned()]),
        ..client::Changes::default()
    };

    client::update(&app.store, &scene.client.id, &changes, store::now())
        .await
        .unwrap();

    let second = refreshed(&app, &scene, refresh_token(&first)).await;

    assert_eq!(second["scope"], "openid profile");
}

/// Brings a login to its tokens with a session that was started with other settings.
async fn traded_with_session(
    app: &common::App,
    settings: &identity::config::Settings,
    started_at: i64,
) -> (common::Scene, serde_json::Value, session::Session) {
    let created = common::web_client(&app.store).await;
    let person = common::person(&app.store).await;
    let login = session::Login::new(person.user.id.clone(), ["pwd"]);
    let started = session::start(&app.store, settings, &login, started_at)
        .await
        .unwrap();
    let mut browser = common::Browser::new(app.router());
    let pkce = common::pkce();

    browser.set_cookie("identity", started.token.expose());

    let code = common::code_for(&mut browser, &created.client.id, &pkce.challenge, &[]).await;
    let scene = common::Scene {
        client: created.client,
        secret: created.secret.unwrap().expose().to_owned(),
        person,
        browser,
        pkce,
        code,
    };
    let tokens = common::tokens_of(app, &scene).await;

    (scene, tokens, started.session)
}

async fn refresh_token_never_outlives_its_session(app: common::App) {
    // A session with half an hour left, where the idle limit of the server is a day.
    let short = common::settings("unused")
        .session_ttl(Duration::from_mins(30))
        .session_idle_ttl(Duration::from_mins(30))
        .build()
        .unwrap();
    let (scene, first, current) = traded_with_session(&app, &short, store::now()).await;
    let held = grant::find_refresh(&app.store, refresh_token(&first), &scene.client.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(held.expires_at, current.expires_at);

    let second = refreshed(&app, &scene, refresh_token(&first)).await;
    let next = grant::find_refresh(&app.store, refresh_token(&second), &scene.client.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(next.expires_at, current.expires_at);
}

async fn refresh_token_expires_after_the_idle_limit(app: common::App) {
    let (scene, first) = traded(&app).await;
    let now = store::now();
    let held = grant::find_refresh(&app.store, refresh_token(&first), &scene.client.id)
        .await
        .unwrap()
        .unwrap();

    // The default idle limit of a session is one day.
    assert!(
        (now + 86_395..=now + 86_400).contains(&held.expires_at),
        "{}",
        held.expires_at - now
    );

    // At its end the token cannot be rotated, and that is no sign of theft.
    let late = grant::rotate_refresh(
        &app.store,
        refresh_token(&first),
        held.expires_at + 600,
        held.expires_at,
    )
    .await
    .unwrap();
    let in_time = grant::rotate_refresh(
        &app.store,
        refresh_token(&first),
        held.expires_at + 600,
        held.expires_at - 1,
    )
    .await
    .unwrap();

    assert!(late.is_none());
    assert!(in_time.is_some());
}

async fn refresh_counts_as_a_use_of_the_session(app: common::App) {
    let settings = common::settings("unused").build().unwrap();
    let an_hour_ago = store::now() - 3600;
    let (scene, first, current) = traded_with_session(&app, &settings, an_hour_ago).await;

    assert_eq!(current.last_seen_at, an_hour_ago);

    refreshed(&app, &scene, refresh_token(&first)).await;

    let after = session::get(&app.store, &settings, &current.id, store::now())
        .await
        .unwrap()
        .unwrap();

    assert!(
        after.last_seen_at >= store::now() - 5,
        "{}",
        after.last_seen_at
    );
}

async fn public_client_refreshes_without_a_secret(app: common::App) {
    let draft = client::Draft::new("Phone app", client::Kind::Public)
        .trusted(true)
        .redirect_uri(common::REDIRECT_URI)
        .scope("openid")
        .grant(client::Grant::AuthorizationCode)
        .grant(client::Grant::RefreshToken);
    let client = client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
        .client;
    let (mut browser, _) = common::signed_in_browser(&app).await;
    let pkce = common::pkce();
    let code = common::code_for(&mut browser, &client.id, &pkce.challenge, &[]).await;
    let fields = [
        ("grant_type", "authorization_code"),
        ("client_id", client.id.as_str()),
        ("code", code.as_str()),
        ("redirect_uri", common::REDIRECT_URI),
        ("code_verifier", pkce.verifier.as_str()),
    ];
    let first = common::json(
        common::post_form(
            &app.router(),
            "/oauth/token",
            &common::ClientAuth::Form,
            &fields,
        )
        .await,
    )
    .await;
    let fields = [
        ("grant_type", "refresh_token"),
        ("client_id", client.id.as_str()),
        ("refresh_token", refresh_token(&first)),
    ];
    let second = common::post_form(
        &app.router(),
        "/oauth/token",
        &common::ClientAuth::Form,
        &fields,
    )
    .await;

    assert_eq!(second.status(), http::StatusCode::OK);
}
