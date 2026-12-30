//! Logout started by a client.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::body::Body;
use axum::http;
use identity::session;
use identity::store;
use identity::token;

use crate::common;

crate::harness![
    hint_and_registered_address_sign_out_and_redirect,
    state_is_optional,
    session_is_gone_afterwards,
    refresh_tokens_of_the_session_end_with_it,
    unregistered_address_does_not_redirect,
    hint_without_an_address_shows_the_signed_out_page,
    post_from_the_client_is_answered_like_get,
    expired_hint_still_counts,
    request_without_a_hint_asks_first,
    forged_hint_asks_first,
    hint_of_another_login_asks_first,
    confirming_signs_out_and_goes_on,
    confirming_without_an_address_shows_the_signed_out_page,
    confirming_needs_the_csrf_field,
    confirming_from_another_origin_is_refused,
    confirming_with_get_is_refused,
    nobody_signed_in_goes_straight_on,
    nobody_signed_in_and_no_address_shows_the_signed_out_page,
    hint_and_client_id_must_agree,
    client_id_alone_never_skips_the_question,
];

/// Signs a user in and returns the scene with the answer of the token endpoint.
async fn login(app: &common::App) -> (common::Scene, serde_json::Value) {
    let scene = common::scene_with(app, &[("scope", "openid")]).await;
    let tokens = common::tokens_of(app, &scene).await;

    (scene, tokens)
}

/// Builds the address of a logout request.
fn logout_url(parameters: &[(&str, &str)]) -> String {
    let pairs: Vec<String> = parameters
        .iter()
        .map(|(name, value)| format!("{name}={}", common::percent_encode(value)))
        .collect();

    format!("/oauth/logout?{}", pairs.join("&"))
}

/// Returns where a response sends the browser.
fn location(response: &http::Response<Body>) -> &str {
    response.headers()["location"].to_str().unwrap()
}

/// Tells whether the session a scene signed in with still exists.
async fn signed_in(app: &common::App, session_id: &str) -> bool {
    let settings = common::settings("unused").build().unwrap();
    let found = session::get(&app.store, &settings, session_id, store::now()).await;

    found.unwrap().is_some()
}

/// Asserts that a response tells the browser to forget its session.
fn assert_cookie_cleared(response: &http::Response<Body>) {
    let cleared = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .any(|value| value.to_str().unwrap().starts_with("identity=;"));

    assert!(cleared, "{:?}", response.headers());
}

/// Asserts that a response is the page that says the person is signed out.
async fn assert_signed_out_page(response: http::Response<Body>) {
    assert_eq!(response.status(), http::StatusCode::OK);
    assert!(response.headers().get("location").is_none());
    assert_cookie_cleared(&response);

    let page = common::text(response).await;

    assert!(page.contains("You are signed out"), "{page}");
    assert_eq!(common::page_data(&page)["page"], "notice");
}

/// Asserts that a response is the page that asks, and returns it.
async fn assert_asks(response: http::Response<Body>) -> String {
    assert_eq!(response.status(), http::StatusCode::OK);
    assert!(response.headers().get("location").is_none());

    let page = common::text(response).await;

    assert_eq!(common::page_data(&page)["page"], "sign-out");

    page
}

/// Posts the form of the page that asks.
async fn confirm(scene: &mut common::Scene, page: &str) -> http::Response<Body> {
    let values: Vec<String> = ["csrf", "client_id", "post_logout_redirect_uri", "state"]
        .iter()
        .map(|name| common::hidden_field(page, name))
        .collect();
    let fields = [
        ("csrf", values[0].as_str()),
        ("client_id", values[1].as_str()),
        ("post_logout_redirect_uri", values[2].as_str()),
        ("state", values[3].as_str()),
        ("confirm", "yes"),
    ];

    scene.browser.post("/oauth/logout", &fields).await
}

async fn hint_and_registered_address_sign_out_and_redirect(app: common::App) {
    let (mut scene, tokens) = login(&app).await;
    let current = common::session_in(&app, &scene.browser).await;
    let url = logout_url(&[
        ("id_token_hint", tokens["id_token"].as_str().unwrap()),
        ("post_logout_redirect_uri", common::POST_LOGOUT_URI),
        ("state", "xyz 123"),
    ]);
    let response = scene.browser.get(&url).await;

    assert_eq!(response.status(), http::StatusCode::SEE_OTHER);
    assert_eq!(
        location(&response),
        "https://app.example.com/signed-out?state=xyz+123"
    );
    assert_cookie_cleared(&response);
    assert!(!signed_in(&app, &current.id).await);
}

async fn state_is_optional(app: common::App) {
    let (mut scene, tokens) = login(&app).await;
    let url = logout_url(&[
        ("id_token_hint", tokens["id_token"].as_str().unwrap()),
        ("post_logout_redirect_uri", common::POST_LOGOUT_URI),
    ]);
    let response = scene.browser.get(&url).await;

    assert_eq!(location(&response), common::POST_LOGOUT_URI);
}

async fn session_is_gone_afterwards(app: common::App) {
    let (mut scene, tokens) = login(&app).await;
    let url = logout_url(&[("id_token_hint", tokens["id_token"].as_str().unwrap())]);

    scene.browser.get(&url).await;

    // The browser is asked to sign in again, and the access token tells nothing any more.
    let request = common::authorize_url(&scene.client.id, &scene.pkce.challenge, &[]);
    let again = scene.browser.get(&request).await;
    let bearer = format!("Bearer {}", tokens["access_token"].as_str().unwrap());
    let userinfo = http::Request::get("/oauth/userinfo").header("authorization", bearer);
    let answer = common::send(&app.router(), userinfo.body(Body::empty()).unwrap()).await;

    assert!(location(&again).starts_with("/login?"));
    assert_eq!(answer.status(), http::StatusCode::UNAUTHORIZED);
}

async fn refresh_tokens_of_the_session_end_with_it(app: common::App) {
    let (mut scene, tokens) = login(&app).await;
    let url = logout_url(&[("id_token_hint", tokens["id_token"].as_str().unwrap())]);

    scene.browser.get(&url).await;

    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
    ];
    let response = common::token_request(&app, &scene, &fields).await;
    let rows = app
        .store
        .client()
        .query_raw(
            "SELECT 1 FROM refresh_tokens WHERE client_id = $1",
            hiqlite::params!(scene.client.id.clone()),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
    assert_eq!(rows.len(), 0);
}

async fn unregistered_address_does_not_redirect(app: common::App) {
    for address in [
        "https://evil.example.com/",
        "https://app.example.com/signed-out/more",
        "https://app.example.com/callback",
        "not an address",
    ] {
        let (mut scene, tokens) = login(&app).await;
        let current = common::session_in(&app, &scene.browser).await;
        let url = logout_url(&[
            ("id_token_hint", tokens["id_token"].as_str().unwrap()),
            ("post_logout_redirect_uri", address),
            ("state", "xyz"),
        ]);
        let response = scene.browser.get(&url).await;

        assert_signed_out_page(response).await;
        // The logout itself was asked for by the client of the login, and is done.
        assert!(!signed_in(&app, &current.id).await);
    }
}

async fn hint_without_an_address_shows_the_signed_out_page(app: common::App) {
    let (mut scene, tokens) = login(&app).await;
    let url = logout_url(&[("id_token_hint", tokens["id_token"].as_str().unwrap())]);

    assert_signed_out_page(scene.browser.get(&url).await).await;
}

async fn post_from_the_client_is_answered_like_get(app: common::App) {
    let (mut scene, tokens) = login(&app).await;
    let current = common::session_in(&app, &scene.browser).await;
    let fields = [
        ("id_token_hint", tokens["id_token"].as_str().unwrap()),
        ("post_logout_redirect_uri", common::POST_LOGOUT_URI),
        ("state", "xyz"),
    ];
    let origin = Some("https://app.example.com");
    let response = scene
        .browser
        .post_from("/oauth/logout", origin, &fields)
        .await;

    assert_eq!(response.status(), http::StatusCode::SEE_OTHER);
    assert_eq!(
        location(&response),
        "https://app.example.com/signed-out?state=xyz"
    );
    assert!(!signed_in(&app, &current.id).await);
}

async fn expired_hint_still_counts(app: common::App) {
    let (mut scene, tokens) = login(&app).await;
    let issued = common::jwt_part(tokens["id_token"].as_str().unwrap(), 1);
    let mut claims: token::IdClaims = serde_json::from_value(issued).unwrap();

    claims.exp = store::now() - 86_400;

    let expired = token::sign_id(
        &app.keys.snapshot(),
        scene.client.signing_algorithm,
        &claims,
    )
    .unwrap();
    let url = logout_url(&[
        ("id_token_hint", &expired),
        ("post_logout_redirect_uri", common::POST_LOGOUT_URI),
    ]);
    let response = scene.browser.get(&url).await;

    assert_eq!(location(&response), common::POST_LOGOUT_URI);
}

async fn request_without_a_hint_asks_first(app: common::App) {
    let (mut scene, _tokens) = login(&app).await;
    let current = common::session_in(&app, &scene.browser).await;
    let page = assert_asks(scene.browser.get("/oauth/logout").await).await;

    assert_eq!(
        common::hidden_field(&page, "email"),
        scene.person.user.email
    );
    assert!(signed_in(&app, &current.id).await);
}

async fn forged_hint_asks_first(app: common::App) {
    let (mut scene, tokens) = login(&app).await;
    let current = common::session_in(&app, &scene.browser).await;
    let id_token = tokens["id_token"].as_str().unwrap();
    let (rest, signature) = id_token.rsplit_once('.').unwrap();
    let flipped = if signature.starts_with('A') { "B" } else { "A" };
    let forged = format!("{rest}.{flipped}{}", &signature[1..]);

    // An access token is signed by us too, and is not the token of a login.
    for hint in [
        forged.as_str(),
        "not-a-token",
        tokens["access_token"].as_str().unwrap(),
    ] {
        let url = logout_url(&[
            ("id_token_hint", hint),
            ("post_logout_redirect_uri", common::POST_LOGOUT_URI),
        ]);

        assert_asks(scene.browser.get(&url).await).await;
        assert!(signed_in(&app, &current.id).await);
    }
}

async fn hint_of_another_login_asks_first(app: common::App) {
    let (_other, other_tokens) = login(&app).await;
    let (mut scene, _tokens) = login(&app).await;
    let current = common::session_in(&app, &scene.browser).await;
    let url = logout_url(&[("id_token_hint", other_tokens["id_token"].as_str().unwrap())]);

    assert_asks(scene.browser.get(&url).await).await;
    assert!(signed_in(&app, &current.id).await);
}

async fn confirming_signs_out_and_goes_on(app: common::App) {
    let (mut scene, _tokens) = login(&app).await;
    let current = common::session_in(&app, &scene.browser).await;
    let url = logout_url(&[
        ("client_id", &scene.client.id),
        ("post_logout_redirect_uri", common::POST_LOGOUT_URI),
        ("state", "xyz"),
    ]);
    let page = assert_asks(scene.browser.get(&url).await).await;
    let response = confirm(&mut scene, &page).await;

    // A page sends the browser on, because a redirect after a form cannot end at a client.
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_cookie_cleared(&response);

    let next = common::forward_target(&common::text(response).await);

    assert_eq!(next, "https://app.example.com/signed-out?state=xyz");
    assert!(!signed_in(&app, &current.id).await);
}

async fn confirming_without_an_address_shows_the_signed_out_page(app: common::App) {
    let (mut scene, _tokens) = login(&app).await;
    let current = common::session_in(&app, &scene.browser).await;
    let unregistered = logout_url(&[
        ("client_id", &scene.client.id),
        ("post_logout_redirect_uri", "https://evil.example.com/"),
    ]);
    let page = assert_asks(scene.browser.get(&unregistered).await).await;

    assert_signed_out_page(confirm(&mut scene, &page).await).await;
    assert!(!signed_in(&app, &current.id).await);
}

async fn confirming_needs_the_csrf_field(app: common::App) {
    let (mut scene, _tokens) = login(&app).await;
    let current = common::session_in(&app, &scene.browser).await;

    assert_asks(scene.browser.get("/oauth/logout").await).await;

    let response = scene
        .browser
        .post("/oauth/logout", &[("confirm", "yes")])
        .await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    assert!(signed_in(&app, &current.id).await);
}

async fn confirming_from_another_origin_is_refused(app: common::App) {
    let (mut scene, _tokens) = login(&app).await;
    let current = common::session_in(&app, &scene.browser).await;
    let page = assert_asks(scene.browser.get("/oauth/logout").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [("csrf", csrf.as_str()), ("confirm", "yes")];
    let origin = Some("https://evil.example.com");
    let response = scene
        .browser
        .post_from("/oauth/logout", origin, &fields)
        .await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    assert!(signed_in(&app, &current.id).await);
}

async fn confirming_with_get_is_refused(app: common::App) {
    let (mut scene, _tokens) = login(&app).await;
    let current = common::session_in(&app, &scene.browser).await;
    let page = assert_asks(scene.browser.get("/oauth/logout").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let url = logout_url(&[("csrf", &csrf), ("confirm", "yes")]);
    let response = scene.browser.get(&url).await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    assert!(signed_in(&app, &current.id).await);
}

async fn nobody_signed_in_goes_straight_on(app: common::App) {
    let (scene, tokens) = login(&app).await;
    let mut anonymous = common::Browser::new(app.router());
    let with_hint = logout_url(&[
        ("id_token_hint", tokens["id_token"].as_str().unwrap()),
        ("post_logout_redirect_uri", common::POST_LOGOUT_URI),
        ("state", "xyz"),
    ]);
    let with_client = logout_url(&[
        ("client_id", &scene.client.id),
        ("post_logout_redirect_uri", common::POST_LOGOUT_URI),
    ]);
    let hinted = anonymous.get(&with_hint).await;
    let named = anonymous.get(&with_client).await;
    let current = common::session_in(&app, &scene.browser).await;

    assert_eq!(
        location(&hinted),
        "https://app.example.com/signed-out?state=xyz"
    );
    assert_eq!(location(&named), common::POST_LOGOUT_URI);
    // A browser without the session does not end the session of another browser.
    assert!(signed_in(&app, &current.id).await);
}

async fn nobody_signed_in_and_no_address_shows_the_signed_out_page(app: common::App) {
    let mut anonymous = common::Browser::new(app.router());
    let unknown = logout_url(&[
        ("client_id", "no-such-client"),
        ("post_logout_redirect_uri", common::POST_LOGOUT_URI),
    ]);

    assert_signed_out_page(anonymous.get("/oauth/logout").await).await;
    assert_signed_out_page(anonymous.get(&unknown).await).await;
}

async fn hint_and_client_id_must_agree(app: common::App) {
    let (mut scene, tokens) = login(&app).await;
    let current = common::session_in(&app, &scene.browser).await;
    let other = common::web_client(&app.store).await;
    let hint = tokens["id_token"].as_str().unwrap();
    let disagree = logout_url(&[("id_token_hint", hint), ("client_id", &other.client.id)]);
    let agree = logout_url(&[("id_token_hint", hint), ("client_id", &scene.client.id)]);
    let refused = scene.browser.get(&disagree).await;

    assert_eq!(refused.status(), http::StatusCode::BAD_REQUEST);
    assert!(signed_in(&app, &current.id).await);

    assert_signed_out_page(scene.browser.get(&agree).await).await;
    assert!(!signed_in(&app, &current.id).await);
}

async fn client_id_alone_never_skips_the_question(app: common::App) {
    let (mut scene, _tokens) = login(&app).await;
    let current = common::session_in(&app, &scene.browser).await;
    let url = logout_url(&[
        ("client_id", &scene.client.id),
        ("post_logout_redirect_uri", common::POST_LOGOUT_URI),
    ]);
    let page = assert_asks(scene.browser.get(&url).await).await;

    assert_eq!(common::hidden_field(&page, "client_id"), scene.client.id);
    assert_eq!(
        common::hidden_field(&page, "post_logout_redirect_uri"),
        common::POST_LOGOUT_URI
    );
    assert!(signed_in(&app, &current.id).await);
}
