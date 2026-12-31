//! The consent page: when it is shown, what it records, and what a no does.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::client;
use identity::consent;
use identity::store;

use crate::common;

crate::harness![
    first_visit_shows_the_page,
    page_names_the_client_and_the_scopes_in_plain_words,
    approval_goes_back_to_the_request_and_gets_a_code,
    second_visit_skips_the_page,
    wider_scope_asks_again_and_narrower_does_not,
    deny_tells_the_client_access_denied,
    deny_records_nothing,
    trusted_client_never_asks,
    prompt_consent_asks_again,
    prompt_none_without_consent_says_consent_required,
    form_without_the_csrf_field_is_refused,
    form_from_another_origin_is_refused,
    page_is_not_shown_for_a_request_that_is_not_valid,
    page_without_a_session_goes_back_to_the_request,
    consent_of_one_user_does_not_cover_another,
    recorded_scopes_add_up,
    people_see_what_they_approved_and_nobody_else_does,
    taking_back_ends_the_login_and_asks_again,
    administrator_takes_back_for_somebody,
];

/// A client that is not trusted, a browser that is signed in, and a PKCE pair.
struct Scene {
    client: client::Client,
    browser: common::Browser,
    person: common::Person,
    pkce: common::Pkce,
}

async fn scene(app: &common::App) -> Scene {
    let draft = client::Draft::new("Wiki of the team", client::Kind::Public)
        .redirect_uri(common::REDIRECT_URI)
        .scope("openid")
        .scope("email")
        .scope("profile")
        .scope("groups")
        .grant(client::Grant::AuthorizationCode);
    let client = client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
        .client;
    let (browser, person) = common::signed_in_browser(app).await;

    Scene {
        client,
        browser,
        person,
        pkce: common::pkce(),
    }
}

/// Sends a login request with the browser of a scene.
async fn ask(scene: &mut Scene, more: &[(&str, &str)]) -> http::Response<axum::body::Body> {
    let url = common::authorize_url(&scene.client.id, &scene.pkce.challenge, more);

    scene.browser.get(&url).await
}

/// Returns where a response sends the browser.
fn location(response: &http::Response<axum::body::Body>) -> String {
    response.headers()["location"].to_str().unwrap().to_owned()
}

/// Follows a login request to the consent page and returns the page with its address.
async fn open(scene: &mut Scene, more: &[(&str, &str)]) -> (String, String) {
    let response = ask(scene, more).await;
    let consent_url = location(&response);

    assert!(
        consent_url.starts_with("/consent?return_to=%2Foauth%2Fauthorize%3F"),
        "{consent_url}"
    );

    let page = scene.browser.get(&consent_url).await;

    assert_eq!(page.status(), http::StatusCode::OK);

    (common::text(page).await, consent_url)
}

/// Posts the consent form of a page with a decision.
async fn decide(scene: &mut Scene, page: &str, decision: &str) -> http::Response<axum::body::Body> {
    let csrf = common::hidden_field(page, "csrf");
    let return_to = common::hidden_field(page, "return_to");
    let fields = [
        ("csrf", csrf.as_str()),
        ("return_to", return_to.as_str()),
        ("decision", decision),
    ];

    scene.browser.post("/consent", &fields).await
}

async fn first_visit_shows_the_page(app: common::App) {
    let mut scene = scene(&app).await;
    let response = ask(&mut scene, &[]).await;

    assert_eq!(response.status(), http::StatusCode::FOUND);
    assert!(location(&response).starts_with("/consent?return_to="));
}

async fn page_names_the_client_and_the_scopes_in_plain_words(app: common::App) {
    let mut scene = scene(&app).await;
    let (page, _) = open(&mut scene, &[("scope", "openid email groups")]).await;

    let data = common::page_data(&page);
    let scopes = [
        "Know that it is you",
        "See your email address",
        "See which groups you are in",
    ];

    assert_eq!(data["page"], "consent");
    assert_eq!(data["client"], "Wiki of the team");
    assert_eq!(data["email"], scene.person.user.email);
    assert_eq!(data["scopes"], serde_json::json!(scopes));
}

async fn approval_goes_back_to_the_request_and_gets_a_code(app: common::App) {
    let mut scene = scene(&app).await;
    let (page, _) = open(&mut scene, &[("scope", "openid email")]).await;
    let answer = decide(&mut scene, &page, "approve").await;

    // A page sends the browser on, because a redirect after a form cannot end at a client.
    assert_eq!(answer.status(), http::StatusCode::OK);
    assert_eq!(answer.headers()["cache-control"], "no-store");

    let next = common::forward_target(&common::text(answer).await);

    assert!(next.starts_with("/oauth/authorize?"));

    let back = scene.browser.get(&next).await;
    let query = common::location_query(&back);

    assert!(location(&back).starts_with("https://app.example.com/callback?code="));
    assert_eq!(query["state"], "af0ifjsldkj");
    assert_eq!(query["iss"], "http://localhost:8080");
}

async fn second_visit_skips_the_page(app: common::App) {
    let mut scene = scene(&app).await;
    let (page, _) = open(&mut scene, &[]).await;

    decide(&mut scene, &page, "approve").await;

    let again = ask(&mut scene, &[]).await;

    assert!(
        common::location_query(&again).contains_key("code"),
        "{}",
        location(&again)
    );
}

async fn wider_scope_asks_again_and_narrower_does_not(app: common::App) {
    let mut scene = scene(&app).await;
    let (page, _) = open(&mut scene, &[("scope", "openid email")]).await;

    decide(&mut scene, &page, "approve").await;

    let narrower = ask(&mut scene, &[("scope", "openid")]).await;
    let same = ask(&mut scene, &[("scope", "email openid")]).await;
    let wider = ask(&mut scene, &[("scope", "openid email profile")]).await;

    assert!(common::location_query(&narrower).contains_key("code"));
    assert!(common::location_query(&same).contains_key("code"));
    assert!(location(&wider).starts_with("/consent?"));

    // After the wider approval, everything that was ever approved is covered.
    let (page, _) = open(&mut scene, &[("scope", "openid email profile")]).await;

    decide(&mut scene, &page, "approve").await;

    let all = ask(&mut scene, &[("scope", "openid email profile")]).await;

    assert!(common::location_query(&all).contains_key("code"));
}

async fn deny_tells_the_client_access_denied(app: common::App) {
    let mut scene = scene(&app).await;
    let (page, _) = open(&mut scene, &[]).await;
    let answer = decide(&mut scene, &page, "deny").await;

    assert_eq!(answer.status(), http::StatusCode::OK);

    let next = common::forward_target(&common::text(answer).await);
    let query: std::collections::BTreeMap<String, String> = next
        .split_once('?')
        .unwrap()
        .1
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (name.to_owned(), common::percent_decode(value)))
        .collect();

    assert!(
        next.starts_with("https://app.example.com/callback?error=access_denied&"),
        "{next}"
    );
    assert_eq!(query["state"], "af0ifjsldkj");
    assert_eq!(query["iss"], "http://localhost:8080");
    assert!(!query.contains_key("code"));
}

async fn deny_records_nothing(app: common::App) {
    let mut scene = scene(&app).await;
    let (page, _) = open(&mut scene, &[]).await;

    // Anything but an approval is a no.
    for decision in ["deny", "", "yes"] {
        decide(&mut scene, &page, decision).await;
    }

    let scopes = ["openid".to_owned()];
    let covered = consent::covers(
        &app.store,
        &scene.person.user.id,
        &scene.client.id,
        &scopes,
        None,
    )
    .await
    .unwrap();

    assert!(!covered);
    assert!(location(&ask(&mut scene, &[]).await).starts_with("/consent?"));
}

async fn trusted_client_never_asks(app: common::App) {
    let mut scene = scene(&app).await;
    let changes = client::Changes {
        trusted: Some(true),
        ..client::Changes::default()
    };

    client::update(&app.store, &scene.client.id, &changes, store::now())
        .await
        .unwrap()
        .unwrap();

    let plain = ask(&mut scene, &[]).await;
    let asked_for = ask(&mut scene, &[("prompt", "consent")]).await;

    assert!(common::location_query(&plain).contains_key("code"));
    assert!(common::location_query(&asked_for).contains_key("code"));
}

async fn prompt_consent_asks_again(app: common::App) {
    let mut scene = scene(&app).await;
    let (page, _) = open(&mut scene, &[]).await;

    decide(&mut scene, &page, "approve").await;

    let response = ask(&mut scene, &[("prompt", "consent")]).await;
    let return_to = common::location_query(&response)["return_to"].clone();

    assert!(location(&response).starts_with("/consent?"));
    // The way back does not ask again, or it would never end.
    assert!(!return_to.contains("prompt="), "{return_to}");
}

async fn prompt_none_without_consent_says_consent_required(app: common::App) {
    let mut scene = scene(&app).await;
    let response = ask(&mut scene, &[("prompt", "none")]).await;
    let answer = common::location_query(&response);

    assert!(location(&response).starts_with("https://app.example.com/callback?"));
    assert_eq!(answer["error"], "consent_required");
    assert_eq!(answer["state"], "af0ifjsldkj");
    assert_eq!(answer["iss"], "http://localhost:8080");
}

async fn form_without_the_csrf_field_is_refused(app: common::App) {
    let mut scene = scene(&app).await;
    let (page, _) = open(&mut scene, &[]).await;
    let return_to = common::hidden_field(&page, "return_to");
    let fields = [("return_to", return_to.as_str()), ("decision", "approve")];
    let response = scene.browser.post("/consent", &fields).await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    assert!(location(&ask(&mut scene, &[]).await).starts_with("/consent?"));
}

async fn form_from_another_origin_is_refused(app: common::App) {
    let mut scene = scene(&app).await;
    let (page, _) = open(&mut scene, &[]).await;
    let csrf = common::hidden_field(&page, "csrf");
    let return_to = common::hidden_field(&page, "return_to");
    let fields = [
        ("csrf", csrf.as_str()),
        ("return_to", return_to.as_str()),
        ("decision", "approve"),
    ];
    let response = scene
        .browser
        .post_from("/consent", Some("https://app.example.com"), &fields)
        .await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    assert!(location(&ask(&mut scene, &[]).await).starts_with("/consent?"));
}

async fn page_is_not_shown_for_a_request_that_is_not_valid(app: common::App) {
    let mut scene = scene(&app).await;
    let valid = common::authorize_url(&scene.client.id, &scene.pkce.challenge, &[]);
    let unknown_client = common::authorize_url("no-such-client", &scene.pkce.challenge, &[]);
    let bad_redirect = common::authorize_url(
        &scene.client.id,
        &scene.pkce.challenge,
        &[("redirect_uri", "https://evil.example.com/")],
    );
    let bad_scope = common::authorize_url(
        &scene.client.id,
        &scene.pkce.challenge,
        &[("scope", "openid identity:manage")],
    );
    let elsewhere = valid.replace("/oauth/authorize", "/login");

    for return_to in [
        "",
        "https://evil.example.com/",
        "/oauth/authorize",
        elsewhere.as_str(),
        unknown_client.as_str(),
        bad_redirect.as_str(),
        bad_scope.as_str(),
    ] {
        let url = format!("/consent?return_to={}", common::percent_encode(return_to));
        let page = scene.browser.get(&url).await;

        assert_eq!(page.status(), http::StatusCode::BAD_REQUEST, "{return_to}");
        assert!(page.headers().get("location").is_none());

        // The form refuses the same addresses, whatever the decision.
        let (form, _) = open(&mut scene, &[]).await;
        let csrf = common::hidden_field(&form, "csrf");
        let fields = [
            ("csrf", csrf.as_str()),
            ("return_to", return_to),
            ("decision", "deny"),
        ];
        let answer = scene.browser.post("/consent", &fields).await;

        assert_eq!(
            answer.status(),
            http::StatusCode::BAD_REQUEST,
            "{return_to}"
        );
    }
}

async fn page_without_a_session_goes_back_to_the_request(app: common::App) {
    let scene = scene(&app).await;
    let request = common::authorize_url(&scene.client.id, &scene.pkce.challenge, &[]);
    let url = format!("/consent?return_to={}", common::percent_encode(&request));
    let mut anonymous = common::Browser::new(app.router());
    let response = anonymous.get(&url).await;

    // The authorization endpoint takes over, and sends the browser to the login page.
    assert_eq!(response.status(), http::StatusCode::SEE_OTHER);
    assert_eq!(location(&response), request);
}

async fn consent_of_one_user_does_not_cover_another(app: common::App) {
    let mut scene = scene(&app).await;
    let (page, _) = open(&mut scene, &[]).await;

    decide(&mut scene, &page, "approve").await;

    let (mut other, _) = common::signed_in_browser(&app).await;
    let url = common::authorize_url(&scene.client.id, &scene.pkce.challenge, &[]);
    let response = other.get(&url).await;

    assert!(location(&response).starts_with("/consent?"));
}

async fn recorded_scopes_add_up(app: common::App) {
    let scene = scene(&app).await;
    let user_id = &scene.person.user.id;
    let client_id = &scene.client.id;
    let list = |scopes: &[&str]| -> Vec<String> {
        scopes.iter().map(|scope| (*scope).to_owned()).collect()
    };
    let now = store::now();

    assert!(
        !consent::covers(&app.store, user_id, client_id, &list(&["openid"]), None)
            .await
            .unwrap()
    );
    // Even a request for nothing is a login the person has to agree to once.
    assert!(
        !consent::covers(&app.store, user_id, client_id, &[], None)
            .await
            .unwrap()
    );

    consent::record(
        &app.store,
        user_id,
        client_id,
        &list(&["openid", "email"]),
        None,
        now,
    )
    .await
    .unwrap();
    consent::record(
        &app.store,
        user_id,
        client_id,
        &list(&["profile", "openid"]),
        None,
        now,
    )
    .await
    .unwrap();

    assert!(
        consent::covers(
            &app.store,
            user_id,
            client_id,
            &list(&["openid", "email", "profile"]),
            None
        )
        .await
        .unwrap()
    );
    assert!(
        !consent::covers(
            &app.store,
            user_id,
            client_id,
            &list(&["openid", "groups"]),
            None
        )
        .await
        .unwrap()
    );
}

/// Signs a new user in to the API for their own account.
async fn account(app: &common::App) -> (common::Api, String) {
    let (api, scene) = common::signed_in_api(app, false).await;

    (api, scene.person.user.id)
}

/// Registers an app that is not trusted and gets refresh tokens.
async fn careful_app(app: &common::App) -> client::Created {
    let draft = client::Draft::new("Wiki", client::Kind::Confidential)
        .redirect_uri(common::REDIRECT_URI)
        .scope("openid")
        .scope("email")
        .grant(client::Grant::AuthorizationCode)
        .grant(client::Grant::RefreshToken);

    client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
}

async fn people_see_what_they_approved_and_nobody_else_does(app: common::App) {
    let (api, user) = account(&app).await;
    let (stranger, _) = account(&app).await;
    let created = careful_app(&app).await;
    let id = created.client.id.as_str();
    let trusted = common::web_client(&app.store).await.client.id;
    let scopes = ["openid".to_owned(), "email".to_owned()];

    for client in [id, trusted.as_str()] {
        consent::record(&app.store, &user, client, &scopes, None, store::now())
            .await
            .unwrap();
    }

    let list = api.get("/account/consents").await;
    let list = list["data"].as_array().unwrap();
    let path = format!("/account/consents/{id}");
    let nothing = serde_json::Value::Null;

    // A trusted app never asks, so it is not there.
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["client_id"], id);
    assert_eq!(list[0]["client_name"], "Wiki");
    assert_eq!(
        list[0]["scopes"],
        serde_json::json!([
            { "name": "openid", "description": "Know that it is you" },
            { "name": "email", "description": "See your email address" },
        ])
    );
    assert_eq!(
        stranger.get("/account/consents").await["data"],
        serde_json::json!([])
    );
    assert_eq!(
        stranger.problem("DELETE", &path, nothing.clone()).await.0,
        "not-found"
    );

    let removed = api.send("DELETE", &path, nothing.clone()).await;

    assert_eq!(removed.status(), http::StatusCode::NO_CONTENT);
    assert_eq!(api.problem("DELETE", &path, nothing).await.0, "not-found");
}

/// Approves a login of a new app, and returns its scene and its tokens.
async fn approved_login(app: &common::App) -> (common::Scene, serde_json::Value) {
    let created = careful_app(app).await;
    let (mut browser, person) = common::signed_in_browser(app).await;
    let scopes = ["openid".to_owned()];

    consent::record(
        &app.store,
        &person.user.id,
        &created.client.id,
        &scopes,
        None,
        store::now(),
    )
    .await
    .unwrap();

    let pkce = common::pkce();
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

    (scene, tokens)
}

/// Asserts that an app lost what it had: its login, and the right to skip the page.
async fn assert_taken_back(
    app: &common::App,
    scene: &mut common::Scene,
    tokens: &serde_json::Value,
) {
    let token = tokens["refresh_token"].as_str().unwrap();
    let fields = [("grant_type", "refresh_token"), ("refresh_token", token)];
    let refused = common::token_request(app, scene, &fields).await;

    assert_eq!(common::json(refused).await["error"], "invalid_grant");

    let url = common::authorize_url(&scene.client.id, &scene.pkce.challenge, &[]);
    let again = scene.browser.get(&url).await;

    assert!(location(&again).starts_with("/consent?"));
}

async fn taking_back_ends_the_login_and_asks_again(app: common::App) {
    let (mut scene, tokens) = approved_login(&app).await;
    let user = scene.person.user.id.clone();
    let unused = common::code_for(
        &mut scene.browser,
        &scene.client.id,
        &scene.pkce.challenge,
        &[],
    )
    .await;

    assert!(
        consent::revoke(&app.store, &user, &scene.client.id)
            .await
            .unwrap()
    );
    assert_taken_back(&app, &mut scene, &tokens).await;

    // A code that was not used yet is gone too.
    scene.code = unused;

    let fields = [
        ("grant_type", "authorization_code"),
        ("code", scene.code.as_str()),
        ("redirect_uri", common::REDIRECT_URI),
        ("code_verifier", scene.pkce.verifier.as_str()),
    ];
    let refused = common::token_request(&app, &scene, &fields).await;

    assert_eq!(common::json(refused).await["error"], "invalid_grant");
}

async fn administrator_takes_back_for_somebody(app: common::App) {
    let api = common::manager(&app).await;
    let (mut scene, tokens) = approved_login(&app).await;
    let user = scene.person.user.id.clone();
    let list = format!("/users/{user}/consents");
    let one = format!("{list}/{}", scene.client.id);
    let nothing = serde_json::Value::Null;

    assert_eq!(
        api.get(&list).await["data"][0]["client_id"],
        scene.client.id
    );

    let removed = api.send("DELETE", &one, nothing.clone()).await;

    assert_eq!(removed.status(), http::StatusCode::NO_CONTENT);
    assert_taken_back(&app, &mut scene, &tokens).await;

    let events = api
        .get(&format!("/events?kind=consent_revoked&subject={user}"))
        .await;

    assert_eq!(events["data"][0]["details"]["client_id"], scene.client.id);
    assert_eq!(
        api.problem("GET", "/users/nobody/consents", nothing)
            .await
            .0,
        "not-found"
    );
}
