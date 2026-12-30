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

    assert!(page.contains("Wiki of the team wants to sign you in"));
    assert!(page.contains(&format!(
        "You are signed in as {}.",
        scene.person.user.email
    )));
    assert!(page.contains("<li>Know that it is you</li>"));
    assert!(page.contains("<li>See your email address</li>"));
    assert!(page.contains("<li>See which groups you are in</li>"));
    assert!(!page.contains("See your name"));
    assert!(page.contains(r#"<form action="/consent" method="post">"#));
    assert!(page.contains(r#"value="approve""#));
    assert!(page.contains(r#"value="deny""#));
    assert!(!page.contains("<script"));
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
    let covered = consent::covers(&app.store, &scene.person.user.id, &scene.client.id, &scopes)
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
        !consent::covers(&app.store, user_id, client_id, &list(&["openid"]))
            .await
            .unwrap()
    );
    // A request for nothing is covered by nothing.
    assert!(
        consent::covers(&app.store, user_id, client_id, &[])
            .await
            .unwrap()
    );

    consent::record(
        &app.store,
        user_id,
        client_id,
        &list(&["openid", "email"]),
        now,
    )
    .await
    .unwrap();
    consent::record(
        &app.store,
        user_id,
        client_id,
        &list(&["profile", "openid"]),
        now,
    )
    .await
    .unwrap();

    assert!(
        consent::covers(
            &app.store,
            user_id,
            client_id,
            &list(&["openid", "email", "profile"])
        )
        .await
        .unwrap()
    );
    assert!(
        !consent::covers(&app.store, user_id, client_id, &list(&["openid", "groups"]))
            .await
            .unwrap()
    );
}
