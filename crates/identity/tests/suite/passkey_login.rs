//! Signing in on the login page with a passkey.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::config;
use identity::login;
use identity::page;
use identity::server;
use identity::store;
use identity::user;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    passkey_signs_in_without_a_password,
    passkey_needs_no_code_of_the_app,
    login_returns_to_its_destination,
    challenge_signs_in_once,
    form_without_an_answer_shows_the_page_again,
    disabled_user_is_refused,
    logins_are_recorded,
    login_page_offers_passkeys_in_a_hidden_form,
    script_is_served_for_good,
    issuer_without_a_host_name_offers_none,
];

type Response = http::Response<axum::body::Body>;

/// A browser on the login page.
struct Visit {
    browser: common::Browser,
    csrf: String,
}

/// What the script of the page does, step by step.
impl Visit {
    async fn new(app: &common::App) -> Self {
        let mut browser = common::Browser::new(app.router());
        let page = common::text(browser.get("/login").await).await;
        let csrf = common::hidden_field(&page, "csrf");

        Self { browser, csrf }
    }

    async fn challenge(&mut self) -> Value {
        let fields = [("csrf", self.csrf.as_str())];
        let response = self
            .browser
            .post(login::PASSKEY_OPTIONS_PATH, &fields)
            .await;

        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "no-store");

        common::json(response).await
    }

    async fn answer(&mut self, challenge: &Value, credential: &Value, to: &str) -> Response {
        let credential = credential.to_string();
        let fields = [
            ("csrf", self.csrf.as_str()),
            ("return_to", to),
            ("ceremony", challenge["id"].as_str().unwrap()),
            ("credential", credential.as_str()),
        ];

        self.browser.post(login::PASSKEY_PATH, &fields).await
    }
}

/// Signs in with the device and returns the browser and the last answer.
async fn sign_in(
    app: &common::App,
    device: &mut common::authenticator::Authenticator,
    to: &str,
) -> (common::Browser, Response) {
    let mut visit = Visit::new(app).await;
    let challenge = visit.challenge().await;
    let credential = device.sign(&challenge["options"]);
    let response = visit.answer(&challenge, &credential, to).await;

    (visit.browser, response)
}

async fn passkey_signs_in_without_a_password(app: common::App) {
    let draft = user::Draft::new(common::unique_email());
    let user = user::create(&app.store, &draft, store::now())
        .await
        .unwrap();
    let mut device = common::add_passkey(&app.store, &user, false).await;
    let (browser, response) = sign_in(&app, &mut device, "").await;

    assert_eq!(response.status(), http::StatusCode::SEE_OTHER);
    assert_eq!(response.headers()["location"], "/login");

    let session = common::session_in(&app, &browser).await;

    assert_eq!(session.user_id, user.id);
    assert_eq!(session.amr, ["hwk", "mfa"]);
}

async fn passkey_needs_no_code_of_the_app(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let user = &guarded.person.user;
    let mut device = common::add_passkey(&app.store, user, true).await;
    let (browser, _) = sign_in(&app, &mut device, "").await;
    let session = common::session_in(&app, &browser).await;

    assert_eq!(session.amr, ["swk", "mfa"]);
}

async fn login_returns_to_its_destination(app: common::App) {
    let user = common::person(&app.store).await.user;
    let mut device = common::add_passkey(&app.store, &user, false).await;
    let to = "/oauth/authorize?client_id=app";
    let (_, response) = sign_in(&app, &mut device, to).await;
    let page = common::text(response).await;

    assert_eq!(common::forward_target(&page), to);

    let (_, response) = sign_in(&app, &mut device, "https://evil.example.com").await;

    assert_eq!(response.headers()["location"], "/login");
}

async fn challenge_signs_in_once(app: common::App) {
    let user = common::person(&app.store).await.user;
    let mut device = common::add_passkey(&app.store, &user, false).await;
    let mut visit = Visit::new(&app).await;
    let challenge = visit.challenge().await;
    let credential = device.sign(&challenge["options"]);
    let first = visit.answer(&challenge, &credential, "").await;

    assert_eq!(first.status(), http::StatusCode::SEE_OTHER);

    let mut thief = Visit::new(&app).await;
    let again = thief.answer(&challenge, &credential, "").await;

    assert_eq!(again.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(thief.browser.cookie("identity"), None);
}

async fn form_without_an_answer_shows_the_page_again(app: common::App) {
    let mut visit = Visit::new(&app).await;
    let fields = [("csrf", visit.csrf.as_str()), ("return_to", "/consent")];
    let response = visit.browser.post(login::PASSKEY_PATH, &fields).await;

    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);

    let page = common::text(response).await;

    assert!(page.contains(login::PASSKEY_FAILED));
    assert_eq!(common::hidden_field(&page, "return_to"), "/consent");
    assert_eq!(common::hidden_field(&page, "csrf"), visit.csrf);
}

async fn disabled_user_is_refused(app: common::App) {
    let user = common::person(&app.store).await.user;
    let mut device = common::add_passkey(&app.store, &user, false).await;

    user::set_disabled(&app.store, &user.id, true, store::now())
        .await
        .unwrap();

    let (browser, response) = sign_in(&app, &mut device, "").await;

    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(browser.cookie("identity"), None);
}

async fn logins_are_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let user = common::person(&app.store).await.user;
    let mut device = common::add_passkey(&app.store, &user, false).await;

    sign_in(&app, &mut device, "").await;

    let path = format!("/events?kind=login_succeeded&subject={}", user.id);
    let events = api.get(&path).await;

    assert_eq!(events["data"].as_array().unwrap().len(), 1);
    assert_eq!(events["data"][0]["actor"], json!(user.id));
}

async fn login_page_offers_passkeys_in_a_hidden_form(app: common::App) {
    let response = common::get(&app.router(), "/login").await;
    let policy = response.headers()["content-security-policy"].clone();
    let page = common::text(response).await;

    // Without the script the form never shows, so nobody gets a button that does nothing.
    assert_eq!(policy, page::SCRIPT_CONTENT_SECURITY_POLICY);
    assert!(page.contains(r#"<form id="passkey" hidden="""#));
    assert_eq!(page.matches("<script").count(), 1);
    assert!(page.contains(r#"<script defer src="/assets/passkey.js?v="#));
}

async fn script_is_served_for_good(app: common::App) {
    let response = common::get(&app.router(), page::PASSKEY_SCRIPT_PATH).await;
    let headers = response.headers();

    assert_eq!(headers["content-type"], "text/javascript; charset=utf-8");
    assert_eq!(
        headers["cache-control"],
        "public, max-age=31536000, immutable"
    );
}

async fn issuer_without_a_host_name_offers_none(app: common::App) {
    let settings = config::Settings::builder("unused", "http://127.0.0.1:8080")
        .master_key(config::MasterKey::new([7; 32]))
        .build()
        .unwrap();
    let router = server::router(app.state(settings));
    let mut browser = common::Browser::new(router);
    let response = browser.get("/login").await;

    assert_eq!(
        response.headers()["content-security-policy"],
        page::CONTENT_SECURITY_POLICY
    );

    let page = common::text(response).await;
    let csrf = common::hidden_field(&page, "csrf");

    assert!(!page.contains("passkey"));

    for path in [login::PASSKEY_OPTIONS_PATH, login::PASSKEY_PATH] {
        let fields = [("csrf", csrf.as_str()), ("credential", "{}")];
        let response = browser
            .post_from(path, Some("http://127.0.0.1:8080"), &fields)
            .await;

        assert_eq!(response.status(), http::StatusCode::NOT_FOUND, "{path}");
    }
}
