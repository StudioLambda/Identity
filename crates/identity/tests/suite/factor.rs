//! Clients that need a second factor, and the pages that get one from a person.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::client;
use identity::factor;
use identity::session;
use identity::store;
use serde_json::Value;

use crate::common;
use crate::common::authenticator::Authenticator;

crate::harness![
    login_with_a_second_factor_is_enough,
    password_alone_goes_to_the_factor_page,
    other_clients_ask_for_nothing_more,
    prompt_none_says_login_required,
    consent_is_still_asked_for_afterwards,
    refresh_stops_when_the_client_starts_to_need_it,
    person_adds_an_app_and_goes_on,
    wrong_code_shows_the_same_secret_again,
    person_adds_a_passkey_and_goes_on,
    refused_passkey_adds_nothing,
    person_with_an_app_signs_in_again,
    person_with_a_passkey_can_only_use_it,
    old_login_adds_nothing,
    nobody_signed_in_goes_to_the_login,
    forged_form_adds_nothing,
];

type Response = http::Response<axum::body::Body>;

/// Makes a client need a second factor.
async fn guard(app: &common::App, id: &str) {
    let changes = client::Changes {
        requires_second_factor: Some(true),
        ..client::Changes::default()
    };

    client::update(&app.store, id, &changes, store::now())
        .await
        .unwrap()
        .unwrap();
}

/// A person who signed in with a password and asks for a client that needs more.
struct Visit {
    browser: common::Browser,
    person: common::Person,

    /// The request of the client.
    request: String,

    /// Where the browser was sent.
    page: String,

    csrf: String,
}

/// What the browser does on the pages.
impl Visit {
    async fn new(app: &common::App) -> Self {
        let created = common::web_client(&app.store).await;
        let (mut browser, person) = common::signed_in_browser(app).await;

        guard(app, &created.client.id).await;

        let request = common::authorize_url(&created.client.id, &common::pkce().challenge, &[]);
        let page = location(&browser.get(&request).await);
        let csrf = String::new();

        Self {
            browser,
            person,
            request,
            page,
            csrf,
        }
    }

    /// Opens the page, which must show itself, and returns its data.
    async fn open(&mut self) -> Value {
        let response = self.browser.get(&self.page).await;

        assert_eq!(response.status(), http::StatusCode::OK);

        let data = common::page_data(&common::text(response).await);

        assert_eq!(data["page"], "factor");

        // The same request as the server writes it, which is how every page has it from here on.
        data["return_to"]
            .as_str()
            .unwrap()
            .clone_into(&mut self.request);
        data["csrf"].as_str().unwrap().clone_into(&mut self.csrf);

        data
    }

    async fn post(&mut self, path: &str, more: &[(&str, &str)]) -> Response {
        let mut fields = vec![
            ("csrf", self.csrf.as_str()),
            ("return_to", self.request.as_str()),
        ];

        fields.extend_from_slice(more);

        self.browser.post(path, &fields).await
    }

    /// Asserts that the client gets its code now.
    async fn assert_goes_on(&mut self) {
        let response = self.browser.get(&self.request).await;

        assert!(common::location_query(&response).contains_key("code"));
    }

    /// Asserts that the client still gets nothing.
    async fn assert_stays(&mut self) {
        let response = self.browser.get(&self.request).await;

        assert_eq!(location(&response), self.page);
    }
}

fn location(response: &Response) -> String {
    response.headers()["location"].to_str().unwrap().to_owned()
}

/// Asserts that the browser is sent to sign in again, and returns nothing else.
fn assert_signs_in_again(response: &Response) {
    assert!(location(response).starts_with("/login?reauth=1&return_to="));
}

async fn login_with_a_second_factor_is_enough(app: common::App) {
    let created = common::web_client(&app.store).await;
    let person = common::person(&app.store).await;
    let methods = ["pwd", "otp", "mfa"];
    let started = common::session_with(&app.store, &person.user.id, &methods).await;
    let mut browser = common::Browser::new(app.router());

    guard(&app, &created.client.id).await;
    browser.set_cookie("identity", started.token.expose());

    let request = common::authorize_url(&created.client.id, &common::pkce().challenge, &[]);
    let response = browser.get(&request).await;

    assert!(common::location_query(&response).contains_key("code"));
}

async fn password_alone_goes_to_the_factor_page(app: common::App) {
    let mut visit = Visit::new(&app).await;

    assert!(visit.page.starts_with("/login/factor?return_to="));

    let data = visit.open().await;

    assert_eq!(data["email"], visit.person.user.email);
    assert_eq!(data["has_passkey"], false);
    assert_eq!(data["can_add_passkey"], true);
    assert_eq!(data["error"], Value::Null);
}

async fn other_clients_ask_for_nothing_more(app: common::App) {
    let mut visit = Visit::new(&app).await;
    let other = common::web_client(&app.store).await;
    let request = common::authorize_url(&other.client.id, &common::pkce().challenge, &[]);
    let response = visit.browser.get(&request).await;

    assert!(common::location_query(&response).contains_key("code"));
}

async fn prompt_none_says_login_required(app: common::App) {
    let mut visit = Visit::new(&app).await;
    let request = format!("{}&prompt=none", visit.request);
    let response = visit.browser.get(&request).await;

    assert_eq!(common::location_query(&response)["error"], "login_required");
}

async fn consent_is_still_asked_for_afterwards(app: common::App) {
    let created = common::web_client(&app.store).await;
    let (mut browser, _) = common::signed_in_browser(&app).await;

    guard(&app, &created.client.id).await;

    let more = [("prompt", "consent")];
    let request = common::authorize_url(&created.client.id, &common::pkce().challenge, &more);
    let page = location(&browser.get(&request).await);

    assert!(page.contains("prompt%3Dconsent"));
}

async fn refresh_stops_when_the_client_starts_to_need_it(app: common::App) {
    let scene = common::scene_with(&app, &[]).await;
    let tokens = common::tokens_of(&app, &scene).await;

    guard(&app, &scene.client.id).await;

    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
    ];
    let response = common::token_request(&app, &scene, &fields).await;

    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
    assert_eq!(common::json(response).await["error"], "invalid_grant");
}

/// Starts to add an app, and returns its secret.
async fn start_app(visit: &mut Visit) -> String {
    visit.open().await;

    let page = common::text(visit.post(factor::APP_PATH, &[]).await).await;
    let data = common::page_data(&page);

    assert_eq!(data["page"], "factor-app");
    assert!(data["uri"].as_str().unwrap().starts_with("otpauth://totp/"));

    data["secret"].as_str().unwrap().to_owned()
}

async fn person_adds_an_app_and_goes_on(app: common::App) {
    let mut visit = Visit::new(&app).await;
    let secret = start_app(&mut visit).await;
    let code = common::totp_code(&secret, store::now());
    let response = visit.post(factor::CONFIRM_PATH, &[("code", &code)]).await;

    assert_eq!(response.status(), http::StatusCode::OK);

    let data = common::page_data(&common::text(response).await);

    assert_eq!(data["page"], "recovery-codes");
    assert_eq!(data["codes"].as_array().unwrap().len(), 10);
    assert_eq!(data["next"], visit.request);

    let session = common::session_in(&app, &visit.browser).await;

    assert_eq!(session.amr, ["pwd", "otp", "mfa"]);

    visit.assert_goes_on().await;

    // Sending the form once more does not show the codes again.
    let again = visit.post(factor::CONFIRM_PATH, &[("code", &code)]).await;

    assert_eq!(
        common::forward_target(&common::text(again).await),
        visit.request
    );
}

async fn wrong_code_shows_the_same_secret_again(app: common::App) {
    let mut visit = Visit::new(&app).await;
    let secret = start_app(&mut visit).await;
    let code = common::totp_code(&secret, store::now() - 3600);
    let response = visit.post(factor::CONFIRM_PATH, &[("code", &code)]).await;

    assert_eq!(response.status(), http::StatusCode::UNPROCESSABLE_ENTITY);

    let data = common::page_data(&common::text(response).await);

    assert_eq!(data["page"], "factor-app");
    assert_eq!(data["secret"], secret);
    assert!(data["error"].is_string());

    visit.assert_stays().await;
}

/// Asks for the challenge of a new passkey.
async fn passkey_challenge(visit: &mut Visit) -> Value {
    visit.open().await;

    let response = visit.post(factor::PASSKEY_OPTIONS_PATH, &[]).await;

    assert_eq!(response.status(), http::StatusCode::OK);

    common::json(response).await
}

async fn person_adds_a_passkey_and_goes_on(app: common::App) {
    let mut visit = Visit::new(&app).await;
    let challenge = passkey_challenge(&mut visit).await;
    let (_, credential) = Authenticator::register(&challenge["options"]);
    let credential = credential.to_string();
    let fields = [
        ("ceremony", challenge["id"].as_str().unwrap()),
        ("credential", credential.as_str()),
    ];
    let response = visit.post(factor::PASSKEY_PATH, &fields).await;
    let target = common::forward_target(&common::text(response).await);

    assert_eq!(target, visit.request);

    let session = common::session_in(&app, &visit.browser).await;

    assert!(session.has_second_factor());

    visit.assert_goes_on().await;
}

async fn refused_passkey_adds_nothing(app: common::App) {
    let mut visit = Visit::new(&app).await;

    visit.open().await;

    // The script sends the form empty when it got no challenge.
    let response = visit.post(factor::PASSKEY_PATH, &[]).await;

    assert_eq!(response.status(), http::StatusCode::UNPROCESSABLE_ENTITY);

    let data = common::page_data(&common::text(response).await);

    assert!(data["error"].is_string());

    visit.assert_stays().await;
}

async fn person_with_an_app_signs_in_again(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let started = common::session_of(&app.store, &guarded.person.user.id).await;
    let mut browser = common::Browser::new(app.router());

    browser.set_cookie("identity", started.token.expose());

    assert_signs_in_again(&browser.get("/login/factor?return_to=%2Fsomewhere").await);
}

async fn person_with_a_passkey_can_only_use_it(app: common::App) {
    let mut visit = Visit::new(&app).await;

    common::add_passkey(&app.store, &visit.person.user, true).await;

    assert_eq!(visit.open().await["has_passkey"], true);

    let response = visit.post(factor::APP_PATH, &[]).await;
    let data = common::page_data(&common::text(response).await);

    assert_eq!(data["page"], "factor");
    assert_eq!(data["has_passkey"], true);

    let response = visit.post(factor::PASSKEY_OPTIONS_PATH, &[]).await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);

    visit.assert_stays().await;
}

async fn old_login_adds_nothing(app: common::App) {
    let person = common::person(&app.store).await;
    let settings = common::settings("unused").build().unwrap();
    let fresh = i64::try_from(factor::FRESH.as_secs()).unwrap();
    let before = store::now() - fresh - 1;
    let login = session::Login::new(person.user.id, ["pwd"]);
    let started = session::start(&app.store, &settings, &login, before)
        .await
        .unwrap();
    let mut browser = common::Browser::new(app.router());

    browser.set_cookie("identity", started.token.expose());

    assert_signs_in_again(&browser.get("/login/factor?return_to=%2Fsomewhere").await);
}

async fn nobody_signed_in_goes_to_the_login(app: common::App) {
    let mut browser = common::Browser::new(app.router());

    assert_signs_in_again(&browser.get("/login/factor?return_to=%2Fsomewhere").await);
}

async fn forged_form_adds_nothing(app: common::App) {
    let mut visit = Visit::new(&app).await;

    visit.open().await;
    "forged".clone_into(&mut visit.csrf);

    let response = visit.post(factor::APP_PATH, &[]).await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
}
