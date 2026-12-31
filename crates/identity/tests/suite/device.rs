//! Logins on devices without a browser: the codes, the page and the grant.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::time::Duration;

use axum::http;
use identity::client;
use identity::session;
use identity::store;
use serde_json::Value;

use crate::common;

crate::harness![
    device_gets_two_codes_and_waits,
    approved_device_gets_its_tokens_once,
    two_polls_at_once_get_tokens_once,
    refused_device_is_told,
    expired_code_is_told,
    device_that_asks_too_often_is_slowed_down,
    waiting_writes_nothing,
    client_without_the_grant_is_refused,
    code_of_another_client_is_refused,
    scope_without_openid_or_an_api_is_refused,
    page_asks_for_a_login_and_keeps_the_code,
    page_says_who_asks_for_what,
    page_asks_every_time,
    decided_code_works_no_more,
    wrong_codes_are_counted_for_each_person,
    code_of_ones_own_buys_no_more_guesses,
    form_of_another_site_decides_nothing,
    person_outside_the_groups_is_turned_away,
    client_that_needs_a_second_factor_asks_for_it,
    session_of_the_device_is_its_own,
    ended_session_ends_the_device,
    taken_back_consent_ends_the_device,
    decisions_are_logged,
];

/// A device that waits, and the browser of the person who may let it in.
struct Scene {
    router: axum::Router,
    client: client::Client,
    codes: Value,
    browser: common::Browser,
    person: common::Person,
}

/// What the device and the person do.
impl Scene {
    async fn new(app: &common::App) -> Self {
        Self::with(app, app.router()).await
    }

    async fn with(app: &common::App, router: axum::Router) -> Self {
        let client = common::device_client(&app.store).await;
        let codes = common::device_codes(&router, &client.id, "openid email").await;
        let (browser, person) = common::signed_in_browser(app).await;

        Self {
            router,
            client,
            codes,
            browser,
            person,
        }
    }

    fn user_code(&self) -> String {
        self.codes["user_code"].as_str().unwrap().to_owned()
    }

    async fn poll(&self) -> Value {
        let code = self.codes["device_code"].as_str().unwrap();

        common::poll_device(&self.router, &self.client.id, code).await
    }

    /// Types a code on the page, and returns the page that follows.
    async fn look_up(&mut self, code: &str) -> Value {
        let page = open(&mut self.browser, "/device").await;
        let fields = [
            ("csrf", page["csrf"].as_str().unwrap()),
            ("user_code", code),
        ];

        page_of(self.browser.post("/device", &fields).await).await
    }

    /// Decides about the code of the device, and returns the page that follows.
    async fn decide(&mut self, decision: &str) -> Value {
        let code = self.user_code();

        page_of(common::decide_device(&mut self.browser, &code, decision).await).await
    }

    /// Lets the device in and returns its tokens.
    async fn tokens(&mut self) -> Value {
        assert_eq!(self.decide("approve").await["is_approved"], true);

        let tokens = self.poll().await;

        assert!(tokens["access_token"].is_string(), "{tokens}");

        tokens
    }

    async fn refresh(&self, token: &str) -> Value {
        let fields = [
            ("grant_type", "refresh_token"),
            ("client_id", self.client.id.as_str()),
            ("refresh_token", token),
        ];
        let auth = common::ClientAuth::Form;

        common::json(common::post_form(&self.router, "/oauth/token", &auth, &fields).await).await
    }
}

async fn page_of(response: http::Response<axum::body::Body>) -> Value {
    common::page_data(&common::text(response).await)
}

async fn open(browser: &mut common::Browser, path: &str) -> Value {
    page_of(browser.get(path).await).await
}

async fn change(app: &common::App, id: &str, changes: &client::Changes) {
    client::update(&app.store, id, changes, store::now())
        .await
        .unwrap()
        .unwrap();
}

async fn device_gets_two_codes_and_waits(app: common::App) {
    let scene = Scene::new(&app).await;
    let codes = &scene.codes;
    let page = "http://localhost:8080/device";

    assert_eq!(scene.user_code().len(), 9);
    assert_eq!(codes["verification_uri"], page);
    assert_eq!(
        codes["verification_uri_complete"],
        format!("{page}?user_code={}", scene.user_code())
    );
    assert_eq!(codes["expires_in"], 600);
    assert_eq!(codes["interval"], 5);
    assert_eq!(scene.poll().await["error"], "authorization_pending");
}

async fn approved_device_gets_its_tokens_once(app: common::App) {
    let mut scene = Scene::new(&app).await;
    let tokens = scene.tokens().await;
    let id = common::jwt_part(tokens["id_token"].as_str().unwrap(), 1);

    assert_eq!(id["sub"], scene.person.user.id);
    assert_eq!(id["aud"], scene.client.id);
    assert_eq!(id["email"], scene.person.user.email);
    assert_eq!(tokens["scope"], "openid email");
    assert_eq!(scene.poll().await["error"], "invalid_grant");

    let next = scene
        .refresh(tokens["refresh_token"].as_str().unwrap())
        .await;

    assert!(next["access_token"].is_string());
}

async fn two_polls_at_once_get_tokens_once(app: common::App) {
    let mut scene = Scene::new(&app).await;

    scene.decide("approve").await;

    let (one, two) = tokio::join!(scene.poll(), scene.poll());
    let won = [&one, &two]
        .into_iter()
        .filter(|answer| answer["access_token"].is_string());

    assert_eq!(won.count(), 1, "{one} {two}");
}

async fn refused_device_is_told(app: common::App) {
    let mut scene = Scene::new(&app).await;

    scene.decide("deny").await;

    assert_eq!(scene.poll().await["error"], "access_denied");
}

async fn expired_code_is_told(app: common::App) {
    let router = app.router_with(|builder| builder.device_code_ttl(Duration::ZERO));
    let mut scene = Scene::with(&app, router).await;

    assert_eq!(scene.decide("approve").await["page"], "device");
    assert_eq!(scene.poll().await["error"], "expired_token");
}

async fn device_that_asks_too_often_is_slowed_down(app: common::App) {
    let scene = Scene::new(&app).await;

    assert_eq!(scene.poll().await["error"], "authorization_pending");
    assert_eq!(scene.poll().await["error"], "slow_down");
}

async fn waiting_writes_nothing(_: common::App) {
    let (app, _directory) = common::App::private().await;
    let scene = Scene::new(&app).await;
    let log = async || {
        let metrics = app.store.client().metrics_db().await.unwrap();

        metrics.last_log_index
    };
    let before = log().await;

    for _ in 0..5 {
        scene.poll().await;
    }

    assert_eq!(log().await, before);
}

async fn client_without_the_grant_is_refused(app: common::App) {
    let created = common::web_client(&app.store).await;
    let secret = created.secret.unwrap();
    let auth = common::ClientAuth::Basic(&created.client.id, secret.expose());
    let fields = [("scope", "openid")];
    let response = common::post_form(&app.router(), "/oauth/device", &auth, &fields).await;

    assert_eq!(common::json(response).await["error"], "unauthorized_client");
}

async fn code_of_another_client_is_refused(app: common::App) {
    let mut scene = Scene::new(&app).await;
    let other = common::device_client(&app.store).await;
    let code = scene.codes["device_code"].as_str().unwrap().to_owned();
    let answer = common::poll_device(&scene.router, &other.id, &code).await;

    assert_eq!(answer["error"], "invalid_grant");

    scene.tokens().await;
}

async fn scope_without_openid_or_an_api_is_refused(app: common::App) {
    let client = common::device_client(&app.store).await;
    let router = app.router();

    for scope in ["email", "openid profile"] {
        let fields = [("client_id", client.id.as_str()), ("scope", scope)];
        let auth = common::ClientAuth::Form;
        let response = common::post_form(&router, "/oauth/device", &auth, &fields).await;

        assert_eq!(common::json(response).await["error"], "invalid_scope");
    }
}

async fn page_asks_for_a_login_and_keeps_the_code(app: common::App) {
    let mut browser = common::Browser::new(app.router());
    let response = browser.get("/device?user_code=wdjbmjht").await;
    let location = response.headers()["location"].to_str().unwrap();

    assert_eq!(
        location,
        "/login?reauth=1&return_to=%2Fdevice%3Fuser_code%3DWDJB-MJHT"
    );

    let (mut browser, _) = common::signed_in_browser(&app).await;
    let page = open(&mut browser, "/device?user_code=wdjbmjht").await;

    assert_eq!(page["page"], "device");
    assert_eq!(page["user_code"], "WDJB-MJHT");
    assert_eq!(page["error"], Value::Null);
}

async fn page_says_who_asks_for_what(app: common::App) {
    let mut scene = Scene::new(&app).await;
    let typed = scene.user_code().replace('-', "").to_lowercase();
    let page = scene.look_up(&typed).await;

    assert_eq!(page["page"], "device-confirm");
    assert_eq!(page["client"], "Command line");
    assert_eq!(page["user_code"], scene.user_code());
    assert_eq!(
        page["scopes"],
        serde_json::json!(["Know that it is you", "See your email address"])
    );
    // Looking is not deciding.
    assert_eq!(scene.poll().await["error"], "authorization_pending");
}

async fn page_asks_every_time(app: common::App) {
    let mut scene = Scene::new(&app).await;
    let changes = client::Changes {
        trusted: Some(true),
        ..client::Changes::default()
    };

    change(&app, &scene.client.id, &changes).await;
    scene.tokens().await;
    scene.codes = common::device_codes(&scene.router, &scene.client.id, "openid").await;

    let code = scene.user_code();

    assert_eq!(scene.look_up(&code).await["page"], "device-confirm");
}

async fn decided_code_works_no_more(app: common::App) {
    let mut scene = Scene::new(&app).await;

    scene.decide("deny").await;

    let again = scene.decide("approve").await;

    assert_eq!(again["page"], "device");
    assert!(again["error"].is_string());
    assert_eq!(scene.poll().await["error"], "access_denied");
}

async fn wrong_codes_are_counted_for_each_person(app: common::App) {
    let mut scene = Scene::new(&app).await;

    for _ in 0..5 {
        scene.look_up("BBBB-BBBB").await;
    }

    let code = scene.user_code();
    let page = scene.look_up(&code).await;

    assert!(page["error"].as_str().unwrap().starts_with("Too many"));

    // Somebody else can still let the device in.
    let (browser, person) = common::signed_in_browser(&app).await;

    scene.browser = browser;
    scene.person = person;
    scene.tokens().await;
}

async fn code_of_ones_own_buys_no_more_guesses(app: common::App) {
    let mut scene = Scene::new(&app).await;
    let code = scene.user_code();

    for _ in 0..4 {
        scene.look_up("BBBB-BBBB").await;
    }

    assert_eq!(scene.look_up(&code).await["page"], "device-confirm");

    scene.look_up("BBBB-BBBB").await;

    let page = scene.look_up(&code).await;

    assert!(page["error"].as_str().unwrap().starts_with("Too many"));
}

async fn form_of_another_site_decides_nothing(app: common::App) {
    let mut scene = Scene::new(&app).await;
    let code = scene.user_code();
    let page = open(&mut scene.browser, "/device").await;
    let csrf = page["csrf"].as_str().unwrap();
    let fields = [
        ("csrf", csrf),
        ("user_code", code.as_str()),
        ("decision", "approve"),
    ];
    let foreign = "https://evil.example.com";
    let response = scene
        .browser
        .post_from("/device/decide", Some(foreign), &fields)
        .await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);

    let forged = [
        ("csrf", "00"),
        ("user_code", &code),
        ("decision", "approve"),
    ];
    let response = scene.browser.post("/device/decide", &forged).await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    assert_eq!(scene.poll().await["error"], "authorization_pending");
}

async fn person_outside_the_groups_is_turned_away(app: common::App) {
    let mut scene = Scene::new(&app).await;
    let changes = client::Changes {
        groups: identity::change::Field::Set(Vec::new()),
        ..client::Changes::default()
    };

    change(&app, &scene.client.id, &changes).await;

    let page = scene.decide("approve").await;

    assert_eq!(page["title"], "You cannot use Command line");
    assert_eq!(scene.poll().await["error"], "authorization_pending");
}

async fn client_that_needs_a_second_factor_asks_for_it(app: common::App) {
    let mut scene = Scene::new(&app).await;
    let changes = client::Changes {
        requires_second_factor: Some(true),
        ..client::Changes::default()
    };

    change(&app, &scene.client.id, &changes).await;

    let page = scene.decide("approve").await;
    let back = format!("%2Fdevice%3Fuser_code%3D{}", scene.user_code());

    assert_eq!(page["page"], "forward");
    assert_eq!(page["location"], format!("/login/factor?return_to={back}"));

    // With one, the device gets a session that has it too.
    let methods = ["pwd", "otp", "mfa"];
    let started = common::session_with(&app.store, &scene.person.user.id, &methods).await;

    scene.browser.set_cookie("identity", started.token.expose());

    let tokens = scene.tokens().await;
    let id = common::jwt_part(tokens["id_token"].as_str().unwrap(), 1);

    assert_eq!(id["amr"], serde_json::json!(methods));
}

/// Returns the sessions of a person, the newest first.
async fn sessions(app: &common::App, user_id: &str) -> Vec<session::Session> {
    let settings = common::settings("unused").build().unwrap();
    let page = store::Page::first(10);

    session::list(&app.store, &settings, user_id, &page, store::now())
        .await
        .unwrap()
}

async fn session_of_the_device_is_its_own(app: common::App) {
    let mut scene = Scene::new(&app).await;
    let tokens = scene.tokens().await;
    let id = common::jwt_part(tokens["id_token"].as_str().unwrap(), 1);
    let browser = common::session_in(&app, &scene.browser).await;
    let found = sessions(&app, &scene.person.user.id).await;
    let device = found
        .iter()
        .find(|session| session.id != browser.id)
        .unwrap();

    assert_eq!(id["sid"], device.id);
    assert_eq!(device.app.as_deref(), Some("Command line"));
    assert_eq!(browser.app, None);

    // Signing out in the browser leaves the device alone.
    session::revoke(&app.store, &browser.id).await.unwrap();

    let next = scene
        .refresh(tokens["refresh_token"].as_str().unwrap())
        .await;

    assert!(next["access_token"].is_string());
}

async fn ended_session_ends_the_device(app: common::App) {
    let mut scene = Scene::new(&app).await;
    let tokens = scene.tokens().await;
    let id = common::jwt_part(tokens["id_token"].as_str().unwrap(), 1);

    session::revoke(&app.store, id["sid"].as_str().unwrap())
        .await
        .unwrap();

    let next = scene
        .refresh(tokens["refresh_token"].as_str().unwrap())
        .await;

    assert_eq!(next["error"], "invalid_grant");
}

async fn taken_back_consent_ends_the_device(app: common::App) {
    let mut scene = Scene::new(&app).await;
    let tokens = scene.tokens().await;
    let (user_id, client_id) = (&scene.person.user.id, &scene.client.id);
    let was_there = identity::consent::revoke(&app.store, user_id, client_id)
        .await
        .unwrap();

    assert!(was_there);

    let next = scene
        .refresh(tokens["refresh_token"].as_str().unwrap())
        .await;

    assert_eq!(next["error"], "invalid_grant");
}

async fn decisions_are_logged(app: common::App) {
    let mut scene = Scene::new(&app).await;

    scene.decide("approve").await;
    scene.codes = common::device_codes(&scene.router, &scene.client.id, "openid").await;
    scene.decide("deny").await;

    let api = common::manager(&app).await;
    let user_id = &scene.person.user.id;

    for kind in ["device_approved", "device_refused"] {
        let events = api
            .get(&format!("/events?actor={user_id}&kind={kind}"))
            .await;

        assert_eq!(events["data"].as_array().unwrap().len(), 1, "{kind}");
        assert_eq!(events["data"][0]["subject"], scene.client.id);
    }
}
