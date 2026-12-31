//! Telling the clients of a session that it has ended, and the queue that does it.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use axum::extract;
use axum::http;
use axum::routing;
use identity::change;
use identity::cleanup;
use identity::client;
use identity::deliver;
use identity::grant;
use identity::session;
use identity::store;
use identity::user;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    a_logout_is_told_with_a_signed_token,
    every_way_to_end_a_session_tells_its_clients,
    a_client_hears_only_of_the_sessions_it_was_in,
    a_device_hears_of_its_session,
    signing_in_again_tells_nobody,
    a_session_that_expired_tells_nobody,
    a_call_that_failed_is_made_again,
    a_call_that_was_refused_is_not_made_again,
    a_call_that_never_succeeds_is_given_up,
    a_receiver_that_never_answers_does_not_hold_up_another,
    a_call_for_a_client_that_left_is_dropped,
    a_kind_from_a_newer_version_is_left_alone,
    discovery_says_that_clients_are_told,
    an_address_that_cannot_be_called_is_refused,
];

/// How long a test waits for a call.
const DEADLINE: Duration = Duration::from_secs(20);

/// Polls until `$check`, which may wait, is true.
macro_rules! wait_until {
    ($what:literal, $check:expr) => {
        let started = std::time::Instant::now();

        while !$check {
            assert!(
                started.elapsed() < DEADLINE,
                "gave up waiting for {}",
                $what
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
}

/// Starts the sender of the program once. It is never stopped, because it can hold a call of
/// any other test.
fn start_sender(app: &common::App) {
    static STARTED: std::sync::Once = std::sync::Once::new();

    STARTED.call_once(|| {
        let settings = common::settings("unused").outbound_network("127.0.0.0/8".parse().unwrap());
        let state = app.state(settings.build().unwrap());

        tokio::spawn(async move { deliver::keep_delivering(&state).await });
    });
}

/// A client's own server, which keeps the tokens it gets.
#[derive(Clone)]
struct Receiver {
    address: String,

    /// The tokens, in the order they came.
    tokens: Arc<Mutex<Vec<String>>>,

    /// The status of the next answers. The last one goes on.
    answers: Arc<Mutex<Vec<u16>>>,
}

/// Answers a call as the receiver was told to.
async fn take(
    extract::State(receiver): extract::State<Receiver>,
    extract::Form(form): extract::Form<Value>,
) -> http::StatusCode {
    let token = form["logout_token"].as_str().unwrap().to_owned();
    let mut answers = receiver.answers.lock().unwrap();
    let status = if answers.len() > 1 {
        answers.remove(0)
    } else {
        answers[0]
    };

    receiver.tokens.lock().unwrap().push(token);

    http::StatusCode::from_u16(status).unwrap()
}

impl Receiver {
    /// Starts one that gives these answers.
    async fn start(answers: &[u16]) -> Self {
        let mut receiver = Self {
            address: String::new(),
            tokens: Arc::default(),
            answers: Arc::new(Mutex::new(answers.to_vec())),
        };

        let router = axum::Router::new()
            .route("/ended", routing::post(take))
            .with_state(receiver.clone());

        receiver.address = format!("{}/ended", common::listen(router).await);

        receiver
    }

    /// Returns the claims of every token so far.
    fn claims(&self) -> Vec<Value> {
        let tokens = self.tokens.lock().unwrap();

        tokens
            .iter()
            .map(|token| common::jwt_part(token, 1))
            .collect()
    }

    /// Waits until there are `count` of them.
    async fn wait_for(&self, count: usize) -> Vec<Value> {
        wait_until!("a call to arrive", self.claims().len() >= count);

        self.claims()
    }
}

/// Has a client told at a receiver.
async fn listen_with(app: &common::App, client_id: &str, address: &str) {
    let changes = client::Changes {
        backchannel_logout_uri: change::Field::Set(address.to_owned()),
        ..client::Changes::default()
    };

    client::update(&app.store, client_id, &changes, store::now())
        .await
        .unwrap()
        .unwrap();
}

/// Signs a user in to a client that is told at a receiver, and returns the session too.
async fn told(app: &common::App, receiver: &Receiver) -> (common::Scene, session::Session) {
    start_sender(app);

    let scene = common::scene_with(app, &[]).await;
    let session = common::session_in(app, &scene.browser).await;

    listen_with(app, &scene.client.id, &receiver.address).await;

    (scene, session)
}

/// Returns how many calls wait for a receiver.
async fn waiting(app: &common::App, client_id: &str) -> usize {
    let query = "SELECT id FROM deliveries WHERE receiver = ?1";
    let rows = app
        .store
        .client()
        .query_raw(query, hiqlite::params!(client_id.to_owned()))
        .await;

    rows.unwrap().len()
}

/// Waits until nothing waits for a receiver.
async fn wait_until_done(app: &common::App, client_id: &str) {
    wait_until!("the call to be over", waiting(app, client_id).await == 0);
}

async fn a_logout_is_told_with_a_signed_token(app: common::App) {
    let receiver = Receiver::start(&[200]).await;
    let (mut scene, session) = told(&app, &receiver).await;
    let page = common::text(scene.browser.get("/oauth/logout").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [("confirm", "1"), ("csrf", csrf.as_str())];

    scene.browser.post("/oauth/logout", &fields).await;

    let claims = receiver.wait_for(1).await.remove(0);
    let token = receiver.tokens.lock().unwrap()[0].clone();
    let header = common::jwt_part(&token, 0);
    let now = store::now();

    assert_eq!(header["typ"], "logout+jwt");
    assert_eq!(header["alg"], "ES256");
    assert_eq!(claims["iss"], "http://localhost:8080");
    assert_eq!(claims["aud"], scene.client.id);
    assert_eq!(claims["sub"], scene.person.user.id);
    assert_eq!(claims["sid"], session.id);
    assert_eq!(
        claims["events"],
        json!({ "http://schemas.openid.net/event/backchannel-logout": {} })
    );
    assert!(claims["exp"].as_i64().unwrap() <= now + 120);
    assert!(claims["jti"].is_string());
    assert!(claims.get("nonce").is_none());

    // As the client checks it, with the published keys.
    let jwks = common::json(common::get(&app.router(), "/oauth/jwks").await).await;
    let keys = jwks["keys"].as_array().unwrap();
    let key = keys.iter().find(|key| key["kid"] == header["kid"]).unwrap();
    let key = serde_json::from_value(key.clone()).unwrap();
    let key = jsonwebtoken::DecodingKey::from_jwk(&key).unwrap();
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);

    validation.set_audience(&[&scene.client.id]);
    jsonwebtoken::decode::<Value>(&token, &key, &validation).unwrap();

    wait_until_done(&app, &scene.client.id).await;
}

async fn every_way_to_end_a_session_tells_its_clients(app: common::App) {
    let receiver = Receiver::start(&[204]).await;
    let mut ended = Vec::new();

    let (_, one) = told(&app, &receiver).await;

    session::revoke(&app.store, &one.id).await.unwrap();
    ended.push(one.id);

    let (_, all) = told(&app, &receiver).await;

    session::revoke_all(&app.store, &all.user_id).await.unwrap();
    ended.push(all.id);

    let (_, disabled) = told(&app, &receiver).await;

    user::set_disabled(&app.store, &disabled.user_id, true, store::now())
        .await
        .unwrap();
    ended.push(disabled.id);

    // The rows go with the user, and the calls are still made.
    let (_, deleted) = told(&app, &receiver).await;

    user::delete(&app.store, &deleted.user_id).await.unwrap();
    ended.push(deleted.id);

    let claims = receiver.wait_for(ended.len()).await;

    for id in &ended {
        assert!(claims.iter().any(|claims| claims["sid"] == *id), "{id}");
    }
}

async fn a_client_hears_only_of_the_sessions_it_was_in(app: common::App) {
    let receiver = Receiver::start(&[200]).await;
    let (scene, session) = told(&app, &receiver).await;
    let user_id = &scene.person.user.id;

    // Another browser of the same person, which never opened the client.
    let other = common::session_of(&app.store, user_id).await;

    session::revoke(&app.store, &other.session.id)
        .await
        .unwrap();
    session::revoke(&app.store, &session.id).await.unwrap();

    let claims = receiver.wait_for(1).await;

    wait_until_done(&app, &scene.client.id).await;

    assert_eq!(claims[0]["sid"], session.id);
    assert_eq!(receiver.claims().len(), 1);
}

async fn a_device_hears_of_its_session(_app: common::App) {
    // A public client takes `https` alone, so nobody makes the call here.
    let (app, _directory) = common::App::private().await;
    let router = app.router();
    let client = common::device_client(&app.store).await;
    let codes = common::device_codes(&router, &client.id, "openid").await;
    let (mut browser, _) = common::signed_in_browser(&app).await;
    let user_code = codes["user_code"].as_str().unwrap();
    let device_code = codes["device_code"].as_str().unwrap();

    listen_with(&app, &client.id, "https://tv.example.com/ended").await;
    common::decide_device(&mut browser, user_code, "approve").await;

    let tokens = common::poll_device(&router, &client.id, device_code).await;
    let id_token = common::jwt_part(tokens["id_token"].as_str().unwrap(), 1);

    session::revoke(&app.store, id_token["sid"].as_str().unwrap())
        .await
        .unwrap();

    assert_eq!(waiting(&app, &client.id).await, 1);
}

async fn signing_in_again_tells_nobody(app: common::App) {
    let receiver = Receiver::start(&[200]).await;
    let (mut scene, before) = told(&app, &receiver).await;
    let tokens = common::tokens_of(&app, &scene).await;
    let page = common::text(scene.browser.get("/login?reauth=1").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", scene.person.user.email.as_str()),
        ("password", scene.person.password.as_str()),
        ("reauth", "1"),
    ];

    scene.browser.post("/login", &fields).await;

    let after = common::session_in(&app, &scene.browser).await;

    assert_eq!(after.id, before.id);
    assert_eq!(waiting(&app, &scene.client.id).await, 0);

    // The app goes on with the login it has.
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let fields = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
    let answer = common::token_request(&app, &scene, &fields).await;

    assert_eq!(answer.status(), http::StatusCode::OK);
}

async fn a_session_that_expired_tells_nobody(_: common::App) {
    // The cleanup looks at every row there is, so this has a store of its own.
    let (app, _directory) = common::App::private().await;
    let scene = common::scene_with(&app, &[]).await;
    let settings = common::settings("unused").build().unwrap();
    let much_later = store::now() + 400 * 24 * 60 * 60;

    listen_with(&app, &scene.client.id, "https://wiki.example.com/ended").await;

    let removed = cleanup::run_once(&app.store, &settings, much_later).await;

    assert_eq!(removed.unwrap().sessions, 1);
    assert_eq!(waiting(&app, &scene.client.id).await, 0);
}

/// Makes the next try of the calls to a client due now, as if the wait were over.
async fn skip_the_wait(app: &common::App, client_id: &str) {
    let update = "UPDATE deliveries SET next_try_at = 0 WHERE receiver = ?1 AND tries > 0";

    app.store
        .client()
        .execute(update, hiqlite::params!(client_id.to_owned()))
        .await
        .unwrap();
}

/// Waits until a failed try was written down, so that skipping the wait is not undone.
async fn wait_until_noted(app: &common::App, client_id: &str) {
    // The lease of a try that is under way ends in a minute, and the first wait is shorter.
    let soon = store::now() + 30;

    wait_until!(
        "the failure to be noted",
        due_before(app, client_id, soon).await == 1
    );
}

/// Returns how many calls to a client are tried again before a time.
async fn due_before(app: &common::App, client_id: &str, end: i64) -> usize {
    let query = "SELECT id FROM deliveries WHERE receiver = ?1 AND next_try_at < ?2 AND tries > 0";
    let parameters = hiqlite::params!(client_id.to_owned(), end);
    let rows = app.store.client().query_raw(query, parameters).await;

    rows.unwrap().len()
}

async fn a_call_that_failed_is_made_again(app: common::App) {
    let receiver = Receiver::start(&[503, 200]).await;
    let (scene, session) = told(&app, &receiver).await;

    session::revoke(&app.store, &session.id).await.unwrap();
    receiver.wait_for(1).await;
    wait_until_noted(&app, &scene.client.id).await;
    skip_the_wait(&app, &scene.client.id).await;

    let claims = receiver.wait_for(2).await;

    // The same news, in a token of its own.
    assert_eq!(claims[0]["sid"], claims[1]["sid"]);
    assert_ne!(claims[0]["jti"], claims[1]["jti"]);

    wait_until_done(&app, &scene.client.id).await;
}

async fn a_call_that_was_refused_is_not_made_again(app: common::App) {
    let receiver = Receiver::start(&[400]).await;
    let (scene, session) = told(&app, &receiver).await;

    session::revoke(&app.store, &session.id).await.unwrap();
    receiver.wait_for(1).await;
    wait_until_done(&app, &scene.client.id).await;

    assert_eq!(receiver.claims().len(), 1);
}

async fn a_call_that_never_succeeds_is_given_up(app: common::App) {
    let receiver = Receiver::start(&[500]).await;
    let (scene, session) = told(&app, &receiver).await;
    let age = "UPDATE deliveries SET first_try_at = first_try_at - 3601 WHERE receiver = ?1";

    session::revoke(&app.store, &session.id).await.unwrap();
    receiver.wait_for(1).await;
    wait_until_noted(&app, &scene.client.id).await;

    app.store
        .client()
        .execute(age, hiqlite::params!(scene.client.id.clone()))
        .await
        .unwrap();
    skip_the_wait(&app, &scene.client.id).await;

    receiver.wait_for(2).await;
    wait_until_done(&app, &scene.client.id).await;
}

async fn a_receiver_that_never_answers_does_not_hold_up_another(app: common::App) {
    let stuck = axum::Router::new().route("/ended", routing::post(std::future::pending::<()>));
    let stuck = format!("{}/ended", common::listen(stuck).await);
    let receiver = Receiver::start(&[200]).await;
    let (slow, session) = told(&app, &receiver).await;

    listen_with(&app, &slow.client.id, &stuck).await;

    // More than there are calls at once, all for the one that is stuck.
    for _ in 0..12 {
        let other = common::session_of(&app.store, &session.user_id).await;
        let approval = grant::Approval {
            client_id: slow.client.id.clone(),
            user_id: session.user_id.clone(),
            session_id: other.session.id,
            redirect_uri: common::REDIRECT_URI.to_owned(),
            scope: "openid".to_owned(),
            nonce: None,
            code_challenge: common::pkce().challenge,
            api_id: None,
        };
        let settings = common::settings("unused").build().unwrap();

        grant::issue_code(&app.store, &settings, &approval, store::now())
            .await
            .unwrap();
    }

    session::revoke_all(&app.store, &session.user_id)
        .await
        .unwrap();

    let (_, quick) = told(&app, &receiver).await;
    let started = std::time::Instant::now();

    session::revoke(&app.store, &quick.id).await.unwrap();
    receiver.wait_for(1).await;

    // Well under the ten seconds after which the stuck calls would make room.
    assert!(started.elapsed() < Duration::from_secs(8));
}

async fn a_call_for_a_client_that_left_is_dropped(app: common::App) {
    let receiver = Receiver::start(&[503]).await;
    let (scene, session) = told(&app, &receiver).await;

    session::revoke(&app.store, &session.id).await.unwrap();
    receiver.wait_for(1).await;
    wait_until_noted(&app, &scene.client.id).await;

    client::delete(&app.store, &scene.client.id).await.unwrap();
    skip_the_wait(&app, &scene.client.id).await;
    wait_until_done(&app, &scene.client.id).await;

    assert_eq!(receiver.claims().len(), 1);
}

async fn a_kind_from_a_newer_version_is_left_alone(app: common::App) {
    let receiver = Receiver::start(&[200]).await;
    let (scene, session) = told(&app, &receiver).await;
    let id = common::unique();
    let insert = "INSERT INTO deliveries (id, kind, receiver, subject) VALUES (?1, 'new', ?1, '')";

    app.store
        .client()
        .execute(insert, hiqlite::params!(id.clone()))
        .await
        .unwrap();

    session::revoke(&app.store, &session.id).await.unwrap();
    wait_until_done(&app, &scene.client.id).await;

    assert_eq!(waiting(&app, &id).await, 1);
}

async fn discovery_says_that_clients_are_told(app: common::App) {
    let path = "/.well-known/openid-configuration";
    let document = common::json(common::get(&app.router(), path).await).await;

    assert_eq!(document["backchannel_logout_supported"], true);
    assert_eq!(document["backchannel_logout_session_supported"], true);
}

/// Checks that a client cannot get this address.
async fn assert_refused(api: &common::Api, path: &str, uri: &str) {
    let body = json!({ "backchannel_logout_uri": uri });
    let (kind, problem) = api.problem("PATCH", path, body).await;

    assert_eq!(kind, "invalid", "{uri}");
    assert_eq!(problem["errors"][0]["field"], "backchannel_logout_uri");
}

async fn an_address_that_cannot_be_called_is_refused(app: common::App) {
    let mut api = common::manager(&app).await;
    let created = client::Draft::new("Public", client::Kind::Public)
        .grant(client::Grant::AuthorizationCode)
        .redirect_uri("https://wiki.example.com/callback");
    let created = client::create(&app.store, &created, store::now()).await;
    let path = format!("/clients/{}", created.unwrap().client.id);

    for uri in [
        "http://wiki.example.com/ended",
        "https://wiki.example.com/ended#now",
        "https://ada:secret@wiki.example.com/ended",
        "ended",
    ] {
        assert_refused(&api, &path, uri).await;
    }

    // A client that keeps no secret needs https everywhere.
    api.router = app.router_with(|builder| builder.outbound_network("10.0.0.0/8".parse().unwrap()));
    assert_refused(&api, &path, "http://10.0.0.7/ended").await;

    let uri = "https://wiki.example.com/ended";
    let set = json!({ "backchannel_logout_uri": uri });
    let changed = common::json(api.send("PATCH", &path, set).await).await;

    assert_eq!(changed["backchannel_logout_uri"], uri);

    let unset = json!({ "backchannel_logout_uri": null });
    let changed = common::json(api.send("PATCH", &path, unset).await).await;

    assert_eq!(changed["backchannel_logout_uri"], Value::Null);
}
