//! Telling other servers what happens here.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::sync::Arc;
use std::sync::Mutex;

use axum::extract;
use axum::http;
use axum::routing;
use identity::config;
use identity::secret;
use serde_json::Value;
use serde_json::json;

use crate::common;
use crate::common::contract;

crate::harness![
    an_event_is_told_in_a_signed_call,
    the_example_of_the_guide_checks_a_call,
    only_the_events_that_were_asked_for_are_told,
    a_webhook_that_asks_for_nothing_hears_everything,
    a_call_is_signed_with_the_old_secret_as_well_for_a_day,
    a_call_that_failed_is_made_again_with_the_same_id,
    a_receiver_that_is_gone_is_turned_off,
    a_webhook_that_is_turned_off_loses_its_calls,
    a_webhook_that_is_deleted_loses_its_calls,
    a_test_says_what_came_of_it,
    every_kind_of_the_contract_can_be_asked_for,
    what_cannot_work_is_refused,
    the_secret_is_shown_once,
];

/// A call that a receiver got.
#[derive(Clone)]
struct Call {
    headers: http::HeaderMap,
    text: String,
}

impl Call {
    fn header(&self, name: &str) -> &str {
        self.headers[name].to_str().unwrap()
    }

    fn body(&self) -> Value {
        serde_json::from_str(&self.text).unwrap()
    }

    /// Returns the signature that a secret gives this call.
    fn signature(&self, secret: &str) -> String {
        let hook = secret::Hook::parse(secret).unwrap();
        let timestamp = self.header("webhook-timestamp").parse().unwrap();

        hook.sign(self.header("webhook-id"), timestamp, &self.text)
            .unwrap()
    }
}

/// A server that hears of events.
#[derive(Clone)]
struct Receiver {
    address: String,
    calls: Arc<Mutex<Vec<Call>>>,

    /// The status of the next answers. The last one goes on.
    answers: Arc<Mutex<Vec<u16>>>,
}

/// Keeps a call, and answers as the receiver was told to.
async fn take(
    extract::State(receiver): extract::State<Receiver>,
    headers: http::HeaderMap,
    text: String,
) -> http::StatusCode {
    let mut answers = receiver.answers.lock().unwrap();
    let status = if answers.len() > 1 {
        answers.remove(0)
    } else {
        answers[0]
    };

    receiver.calls.lock().unwrap().push(Call { headers, text });

    http::StatusCode::from_u16(status).unwrap()
}

impl Receiver {
    async fn start(answers: &[u16]) -> Self {
        let mut receiver = Self {
            address: String::new(),
            calls: Arc::default(),
            answers: Arc::new(Mutex::new(answers.to_vec())),
        };

        let router = axum::Router::new()
            .route("/hook", routing::post(take))
            .with_state(receiver.clone());

        receiver.address = format!("{}/hook", common::listen(router).await);

        receiver
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    /// Returns the calls about one thing. Every test of the suite makes events.
    fn calls_about(&self, subject: &str) -> Vec<Call> {
        let mut calls = self.calls();

        calls.retain(|call| call.body()["data"]["subject"] == subject);

        calls
    }

    /// Waits until there are `count` calls about one thing.
    async fn wait_for(&self, subject: &str, count: usize) -> Vec<Call> {
        crate::wait_until!("a call to arrive", self.calls_about(subject).len() >= count);

        self.calls_about(subject)
    }
}

/// A webhook of a test.
struct Hook {
    id: String,
    secret: String,
}

/// Returns an administrator of a server that may call this machine.
async fn manager(app: &common::App) -> common::Api {
    let network = "127.0.0.0/8".parse().unwrap();

    common::Api {
        router: app.router_with(|settings| settings.outbound_network(network)),
        ..common::manager(app).await
    }
}

/// Opens a store of its own and makes the calls of it. An event goes to every webhook that asked
/// for its kind, so in the shared store the tests would hear of each other.
async fn start() -> (common::App, common::TempDir) {
    let (app, directory) = common::App::private().await;

    common::send_calls(&app);

    (app, directory)
}

/// Adds a webhook.
async fn listen(api: &common::Api, address: &str, events: Value) -> Hook {
    let new = json!({ "name": common::unique(), "address": address, "events": events });
    let response = api.send("POST", "/webhooks", new).await;

    assert_eq!(response.status(), http::StatusCode::CREATED);

    let created = common::json(response).await;

    Hook {
        id: created["webhook"]["id"].as_str().unwrap().to_owned(),
        secret: created["secret"].as_str().unwrap().to_owned(),
    }
}

/// Makes the event `group_created`, and returns the id of the group.
async fn make_group(api: &common::Api) -> String {
    let new = json!({ "name": common::unique() });
    let created = common::json(api.send("POST", "/groups", new).await).await;

    created["id"].as_str().unwrap().to_owned()
}

/// Makes the event `webhook_updated` about a webhook.
async fn rename(api: &common::Api, id: &str) {
    let body = json!({ "name": common::unique() });
    let response = api.send("PATCH", &format!("/webhooks/{id}"), body).await;

    assert_eq!(response.status(), http::StatusCode::OK);
}

/// Returns a webhook as the API has it.
async fn read(api: &common::Api, id: &str) -> Value {
    api.get(&format!("/webhooks/{id}")).await
}

async fn an_event_is_told_in_a_signed_call(_app: common::App) {
    let (app, _directory) = start().await;
    let api = manager(&app).await;
    let receiver = Receiver::start(&[204]).await;
    let hook = listen(&api, &receiver.address, json!(["webhook_updated"])).await;

    rename(&api, &hook.id).await;

    let call = receiver.wait_for(&hook.id, 1).await.remove(0);
    let body = call.body();
    let query = format!("/events?kind=webhook_updated&subject={}", hook.id);
    let mut event = api.get(&query).await["data"][0].take();
    let event = event.as_object_mut().unwrap();

    // The event as the log has it, but for the names.
    event.remove("actor_name");
    event.remove("subject_name");

    assert_eq!(body["type"], "webhook_updated");
    assert_eq!(body["timestamp"], event["created_at"]);
    assert_eq!(body["data"], json!(event));
    assert_eq!(call.header("webhook-id"), event["id"]);
    assert_eq!(call.header("content-type"), "application/json");
    assert_eq!(
        call.header("webhook-signature"),
        call.signature(&hook.secret)
    );

    crate::wait_until!(
        "the result to be noted",
        read(&api, &hook.id).await["last_call_status"] == 204
    );
    assert_eq!(common::waiting(&app, &hook.id).await, 0);
}

async fn the_example_of_the_guide_checks_a_call(_app: common::App) {
    let (app, _directory) = start().await;
    let api = manager(&app).await;
    let receiver = Receiver::start(&[204]).await;
    let hook = listen(&api, &receiver.address, json!(["webhook_updated"])).await;

    rename(&api, &hook.id).await;

    let call = receiver.wait_for(&hook.id, 1).await.remove(0);
    let guide = include_str!("../../../../docs/webhooks.md");
    let (_, rest) = guide.split_once("```ts\n").unwrap();
    let (example, _) = rest.split_once("```").unwrap();
    let headers = json!({
        "webhook-id": call.header("webhook-id"),
        "webhook-timestamp": call.header("webhook-timestamp"),
        "webhook-signature": call.header("webhook-signature"),
    });
    let (secret, text) = (json!(hook.secret), json!(call.text));
    let other = json!(secret::Hook::generate().unwrap().expose());
    let script = format!(
        "{example}
        const headers = new Headers({headers})
        const good = isFromIdentity({secret}, headers, {text})
        const changed = isFromIdentity({secret}, headers, {text} + ' ')
        const other = isFromIdentity({other}, headers, {text})

        console.log(good, changed, other)"
    );
    let run = tokio::task::spawn_blocking(move || {
        std::process::Command::new("node")
            .args(["--disable-warning=ExperimentalWarning", "--eval"])
            .arg(script)
            .arg("--input-type=module-typescript")
            .output()
            .unwrap()
    });
    let output = run.await.unwrap();
    let errors = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.stdout, b"true false false\n", "{errors}");
}

async fn only_the_events_that_were_asked_for_are_told(_app: common::App) {
    let (app, _directory) = start().await;
    let api = manager(&app).await;
    let receiver = Receiver::start(&[204]).await;
    let hook = listen(&api, &receiver.address, json!(["webhook_updated"])).await;
    let group = make_group(&api).await;

    rename(&api, &hook.id).await;
    receiver.wait_for(&hook.id, 1).await;

    // The group came first, so a call about it would have been in the queue already.
    let about_group = "SELECT id FROM deliveries WHERE receiver = ?1 AND subject IN
        (SELECT id FROM events WHERE subject = ?2)";
    let parameters = hiqlite::params!(hook.id.clone(), group.clone());
    let rows = app.store.client().query_raw(about_group, parameters).await;

    assert_eq!(rows.unwrap().len(), 0);
    assert_eq!(receiver.calls_about(&group).len(), 0);
}

async fn a_webhook_that_asks_for_nothing_hears_everything(_app: common::App) {
    // Every event of the other tests would come to it in the store they share. Nothing sends
    // the calls of this one.
    let (app, _directory) = common::App::private().await;
    let api = common::manager(&app).await;
    let new = json!({ "name": "Log", "address": "https://log.example.com/" });
    let created = common::json(api.send("POST", "/webhooks", new).await).await;
    let id = created["webhook"]["id"].as_str().unwrap();

    assert_eq!(created["webhook"]["events"], Value::Null);

    // The first is that it was added itself.
    make_group(&api).await;

    assert_eq!(common::waiting(&app, id).await, 2);
}

async fn a_call_is_signed_with_the_old_secret_as_well_for_a_day(_app: common::App) {
    let (app, _directory) = start().await;
    let api = manager(&app).await;
    let receiver = Receiver::start(&[204]).await;
    let hook = listen(&api, &receiver.address, json!(["webhook_updated"])).await;
    let path = format!("/webhooks/{}/secret", hook.id);
    let rotated = common::json(api.send("POST", &path, Value::Null).await).await;
    let new_secret = rotated["secret"].as_str().unwrap();

    rename(&api, &hook.id).await;

    let call = receiver.wait_for(&hook.id, 1).await.remove(0);
    let both = format!(
        "{} {}",
        call.signature(new_secret),
        call.signature(&hook.secret)
    );

    assert_ne!(new_secret, hook.secret);
    assert_eq!(call.header("webhook-signature"), both);

    // A day later.
    let age = "UPDATE webhooks SET old_secret_expires_at = old_secret_expires_at - 86400
        WHERE id = ?1";

    app.store
        .client()
        .execute(age, hiqlite::params!(hook.id.clone()))
        .await
        .unwrap();
    rename(&api, &hook.id).await;

    let call = receiver.wait_for(&hook.id, 2).await.remove(1);

    assert_eq!(call.header("webhook-signature"), call.signature(new_secret));
}

async fn a_call_that_failed_is_made_again_with_the_same_id(_app: common::App) {
    let (app, _directory) = start().await;
    let api = manager(&app).await;
    let receiver = Receiver::start(&[500, 204]).await;
    let hook = listen(&api, &receiver.address, json!(["webhook_updated"])).await;

    rename(&api, &hook.id).await;
    receiver.wait_for(&hook.id, 1).await;
    common::wait_until_noted(&app, &hook.id).await;

    assert_eq!(read(&api, &hook.id).await["last_call_status"], 500);

    common::skip_the_wait(&app, &hook.id).await;

    let calls = receiver.wait_for(&hook.id, 2).await;

    assert_eq!(calls[0].header("webhook-id"), calls[1].header("webhook-id"));
    assert_eq!(calls[0].text, calls[1].text);

    common::wait_until_done(&app, &hook.id).await;
}

async fn a_receiver_that_is_gone_is_turned_off(_app: common::App) {
    let (app, _directory) = start().await;
    let api = manager(&app).await;
    let receiver = Receiver::start(&[410]).await;
    let hook = listen(&api, &receiver.address, json!(["webhook_updated"])).await;

    rename(&api, &hook.id).await;
    receiver.wait_for(&hook.id, 1).await;

    crate::wait_until!(
        "the webhook to be turned off",
        read(&api, &hook.id).await["enabled"] == false
    );

    let query = format!("/events?kind=webhook_disabled&subject={}", hook.id);

    crate::wait_until!(
        "the event",
        api.get(&query).await["data"].as_array().unwrap().len() == 1
    );
    rename(&api, &hook.id).await;

    assert_eq!(common::waiting(&app, &hook.id).await, 0);
    assert_eq!(receiver.calls().len(), 1);
}

async fn a_webhook_that_is_turned_off_loses_its_calls(_app: common::App) {
    let (app, _directory) = start().await;
    let api = manager(&app).await;
    let receiver = Receiver::start(&[500]).await;
    let hook = listen(&api, &receiver.address, json!(["webhook_updated"])).await;
    let path = format!("/webhooks/{}", hook.id);

    rename(&api, &hook.id).await;
    receiver.wait_for(&hook.id, 1).await;
    common::wait_until_noted(&app, &hook.id).await;
    api.send("PATCH", &path, json!({ "enabled": false })).await;
    common::skip_the_wait(&app, &hook.id).await;
    common::wait_until_done(&app, &hook.id).await;

    assert_eq!(receiver.calls().len(), 1);
}

async fn a_webhook_that_is_deleted_loses_its_calls(_app: common::App) {
    let (app, _directory) = start().await;
    let api = manager(&app).await;
    let receiver = Receiver::start(&[500]).await;
    let hook = listen(&api, &receiver.address, json!(["webhook_updated"])).await;
    let path = format!("/webhooks/{}", hook.id);

    rename(&api, &hook.id).await;
    receiver.wait_for(&hook.id, 1).await;
    common::wait_until_noted(&app, &hook.id).await;

    let response = api.send("DELETE", &path, Value::Null).await;

    assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
    assert_eq!(common::waiting(&app, &hook.id).await, 0);

    let response = api.send("DELETE", &path, Value::Null).await;

    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
}

async fn a_test_says_what_came_of_it(_app: common::App) {
    let (app, _directory) = start().await;
    let api = manager(&app).await;
    let receiver = Receiver::start(&[418]).await;
    let hook = listen(&api, &receiver.address, json!(["webhook_updated"])).await;
    let path = format!("/webhooks/{}", hook.id);

    // It works while the webhook is off, to try it before it is on.
    api.send("PATCH", &path, json!({ "enabled": false })).await;

    let test = format!("{path}/test");
    let trial = common::json(api.send("POST", &test, Value::Null).await).await;
    let call = receiver.calls().remove(0);

    assert_eq!(trial, json!({ "status": 418, "failure": null }));
    assert_eq!(call.body()["type"], "test");
    assert_eq!(
        call.header("webhook-signature"),
        call.signature(&hook.secret)
    );
    assert_eq!(read(&api, &hook.id).await["last_call_status"], 418);

    let nobody = format!("http://127.0.0.1:{}/", common::free_port());

    api.send("PATCH", &path, json!({ "address": nobody })).await;

    let trial = common::json(api.send("POST", &test, Value::Null).await).await;

    assert_eq!(trial["status"], Value::Null);
    assert!(trial["failure"].is_string());
    assert_eq!(read(&api, &hook.id).await["last_call_status"], Value::Null);
}

async fn every_kind_of_the_contract_can_be_asked_for(_app: common::App) {
    let (app, _directory) = common::App::private().await;
    let api = common::manager(&app).await;
    let contract = contract::contract();
    let kinds = &contract["components"]["schemas"]["Event"]["properties"]["kind"];
    let text = kinds["description"].as_str().unwrap();
    let mut kinds: Vec<&str> = text.split('`').skip(1).step_by(2).collect();
    let console = include_str!("../../../../ui/console/src/events/kinds.ts");
    let (list, _) = console.split_once("as const").unwrap();
    let mut offered: Vec<&str> = list.split('\'').skip(1).step_by(2).collect();

    kinds.sort_unstable();
    offered.sort_unstable();

    assert!(kinds.len() > 40, "{kinds:?}");
    assert_eq!(kinds, offered);

    let new = json!({ "name": "Log", "address": "https://log.example.com/", "events": kinds });
    let created = common::json(api.send("POST", "/webhooks", new).await).await;

    assert_eq!(created["webhook"]["events"], json!(kinds));
}

async fn what_cannot_work_is_refused(app: common::App) {
    let api = common::manager(&app).await;
    let good = json!({ "name": "Log", "address": "https://log.example.com/", "events": null });
    let cases = [
        ("name", json!(" ")),
        ("address", json!("log.example.com")),
        ("address", json!("http://log.example.com/")),
        ("events", json!([])),
        ("events", json!(["user_created", "user_painted"])),
    ];

    for (field, value) in cases {
        let mut body = good.clone();

        body[field] = value;

        let (kind, problem) = api.problem("POST", "/webhooks", body).await;

        assert_eq!(kind, "invalid", "{field}");
        assert_eq!(problem["errors"][0]["field"], field);
    }
}

async fn the_secret_is_shown_once(_app: common::App) {
    let (app, _directory) = start().await;
    let api = manager(&app).await;
    let receiver = Receiver::start(&[204]).await;
    let hook = listen(&api, &receiver.address, json!(["webhook_updated"])).await;

    rename(&api, &hook.id).await;

    let answers = [
        read(&api, &hook.id).await,
        api.get("/webhooks").await,
        api.get(&format!("/events?subject={}", hook.id)).await,
    ];

    for answer in answers {
        assert!(answer.to_string().contains(&hook.id));
        assert!(!answer.to_string().contains("whsec_"));
    }

    // Nor does the store have it as it is.
    let query = "SELECT sealed_secret FROM webhooks WHERE id = ?1";
    let parameters = hiqlite::params!(hook.id.clone());
    let sealed: Vec<u8> = app
        .store
        .client()
        .query_raw_one(query, parameters)
        .await
        .unwrap()
        .get("sealed_secret");
    let plain = secret::open(
        &config::MasterKey::new([7; 32]),
        &format!("webhook:{}", hook.id),
        &sealed,
    );

    assert!(plain.is_ok());
}
