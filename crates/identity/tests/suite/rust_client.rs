//! The Rust client: every call of it against the contract and against a running server, and
//! what it does with its access token.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use axum::extract;
use axum::http;
use axum::response::IntoResponse;
use axum::response::Response;
use identity::client;
use identity::store;
use identity_client::Client;
use identity_client::Error;
use identity_client::Page;
use identity_client::account;
use identity_client::apis;
use identity_client::attributes;
use identity_client::brand;
use identity_client::clients;
use identity_client::events;
use identity_client::providers;
use identity_client::sign_up;
use identity_client::users;
use identity_client::webhooks;
use serde_json::Value;
use serde_json::json;

use crate::common;
use crate::common::contract::{self, Operation};

crate::harness![
    every_call_follows_the_contract,
    problems_are_read_whole,
    a_program_manages_everything,
    a_user_manages_the_account,
    calls_at_once_fetch_one_token,
    a_token_is_replaced_before_it_expires,
    a_refused_token_is_replaced_once,
    a_given_token_is_never_replaced,
    refused_credentials_say_why,
    an_id_never_leads_elsewhere,
    an_answer_from_something_else_is_unexpected,
    settings_are_checked,
];

/// How many answers of each operation are tried. It is more than any enumeration has values.
const ROUNDS: usize = 6;

/// One request the stub took.
struct Seen {
    /// The operation of the contract, as the method and the path.
    operation: (String, String),

    /// The names in the query.
    query: BTreeSet<String>,

    /// The body, or `Null`.
    body: Value,

    /// What the stub answered.
    answer: Value,
}

/// A server that answers every operation with a value made from the contract.
struct Stub {
    /// The contract.
    contract: Value,

    /// Its operations.
    operations: Vec<Operation>,

    /// What changes between the answers of the stub.
    state: Mutex<State>,
}

/// What a test of the stub sets and reads.
#[derive(Default)]
struct State {
    /// Which value of every enumeration is next, and whether what can be missing is.
    round: usize,

    /// The requests, in order.
    seen: Vec<Seen>,

    /// How many tokens were handed out.
    tokens: usize,

    /// How long the next tokens live, in seconds.
    lifetime: u64,

    /// The tokens that no longer work.
    refused: BTreeSet<String>,
}

/// Makes a value that follows a schema. `round` picks between what the schema leaves open.
fn sample(contract: &Value, schema: &Value, round: usize) -> Value {
    let schema = contract::resolve(contract, schema);

    if let Some(values) = schema["enum"].as_array() {
        return values[round % values.len()].clone();
    }

    // A named type that can be missing: the type, or `null`.
    if let Some(kinds) = schema["oneOf"].as_array() {
        return sample(contract, &kinds[round % kinds.len()], round);
    }

    let (name, is_null) = match &schema["type"] {
        Value::Array(names) => (names[0].as_str().unwrap(), round % 2 == 1),
        name => (name.as_str().unwrap(), false),
    };

    match name {
        _ if is_null => Value::Null,
        "null" => Value::Null,
        "string" if schema["format"] == "date-time" => json!("2026-12-30T10:00:00Z"),
        "string" => json!(format!("text {round}")),
        "boolean" => json!(round.is_multiple_of(2)),
        "integer" => json!(round),
        "array" => json!([sample(contract, &schema["items"], round)]),
        "object" => {
            let Some(properties) = schema["properties"].as_object() else {
                let values = &schema["additionalProperties"];

                if values["type"].is_string() {
                    return json!({ "name": sample(contract, values, round) });
                }

                return json!({ "anything": [round] });
            };
            let fields = properties
                .iter()
                .map(|(name, field)| (name.clone(), sample(contract, field, round)));

            Value::Object(fields.collect())
        }
        other => panic!("the contract uses the type {other}, which this test does not know"),
    }
}

/// Tells whether a path has the shape of one of the contract.
fn fits(shape: &str, path: &str) -> bool {
    let shape: Vec<&str> = shape.split('/').collect();
    let path: Vec<&str> = path.split('/').collect();

    shape.len() == path.len()
        && shape
            .iter()
            .zip(&path)
            .all(|(shape, segment)| *shape == "{}" || shape == segment)
}

/// Answers as the token endpoint.
fn hand_out(stub: &Stub) -> Response {
    let mut state = stub.state.lock().unwrap();

    state.tokens += 1;

    axum::Json(json!({
        "access_token": format!("token-{}", state.tokens),
        "token_type": "Bearer",
        "expires_in": state.lifetime,
        "scope": "identity:manage",
    }))
    .into_response()
}

/// Answers a request with a value made from the contract.
async fn answer(
    extract::State(stub): extract::State<Arc<Stub>>,
    method: http::Method,
    uri: http::Uri,
    headers: http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if uri.path() == "/oauth/token" {
        return hand_out(&stub);
    }

    let mut state = stub.state.lock().unwrap();
    let authorization = headers.get("authorization");
    let token = authorization.and_then(|value| value.to_str().unwrap().strip_prefix("Bearer "));

    if token.is_some_and(|token| state.refused.contains(token)) {
        let schema = &stub.contract["components"]["schemas"]["Problem"];
        let problem = sample(&stub.contract, schema, 1);

        return (http::StatusCode::UNAUTHORIZED, axum::Json(problem)).into_response();
    }

    let path = uri.path().strip_prefix("/api/v1").unwrap();
    let method = method.as_str().to_lowercase();
    // The path without a parameter comes first where two shapes fit.
    let operation = stub
        .operations
        .iter()
        .filter(|operation| operation.method == method && fits(&operation.path, path))
        .min_by_key(|operation| operation.path.matches("{}").count())
        .unwrap_or_else(|| panic!("the contract has no {method} {path}"));
    let responses = operation.definition["responses"].as_object().unwrap();
    let (status, response) = responses
        .iter()
        .find(|(status, _)| status.starts_with('2'))
        .unwrap();
    let schema = &response["content"]["application/json"]["schema"];
    let answer = if schema.is_null() {
        Value::Null
    } else {
        sample(&stub.contract, schema, state.round)
    };
    let query = uri.query().unwrap_or_default().split('&');
    let names = query.filter_map(|pair| pair.split_once('='));

    state.seen.push(Seen {
        operation: (operation.method.to_owned(), operation.path.clone()),
        query: names.map(|(name, _)| name.to_owned()).collect(),
        body: serde_json::from_slice(&body).unwrap_or_default(),
        answer: answer.clone(),
    });

    let status = http::StatusCode::from_bytes(status.as_bytes()).unwrap();

    if answer.is_null() {
        return status.into_response();
    }

    (status, axum::Json(answer)).into_response()
}

/// Serves a router on a free port for as long as the tests run, and returns its address.
async fn serve(router: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let service = router.into_make_service_with_connect_info::<SocketAddr>();

    tokio::spawn(async move { axum::serve(listener, service).await });

    format!("http://{address}")
}

/// Starts a stub whose tokens live for `lifetime` seconds, with a client of it.
async fn stub(lifetime: u64) -> (Arc<Stub>, Client) {
    let contract = contract::contract();
    let stub = Arc::new(Stub {
        operations: contract::operations(&contract),
        contract,
        state: Mutex::new(State {
            lifetime,
            ..State::default()
        }),
    });
    let router = axum::Router::new().fallback(answer);
    let address = serve(router.with_state(stub.clone())).await;
    let identity = Client::builder(address)
        .credentials("provisioning", "secret")
        .build()
        .unwrap();

    (stub, identity)
}

/// Turns what a call returned back into the JSON it came from.
fn wire(answer: Result<impl serde::Serialize, Error>) -> Value {
    serde_json::to_value(answer.unwrap()).unwrap()
}

/// Makes every call to the users and the groups, with everything each one can send.
async fn call_people(identity: &Client) -> Vec<Value> {
    let page = Page::first().after("before").limit(10);
    let (users, groups) = (identity.users(), identity.groups());
    let new = users::Create::new("ada@example.com")
        .name("Ada")
        .email_verified(true)
        .attribute("department", "Sales");
    let changes = users::Update::new()
        .email("ada@example.com")
        .name("Ada")
        .email_verified(true)
        .disabled(false)
        .attribute("department", "Sales");

    vec![
        wire(users.list(&page).await),
        wire(users.search("ada", &page).await),
        wire(users.create(&new).await),
        wire(users.get("1").await),
        wire(users.update("1", &changes).await),
        wire(users.delete("1").await),
        wire(users.groups("1", &page).await),
        wire(users.sessions("1", &page).await),
        wire(users.end_sessions("1").await),
        wire(users.consents("1", &page).await),
        wire(users.revoke_consent("1", "2").await),
        wire(users.end_session("1", "2").await),
        wire(users.link("1", users::Purpose::Invite).await),
        wire(users.send_link("1", users::Purpose::Recovery).await),
        wire(users.factors("1").await),
        wire(users.remove_factor("1", "2").await),
        wire(users.connections("1").await),
        wire(users.remove_connection("1", "2").await),
        wire(groups.list(&page).await),
        wire(groups.create("staff").await),
        wire(groups.get("1").await),
        wire(groups.rename("1", "staff").await),
        wire(groups.delete("1").await),
        wire(groups.members("1", &page).await),
        wire(groups.clients("1", &page).await),
        wire(groups.add_member("1", "2").await),
        wire(groups.remove_member("1", "2").await),
    ]
}

/// Makes every call to the APIs, with everything each one can send.
async fn call_apis(identity: &Client) -> Vec<Value> {
    let page = Page::first().after("before").limit(10);
    let apis = identity.apis();
    let scope = apis::Scope::new("orders:read", "See your orders").groups(vec!["1".to_owned()]);
    let new = apis::Create::new("https://orders.example.com", "Orders")
        .scope(scope.clone())
        .client_id("orders")
        .allows_unregistered(true);
    let changes = apis::Update::new()
        .name("Orders")
        .scopes(vec![scope])
        .client_id("orders")
        .allows_unregistered(true);

    vec![
        wire(apis.list(&page).await),
        wire(apis.create(&new).await),
        wire(apis.get("1").await),
        wire(apis.update("1", &changes).await),
        wire(apis.delete("1").await),
    ]
}

/// Makes every call to the attributes.
async fn call_attributes(identity: &Client) -> Vec<Value> {
    let attributes = identity.attributes();
    let new = attributes::Create::new("department", "See your department").with_profile(true);
    let changes = attributes::Update::new().description("See where you work");

    vec![
        wire(attributes.list().await),
        wire(attributes.create(&new).await),
        wire(attributes.get("department").await),
        wire(attributes.update("department", &changes).await),
        wire(attributes.delete("department").await),
    ]
}

/// Makes every call to the clients, the keys and the audit log.
async fn call_applications(identity: &Client) -> Vec<Value> {
    let page = Page::first().after("before").limit(10);
    let (clients, now) = (identity.clients(), time::OffsetDateTime::UNIX_EPOCH);
    let address = "https://wiki.example.com/";
    let new = clients::Create::new("Wiki", clients::Kind::Confidential)
        .id("wiki")
        .redirect_uri(address)
        .post_logout_redirect_uri(address)
        .backchannel_logout_uri(address)
        .scope("openid")
        .grant(clients::Grant::AuthorizationCode)
        .signing_algorithm(clients::Algorithm::Rs256)
        .trusted(true)
        .requires_second_factor(true)
        .groups(vec!["1".to_owned()]);
    let changes = clients::Update::new()
        .name("Wiki")
        .redirect_uris(vec![address.to_owned()])
        .post_logout_redirect_uris(vec![address.to_owned()])
        .backchannel_logout_uri(address)
        .scopes(vec!["openid".to_owned()])
        .grants(vec![clients::Grant::RefreshToken])
        .signing_algorithm(clients::Algorithm::Es256)
        .trusted(false)
        .requires_second_factor(false)
        .groups(vec!["1".to_owned()]);
    let brand = brand::Update::new().primary_color("#4f46e5").logo("data:");
    let sign_up = sign_up::Update::new()
        .mode(sign_up::Mode::Domains)
        .domains(["example.com"]);
    let filter = events::Filter::new()
        .kind("login")
        .actor("1")
        .subject("2")
        .since(now)
        .until(now);

    vec![
        wire(clients.list(&page).await),
        wire(clients.list_registered(false, &page).await),
        wire(clients.create(&new).await),
        wire(clients.get("1").await),
        wire(clients.update("1", &changes).await),
        wire(clients.delete("1").await),
        wire(clients.rotate_secret("1", Duration::from_secs(3600)).await),
        wire(clients.end_old_secret("1").await),
        wire(identity.keys().list().await),
        wire(identity.keys().rotate().await),
        wire(identity.events().list(&filter, &page).await),
        wire(identity.contract().await),
        wire(identity.instance().await),
        wire(identity.sign_up().get().await),
        wire(identity.sign_up().update(&sign_up).await),
        wire(identity.brand().get().await),
        wire(identity.brand().update(&brand).await),
    ]
}

/// Makes every call to the webhooks.
async fn call_webhooks(identity: &Client) -> Vec<Value> {
    let webhooks = identity.webhooks();
    let address = "https://chat.example.com/";
    let new = webhooks::Create::new("Chat", address)
        .events(["user_created"])
        .enabled(true);
    let changes = webhooks::Update::new()
        .name("Chat")
        .address(address)
        .events(["user_created"])
        .enabled(false);

    vec![
        wire(webhooks.list().await),
        wire(webhooks.create(&new).await),
        wire(webhooks.get("1").await),
        wire(webhooks.update("1", &changes).await),
        wire(webhooks.rotate_secret("1").await),
        wire(webhooks.test("1").await),
        wire(webhooks.delete("1").await),
    ]
}

/// Makes every call to the providers.
async fn call_providers(identity: &Client) -> Vec<Value> {
    let providers = identity.providers();
    let new = providers::Create::new("Google", "id", "secret")
        .kind(providers::Kind::Openid)
        .issuer("https://accounts.google.com")
        .scopes(["openid"])
        .creates_users(true)
        .domains(["example.com"])
        .trusts_email(true);
    let changes = providers::Update::new()
        .name("Google")
        .client_id("id")
        .client_secret("secret")
        .scopes(["openid"])
        .creates_users(true)
        .domains(["example.com"])
        .trusts_email(true);

    vec![
        wire(providers.list().await),
        wire(providers.create(&new).await),
        wire(providers.get("1").await),
        wire(providers.update("1", &changes).await),
        wire(providers.delete("1").await),
    ]
}

/// Makes every call to the account.
async fn call_account(identity: &Client) -> Vec<Value> {
    let page = Page::first().after("before").limit(10);
    let account = identity.account();
    let proof = account::Reauthentication {
        current_password: Some("old".to_owned()),
    };
    let password = account::PasswordChange {
        current_password: "old".to_owned(),
        new_password: "new".to_owned(),
    };
    let passkey = account::PasskeyCreate {
        registration_id: "1".to_owned(),
        name: "Phone".to_owned(),
        credential: serde_json::Map::new(),
    };
    let email = account::EmailChange {
        email: "ada@example.com".to_owned(),
        current_password: Some("old".to_owned()),
    };
    let changes = account::Update {
        name: Some("Ada".to_owned()),
    };
    let connection = account::ConnectionCreate {
        provider_id: "1".to_owned(),
        current_password: Some("old".to_owned()),
        return_to: Some("/console".to_owned()),
    };

    vec![
        wire(account.get().await),
        wire(account.update(&changes).await),
        wire(account.change_password(&password).await),
        wire(account.change_email(&email).await),
        wire(account.sessions(&page).await),
        wire(account.end_other_sessions().await),
        wire(account.end_session("1").await),
        wire(account.consents(&page).await),
        wire(account.revoke_consent("1").await),
        wire(account.start_totp(&proof).await),
        wire(account.confirm_totp("123456").await),
        wire(account.remove_totp(&proof).await),
        wire(account.passkeys().await),
        wire(account.start_passkey(&proof).await),
        wire(account.create_passkey(&passkey).await),
        wire(account.rename_passkey("1", "Phone").await),
        wire(account.delete_passkey("1").await),
        wire(account.providers().await),
        wire(account.connections().await),
        wire(account.start_connection(&connection).await),
        wire(account.remove_connection("1").await),
    ]
}

/// Returns the names an operation takes in its query.
fn query_of(contract: &Value, operation: &Operation) -> BTreeSet<String> {
    let parameters = operation.definition["parameters"].as_array();
    let parameters = parameters.into_iter().flatten();

    parameters
        .map(|parameter| contract::resolve(contract, parameter))
        .filter(|parameter| parameter["in"] == "query")
        .map(|parameter| parameter["name"].as_str().unwrap().to_owned())
        .collect()
}

/// Every operation of the contract has a call. The call sends everything the contract takes
/// and nothing else, and keeps everything the contract answers.
async fn every_call_follows_the_contract(_app: common::App) {
    let (stub, identity) = stub(300).await;

    for round in 0..ROUNDS {
        {
            let mut state = stub.state.lock().unwrap();

            state.round = round;
            state.seen.clear();
        }

        let mut results = call_people(&identity).await;

        results.extend(call_applications(&identity).await);
        results.extend(call_apis(&identity).await);
        results.extend(call_attributes(&identity).await);
        results.extend(call_account(&identity).await);
        results.extend(call_providers(&identity).await);
        results.extend(call_webhooks(&identity).await);

        let state = stub.state.lock().unwrap();

        assert_eq!(results.len(), state.seen.len());

        for (result, seen) in results.iter().zip(&state.seen) {
            assert_eq!(*result, seen.answer, "{:?}", seen.operation);
        }
    }

    let state = stub.state.lock().unwrap();

    for operation in &stub.operations {
        let place = format!("{} {}", operation.method, operation.path);
        let calls: Vec<&Seen> = state
            .seen
            .iter()
            .filter(|seen| seen.operation.0 == operation.method)
            .filter(|seen| seen.operation.1 == operation.path)
            .collect();
        let sent: BTreeSet<String> = calls.iter().flat_map(|seen| seen.query.clone()).collect();

        assert!(!calls.is_empty(), "the client has no {place}");
        assert_eq!(sent, query_of(&stub.contract, operation), "{place}");

        let body = &operation.definition["requestBody"]["content"]["application/json"]["schema"];

        for seen in calls {
            check_body(&stub.contract, body, &seen.body, &place);
        }
    }
}

/// Checks that a body follows its schema and has every field the schema knows.
fn check_body(contract: &Value, schema: &Value, body: &Value, place: &str) {
    if schema.is_null() {
        assert_eq!(*body, Value::Null, "{place}");

        return;
    }

    contract::check(contract, schema, body, place);

    let known = contract::resolve(contract, schema)["properties"].as_object();

    for name in known.unwrap().keys() {
        assert!(body.get(name).is_some(), "{place} never sends {name}");
    }
}

async fn problems_are_read_whole(_app: common::App) {
    let contract = contract::contract();
    let schema = &contract["components"]["schemas"]["Problem"];

    for round in 0..ROUNDS {
        let problem = sample(&contract, schema, round);
        let read: identity_client::Problem = serde_json::from_value(problem.clone()).unwrap();

        assert_eq!(serde_json::to_value(read).unwrap(), problem);
    }

    let least = json!({ "type": "urn:x", "title": "Nothing is there", "status": 404 });
    let read: identity_client::Problem = serde_json::from_value(least).unwrap();

    assert_eq!(read.to_string(), "Nothing is there");
}

/// Serves the harness, and returns a client of it that manages the deployment.
async fn management(app: &common::App) -> (String, Client) {
    let address = serve(app.router()).await;
    let draft = client::Draft::new("Provisioning", client::Kind::Confidential)
        .scope(identity::oauth::MANAGE_SCOPE)
        .grant(client::Grant::ClientCredentials);
    let created = client::create(&app.store, &draft, store::now())
        .await
        .unwrap();
    let secret = created.secret.unwrap();
    let identity = Client::builder(&address)
        .credentials(created.client.id, secret.expose())
        .build()
        .unwrap();

    (address, identity)
}

async fn a_program_manages_everything(app: common::App) {
    let (_, identity) = management(&app).await;

    manage_people(&app, &identity).await;
    manage_applications(&identity).await;
    manage_apis(&identity).await;
    manage_attributes(&identity).await;

    let page = Page::first();
    let keys = identity.keys().list().await.unwrap();

    assert_ne!(keys.data.len(), 0);
    assert_ne!(identity.keys().rotate().await.unwrap().data.len(), 0);

    let created = events::Filter::new().kind("user_created");
    let events = identity.events().list(&created, &page).await.unwrap();

    assert!(events.data.iter().all(|event| event.kind == "user_created"));
    assert_ne!(events.data.len(), 0);
    assert_eq!(identity.contract().await.unwrap(), contract::contract());
}

/// Makes every call to the users and the groups against the server.
async fn manage_people(app: &common::App, identity: &Client) {
    let (users, groups, page) = (identity.users(), identity.groups(), Page::first());
    let email = common::unique_email();
    let user = users
        .create(&users::Create::new(&email).name("Ada"))
        .await
        .unwrap();
    let group = groups.create(&common::unique()).await.unwrap();
    let name = common::unique();

    // A second user, so that a page of one is not the last.
    common::person(&app.store).await;

    assert_eq!(users.get(&user.id).await.unwrap(), user);
    assert_eq!(
        users.search(&email, &page).await.unwrap().data,
        std::slice::from_ref(&user)
    );
    assert!(
        users
            .list(&page.clone().limit(1))
            .await
            .unwrap()
            .next
            .is_some()
    );

    groups.add_member(&group.id, &user.id).await.unwrap();

    let group = groups.rename(&group.id, &name).await.unwrap();

    assert_eq!(group.name, name);
    assert_eq!(groups.get(&group.id).await.unwrap(), group);
    assert_ne!(groups.list(&page).await.unwrap().data.len(), 0);
    assert_eq!(
        users.groups(&user.id, &page).await.unwrap().data,
        std::slice::from_ref(&group)
    );
    assert_eq!(
        groups.members(&group.id, &page).await.unwrap().data,
        std::slice::from_ref(&user)
    );

    groups.remove_member(&group.id, &user.id).await.unwrap();
    groups.delete(&group.id).await.unwrap();

    let link = users.link(&user.id, users::Purpose::Invite).await.unwrap();
    let session = common::session_of(&app.store, &user.id).await.session;

    assert!(link.url.unwrap().contains("/link"));
    assert_eq!(
        users.sessions(&user.id, &page).await.unwrap().data[0].id,
        session.id
    );

    users.end_session(&user.id, &session.id).await.unwrap();
    users.end_sessions(&user.id).await.unwrap();

    let owner = common::person(&app.store).await.user;

    common::add_passkey(&app.store, &owner, false).await;

    let factors = users.factors(&owner.id).await.unwrap().data;

    assert_eq!(factors.len(), 1);

    users
        .remove_factor(&owner.id, &factors[0].id)
        .await
        .unwrap();

    assert_eq!(users.factors(&owner.id).await.unwrap().data.len(), 0);

    let changes = users::Update::new().disabled(true);
    let disabled = users.update(&user.id, &changes).await.unwrap();

    assert!(disabled.disabled_at.is_some());

    users.delete(&user.id).await.unwrap();

    let gone = users.get(&user.id).await;

    assert!(matches!(gone, Err(Error::Problem(problem)) if problem.status == 404));
}

/// Makes every call to the clients against the server.
async fn manage_applications(identity: &Client) {
    let clients = identity.clients();
    let new = clients::Create::new("Wiki", clients::Kind::Confidential)
        .redirect_uri("https://wiki.example.com/callback")
        .scope("openid")
        .grant(clients::Grant::AuthorizationCode);
    let created = clients.create(&new).await.unwrap();
    let id = created.client.id.as_str();
    let changes = clients::Update::new().trusted(true);

    assert!(clients.update(id, &changes).await.unwrap().trusted);
    assert_eq!(clients.get(id).await.unwrap().name, "Wiki");

    let closed = clients::Update::new().groups(Vec::new());
    let open = clients::Update::new().for_everyone();

    assert_eq!(
        clients.update(id, &closed).await.unwrap().groups,
        Some(vec![])
    );
    assert_eq!(clients.update(id, &open).await.unwrap().groups, None);
    assert_ne!(clients.list(&Page::first()).await.unwrap().data.len(), 0);

    let rotated = clients
        .rotate_secret(id, Duration::from_secs(60))
        .await
        .unwrap();

    assert_ne!(Some(rotated.secret), created.secret);
    assert_ne!(clients.get(id).await.unwrap().old_secret_expires_at, None);

    clients.end_old_secret(id).await.unwrap();

    assert_eq!(clients.get(id).await.unwrap().old_secret_expires_at, None);

    clients.delete(id).await.unwrap();

    let insecure = new.redirect_uri("http://wiki.example.com/callback");
    let refused = clients.create(&insecure).await;

    let Err(Error::Problem(problem)) = refused else {
        panic!("a redirect without HTTPS was taken");
    };

    assert_eq!(problem.status, 422);
    assert_eq!(problem.errors[0].field, "redirect_uris/1");
}

/// Makes every call to the APIs against the server.
async fn manage_attributes(identity: &Client) {
    let (attributes, users) = (identity.attributes(), identity.users());
    let name = format!("a{}", common::unique());
    let new = attributes::Create::new(&name, "See your department");
    let created = attributes.create(&new).await.unwrap();
    let changes = attributes::Update::new().description("See more");

    assert_eq!(attributes.get(&name).await.unwrap(), created);
    assert!(attributes.list().await.unwrap().data.contains(&created));

    let updated = attributes.update(&name, &changes).await.unwrap();

    assert_eq!(updated.description, "See more");

    let new = users::Create::new(common::unique_email()).attribute(&name, "Sales");
    let user = users.create(&new).await.unwrap();

    assert_eq!(user.attributes[&name], "Sales");

    let changes = users::Update::new().without_attribute(&name);
    let user = users.update(&user.id, &changes).await.unwrap();

    assert!(user.attributes.is_empty());

    attributes.delete(&name).await.unwrap();
}

async fn manage_apis(identity: &Client) {
    let apis = identity.apis();
    let name = common::unique();
    let scope = apis::Scope::new(format!("{name}:read"), "See your orders");
    let new = apis::Create::new(format!("https://{name}.example.com"), "Orders").scope(scope);
    let created = apis.create(&new).await.unwrap();
    let id = created.id.as_str();
    let changes = apis::Update::new().scopes(Vec::new()).without_client();

    assert_eq!(apis.get(id).await.unwrap(), created);
    assert_eq!(created.scopes[0].groups, None);
    assert_ne!(apis.list(&Page::first()).await.unwrap().data.len(), 0);
    assert_eq!(apis.update(id, &changes).await.unwrap().scopes, []);

    apis.delete(id).await.unwrap();
}

async fn a_user_manages_the_account(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let address = serve(app.router()).await;
    let identity = Client::builder(address).token(api.token).build().unwrap();
    let account = identity.account();
    let changes = account::Update {
        name: Some("Countess".to_owned()),
    };
    let other = common::session_of(&app.store, &scene.person.user.id).await;

    assert_eq!(account.update(&changes).await.unwrap().name, "Countess");
    assert_eq!(account.get().await.unwrap().email, scene.person.user.email);
    assert_eq!(
        account.sessions(&Page::first()).await.unwrap().data.len(),
        2
    );

    let proof = account::Reauthentication {
        current_password: Some(scene.person.password.clone()),
    };

    manage_the_app(&account, &proof).await;
    manage_passkeys(&account, &proof).await;

    account.end_session(&other.session.id).await.unwrap();
    account.end_other_sessions().await.unwrap();

    let change = account::PasswordChange {
        current_password: scene.person.password.clone(),
        new_password: format!("a new one {}", common::unique()),
    };

    account.change_password(&change).await.unwrap();

    let stale = account.change_password(&change).await;

    assert!(matches!(stale, Err(Error::Problem(_))));
}

/// Adds an authenticator app and removes it.
async fn manage_the_app(account: &account::Account<'_>, proof: &account::Reauthentication) {
    let setup = account.start_totp(proof).await.unwrap();
    let code = common::totp_code(&setup.secret, store::now());
    let codes = account.confirm_totp(&code).await.unwrap();

    assert_eq!(codes.recovery_codes.len(), 10);
    assert!(account.get().await.unwrap().has_totp);

    account.remove_totp(proof).await.unwrap();
}

/// Adds a passkey, renames it and removes it.
async fn manage_passkeys(account: &account::Account<'_>, proof: &account::Reauthentication) {
    let registration = account.start_passkey(proof).await.unwrap();
    let options = serde_json::to_value(&registration.options).unwrap();
    let (_, credential) = common::authenticator::Authenticator::register(&options);
    let new = account::PasskeyCreate {
        registration_id: registration.id,
        name: "Laptop".to_owned(),
        credential: credential.as_object().unwrap().clone(),
    };
    let passkey = account.create_passkey(&new).await.unwrap();
    let renamed = account.rename_passkey(&passkey.id, "Phone").await.unwrap();

    assert_eq!(renamed.name, "Phone");
    assert_eq!(account.passkeys().await.unwrap().data, [renamed]);

    account.delete_passkey(&passkey.id).await.unwrap();
}

async fn calls_at_once_fetch_one_token(_app: common::App) {
    let (stub, identity) = stub(300).await;
    let calls = (0..20).map(|_| {
        let identity = identity.clone();

        tokio::spawn(async move { identity.keys().list().await.map(|_| ()) })
    });

    for call in calls.collect::<Vec<_>>() {
        call.await.unwrap().unwrap();
    }

    assert_eq!(stub.state.lock().unwrap().tokens, 1);
}

async fn a_token_is_replaced_before_it_expires(_app: common::App) {
    // Less than the half minute the client leaves itself.
    let (stub, identity) = stub(20).await;

    identity.keys().list().await.unwrap();
    identity.keys().list().await.unwrap();

    assert_eq!(stub.state.lock().unwrap().tokens, 2);
}

async fn a_refused_token_is_replaced_once(_app: common::App) {
    let (stub, identity) = stub(300).await;
    let new = users::Create::new("ada@example.com");
    let refuse = |numbers: &[usize]| {
        let names = numbers.iter().map(|number| format!("token-{number}"));

        stub.state.lock().unwrap().refused.extend(names);
    };

    refuse(&[1]);
    identity.users().create(&new).await.unwrap();

    assert_eq!(
        stub.state.lock().unwrap().seen[0].body["email"],
        "ada@example.com"
    );

    refuse(&[2, 3]);

    let refused = identity.keys().list().await;

    assert!(matches!(refused, Err(Error::Problem(_))));
    assert_eq!(stub.state.lock().unwrap().tokens, 3);
}

async fn a_given_token_is_never_replaced(app: common::App) {
    let address = serve(app.router()).await;
    let identity = Client::builder(address).token("made-up").build().unwrap();
    let refused = identity.account().get().await;

    assert!(matches!(refused, Err(Error::Problem(problem)) if problem.status == 401));
}

async fn refused_credentials_say_why(app: common::App) {
    let address = serve(app.router()).await;
    let identity = Client::builder(address)
        .credentials("nobody", "secret")
        .build()
        .unwrap();
    let refused = identity.keys().list().await;

    assert!(matches!(refused, Err(Error::Token(error)) if error.error == "invalid_client"));
}

async fn an_id_never_leads_elsewhere(app: common::App) {
    let (_, identity) = management(&app).await;

    for id in ["", ".", ".."] {
        let refused = identity.users().end_session("1", id).await;

        assert!(matches!(refused, Err(Error::Id(_))), "{id}");
    }

    // They are escaped, so there is no user with such an id.
    for id in ["../keys", "a/b", "a?b#c", "%2e%2e"] {
        let missing = identity.users().get(id).await;

        assert!(
            matches!(missing, Err(Error::Problem(problem)) if problem.status == 404),
            "{id}"
        );
    }
}

async fn an_answer_from_something_else_is_unexpected(_app: common::App) {
    let down = || async { (http::StatusCode::BAD_GATEWAY, "<h1>Bad gateway</h1>") };
    let address = serve(axum::Router::new().fallback(down)).await;
    let client = Client::builder(&address).token("token").build().unwrap();
    let answer = client.keys().list().await;

    assert!(matches!(answer, Err(Error::Unexpected(502))));

    let client = Client::builder(&address).credentials("id", "secret");
    let answer = client.build().unwrap().keys().list().await;

    assert!(matches!(answer, Err(Error::Unexpected(502))));
}

async fn settings_are_checked(_app: common::App) {
    let nowhere = Client::builder("id.example.com").token("token").build();
    let nobody = Client::builder("https://id.example.com").build();

    assert!(matches!(nowhere, Err(Error::Settings(_))));
    assert!(matches!(nobody, Err(Error::Settings(_))));
}
