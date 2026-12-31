//! The contract of the management API against the server, so that the two cannot drift
//! apart: the routes, the bodies that go in, and the answers that come out.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::collections::BTreeSet;

use axum::body::Body;
use axum::http;
use identity::client;
use identity::consent;
use identity::store;
use serde_json::Value;
use serde_json::json;

use crate::common;
use crate::common::contract;

crate::harness![
    every_route_of_the_server_is_in_the_contract,
    every_route_of_the_contract_is_on_the_server,
    every_example_body_is_read,
    examples_follow_their_own_schemas,
    answers_to_an_administrator_follow_their_schemas,
    answers_about_clients_follow_their_schemas,
    answers_about_apis_follow_their_schemas,
    answers_about_attributes_follow_their_schemas,
    answers_about_consents_follow_their_schemas,
    answers_about_the_brand_follow_their_schemas,
    answers_to_a_user_follow_their_schemas,
    answers_about_second_factors_follow_their_schemas,
    answers_about_providers_follow_their_schemas,
    answers_about_webhooks_follow_their_schemas,
    problems_follow_their_schema,
];

async fn every_route_of_the_server_is_in_the_contract(_app: common::App) {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let children = std::fs::read_dir(source.join("api")).unwrap();
    let files = children
        .map(|entry| entry.unwrap().path())
        .chain([source.join("api.rs")]);

    // `.routes(routes!(..))` puts a handler in both. A router does not tell its routes, so
    // this looks for the way around it.
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();

        assert!(!text.contains(".route("), "{}", file.display());
    }
}

async fn every_route_of_the_contract_is_on_the_server(app: common::App) {
    let contract = contract::contract();
    let router = app.router();
    let mut allowed: std::collections::BTreeMap<String, BTreeSet<String>> =
        std::collections::BTreeMap::new();

    for operation in contract::operations(&contract) {
        let methods = allowed.entry(operation.path).or_default();

        methods.insert(operation.method.to_uppercase());
    }

    for (path, methods) in allowed {
        // No path takes TRACE, so the answer lists the methods it does take.
        let request = http::Request::builder()
            .method("TRACE")
            .uri(format!("/api/v1{}", path.replace("{}", "some-id")))
            .body(Body::empty())
            .unwrap();
        let response = common::send(&router, request).await;

        assert_eq!(
            response.status(),
            http::StatusCode::METHOD_NOT_ALLOWED,
            "{path}"
        );

        let allow = response.headers()["allow"].to_str().unwrap();
        let served: BTreeSet<String> = allow
            .split(',')
            .filter(|method| *method != "HEAD")
            .map(str::to_owned)
            .collect();

        assert_eq!(served, methods, "{path}");
    }
}

async fn every_example_body_is_read(_app: common::App) {
    // The example of a webhook asks for the events of every other test, at a server that is not ours.
    let (app, _directory) = common::App::private().await;
    let contract = contract::contract();
    let manager = common::manager(&app).await;
    let mut read = 0;

    for operation in contract::operations(&contract) {
        let schema = &operation.definition["requestBody"]["content"]["application/json"]["schema"];

        if schema.is_null() {
            continue;
        }

        let example = contract::resolve(&contract, schema)["example"].clone();

        assert!(example.is_object(), "{} has no example", operation.path);

        let path = operation.path.replace("{}", "no-such-id");
        let method = operation.method.to_uppercase();
        let response = if path.starts_with("/account") {
            let (person, _) = common::signed_in_api(&app, false).await;

            person.send(&method, &path, example).await
        } else {
            manager.send(&method, &path, example).await
        };

        // Any other answer comes from behind the reading of the body: there is no such
        // user, or the address is taken.
        assert_ne!(
            response.status(),
            http::StatusCode::BAD_REQUEST,
            "{method} {path}: {}",
            common::text(response).await
        );

        read += 1;
    }

    assert!(read >= 9, "{read}");
}

async fn examples_follow_their_own_schemas(_app: common::App) {
    let contract = contract::contract();

    for (name, schema) in contract["components"]["schemas"].as_object().unwrap() {
        if let Some(example) = schema.get("example") {
            contract::check(&contract, schema, example, name);
        }
    }
}

/// Sends a request and holds the answer against the contract. `path` has `{}` where the
/// contract has a parameter, and `ids` fill them in. Returns the answer.
async fn follow(api: &common::Api, method: &str, path: &str, ids: &[&str], body: Value) -> Value {
    let contract = contract::contract();
    let operations = contract::operations(&contract);
    let operation = operations
        .iter()
        .find(|operation| operation.path == path && operation.method == method)
        .unwrap_or_else(|| panic!("the contract has no {method} {path}"));
    let address = ids
        .iter()
        .fold(path.to_owned(), |address, id| address.replacen("{}", id, 1));
    let response = api.send(&method.to_uppercase(), &address, body).await;
    let status = response.status();
    let described = &operation.definition["responses"][status.as_str()];

    assert!(status.is_success(), "{method} {path}: {status}");
    assert!(
        described.is_object(),
        "{method} {path} answers {status}, which the contract does not"
    );

    let schema = &described["content"]["application/json"]["schema"];

    if schema.is_null() {
        assert_eq!(common::text(response).await, "", "{method} {path}");

        return Value::Null;
    }

    let answer = common::json(response).await;

    contract::check(&contract, schema, &answer, &format!("{method} {path}"));

    answer
}

/// Creates something for the steps to work on, and returns the answer.
async fn post(api: &common::Api, path: &str, body: Value) -> Value {
    common::json(api.send("POST", path, body).await).await
}

/// Returns the id in an answer.
fn id_of(value: &Value) -> &str {
    value["id"].as_str().unwrap()
}

/// Tells whether a path answers about the deployment itself.
fn is_about_the_deployment(path: &str) -> bool {
    ["/brand", "/instance", "/sign-up"].contains(&path)
}

/// Follows one step after the other, and checks that together they are every operation of the
/// contract whose path is `covered`. So one that is added there has to be added here too.
async fn follow_all(
    api: &common::Api,
    steps: Vec<(&str, &str, Vec<&str>, Value)>,
    covered: impl Fn(&str) -> bool,
) {
    let contract = contract::contract();
    let operations = contract::operations(&contract);
    let described: BTreeSet<(&str, &str)> = operations
        .iter()
        .map(|operation| (operation.method, operation.path.as_str()))
        .filter(|(_, path)| covered(path))
        .collect();
    let followed = steps.iter().map(|step| (step.0, step.1)).collect();

    assert_eq!(described, followed);

    for (method, path, ids, body) in steps {
        follow(api, method, path, &ids, body).await;
    }
}

async fn answers_to_an_administrator_follow_their_schemas(app: common::App) {
    let api = common::manager(&app).await;
    let new = json!({ "email": common::unique_email() });
    let user = post(&api, "/users", new).await;
    let user = id_of(&user);
    let new = json!({ "name": common::unique() });
    let group = post(&api, "/groups", new).await;
    let group = id_of(&group);
    let session = common::session_of(&app.store, user).await.session.id;
    let member = [group, user];
    let nothing = Value::Null;

    let steps: Vec<(&str, &str, Vec<&str>, Value)> = vec![
        (
            "post",
            "/users",
            vec![],
            json!({ "email": common::unique_email() }),
        ),
        (
            "post",
            "/groups",
            vec![],
            json!({ "name": common::unique() }),
        ),
        ("get", "/users", vec![], nothing.clone()),
        ("get", "/users/{}", vec![user], nothing.clone()),
        ("patch", "/users/{}", vec![user], json!({ "name": "Ada" })),
        (
            "post",
            "/users/{}/links",
            vec![user],
            json!({ "purpose": "invite" }),
        ),
        ("get", "/users/{}/sessions", vec![user], nothing.clone()),
        ("get", "/groups", vec![], nothing.clone()),
        ("get", "/groups/{}", vec![group], nothing.clone()),
        (
            "patch",
            "/groups/{}",
            vec![group],
            json!({ "name": common::unique() }),
        ),
        (
            "put",
            "/groups/{}/members/{}",
            member.to_vec(),
            nothing.clone(),
        ),
        ("get", "/groups/{}/members", vec![group], nothing.clone()),
        ("get", "/users/{}/groups", vec![user], nothing.clone()),
        ("get", "/keys", vec![], nothing.clone()),
        ("post", "/keys/rotate", vec![], nothing.clone()),
        ("get", "/events", vec![], nothing.clone()),
        ("get", "/openapi.json", vec![], nothing.clone()),
        (
            "delete",
            "/groups/{}/members/{}",
            member.to_vec(),
            nothing.clone(),
        ),
        ("delete", "/groups/{}", vec![group], nothing.clone()),
        (
            "delete",
            "/users/{}/sessions/{}",
            vec![user, &session],
            nothing.clone(),
        ),
        ("delete", "/users/{}/sessions", vec![user], nothing.clone()),
        ("delete", "/users/{}", vec![user], nothing.clone()),
    ];

    let covered = |path: &str| {
        !path.starts_with("/account")
            && !is_about_the_deployment(path)
            && !is_about_factors(path)
            && !is_about_providers(path)
            && !path.starts_with("/webhooks")
            && !is_about_clients(path)
            && !path.starts_with("/apis")
            && !path.starts_with("/attributes")
            && !is_about_consents(path)
    };

    follow_all(&api, steps, covered).await;
}

/// Tells whether a path is about consents.
fn is_about_consents(path: &str) -> bool {
    path.contains("/consents")
}

async fn answers_about_consents_follow_their_schemas(app: common::App) {
    let api = common::manager(&app).await;
    let (person, scene) = common::signed_in_api(&app, false).await;
    let user = scene.person.user.id.as_str();
    let new = json!({
        "name": "Wiki",
        "kind": "public",
        "redirect_uris": ["https://wiki.example.com/callback"],
        "grants": ["authorization_code"],
    });
    let client = post(&api, "/clients", new).await;
    let client = id_of(&client["client"]);
    let scopes = ["openid".to_owned()];
    let approve = || consent::record(&app.store, user, client, &scopes, None, store::now());

    approve().await.unwrap();

    let steps: Vec<(&str, &str, Vec<&str>, Value)> = vec![
        ("get", "/account/consents", vec![], Value::Null),
        ("delete", "/account/consents/{}", vec![client], Value::Null),
    ];

    follow_all(&person, steps, |path| path.starts_with("/account/consents")).await;
    approve().await.unwrap();

    let steps: Vec<(&str, &str, Vec<&str>, Value)> = vec![
        ("get", "/users/{}/consents", vec![user], Value::Null),
        (
            "delete",
            "/users/{}/consents/{}",
            vec![user, client],
            Value::Null,
        ),
    ];

    follow_all(&api, steps, |path| path.starts_with("/users/{}/consents")).await;
}

/// Tells whether a path is about clients.
fn is_about_clients(path: &str) -> bool {
    path.contains("/clients")
}

async fn answers_about_clients_follow_their_schemas(app: common::App) {
    let api = common::manager(&app).await;
    let new = json!({ "name": common::unique() });
    let group = post(&api, "/groups", new).await;
    let group = id_of(&group);
    let new = json!({
        "name": "Wiki",
        "kind": "confidential",
        "redirect_uris": ["https://wiki.example.com/callback"],
        "scopes": ["openid"],
        "grants": ["authorization_code"],
    });
    let client = post(&api, "/clients", new).await;
    let client = id_of(&client["client"]);
    let nothing = Value::Null;

    let steps: Vec<(&str, &str, Vec<&str>, Value)> = vec![
        (
            "post",
            "/clients",
            vec![],
            json!({ "name": "App", "kind": "confidential", "grants": ["client_credentials"] }),
        ),
        ("get", "/clients", vec![], nothing.clone()),
        ("get", "/clients/{}", vec![client], nothing.clone()),
        (
            "patch",
            "/clients/{}",
            vec![client],
            json!({ "trusted": true, "groups": [group] }),
        ),
        ("get", "/groups/{}/clients", vec![group], nothing.clone()),
        (
            "post",
            "/clients/{}/secret",
            vec![client],
            json!({ "keep_old_for": 60 }),
        ),
        ("get", "/clients/{}", vec![client], nothing.clone()),
        (
            "delete",
            "/clients/{}/old-secret",
            vec![client],
            nothing.clone(),
        ),
        ("delete", "/clients/{}", vec![client], nothing.clone()),
    ];

    follow_all(&api, steps, is_about_clients).await;
}

async fn answers_about_apis_follow_their_schemas(app: common::App) {
    let api = common::manager(&app).await;
    let new = json!({ "name": common::unique() });
    let group = post(&api, "/groups", new).await;
    let group = id_of(&group);
    let new = || {
        json!({
            "identifier": format!("https://{}.example.com", common::unique()),
            "name": "Orders",
            "scopes": [
                { "name": format!("{}:read", common::unique()), "description": "See your orders" },
            ],
        })
    };
    let created = post(&api, "/apis", new()).await;
    let id = id_of(&created);
    let scopes = json!([{
        "name": format!("{}:write", common::unique()),
        "description": "Change your orders",
        "groups": [group],
    }]);

    let steps: Vec<(&str, &str, Vec<&str>, Value)> = vec![
        ("post", "/apis", vec![], new()),
        ("get", "/apis", vec![], Value::Null),
        ("get", "/apis/{}", vec![id], Value::Null),
        ("patch", "/apis/{}", vec![id], json!({ "scopes": scopes })),
        ("delete", "/apis/{}", vec![id], Value::Null),
    ];

    follow_all(&api, steps, |path| path.starts_with("/apis")).await;
}

async fn answers_about_attributes_follow_their_schemas(app: common::App) {
    let api = common::manager(&app).await;
    let new = || json!({ "name": format!("a{}", common::unique()), "description": "See it" });
    let created = post(&api, "/attributes", new()).await;
    let name = created["name"].as_str().unwrap();
    let change = json!({ "description": "See more" });

    let steps: Vec<(&str, &str, Vec<&str>, Value)> = vec![
        ("post", "/attributes", vec![], new()),
        ("get", "/attributes", vec![], Value::Null),
        ("get", "/attributes/{}", vec![name], Value::Null),
        ("patch", "/attributes/{}", vec![name], change),
        ("delete", "/attributes/{}", vec![name], Value::Null),
    ];

    follow_all(&api, steps, |path| path.starts_with("/attributes")).await;
}

async fn answers_about_the_brand_follow_their_schemas(app: common::App) {
    let api = common::manager(&app).await;
    let change = json!({ "primary_color": "#4f46e5" });

    let steps: Vec<(&str, &str, Vec<&str>, Value)> = vec![
        ("get", "/brand", vec![], Value::Null),
        ("patch", "/brand", vec![], change),
        ("get", "/instance", vec![], Value::Null),
        ("get", "/sign-up", vec![], Value::Null),
        ("patch", "/sign-up", vec![], json!({ "mode": "closed" })),
    ];

    follow_all(&api, steps, is_about_the_deployment).await;
}

async fn answers_to_a_user_follow_their_schemas(app: common::App) {
    let server = common::MailServer::start().await;
    let (mut person, scene) = common::signed_in_api(&app, false).await;
    let email = json!({
        "email": scene.person.user.email,
        "current_password": scene.person.password,
    });

    person.router = app.router_with(|builder| builder.mail_server(server.setting()));

    let other = common::session_of(&app.store, &scene.person.user.id).await;
    let other = other.session.id.as_str();
    let password = json!({
        "current_password": scene.person.password,
        "new_password": "a brand new password to use",
    });

    let steps: Vec<(&str, &str, Vec<&str>, Value)> = vec![
        ("get", "/account", vec![], Value::Null),
        ("patch", "/account", vec![], json!({ "name": "Ada" })),
        ("post", "/account/email", vec![], email),
        ("get", "/account/sessions", vec![], Value::Null),
        ("delete", "/account/sessions/{}", vec![other], Value::Null),
        ("post", "/account/password", vec![], password),
        ("delete", "/account/sessions", vec![], Value::Null),
    ];

    let covered = |path: &str| {
        path.starts_with("/account")
            && !is_about_factors(path)
            && !is_about_consents(path)
            && !is_about_providers(path)
            && !path.starts_with("/webhooks")
    };

    follow_all(&person, steps, covered).await;
}

/// Tells whether a path is about second factors. Their steps need the answer of the step
/// before, so they have a test of their own.
fn is_about_factors(path: &str) -> bool {
    path.starts_with("/account/totp")
        || path.starts_with("/account/passkeys")
        || path.starts_with("/users/{}/factors")
}

async fn answers_about_second_factors_follow_their_schemas(app: common::App) {
    let (person, scene) = common::signed_in_api(&app, false).await;
    let proof = json!({ "current_password": scene.person.password });
    let setup = follow(&person, "post", "/account/totp", &[], proof.clone()).await;
    let code = common::totp_code(setup["secret"].as_str().unwrap(), store::now());
    let code = json!({ "code": code });

    follow(&person, "post", "/account/totp/confirm", &[], code).await;
    follow(&person, "post", "/account/totp/remove", &[], proof.clone()).await;

    let path = "/account/passkeys/registrations";
    let registration = follow(&person, "post", path, &[], proof).await;
    let (_, credential) = common::authenticator::Authenticator::register(&registration["options"]);
    let new = json!({
        "registration_id": registration["id"],
        "name": "Laptop",
        "credential": credential,
    });
    let passkey = follow(&person, "post", "/account/passkeys", &[], new).await;
    let ids = [id_of(&passkey)];
    let path = "/account/passkeys/{}";

    follow(&person, "get", "/account/passkeys", &[], Value::Null).await;
    follow(&person, "patch", path, &ids, json!({ "name": "Phone" })).await;

    let user = scene.person.user.id.as_str();
    let api = common::manager(&app).await;
    let factors = follow(&api, "get", "/users/{}/factors", &[user], Value::Null).await;
    let other = common::person(&app.store).await.user;

    common::add_passkey(&app.store, &other, false).await;

    let others = api.get(&format!("/users/{}/factors", other.id)).await;
    let ids_of_other = [other.id.as_str(), id_of(&others["data"][0])];
    let removal = "/users/{}/factors/{}";

    assert_eq!(id_of(&factors["data"][0]), ids[0]);
    follow(&api, "delete", removal, &ids_of_other, Value::Null).await;
    follow(&person, "delete", path, &ids, Value::Null).await;

    let described = contract::operations(&contract::contract());
    let about = described.iter().filter(|one| is_about_factors(&one.path));

    assert_eq!(about.count(), 10, "every operation has to be followed here");
}

async fn problems_follow_their_schema(app: common::App) {
    let contract = contract::contract();
    let schema = &contract["components"]["schemas"]["Problem"];
    let api = common::manager(&app).await;
    let taken = client::Draft::new("Taken", client::Kind::Confidential)
        .id(common::unique_client())
        .grant(client::Grant::ClientCredentials);
    let taken = client::create(&app.store, &taken, store::now())
        .await
        .unwrap()
        .client
        .id;
    let conflict = json!({
        "id": taken,
        "name": "Again",
        "kind": "confidential",
        "grants": ["client_credentials"],
    });

    let requests = [
        ("GET", "/nothing", Value::Null),
        ("PUT", "/users", Value::Null),
        ("POST", "/users", json!({ "mail": "ada@example.com" })),
        ("POST", "/users", json!({ "email": "not an address" })),
        ("GET", "/account", Value::Null),
        ("POST", "/clients", conflict),
    ];

    for (method, path, body) in requests {
        let (_, problem) = api.problem(method, path, body).await;

        contract::check(&contract, schema, &problem, &format!("{method} {path}"));
    }

    let stranger = common::Api {
        router: app.router(),
        token: "nothing good".to_owned(),
    };
    let (_, problem) = stranger.problem("GET", "/users", Value::Null).await;

    contract::check(&contract, schema, &problem, "a token that is not good");
}

/// Tells whether a path is about providers or the accounts at them.
fn is_about_providers(path: &str) -> bool {
    path.contains("/providers") || path.contains("/connections")
}

/// Connects an account at a provider to a user, and returns the id of the connection.
async fn connected(app: &common::App, provider_id: &str, user_id: &str) -> String {
    let id = common::unique();
    let insert = "INSERT INTO connections (id, provider_id, subject, user_id, label, created_at)
        VALUES (?1, ?2, ?1, ?3, 'ada', 1)";
    let parameters = hiqlite::params!(id.clone(), provider_id.to_owned(), user_id.to_owned());

    app.store
        .client()
        .execute(insert, parameters)
        .await
        .unwrap();

    id
}

async fn answers_about_providers_follow_their_schemas(app: common::App) {
    let api = common::manager(&app).await;
    let (person, scene) = common::signed_in_api(&app, false).await;
    let user = scene.person.user.id.as_str();

    // GitHub is asked for nothing when it is added.
    let new = json!({
        "name": "GitHub",
        "kind": "github",
        "client_id": "id",
        "client_secret": "secret",
    });
    let provider = post(&api, "/providers", new.clone()).await;
    let provider = id_of(&provider);
    let first = connected(&app, provider, user).await;
    let second = connected(&app, provider, user).await;
    let start = json!({ "provider_id": provider, "current_password": scene.person.password });

    let is_own = |path: &str| path.starts_with("/account");
    let steps: Vec<(&str, &str, Vec<&str>, Value)> = vec![
        ("get", "/account/providers", vec![], Value::Null),
        ("get", "/account/connections", vec![], Value::Null),
        ("post", "/account/connections", vec![], start),
        (
            "delete",
            "/account/connections/{}",
            vec![&first],
            Value::Null,
        ),
    ];

    follow_all(&person, steps, |path| {
        is_about_providers(path) && is_own(path)
    })
    .await;

    let steps: Vec<(&str, &str, Vec<&str>, Value)> = vec![
        ("get", "/providers", vec![], Value::Null),
        ("post", "/providers", vec![], new),
        ("get", "/providers/{}", vec![provider], Value::Null),
        (
            "patch",
            "/providers/{}",
            vec![provider],
            json!({ "name": "Code" }),
        ),
        ("get", "/users/{}/connections", vec![user], Value::Null),
        (
            "delete",
            "/users/{}/connections/{}",
            vec![user, &second],
            Value::Null,
        ),
        ("delete", "/providers/{}", vec![provider], Value::Null),
    ];

    follow_all(&api, steps, |path| {
        is_about_providers(path) && !is_own(path)
    })
    .await;
}

async fn answers_about_webhooks_follow_their_schemas(app: common::App) {
    let api = common::manager(&app).await;
    // Turned off, and at a name that no server ever has, so nobody is called.
    let new = json!({
        "name": "Chat",
        "address": "https://hooks.invalid/identity",
        "events": ["key_dropped"],
        "enabled": false,
    });
    let created = post(&api, "/webhooks", new.clone()).await;
    let webhook = id_of(&created["webhook"]);

    let steps: Vec<(&str, &str, Vec<&str>, Value)> = vec![
        ("get", "/webhooks", vec![], Value::Null),
        ("post", "/webhooks", vec![], new),
        ("get", "/webhooks/{}", vec![webhook], Value::Null),
        (
            "patch",
            "/webhooks/{}",
            vec![webhook],
            json!({ "name": "Log" }),
        ),
        ("post", "/webhooks/{}/secret", vec![webhook], Value::Null),
        ("post", "/webhooks/{}/test", vec![webhook], Value::Null),
        ("delete", "/webhooks/{}", vec![webhook], Value::Null),
    ];

    follow_all(&api, steps, |path| path.starts_with("/webhooks")).await;
}
