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
use identity::store;
use serde_json::Value;
use serde_json::json;

mod common;

harness![
    every_route_of_the_server_is_in_the_contract,
    every_route_of_the_contract_is_on_the_server,
    every_example_body_is_read,
    examples_follow_their_own_schemas,
    answers_to_an_administrator_follow_their_schemas,
    answers_to_a_user_follow_their_schemas,
    problems_follow_their_schema,
];

/// The contract the server carries.
const CONTRACT: &str = include_str!("../assets/openapi.json");

/// The paths of the contract that no handler serves yet. Take a path away with the handler
/// that serves it: a path that is here and is served fails the tests.
const NOT_BUILT_YET: [&str; 8] = [
    "/users/{}/factors",
    "/users/{}/factors/{}",
    "/account/totp",
    "/account/totp/confirm",
    "/account/totp/remove",
    "/account/passkeys",
    "/account/passkeys/registrations",
    "/account/passkeys/{}",
];

/// The methods an operation can have.
const METHODS: [&str; 5] = ["get", "put", "post", "patch", "delete"];

/// One operation of the contract.
struct Operation {
    /// The path with `{}` for every parameter, whatever its name.
    path: String,

    /// The method, in lower case.
    method: &'static str,

    /// What the contract says about it.
    definition: Value,
}

/// Replaces the name of every parameter in a path with nothing.
fn anonymous(path: &str) -> String {
    let segments = path.split('/').map(|segment| {
        if segment.starts_with('{') {
            "{}"
        } else {
            segment
        }
    });

    segments.collect::<Vec<_>>().join("/")
}

/// Reads the contract.
fn contract() -> Value {
    serde_json::from_str(CONTRACT).unwrap()
}

/// Returns every operation of the contract that is built.
fn operations(contract: &Value) -> Vec<Operation> {
    let mut found = Vec::new();

    for (path, item) in contract["paths"].as_object().unwrap() {
        let path = anonymous(path);

        for method in METHODS {
            if let Some(definition) = item.get(method) {
                found.push(Operation {
                    path: path.clone(),
                    method,
                    definition: definition.clone(),
                });
            }
        }
    }

    found.retain(|operation| !NOT_BUILT_YET.contains(&operation.path.as_str()));

    found
}

/// Follows a `$ref` to what it names.
fn resolve<'a>(contract: &'a Value, value: &'a Value) -> &'a Value {
    match value["$ref"].as_str() {
        Some(reference) => contract.pointer(reference.trim_start_matches('#')).unwrap(),
        None => value,
    }
}

/// Returns the paths the handlers are registered under, read from the source: a router does
/// not tell its routes.
fn paths_in_the_source() -> BTreeSet<String> {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let children = std::fs::read_dir(source.join("api")).unwrap();
    let files = children
        .map(|entry| entry.unwrap().path())
        .chain([source.join("api.rs")]);
    let mut paths = BTreeSet::new();

    for file in files {
        let text = std::fs::read_to_string(file).unwrap();

        for call in text.split(".route(").skip(1) {
            let literal = call.trim_start().strip_prefix('"');
            let path = literal.and_then(|rest| rest.split('"').next());

            paths.insert(anonymous(
                path.expect("a route is registered under a literal"),
            ));
        }
    }

    paths
}

async fn every_route_of_the_server_is_in_the_contract(_app: common::App) {
    let contract = contract();
    let described = contract["paths"].as_object().unwrap().keys();
    let mut described: BTreeSet<String> = described.map(|path| anonymous(path)).collect();
    let built = paths_in_the_source();

    for path in NOT_BUILT_YET {
        assert!(
            described.remove(path),
            "{path} is on the list of paths to build and not in the contract"
        );
        assert!(
            !built.contains(path),
            "{path} is built, so take it off the list"
        );
    }

    assert_eq!(built, described);
}

async fn every_route_of_the_contract_is_on_the_server(app: common::App) {
    let contract = contract();
    let router = app.router();
    let mut allowed: std::collections::BTreeMap<String, BTreeSet<String>> =
        std::collections::BTreeMap::new();

    for operation in operations(&contract) {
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

async fn every_example_body_is_read(app: common::App) {
    let contract = contract();
    let manager = common::manager(&app).await;
    let mut read = 0;

    for operation in operations(&contract) {
        let schema = &operation.definition["requestBody"]["content"]["application/json"]["schema"];

        if schema.is_null() {
            continue;
        }

        let example = resolve(&contract, schema)["example"].clone();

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

/// Tells whether a value has one of the types a schema names.
fn has_type(schema: &Value, value: &Value) -> bool {
    let is = |name: &str| match name {
        "null" => value.is_null(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        other => panic!("the contract uses the type {other}, which this test does not know"),
    };

    match &schema["type"] {
        Value::String(name) => is(name),
        Value::Array(names) => names.iter().any(|name| is(name.as_str().unwrap())),
        _ => true,
    }
}

/// Holds a value against a schema: the types, the enumerations, that every required field is
/// there, and that no field is there that the schema does not name.
fn check(contract: &Value, schema: &Value, value: &Value, place: &str) {
    let schema = resolve(contract, schema);

    assert!(has_type(schema, value), "{place} is {value}");

    if let Some(values) = schema["enum"].as_array() {
        assert!(values.contains(value), "{place} is {value}");
    }

    if let Some(entries) = value.as_array() {
        for (index, entry) in entries.iter().enumerate() {
            check(
                contract,
                &schema["items"],
                entry,
                &format!("{place}/{index}"),
            );
        }
    }

    let Some(fields) = value.as_object() else {
        return;
    };

    for required in schema["required"].as_array().into_iter().flatten() {
        let name = required.as_str().unwrap();

        assert!(fields.contains_key(name), "{place} has no {name}");
    }

    let Some(properties) = schema["properties"].as_object() else {
        return;
    };

    for (name, field) in fields {
        let known = properties.get(name);

        check(
            contract,
            known.unwrap_or_else(|| panic!("{place} has {name}, which the contract does not")),
            field,
            &format!("{place}/{name}"),
        );
    }
}

async fn examples_follow_their_own_schemas(_app: common::App) {
    let contract = contract();

    for (name, schema) in contract["components"]["schemas"].as_object().unwrap() {
        if let Some(example) = schema.get("example") {
            check(&contract, schema, example, name);
        }
    }
}

/// Sends a request and holds the answer against the contract. `path` has `{}` where the
/// contract has a parameter, and `ids` fill them in. Returns the answer.
async fn follow(api: &common::Api, method: &str, path: &str, ids: &[&str], body: Value) -> Value {
    let contract = contract();
    let operations = operations(&contract);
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

    check(&contract, schema, &answer, &format!("{method} {path}"));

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

/// Follows one step after the other, and checks that together they are every operation of the
/// contract whose path is `covered`. So one that is added there has to be added here too.
async fn follow_all(
    api: &common::Api,
    steps: Vec<(&str, &str, Vec<&str>, Value)>,
    covered: impl Fn(&str) -> bool,
) {
    let contract = contract();
    let operations = operations(&contract);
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
    let new = json!({
        "name": "Wiki",
        "kind": "confidential",
        "redirect_uris": ["https://wiki.example.com/callback"],
        "scopes": ["openid"],
        "grants": ["authorization_code"],
    });
    let client = post(&api, "/clients", new).await;
    let client = id_of(&client["client"]);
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
        (
            "post",
            "/clients",
            vec![],
            json!({ "name": "App", "kind": "confidential", "grants": ["client_credentials"] }),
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
        ("get", "/clients", vec![], nothing.clone()),
        ("get", "/clients/{}", vec![client], nothing.clone()),
        (
            "patch",
            "/clients/{}",
            vec![client],
            json!({ "trusted": true }),
        ),
        ("post", "/clients/{}/secret", vec![client], nothing.clone()),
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
        ("delete", "/clients/{}", vec![client], nothing.clone()),
        (
            "delete",
            "/users/{}/sessions/{}",
            vec![user, &session],
            nothing.clone(),
        ),
        ("delete", "/users/{}/sessions", vec![user], nothing.clone()),
        ("delete", "/users/{}", vec![user], nothing.clone()),
    ];

    follow_all(&api, steps, |path| !path.starts_with("/account")).await;
}

async fn answers_to_a_user_follow_their_schemas(app: common::App) {
    let (person, scene) = common::signed_in_api(&app, false).await;
    let other = common::session_of(&app.store, &scene.person.user.id).await;
    let other = other.session.id.as_str();
    let password = json!({
        "current_password": scene.person.password,
        "new_password": "a brand new password to use",
    });

    let steps: Vec<(&str, &str, Vec<&str>, Value)> = vec![
        ("get", "/account", vec![], Value::Null),
        ("patch", "/account", vec![], json!({ "name": "Ada" })),
        ("get", "/account/sessions", vec![], Value::Null),
        ("delete", "/account/sessions/{}", vec![other], Value::Null),
        ("post", "/account/password", vec![], password),
        ("delete", "/account/sessions", vec![], Value::Null),
    ];

    follow_all(&person, steps, |path| path.starts_with("/account")).await;
}

async fn problems_follow_their_schema(app: common::App) {
    let contract = contract();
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

        check(&contract, schema, &problem, &format!("{method} {path}"));
    }

    let stranger = common::Api {
        router: app.router(),
        token: "nothing good".to_owned(),
    };
    let (_, problem) = stranger.problem("GET", "/users", Value::Null).await;

    check(&contract, schema, &problem, "a token that is not good");
}
