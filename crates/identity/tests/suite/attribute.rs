//! Attributes: defining them, giving them to users, and what each app sees of them.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::attribute;
use identity::client;
use identity::store;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    attribute_is_defined_read_changed_and_deleted,
    unknown_attribute_is_not_found_on_every_route,
    names_with_a_meaning_are_refused,
    name_is_unique_among_attributes_and_scopes,
    there_can_be_fifty,
    values_are_set_changed_and_removed,
    broken_values_change_nothing,
    values_are_only_logged_by_name,
    person_sees_their_own_and_changes_none,
    deleted_attribute_takes_its_values_and_its_scope,
    app_gets_what_its_scope_releases,
    user_without_a_value_has_no_claim,
    attribute_can_go_with_the_profile,
    consent_page_describes_attributes,
];

/// A name that no other test uses.
fn name() -> String {
    format!("a{}", common::unique())
}

async fn define(app: &common::App, name: &str, with_profile: bool) {
    let draft = attribute::Draft {
        name: name.to_owned(),
        description: format!("See {name}"),
        with_profile,
    };

    attribute::create(&app.store, &draft, store::now())
        .await
        .unwrap();
}

async fn give(app: &common::App, user_id: &str, name: &str, value: &str) {
    let changes = attribute::Changes::from([(name.to_owned(), Some(value.to_owned()))]);

    attribute::set(&app.store, user_id, &changes).await.unwrap();
}

async fn sent(api: &common::Api, method: &str, path: &str, body: Value) -> (u16, Value) {
    let response = api.send(method, path, body).await;
    let status = response.status().as_u16();

    (status, common::json(response).await)
}

/// Asserts that a change is refused, and which field is named.
async fn assert_invalid(api: &common::Api, method: &str, path: &str, body: Value, field: &str) {
    let (status, problem) = sent(api, method, path, body).await;

    assert_eq!(status, 422, "{problem}");
    assert_eq!(problem["errors"][0]["field"], field);
}

async fn attribute_is_defined_read_changed_and_deleted(app: common::App) {
    let api = common::manager(&app).await;
    let name = name();
    let path = format!("/attributes/{name}");
    let new = json!({ "name": name, "description": " See your department " });
    let (status, created) = sent(&api, "POST", "/attributes", new).await;

    assert_eq!(status, 201);
    assert_eq!(created["description"], "See your department");
    assert_eq!(created["with_profile"], false);
    assert_eq!(api.get(&path).await, created);

    let list = api.get("/attributes").await;

    assert!(list["data"].as_array().unwrap().contains(&created));
    assert_eq!(list["next"], Value::Null);

    let change = json!({ "description": "See where you work" });
    let (_, changed) = sent(&api, "PATCH", &path, change).await;

    assert_eq!(changed["description"], "See where you work");
    assert_invalid(
        &api,
        "PATCH",
        &path,
        json!({ "description": " " }),
        "description",
    )
    .await;

    let gone = api.send("DELETE", &path, Value::Null).await;

    assert_eq!(gone.status(), http::StatusCode::NO_CONTENT);
    assert_eq!(
        api.send("GET", &path, Value::Null).await.status(),
        http::StatusCode::NOT_FOUND
    );
}

async fn unknown_attribute_is_not_found_on_every_route(app: common::App) {
    let api = common::manager(&app).await;
    let path = format!("/attributes/{}", name());

    for (method, body) in [
        ("GET", Value::Null),
        ("PATCH", json!({ "description": "Nothing" })),
        ("DELETE", Value::Null),
    ] {
        let status = api.send(method, &path, body).await.status();

        assert_eq!(status, http::StatusCode::NOT_FOUND, "{method}");
    }
}

async fn names_with_a_meaning_are_refused(app: common::App) {
    let api = common::manager(&app).await;

    for name in [
        "sub",
        "email",
        "groups",
        "openid",
        "roles",
        "permissions",
        "entitlements",
        "identity:x",
        "act",
        "1st",
        "two words",
        "",
    ] {
        let new = json!({ "name": name, "description": "See it" });

        assert_invalid(&api, "POST", "/attributes", new, "name").await;
    }

    assert!(attribute::check_name("preferred_username").is_ok());
}

async fn name_is_unique_among_attributes_and_scopes(app: common::App) {
    let api = common::manager(&app).await;
    let (name, scope) = (name(), name());

    define(&app, &name, false).await;

    let orders = |scope: &str| {
        json!({
            "identifier": format!("https://{}.example.com", common::unique()),
            "name": "Orders",
            "scopes": [{ "name": scope, "description": "See your orders" }],
        })
    };

    let place = "scopes/0/name";

    assert_invalid(&api, "POST", "/apis", orders(&name), place).await;
    assert_eq!(sent(&api, "POST", "/apis", orders(&scope)).await.0, 201);

    for taken in [name, scope] {
        let new = json!({ "name": taken, "description": "See it" });

        assert_eq!(sent(&api, "POST", "/attributes", new).await.0, 409);
    }
}

async fn there_can_be_fifty(_: common::App) {
    // The others in the shared store would count.
    let (app, _directory) = common::App::private().await;

    for index in 0..attribute::MAX_ATTRIBUTES {
        define(&app, &format!("a{index}"), false).await;
    }

    let draft = attribute::Draft {
        name: "last".to_owned(),
        description: "See it".to_owned(),
        with_profile: false,
    };
    let refused = attribute::create(&app.store, &draft, store::now()).await;

    assert!(matches!(refused, Err(attribute::Error::TooMany)));
}

async fn values_are_set_changed_and_removed(app: common::App) {
    let api = common::manager(&app).await;
    let (one, other) = (name(), name());

    define(&app, &one, false).await;
    define(&app, &other, true).await;

    let new = json!({
        "email": common::unique_email(),
        "attributes": { one.clone(): "Sales", other.clone(): "Ada" },
    });
    let (status, created) = sent(&api, "POST", "/users", new).await;
    let path = format!("/users/{}", created["id"].as_str().unwrap());

    assert_eq!(status, 201);
    assert_eq!(
        created["attributes"],
        json!({ one.clone(): "Sales", other.clone(): "Ada" })
    );

    let change = json!({ "attributes": { one.clone(): "Research", other.clone(): null } });
    let (_, changed) = sent(&api, "PATCH", &path, change).await;

    assert_eq!(changed["attributes"], json!({ one.clone(): "Research" }));

    // A change that names none leaves them.
    let (_, changed) = sent(&api, "PATCH", &path, json!({ "name": "Ada" })).await;

    assert_eq!(changed["attributes"], json!({ one: "Research" }));
    assert_eq!(api.get(&path).await, changed);

    attribute::delete(&app.store, &other).await.unwrap();
}

async fn broken_values_change_nothing(app: common::App) {
    let api = common::manager(&app).await;
    let name = name();
    let person = common::person(&app.store).await;
    let path = format!("/users/{}", person.user.id);
    let place = format!("attributes/{name}");

    define(&app, &name, false).await;

    for value in [String::new(), "x".repeat(1025), "two\nlines".to_owned()] {
        let change = json!({ "name": "Changed", "attributes": { name.clone(): value } });

        assert_invalid(&api, "PATCH", &path, change, &place).await;
    }

    let unknown = json!({ "name": "Changed", "attributes": { "nothing": "x" } });

    assert_invalid(&api, "PATCH", &path, unknown, "attributes/nothing").await;

    let email = common::unique_email();
    let new = json!({ "email": email, "attributes": { "nothing": "x" } });

    assert_invalid(&api, "POST", "/users", new, "attributes/nothing").await;
    assert_ne!(api.get(&path).await["name"], "Changed");

    let found = api.get(&format!("/users?search={email}")).await;

    assert_eq!(found["data"], json!([]));
}

async fn values_are_only_logged_by_name(app: common::App) {
    let api = common::manager(&app).await;
    let name = name();
    let person = common::person(&app.store).await;
    let path = format!("/users/{}", person.user.id);

    define(&app, &name, false).await;

    let change = json!({ "attributes": { name.clone(): "a secret value" } });

    sent(&api, "PATCH", &path, change).await;

    let events = api
        .get(&format!("/events?subject={}", person.user.id))
        .await;
    let event = &events["data"][0];

    assert_eq!(event["kind"], "user_updated");
    assert_eq!(event["details"]["attributes"], json!([name]));
    assert!(!events.to_string().contains("a secret value"));
}

async fn person_sees_their_own_and_changes_none(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let name = name();

    define(&app, &name, false).await;
    give(&app, &scene.person.user.id, &name, "Sales").await;

    let account = api.get("/account").await;

    assert_eq!(account["attributes"], json!({ name.clone(): "Sales" }));

    let change = json!({ "attributes": { name: "Board" } });
    let response = api.send("PATCH", "/account", change).await;

    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
}

/// Lets a client ask for more scopes.
async fn allow(app: &common::App, client: &client::Client, more: &[&str]) {
    let mut scopes = client.scopes.clone();

    scopes.extend(more.iter().map(|&scope| scope.to_owned()));

    let changes = client::Changes {
        scopes: Some(scopes),
        ..client::Changes::default()
    };

    client::update(&app.store, &client.id, &changes, store::now())
        .await
        .unwrap()
        .unwrap();
}

/// A login of somebody with a value for an attribute, in an app that may ask for its scope.
async fn login(
    app: &common::App,
    attribute: &str,
    value: Option<&str>,
    scope: &str,
) -> (common::Scene, Value) {
    let created = common::web_client(&app.store).await;
    let (mut browser, person) = common::signed_in_browser(app).await;
    let pkce = common::pkce();

    if scope.contains(attribute) {
        allow(app, &created.client, &[attribute]).await;
    }

    if let Some(value) = value {
        give(app, &person.user.id, attribute, value).await;
    }

    let id = &created.client.id;
    let code = common::code_for(&mut browser, id, &pkce.challenge, &[("scope", scope)]).await;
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

/// The claims of the ID token and of `UserInfo`, which always say the same.
async fn claims(app: &common::App, tokens: &Value, name: &str) -> Value {
    let id = common::jwt_part(tokens["id_token"].as_str().unwrap(), 1);
    let access = tokens["access_token"].as_str().unwrap();
    let request = http::Request::get("/oauth/userinfo")
        .header("authorization", format!("Bearer {access}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let info = common::json(common::send(&app.router(), request).await).await;

    assert_eq!(id[name], info[name]);
    assert_eq!(common::jwt_part(access, 1)[name], Value::Null);

    id[name].clone()
}

async fn refreshed(app: &common::App, scene: &common::Scene, tokens: &Value) -> Value {
    let token = tokens["refresh_token"].as_str().unwrap();
    let fields = [("grant_type", "refresh_token"), ("refresh_token", token)];

    common::json(common::token_request(app, scene, &fields).await).await
}

async fn deleted_attribute_takes_its_values_and_its_scope(app: common::App) {
    let name = name();

    define(&app, &name, false).await;

    let scope = format!("openid {name}");
    let (scene, tokens) = login(&app, &name, Some("Sales"), &scope).await;

    assert!(attribute::delete(&app.store, &name).await.unwrap());

    let again = refreshed(&app, &scene, &tokens).await;

    assert_eq!(again["scope"], "openid");
    assert_eq!(claims(&app, &again, &name).await, Value::Null);

    // One with the same name starts with nothing.
    define(&app, &name, false).await;

    let client = client::find(&app.store, &scene.client.id).await.unwrap();
    let values = attribute::of_users(&app.store, &[&scene.person.user.id]).await;

    assert!(!client.unwrap().allows_scope(&name));
    assert!(values.unwrap().is_empty());
}

async fn app_gets_what_its_scope_releases(app: common::App) {
    let name = name();

    define(&app, &name, false).await;

    let scope = format!("openid {name}");
    let (scene, tokens) = login(&app, &name, Some("Sales"), &scope).await;

    assert_eq!(tokens["scope"], scope);
    assert_eq!(claims(&app, &tokens, &name).await, "Sales");

    give(&app, &scene.person.user.id, &name, "Research").await;

    let again = refreshed(&app, &scene, &tokens).await;

    assert_eq!(claims(&app, &again, &name).await, "Research");

    // Without the scope the app learns nothing, not with `profile` either.
    let (_, tokens) = login(&app, &name, Some("Sales"), "openid profile").await;

    assert_eq!(claims(&app, &tokens, &name).await, Value::Null);
}

async fn user_without_a_value_has_no_claim(app: common::App) {
    let name = name();

    define(&app, &name, false).await;

    let (_, tokens) = login(&app, &name, None, &format!("openid {name}")).await;
    let id = common::jwt_part(tokens["id_token"].as_str().unwrap(), 1);

    assert!(!id.as_object().unwrap().contains_key(&name));
}

async fn attribute_can_go_with_the_profile(app: common::App) {
    let name = name();

    define(&app, &name, true).await;

    let (scene, tokens) = login(&app, &name, Some("Ada"), "openid profile").await;

    assert_eq!(claims(&app, &tokens, &name).await, "Ada");

    let (_, tokens) = login(&app, &name, Some("Ada"), "openid").await;

    assert_eq!(claims(&app, &tokens, &name).await, Value::Null);

    // It has no scope of its own.
    let changes = client::Changes {
        scopes: Some(vec![name.clone()]),
        ..client::Changes::default()
    };
    let refused = client::update(&app.store, &scene.client.id, &changes, store::now()).await;

    assert!(matches!(refused, Err(client::Error::UnknownScope(_))));

    attribute::delete(&app.store, &name).await.unwrap();
}

async fn consent_page_describes_attributes(app: common::App) {
    let (alone, with_profile) = (name(), name());
    let created = common::web_client(&app.store).await;
    let (mut browser, person) = common::signed_in_browser(&app).await;

    define(&app, &alone, false).await;
    define(&app, &with_profile, true).await;
    allow(&app, &created.client, &[&alone]).await;

    let changes = client::Changes {
        trusted: Some(false),
        ..client::Changes::default()
    };

    client::update(&app.store, &created.client.id, &changes, store::now())
        .await
        .unwrap();

    let scope = format!("openid profile {alone}");
    let more = [("scope", scope.as_str())];
    let request = common::authorize_url(&created.client.id, &common::pkce().challenge, &more);
    let response = browser.get(&request).await;
    let location = response.headers()["location"].to_str().unwrap().to_owned();
    let page = common::text(browser.get(&location).await).await;
    let data = common::page_data(&page);
    let scopes = data["scopes"].as_array().unwrap();

    assert!(scopes.contains(&json!(format!("See {alone}"))));
    assert!(scopes.contains(&json!(format!("See {with_profile}"))));

    let fields = [
        ("csrf", data["csrf"].as_str().unwrap()),
        ("return_to", data["return_to"].as_str().unwrap()),
        ("decision", "approve"),
    ];

    browser.post("/consent", &fields).await;

    let page = store::Page::first(10);
    let approved = identity::consent::list(&app.store, &person.user.id, &page)
        .await
        .unwrap();
    let mine = approved[0].scopes.iter().find(|scope| scope.name == alone);

    assert_eq!(mine.unwrap().description, format!("See {alone}"));

    attribute::delete(&app.store, &with_profile).await.unwrap();
}
