//! The APIs of the deployment: their scopes, and the tokens that are for one of them alone.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::client;
use identity::resource;
use identity::store;
use identity::user;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    api_is_registered_read_changed_and_deleted,
    unknown_api_is_not_found_on_every_route,
    broken_rules_name_their_field,
    identifier_that_is_taken_is_a_conflict,
    deleted_scope_is_taken_from_every_client,
    client_is_only_registered_for_scopes_that_exist,
    token_is_for_the_api_of_its_scopes,
    token_without_an_api_is_for_identity,
    resource_names_the_api,
    targets_that_make_no_sense_are_refused,
    openid_is_only_needed_without_an_api,
    login_stays_with_its_api,
    login_ends_with_its_api,
    each_person_gets_what_their_groups_allow,
    leaving_a_group_takes_the_scope_and_joining_waits_for_a_login,
    scope_whose_last_group_is_deleted_is_held_by_nobody,
    machine_gets_a_token_for_one_api,
    machine_with_two_apis_has_to_choose,
    token_for_an_api_opens_nothing_here,
    introspection_knows_the_api_and_what_still_holds,
    consent_page_describes_the_scopes_of_the_api,
    consent_is_asked_also_when_nothing_is_left_to_grant,
    api_names_the_client_that_speaks_for_it,
];

/// An API with a scope for everyone and one for the members of a group.
struct Orders {
    api: resource::Api,
    group: user::Group,
    read: String,
    refund: String,
}

/// Makes a scope for everyone, or for the members of some groups.
fn scope(name: &str, groups: Option<Vec<String>>) -> resource::Scope {
    resource::Scope {
        name: name.to_owned(),
        description: format!("Use {name}"),
        groups,
    }
}

/// Registers an API with an address of its own.
async fn register(app: &common::App, scopes: Vec<resource::Scope>) -> resource::Api {
    let draft = resource::Draft {
        identifier: format!("https://{}.example.com", common::unique()),
        name: "Orders".to_owned(),
        scopes,
        client_id: None,
        allows_unregistered: false,
    };

    resource::create(&app.store, "http://localhost:8080", &draft, store::now())
        .await
        .unwrap()
}

/// Registers an API with two scopes and a group with nobody in it.
async fn orders(app: &common::App) -> Orders {
    let group = user::create_group(&app.store, &common::unique(), store::now())
        .await
        .unwrap();
    let read = format!("{}:read", common::unique());
    let refund = format!("{}:refund", common::unique());
    let scopes = vec![
        scope(&read, None),
        scope(&refund, Some(vec![group.id.clone()])),
    ];

    Orders {
        api: register(app, scopes).await,
        group,
        read,
        refund,
    }
}

/// Registers a trusted app that may ask for the built-in scopes and for `scopes`.
async fn app_with(app: &common::App, scopes: &[&str]) -> client::Created {
    let draft = identity::oauth::SCOPES
        .iter()
        .chain(scopes)
        .fold(
            client::Draft::new("Shop", client::Kind::Confidential),
            |draft, scope| draft.scope(*scope),
        )
        .redirect_uri(common::REDIRECT_URI)
        .grant(client::Grant::AuthorizationCode)
        .grant(client::Grant::RefreshToken)
        .trusted(true);

    client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
}

/// Signs a new user in to a client and brings the login to its code.
async fn scene(
    app: &common::App,
    created: &client::Created,
    more: &[(&str, &str)],
) -> common::Scene {
    let (browser, person) = common::signed_in_browser(app).await;

    scene_of(app, created, browser, person, more).await
}

/// Brings a login of somebody who is signed in to its code.
async fn scene_of(
    _app: &common::App,
    created: &client::Created,
    mut browser: common::Browser,
    person: common::Person,
    more: &[(&str, &str)],
) -> common::Scene {
    let pkce = common::pkce();
    let code = common::code_for(&mut browser, &created.client.id, &pkce.challenge, more).await;

    common::Scene {
        client: created.client.clone(),
        secret: created.secret.as_ref().unwrap().expose().to_owned(),
        person,
        browser,
        pkce,
        code,
    }
}

/// Sends a refresh request of a scene, with more fields.
async fn refresh(
    app: &common::App,
    scene: &common::Scene,
    tokens: &Value,
    more: &[(&str, &str)],
) -> http::Response<axum::body::Body> {
    let token = tokens["refresh_token"].as_str().unwrap();
    let mut fields = vec![("grant_type", "refresh_token"), ("refresh_token", token)];

    fields.extend(more);

    common::token_request(app, scene, &fields).await
}

/// Returns the claims of the access token in an answer.
fn access(tokens: &Value) -> Value {
    common::jwt_part(tokens["access_token"].as_str().unwrap(), 1)
}

/// Asserts that an answer of the token endpoint is this error.
async fn assert_error(response: http::Response<axum::body::Body>, error: &str) {
    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
    assert_eq!(common::json(response).await["error"], error);
}

/// Sends a request for a token with nobody signed in.
async fn machine_token(
    app: &common::App,
    machine: &client::Created,
    more: &[(&str, &str)],
) -> http::Response<axum::body::Body> {
    let secret = machine.secret.as_ref().unwrap();
    let auth = common::ClientAuth::Basic(&machine.client.id, secret.expose());
    let mut fields = vec![("grant_type", "client_credentials")];

    fields.extend(more);

    common::post_form(&app.router(), "/oauth/token", &auth, &fields).await
}

/// Registers a client that acts for itself, with these scopes.
async fn machine_with(app: &common::App, scopes: &[&str]) -> client::Created {
    let draft = scopes
        .iter()
        .fold(
            client::Draft::new("Job", client::Kind::Confidential),
            |draft, scope| draft.scope(*scope),
        )
        .grant(client::Grant::ClientCredentials);

    client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
}

/// Asks introspection about a token, as the client of a scene.
async fn verdict(app: &common::App, scene: &common::Scene, token: &Value) -> Value {
    let auth = common::ClientAuth::Basic(&scene.client.id, &scene.secret);
    let fields = [("token", token.as_str().unwrap())];
    let response = common::post_form(&app.router(), "/oauth/introspect", &auth, &fields).await;

    common::json(response).await
}

/// Puts the user of a scene in the group of an API.
async fn join(app: &common::App, group: &user::Group, user_id: &str) {
    user::add_member(&app.store, &group.name, user_id, store::now())
        .await
        .unwrap();
}

async fn api_is_registered_read_changed_and_deleted(app: common::App) {
    let api = common::manager(&app).await;
    let name = common::unique();
    let (read, write) = (format!("{name}:read"), format!("{name}:write"));
    let body = json!({
        "identifier": format!("https://{name}.example.com/"),
        "name": " Orders ",
        "scopes": [
            { "name": write, "description": "Change your orders", "groups": [] },
            { "name": read, "description": "See your orders" },
        ],
    });
    let response = api.send("POST", "/apis", body.clone()).await;

    assert_eq!(response.status(), http::StatusCode::CREATED);

    let created = common::json(response).await;
    let path = format!("/apis/{}", created["id"].as_str().unwrap());

    assert_eq!(created["identifier"], body["identifier"]);
    assert_eq!(created["name"], "Orders");
    assert_eq!(
        created["scopes"],
        json!([
            { "name": read, "description": "See your orders", "groups": null },
            { "name": write, "description": "Change your orders", "groups": [] },
        ])
    );
    assert_eq!(api.get(&path).await, created);

    let list = api.get("/apis?limit=200").await;
    let is_there = |entry: &Value| entry["id"] == created["id"];

    assert!(list["data"].as_array().unwrap().iter().any(is_there) || list["next"].is_string());

    // The name alone leaves the scopes.
    let renamed = common::json(api.send("PATCH", &path, json!({ "name": "Shop" })).await).await;

    assert_eq!(renamed["name"], "Shop");
    assert_eq!(renamed["scopes"], created["scopes"]);

    let scopes = json!([{ "name": read, "description": "Look at orders", "groups": null }]);
    let changed = api.send("PATCH", &path, json!({ "scopes": scopes })).await;

    assert_eq!(common::json(changed).await["scopes"], scopes);
    assert_eq!(api.get(&path).await["scopes"], scopes);

    let deleted = api.send("DELETE", &path, Value::Null).await;

    assert_eq!(deleted.status(), http::StatusCode::NO_CONTENT);
    assert_eq!(api.problem("GET", &path, Value::Null).await.0, "not-found");
}

async fn unknown_api_is_not_found_on_every_route(app: common::App) {
    let api = common::manager(&app).await;

    for (method, body) in [
        ("GET", Value::Null),
        ("PATCH", json!({ "name": "A" })),
        (
            "PATCH",
            json!({ "scopes": [{ "name": common::unique(), "description": "A" }] }),
        ),
        ("DELETE", Value::Null),
    ] {
        assert_eq!(
            api.problem(method, "/apis/nothing", body).await.0,
            "not-found"
        );
    }
}

async fn broken_rules_name_their_field(app: common::App) {
    let api = common::manager(&app).await;
    let taken = orders(&app).await.read;
    let free = common::unique();
    let good = json!({ "name": free, "description": "A" });
    let address = format!("https://{free}.example.com");
    let of = |identifier: &str, scopes: Value| json!({ "identifier": identifier, "name": "A", "scopes": scopes });
    let named = |name: &str| {
        of(
            &address,
            json!([good, { "name": name, "description": "A" }]),
        )
    };

    for (body, field) in [
        (of("orders", json!([])), "identifier"),
        (of("https://a.example.com/#b", json!([])), "identifier"),
        (of("http://localhost:8080", json!([])), "identifier"),
        (of("http://localhost:8080/", json!([])), "identifier"),
        (named("openid"), "scopes/1/name"),
        (named("phone"), "scopes/1/name"),
        (named("identity:other"), "scopes/1/name"),
        (named("with space"), "scopes/1/name"),
        (named(&free), "scopes/1/name"),
        (named(&taken), "scopes/1/name"),
        (
            of(&address, json!([{ "name": free, "description": " " }])),
            "scopes/0/description",
        ),
        (
            of(
                &address,
                json!([good, { "name": "b", "description": "A", "groups": ["nothing"] }]),
            ),
            "scopes/1/groups/0",
        ),
        (
            json!({ "identifier": address, "name": "", "scopes": [] }),
            "name",
        ),
    ] {
        let (kind, problem) = api.problem("POST", "/apis", body).await;

        assert_eq!(kind, "invalid", "{field}");
        assert_eq!(problem["errors"][0]["field"], field, "{problem}");
    }
}

async fn identifier_that_is_taken_is_a_conflict(app: common::App) {
    let api = common::manager(&app).await;
    let orders = orders(&app).await;
    let body = json!({ "identifier": orders.api.identifier, "name": "Copy" });

    assert_eq!(api.problem("POST", "/apis", body).await.0, "conflict");
}

async fn deleted_scope_is_taken_from_every_client(app: common::App) {
    let orders = orders(&app).await;
    // A name that starts like the deleted one is another scope.
    let longer = format!("{}:all", orders.read);
    let kept = register(&app, vec![scope(&longer, None)]).await;
    let created = app_with(&app, &[&orders.read, &longer]).await;
    let machine = machine_with(&app, &[&orders.read]).await;
    let changes = resource::Changes {
        scopes: Some(Vec::new()),
        ..resource::Changes::default()
    };

    resource::update(&app.store, &orders.api.id, &changes, store::now())
        .await
        .unwrap()
        .unwrap();

    let after = |id: String| {
        let store = app.store.clone();

        async move { client::find(&store, &id).await.unwrap().unwrap().scopes }
    };
    let mut expected = identity::oauth::SCOPES.map(str::to_owned).to_vec();

    expected.push(longer);

    assert_eq!(after(created.client.id.clone()).await, expected);
    assert_eq!(after(machine.client.id).await, Vec::<String>::new());

    // Deleting the API does the same, and people still sign in.
    resource::delete(&app.store, &kept.id).await.unwrap();

    let scene = scene(&app, &created, &[]).await;

    assert!(common::tokens_of(&app, &scene).await["id_token"].is_string());
}

async fn client_is_only_registered_for_scopes_that_exist(app: common::App) {
    let api = common::manager(&app).await;
    let orders = orders(&app).await;
    let body = json!({
        "name": "Job",
        "kind": "confidential",
        "grants": ["client_credentials"],
        "scopes": ["identity:manage", orders.read, "orders:nothing"],
    });
    let (kind, problem) = api.problem("POST", "/clients", body).await;

    assert_eq!(kind, "invalid");
    assert_eq!(problem["errors"][0]["field"], "scopes/2");
}

async fn token_is_for_the_api_of_its_scopes(app: common::App) {
    let orders = orders(&app).await;
    let created = app_with(&app, &[&orders.read]).await;
    let asked = format!("openid groups {}", orders.read);
    let scene = scene(&app, &created, &[("scope", &asked)]).await;

    join(&app, &orders.group, &scene.person.user.id).await;

    let tokens = common::tokens_of(&app, &scene).await;
    let claims = access(&tokens);

    assert_eq!(tokens["scope"], asked);
    assert_eq!(claims["aud"], orders.api.identifier);
    assert_eq!(claims["scope"], orders.read);
    assert_eq!(claims["groups"], json!([orders.group.name]));

    let id = common::jwt_part(tokens["id_token"].as_str().unwrap(), 1);

    assert_eq!(id["aud"], created.client.id);
    assert_eq!(id["groups"], json!([orders.group.name]));
}

async fn token_without_an_api_is_for_identity(app: common::App) {
    let scene = common::scene_with(&app, &[("scope", "openid groups")]).await;
    let claims = access(&common::tokens_of(&app, &scene).await);

    assert_eq!(claims["aud"], "http://localhost:8080");
    assert_eq!(claims["scope"], "openid groups");
    assert!(claims.get("groups").is_none());
}

async fn resource_names_the_api(app: common::App) {
    let orders = orders(&app).await;
    let created = app_with(&app, &[&orders.read]).await;
    let more = [("scope", "openid"), ("resource", &orders.api.identifier)];
    let scene = scene(&app, &created, &more).await;
    let tokens = common::tokens_of(&app, &scene).await;

    assert_eq!(access(&tokens)["aud"], orders.api.identifier);
    assert_eq!(access(&tokens)["scope"], "");

    // Naming Identity is the same as naming nothing.
    let own = [("resource", "http://localhost:8080")];
    let (browser, person) = common::signed_in_browser(&app).await;
    let scene = scene_of(&app, &created, browser, person, &own).await;
    let tokens = common::tokens_of(&app, &scene).await;

    assert_eq!(access(&tokens)["aud"], "http://localhost:8080");
}

async fn targets_that_make_no_sense_are_refused(app: common::App) {
    let (one, two) = (orders(&app).await, orders(&app).await);
    let created = app_with(
        &app,
        &[&one.read, &two.read, identity::oauth::ACCOUNT_SCOPE],
    )
    .await;
    let stranger = orders(&app).await.api.identifier;
    let both = format!("openid {} {}", one.read, two.read);
    let ours = format!("openid {} identity:account", one.read);
    let first = format!("openid {}", one.read);
    let (mut browser, _) = common::signed_in_browser(&app).await;
    let challenge = common::pkce().challenge;

    for more in [
        vec![("scope", both.as_str())],
        vec![("scope", ours.as_str())],
        vec![("scope", first.as_str()), ("resource", &two.api.identifier)],
        vec![
            ("scope", first.as_str()),
            ("resource", "http://localhost:8080"),
        ],
        vec![
            ("scope", "openid"),
            ("resource", "https://nothing.example.com"),
        ],
        vec![("scope", "openid"), ("resource", &stranger)],
    ] {
        let url = common::authorize_url(&created.client.id, &challenge, &more);
        let answer = common::location_query(&browser.get(&url).await);

        assert_eq!(answer["error"], "invalid_target", "{more:?}");
    }

    let url = common::authorize_url(&created.client.id, &challenge, &[]);
    let resource = common::percent_encode(&one.api.identifier);
    let twice = format!("{url}&resource={resource}&resource={resource}");
    let answer = common::location_query(&browser.get(&twice).await);

    assert_eq!(answer["error"], "invalid_target");
}

async fn openid_is_only_needed_without_an_api(app: common::App) {
    let orders = orders(&app).await;
    let created = app_with(&app, &[&orders.read]).await;
    let scene = scene(&app, &created, &[("scope", &orders.read)]).await;
    let tokens = common::tokens_of(&app, &scene).await;

    assert!(tokens.get("id_token").is_none());
    assert_eq!(tokens["scope"], orders.read);
    assert_eq!(access(&tokens)["sub"], scene.person.user.id);

    let refreshed = common::json(refresh(&app, &scene, &tokens, &[]).await).await;

    assert!(refreshed.get("id_token").is_none());
    assert_eq!(access(&refreshed)["aud"], orders.api.identifier);
}

async fn login_stays_with_its_api(app: common::App) {
    let (one, two) = (orders(&app).await, orders(&app).await);
    let created = app_with(&app, &[&one.read, &two.read]).await;
    let asked = format!("openid {}", one.read);
    let scene = scene(&app, &created, &[("scope", &asked)]).await;
    let tokens = common::tokens_of(&app, &scene).await;

    for elsewhere in [two.api.identifier.as_str(), "http://localhost:8080"] {
        let moved = refresh(&app, &scene, &tokens, &[("resource", elsewhere)]).await;

        assert_error(moved, "invalid_target").await;
    }

    // A refusal does not use the token up, and fewer scopes are no other API.
    let more = [
        ("resource", one.api.identifier.as_str()),
        ("scope", "openid"),
    ];
    let tokens = common::json(refresh(&app, &scene, &tokens, &more).await).await;

    assert_eq!(access(&tokens)["aud"], one.api.identifier);
    assert_eq!(access(&tokens)["scope"], "");
}

async fn login_ends_with_its_api(app: common::App) {
    let orders = orders(&app).await;
    let created = app_with(&app, &[&orders.read]).await;
    let scene = scene(&app, &created, &[("scope", &orders.read)]).await;
    let tokens = common::tokens_of(&app, &scene).await;

    assert!(resource::delete(&app.store, &orders.api.id).await.unwrap());
    assert_error(refresh(&app, &scene, &tokens, &[]).await, "invalid_grant").await;
    assert_eq!(
        verdict(&app, &scene, &tokens["access_token"]).await["active"],
        false
    );
}

async fn each_person_gets_what_their_groups_allow(app: common::App) {
    let orders = orders(&app).await;
    let created = app_with(&app, &[&orders.read, &orders.refund]).await;
    let asked = format!("openid {} {}", orders.read, orders.refund);
    let (browser, member) = common::signed_in_browser(&app).await;

    join(&app, &orders.group, &member.user.id).await;

    let member = scene_of(&app, &created, browser, member, &[("scope", &asked)]).await;
    let somebody = scene(&app, &created, &[("scope", &asked)]).await;
    let member = common::tokens_of(&app, &member).await;
    let somebody = common::tokens_of(&app, &somebody).await;

    assert_eq!(member["scope"], asked);
    assert_eq!(
        access(&member)["scope"],
        format!("{} {}", orders.read, orders.refund)
    );
    assert_eq!(somebody["scope"], format!("openid {}", orders.read));
    assert_eq!(access(&somebody)["scope"], orders.read);
}

async fn leaving_a_group_takes_the_scope_and_joining_waits_for_a_login(app: common::App) {
    let orders = orders(&app).await;
    let created = app_with(&app, &[&orders.refund]).await;
    let (browser, person) = common::signed_in_browser(&app).await;
    let id = person.user.id.clone();

    join(&app, &orders.group, &id).await;

    let scene = scene_of(
        &app,
        &created,
        browser,
        person,
        &[("scope", &orders.refund)],
    )
    .await;
    let tokens = common::tokens_of(&app, &scene).await;

    assert_eq!(access(&tokens)["scope"], orders.refund);

    user::remove_member(&app.store, &orders.group.name, &id)
        .await
        .unwrap();

    let judged = verdict(&app, &scene, &tokens["access_token"]).await;
    let tokens = common::json(refresh(&app, &scene, &tokens, &[]).await).await;

    // The token still names the API, so an API has to look at the scope.
    assert_eq!(judged["active"], true);
    assert_eq!(judged["scope"], "");
    assert_eq!(tokens["scope"], "");
    assert_eq!(access(&tokens)["aud"], orders.api.identifier);
    assert_eq!(access(&tokens)["scope"], "");

    // Somebody who had less at the login gets no more at a refresh.
    let late = self::scene(&app, &created, &[("scope", &orders.refund)]).await;
    let tokens = common::tokens_of(&app, &late).await;

    join(&app, &orders.group, &late.person.user.id).await;

    let tokens = common::json(refresh(&app, &late, &tokens, &[]).await).await;

    assert_eq!(access(&tokens)["scope"], "");
}

async fn scope_whose_last_group_is_deleted_is_held_by_nobody(app: common::App) {
    let api = common::manager(&app).await;
    let orders = orders(&app).await;
    let created = app_with(&app, &[&orders.refund]).await;
    let (browser, person) = common::signed_in_browser(&app).await;

    join(&app, &orders.group, &person.user.id).await;
    api.send(
        "DELETE",
        &format!("/groups/{}", orders.group.id),
        Value::Null,
    )
    .await;

    let path = format!("/apis/{}", orders.api.id);
    let scene = scene_of(
        &app,
        &created,
        browser,
        person,
        &[("scope", &orders.refund)],
    )
    .await;
    let tokens = common::tokens_of(&app, &scene).await;
    let scopes = api.get(&path).await["scopes"].clone();
    let is_refund = |scope: &&Value| scope["name"] == orders.refund;
    let refund = scopes.as_array().unwrap().iter().find(is_refund);

    assert_eq!(refund.unwrap()["groups"], json!([]));
    assert_eq!(access(&tokens)["scope"], "");
}

async fn machine_gets_a_token_for_one_api(app: common::App) {
    let orders = orders(&app).await;
    // No group limits a machine.
    let machine = machine_with(&app, &[&orders.read, &orders.refund]).await;
    let response = machine_token(&app, &machine, &[]).await;
    let tokens = common::json(response).await;
    let claims = access(&tokens);

    assert_eq!(claims["aud"], orders.api.identifier);
    assert_eq!(
        claims["scope"],
        format!("{} {}", orders.read, orders.refund)
    );
    assert_eq!(claims["sub"], machine.client.id);
}

async fn machine_with_two_apis_has_to_choose(app: common::App) {
    let (one, two) = (orders(&app).await, orders(&app).await);
    let machine = machine_with(&app, &[&one.read, &two.read, "identity:manage"]).await;

    assert_error(machine_token(&app, &machine, &[]).await, "invalid_target").await;

    for (more, audience, scope) in [
        (
            ("resource", two.api.identifier.as_str()),
            two.api.identifier.as_str(),
            two.read.as_str(),
        ),
        (
            ("scope", one.read.as_str()),
            one.api.identifier.as_str(),
            one.read.as_str(),
        ),
        (
            ("resource", "http://localhost:8080"),
            "http://localhost:8080",
            "identity:manage",
        ),
    ] {
        let tokens = common::json(machine_token(&app, &machine, &[more]).await).await;

        assert_eq!(access(&tokens)["aud"], audience);
        assert_eq!(access(&tokens)["scope"], scope);
    }

    let unknown = [("resource", "https://nothing.example.com")];

    assert_error(
        machine_token(&app, &machine, &unknown).await,
        "invalid_target",
    )
    .await;
}

async fn token_for_an_api_opens_nothing_here(app: common::App) {
    let orders = orders(&app).await;
    let created = app_with(&app, &[&orders.read]).await;
    let asked = format!("openid {}", orders.read);
    let scene = scene(&app, &created, &[("scope", &asked)]).await;
    let tokens = common::tokens_of(&app, &scene).await;
    let api = common::Api {
        router: app.router(),
        token: tokens["access_token"].as_str().unwrap().to_owned(),
    };

    for path in ["/users", "/account"] {
        let refused = api.send("GET", path, Value::Null).await;

        assert_eq!(refused.status(), http::StatusCode::UNAUTHORIZED);
    }

    let request = http::Request::get("/oauth/userinfo")
        .header("authorization", format!("Bearer {}", api.token))
        .body(axum::body::Body::empty())
        .unwrap();
    let refused = common::send(&api.router, request).await;

    assert_eq!(refused.status(), http::StatusCode::UNAUTHORIZED);
}

async fn introspection_knows_the_api_and_what_still_holds(app: common::App) {
    let orders = orders(&app).await;
    let created = app_with(&app, &[&orders.read]).await;
    let scene = scene(&app, &created, &[("scope", &orders.read)]).await;
    let tokens = common::tokens_of(&app, &scene).await;
    let judged = verdict(&app, &scene, &tokens["access_token"]).await;

    assert_eq!(judged["active"], true);
    assert_eq!(judged["aud"], orders.api.identifier);
    assert_eq!(judged["scope"], orders.read);

    let refresh = verdict(&app, &scene, &tokens["refresh_token"]).await;

    assert_eq!(refresh["active"], true);
}

/// Registers an app that asks people first, for these scopes.
async fn careful_app(app: &common::App, scopes: &[&str]) -> client::Client {
    let draft = scopes
        .iter()
        .fold(
            client::Draft::new("Wiki", client::Kind::Public),
            |draft, scope| draft.scope(*scope),
        )
        .redirect_uri(common::REDIRECT_URI)
        .grant(client::Grant::AuthorizationCode);

    client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
        .client
}

async fn consent_page_describes_the_scopes_of_the_api(app: common::App) {
    let orders = orders(&app).await;
    let client = careful_app(&app, &["openid", "email", &orders.read]).await;
    let asked = format!("openid email {}", orders.read);
    let challenge = common::pkce().challenge;
    let url = common::authorize_url(&client.id, &challenge, &[("scope", &asked)]);
    let (mut browser, _) = common::signed_in_browser(&app).await;
    let answer = browser.get(&url).await;
    let location = answer.headers()["location"].to_str().unwrap().to_owned();
    let page = common::page_data(&common::text(browser.get(&location).await).await);

    assert_eq!(page["api"], "Orders");
    assert_eq!(page["api_scopes"], json!([format!("Use {}", orders.read)]));
    assert_eq!(
        page["scopes"],
        json!(["Know that it is you", "See your email address"])
    );
}

async fn consent_is_asked_also_when_nothing_is_left_to_grant(app: common::App) {
    let orders = orders(&app).await;
    let client = careful_app(&app, &[&orders.refund]).await;
    let challenge = common::pkce().challenge;
    let url = common::authorize_url(&client.id, &challenge, &[("scope", &orders.refund)]);
    let (mut browser, _) = common::signed_in_browser(&app).await;
    let answer = browser.get(&url).await;

    assert!(
        answer.headers()["location"]
            .to_str()
            .unwrap()
            .starts_with("/consent")
    );
}

async fn api_names_the_client_that_speaks_for_it(app: common::App) {
    let api = common::manager(&app).await;
    let client = machine_with(&app, &[]).await.client.id;
    let created = register(&app, Vec::new()).await;
    let path = format!("/apis/{}", created.id);

    assert_eq!(api.get(&path).await["client_id"], Value::Null);

    let (_, problem) = api
        .problem("PATCH", &path, json!({ "client_id": "nobody" }))
        .await;

    assert_eq!(problem["errors"][0]["field"], "client_id");

    let named = api
        .send("PATCH", &path, json!({ "client_id": client }))
        .await;

    assert_eq!(common::json(named).await["client_id"], client);

    // Another change leaves it, and it goes with the client.
    let renamed = api.send("PATCH", &path, json!({ "name": "Shop" })).await;

    assert_eq!(common::json(renamed).await["client_id"], client);

    client::delete(&app.store, &client).await.unwrap();

    assert_eq!(api.get(&path).await["client_id"], Value::Null);
}
