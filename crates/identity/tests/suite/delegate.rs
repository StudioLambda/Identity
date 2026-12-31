//! Token exchange: a service that calls the next one for the same person.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::client;
use identity::resource;
use identity::session;
use identity::store;
use identity::token;
use identity::user;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    token_is_traded_for_the_next_service,
    chain_names_every_service,
    chain_ends_somewhere,
    token_never_outlives_the_one_it_came_from,
    person_gets_only_what_they_may_hold,
    service_gets_only_what_it_is_registered_for,
    token_for_another_service_is_refused,
    token_that_is_not_good_is_refused,
    token_of_a_machine_is_refused,
    ended_session_ends_the_exchange_and_its_tokens,
    client_that_may_not_exchange_is_refused,
    registration_takes_only_trusted_clients_with_a_secret,
    what_is_not_supported_is_refused,
];

const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";

/// A service: its API with one scope, and the client it calls others with.
struct Service {
    api: resource::Api,
    client: client::Created,
}

/// Provides what the tests ask of a service.
impl Service {
    /// Returns its scope.
    fn scope(&self) -> &str {
        &self.api.scopes[0].name
    }
}

/// Registers a service that may call others with these scopes. Only `groups` hold its own.
async fn service(app: &common::App, calls: &[&str], groups: Option<Vec<String>>) -> Service {
    let draft = calls
        .iter()
        .fold(
            client::Draft::new("Service", client::Kind::Confidential),
            |draft, scope| draft.scope(*scope),
        )
        .grant(client::Grant::TokenExchange)
        .trusted(true);
    let client = client::create(&app.store, &draft, store::now())
        .await
        .unwrap();
    let name = common::unique();
    let draft = resource::Draft {
        identifier: format!("https://{name}.example.com"),
        name: "Service".to_owned(),
        scopes: vec![resource::Scope {
            name: format!("{name}:use"),
            description: "Use it".to_owned(),
            groups,
        }],
        client_id: Some(client.client.id.clone()),
        allows_unregistered: false,
    };
    let api = resource::create(&app.store, "http://localhost:8080", &draft, store::now())
        .await
        .unwrap();

    Service { api, client }
}

/// Signs a new person in to an app that calls a service, and returns the login with its
/// access token.
async fn login(app: &common::App, service: &Service) -> (common::Scene, String) {
    let draft = client::Draft::new("Shop", client::Kind::Confidential)
        .redirect_uri(common::REDIRECT_URI)
        .scope(service.scope())
        .grant(client::Grant::AuthorizationCode)
        .trusted(true);
    let created = client::create(&app.store, &draft, store::now())
        .await
        .unwrap();
    let (mut browser, person) = common::signed_in_browser(app).await;
    let pkce = common::pkce();
    let more = [("scope", service.scope())];
    let code = common::code_for(&mut browser, &created.client.id, &pkce.challenge, &more).await;
    let scene = common::Scene {
        client: created.client,
        secret: created.secret.unwrap().expose().to_owned(),
        person,
        browser,
        pkce,
        code,
    };
    let tokens = common::tokens_of(app, &scene).await;
    let token = tokens["access_token"].as_str().unwrap().to_owned();

    (scene, token)
}

/// Sends a request to the token endpoint as a service, with what every exchange has and more.
/// A field that is given twice counts as the later one, and an empty one is left out.
async fn exchange(
    app: &common::App,
    service: &Service,
    token: &str,
    more: &[(&str, &str)],
) -> http::Response<axum::body::Body> {
    let secret = service.client.secret.as_ref().unwrap();
    let auth = common::ClientAuth::Basic(&service.client.client.id, secret.expose());
    let mut fields = vec![
        ("grant_type", EXCHANGE),
        ("subject_token", token),
        ("subject_token_type", ACCESS),
    ];

    for (name, value) in more {
        fields.retain(|(existing, _)| existing != name);
        fields.push((name, value));
    }

    fields.retain(|(_, value)| !value.is_empty());

    common::post_form(&app.router(), "/oauth/token", &auth, &fields).await
}

/// Trades a token for one for another service, and returns the answer.
async fn traded(app: &common::App, from: &Service, token: &str, to: &Service) -> Value {
    let more = [("resource", to.api.identifier.as_str())];
    let response = exchange(app, from, token, &more).await;

    assert_eq!(response.status(), http::StatusCode::OK);

    common::json(response).await
}

/// Asserts that an exchange is refused with an error.
async fn assert_refused(
    app: &common::App,
    service: &Service,
    token: &str,
    more: &[(&str, &str)],
    error: &str,
) {
    let response = exchange(app, service, token, more).await;

    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);

    let answer = common::json(response).await;

    assert_eq!(answer["error"], error, "{more:?}: {answer}");
}

/// Returns the access token of an answer.
fn token_of(answer: &Value) -> &str {
    answer["access_token"].as_str().unwrap()
}

/// Asks introspection about a token, as the client of a service.
async fn verdict(app: &common::App, service: &Service, token: &str) -> Value {
    let secret = service.client.secret.as_ref().unwrap();
    let auth = common::ClientAuth::Basic(&service.client.client.id, secret.expose());
    let fields = [("token", token)];
    let response = common::post_form(&app.router(), "/oauth/introspect", &auth, &fields).await;

    common::json(response).await
}

async fn token_is_traded_for_the_next_service(app: common::App) {
    let billing = service(&app, &[], None).await;
    let orders = service(&app, &[billing.scope()], None).await;
    let (scene, token) = login(&app, &orders).await;
    let answer = traded(&app, &orders, &token, &billing).await;
    let claims = common::jwt_part(token_of(&answer), 1);
    let id = &orders.client.client.id;

    assert_eq!(answer["issued_token_type"], ACCESS);
    assert_eq!(answer["token_type"], "Bearer");
    assert_eq!(answer["scope"], billing.scope());
    assert!(answer.get("refresh_token").is_none());
    assert!(answer.get("id_token").is_none());
    assert_eq!(claims["sub"], scene.person.user.id);
    assert_eq!(claims["sid"], common::jwt_part(&token, 1)["sid"]);
    assert_eq!(claims["aud"], billing.api.identifier);
    assert_eq!(claims["client_id"], *id);
    assert_eq!(claims["act"], json!({ "sub": id }));

    // The scope says which API it is as well.
    let more = [("scope", billing.scope())];
    let answer = common::json(exchange(&app, &orders, &token, &more).await).await;

    assert_eq!(
        common::jwt_part(token_of(&answer), 1)["aud"],
        billing.api.identifier
    );
}

async fn chain_names_every_service(app: common::App) {
    let mail = service(&app, &[], None).await;
    let billing = service(&app, &[mail.scope()], None).await;
    let orders = service(&app, &[billing.scope()], None).await;
    let (_, token) = login(&app, &orders).await;
    let second = traded(&app, &orders, &token, &billing).await;
    let third = traded(&app, &billing, token_of(&second), &mail).await;
    let expected = json!({
        "sub": billing.client.client.id,
        "act": { "sub": orders.client.client.id },
    });

    assert_eq!(common::jwt_part(token_of(&third), 1)["act"], expected);
    assert_eq!(
        verdict(&app, &mail, token_of(&third)).await["act"],
        expected
    );
}

async fn chain_ends_somewhere(app: common::App) {
    // A service that calls itself. Its scope exists only after its client does.
    let loops = service(&app, &[], None).await;
    let changes = client::Changes {
        scopes: Some(vec![loops.scope().to_owned()]),
        ..client::Changes::default()
    };

    client::update(&app.store, &loops.client.client.id, &changes, store::now())
        .await
        .unwrap();

    let (_, mut token) = login(&app, &loops).await;

    for _ in 0..8 {
        let answer = traded(&app, &loops, &token, &loops).await;

        token_of(&answer).clone_into(&mut token);
    }

    let more = [("scope", loops.scope())];

    assert_refused(&app, &loops, &token, &more, "invalid_request").await;
}

async fn token_never_outlives_the_one_it_came_from(app: common::App) {
    let billing = service(&app, &[], None).await;
    let orders = service(&app, &[billing.scope()], None).await;
    let (_, token) = login(&app, &orders).await;
    let claims = common::jwt_part(&token, 1);
    let mut claims: token::AccessClaims = serde_json::from_value(claims).unwrap();

    claims.exp = store::now() + 30;

    let keys = app
        .state(common::settings("unused").build().unwrap())
        .keys()
        .snapshot();
    let token = token::sign_access(&keys, identity::key::Algorithm::Es256, &claims).unwrap();
    let answer = traded(&app, &orders, &token, &billing).await;

    assert_eq!(common::jwt_part(token_of(&answer), 1)["exp"], claims.exp);
    assert!(answer["expires_in"].as_i64().unwrap() <= 30);
}

async fn person_gets_only_what_they_may_hold(app: common::App) {
    let group = user::create_group(&app.store, &common::unique(), store::now())
        .await
        .unwrap();
    let billing = service(&app, &[], Some(vec![group.id])).await;
    let orders = service(&app, &[billing.scope()], None).await;
    let (scene, token) = login(&app, &orders).await;
    let answer = traded(&app, &orders, &token, &billing).await;

    assert_eq!(answer["scope"], "");

    user::add_member(&app.store, &group.name, &scene.person.user.id, store::now())
        .await
        .unwrap();

    let answer = traded(&app, &orders, &token, &billing).await;

    assert_eq!(answer["scope"], billing.scope());
}

async fn service_gets_only_what_it_is_registered_for(app: common::App) {
    let billing = service(&app, &[], None).await;
    let orders = service(&app, &[], None).await;
    let (_, token) = login(&app, &orders).await;
    let scope = [("scope", billing.scope())];
    let resource = [("resource", billing.api.identifier.as_str())];
    let own = [("resource", "http://localhost:8080")];

    assert_refused(&app, &orders, &token, &scope, "invalid_scope").await;
    assert_refused(&app, &orders, &token, &resource, "invalid_target").await;
    assert_refused(&app, &orders, &token, &own, "invalid_target").await;
}

async fn token_for_another_service_is_refused(app: common::App) {
    let billing = service(&app, &[], None).await;
    let orders = service(&app, &[billing.scope()], None).await;
    let thief = service(&app, &[billing.scope()], None).await;
    let (_, token) = login(&app, &orders).await;
    let more = [("resource", billing.api.identifier.as_str())];

    assert_refused(&app, &thief, &token, &more, "invalid_request").await;

    // Nor one for Identity itself, which no client speaks for.
    let scene = common::scene_with(&app, &[]).await;
    let tokens = common::tokens_of(&app, &scene).await;

    assert_refused(&app, &orders, token_of(&tokens), &more, "invalid_request").await;
}

async fn token_that_is_not_good_is_refused(app: common::App) {
    let billing = service(&app, &[], None).await;
    let orders = service(&app, &[billing.scope()], None).await;
    let (_, token) = login(&app, &orders).await;
    let more = [("resource", billing.api.identifier.as_str())];
    let mut claims: token::AccessClaims =
        serde_json::from_value(common::jwt_part(&token, 1)).unwrap();

    claims.exp = store::now() - 1;

    let keys = app
        .state(common::settings("unused").build().unwrap())
        .keys()
        .snapshot();
    let expired = token::sign_access(&keys, identity::key::Algorithm::Es256, &claims).unwrap();
    let changed = format!("{}x", &token[..token.len() - 1]);

    for bad in [expired.as_str(), changed.as_str(), "nothing"] {
        assert_refused(&app, &orders, bad, &more, "invalid_request").await;
    }
}

async fn token_of_a_machine_is_refused(app: common::App) {
    let billing = service(&app, &[], None).await;
    let orders = service(&app, &[billing.scope()], None).await;
    let draft = client::Draft::new("Job", client::Kind::Confidential)
        .scope(orders.scope())
        .grant(client::Grant::ClientCredentials);
    let job = client::create(&app.store, &draft, store::now())
        .await
        .unwrap();
    let auth = common::ClientAuth::Basic(&job.client.id, job.secret.as_ref().unwrap().expose());
    let fields = [("grant_type", "client_credentials")];
    let answer = common::post_form(&app.router(), "/oauth/token", &auth, &fields).await;
    let answer = common::json(answer).await;
    let more = [("resource", billing.api.identifier.as_str())];

    assert_refused(&app, &orders, token_of(&answer), &more, "invalid_request").await;
}

async fn ended_session_ends_the_exchange_and_its_tokens(app: common::App) {
    let billing = service(&app, &[], None).await;
    let orders = service(&app, &[billing.scope()], None).await;
    let (scene, token) = login(&app, &orders).await;
    let answer = traded(&app, &orders, &token, &billing).await;
    let more = [("resource", billing.api.identifier.as_str())];

    assert_eq!(
        verdict(&app, &billing, token_of(&answer)).await["active"],
        true
    );

    session::revoke_all(&app.store, &scene.person.user.id)
        .await
        .unwrap();

    assert_eq!(
        verdict(&app, &billing, token_of(&answer)).await["active"],
        false
    );
    assert_refused(&app, &orders, &token, &more, "invalid_request").await;
}

async fn client_that_may_not_exchange_is_refused(app: common::App) {
    let billing = service(&app, &[], None).await;
    let orders = service(&app, &[billing.scope()], None).await;
    let (_, token) = login(&app, &orders).await;
    let changes = client::Changes {
        grants: Some(vec![client::Grant::ClientCredentials]),
        ..client::Changes::default()
    };

    client::update(&app.store, &orders.client.client.id, &changes, store::now())
        .await
        .unwrap();

    let more = [("resource", billing.api.identifier.as_str())];

    assert_refused(&app, &orders, &token, &more, "unauthorized_client").await;
}

async fn registration_takes_only_trusted_clients_with_a_secret(app: common::App) {
    let api = common::manager(&app).await;

    for (kind, trusted) in [("confidential", false), ("public", true)] {
        let body = json!({
            "name": "Orders",
            "kind": kind,
            "trusted": trusted,
            "grants": [EXCHANGE],
        });
        let (_, problem) = api.problem("POST", "/clients", body).await;

        assert_eq!(problem["errors"][0]["field"], "grants");
    }
}

async fn what_is_not_supported_is_refused(app: common::App) {
    let billing = service(&app, &[], None).await;
    let orders = service(&app, &[billing.scope()], None).await;
    let (_, token) = login(&app, &orders).await;
    let target = ("resource", billing.api.identifier.as_str());
    let id_token = "urn:ietf:params:oauth:token-type:id_token";

    for more in [
        ("actor_token", token.as_str()),
        ("audience", "billing"),
        ("requested_token_type", id_token),
        ("subject_token_type", id_token),
        ("subject_token_type", ""),
        ("subject_token", ""),
    ] {
        assert_refused(&app, &orders, &token, &[target, more], "invalid_request").await;
    }

    // It has to say where the new token goes.
    assert_refused(&app, &orders, &token, &[], "invalid_request").await;
}
