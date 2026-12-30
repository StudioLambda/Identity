//! What a client reads first: the public keys and the discovery documents.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::time::Duration;

use axum::http;
use hiqlite::macros::params;
use identity::config;
use identity::key;
use identity::oauth;
use identity::server;

use crate::common;

crate::harness![
    jwks_publishes_the_active_key_of_each_algorithm,
    jwks_publishes_no_private_member,
    jwks_may_be_cached_for_five_minutes,
    key_inserted_in_the_table_appears_in_jwks_within_the_refresh_interval,
    discovery_holds_every_required_field,
    discovery_names_what_identity_supports,
    discovery_endpoints_live_under_the_issuer,
    both_discovery_routes_answer_the_same_document,
    readyz_is_not_ready_before_the_keys_are_loaded,
];

/// Returns the keys of the JWKS document of `router`.
async fn published(router: &axum::Router) -> Vec<serde_json::Value> {
    let response = common::get(router, oauth::JWKS_PATH).await;

    assert_eq!(response.status(), http::StatusCode::OK);

    common::json(response).await["keys"]
        .as_array()
        .unwrap()
        .clone()
}

async fn jwks_publishes_the_active_key_of_each_algorithm(app: common::App) {
    let keys = published(&app.router()).await;
    let snapshot = app.keys.snapshot();

    for algorithm in key::Algorithm::ALL {
        let active = snapshot.active(algorithm).unwrap();
        let found = keys
            .iter()
            .find(|jwk| jwk["kid"] == active.id.as_str())
            .unwrap();

        assert_eq!(found["alg"], algorithm.as_str());
        assert_eq!(found["use"], "sig");
    }
}

async fn jwks_publishes_no_private_member(app: common::App) {
    for jwk in published(&app.router()).await {
        for private in ["d", "p", "q", "dp", "dq", "qi", "oth"] {
            assert!(jwk.get(private).is_none(), "`{private}` is published");
        }
    }
}

async fn jwks_may_be_cached_for_five_minutes(app: common::App) {
    let response = common::get(&app.router(), oauth::JWKS_PATH).await;

    assert_eq!(response.headers()["cache-control"], "public, max-age=300");
    assert_eq!(response.headers()["content-type"], "application/json");
}

async fn key_inserted_in_the_table_appears_in_jwks_within_the_refresh_interval(app: common::App) {
    let interval = Duration::from_millis(20);
    let settings = common::settings("unused")
        .key_refresh_interval(interval)
        .build()
        .unwrap();

    // A cache of its own, kept fresh as a running instance keeps its cache.
    let state = server::State::new(settings, app.store.clone());
    let refreshing = state.clone();

    let refresh = tokio::spawn(async move {
        let settings = refreshing.settings();
        let keys = refreshing.keys();

        keys.keep_fresh(
            refreshing.store(),
            &settings.master_key,
            settings.key_refresh_interval,
        )
        .await;
    });

    // A retired key, so that it never collides with the one active key of the shared store.
    let pair = key::Pair::generate(key::Algorithm::Es256).unwrap();
    let sealed = pair.seal(&config::MasterKey::new([7; 32])).unwrap();
    let insert = "INSERT INTO signing_keys (id, algorithm, public_jwk, sealed_private_key, state, created_at)
        VALUES (?1, 'ES256', ?2, ?3, 'retired', 1)";
    let values = params!(pair.id().to_owned(), pair.public_jwk().to_string(), sealed);

    app.store.client().execute(insert, values).await.unwrap();

    let router = server::router(state);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    loop {
        let keys = published(&router).await;

        if keys.iter().any(|jwk| jwk["kid"] == pair.id()) {
            break;
        }

        assert!(
            tokio::time::Instant::now() < deadline,
            "the key never appeared in JWKS"
        );
        tokio::time::sleep(interval).await;
    }

    refresh.abort();
}

/// Returns the discovery document of the default test router.
async fn discovery(app: &common::App) -> serde_json::Value {
    let response = common::get(&app.router(), oauth::OPENID_CONFIGURATION_PATH).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "public, max-age=300");

    common::json(response).await
}

async fn discovery_holds_every_required_field(app: common::App) {
    let document = discovery(&app).await;

    // The fields OpenID Connect Discovery 1.0 marks REQUIRED, section 3. The token
    // endpoint is required of every provider that has a code flow.
    for required in [
        "issuer",
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "response_types_supported",
        "subject_types_supported",
        "id_token_signing_alg_values_supported",
    ] {
        assert!(document.get(required).is_some(), "`{required}` is missing");
    }

    assert_eq!(document["issuer"], "http://localhost:8080");
}

/// Returns the strings of a list member of the discovery document.
fn list<'a>(document: &'a serde_json::Value, member: &str) -> Vec<&'a str> {
    let values = document[member].as_array().unwrap();

    values.iter().map(|value| value.as_str().unwrap()).collect()
}

async fn discovery_names_what_identity_supports(app: common::App) {
    let document = discovery(&app).await;
    let algorithms = list(&document, "id_token_signing_alg_values_supported");

    assert!(algorithms.contains(&"RS256"));
    assert!(algorithms.contains(&"ES256"));
    assert!(!algorithms.contains(&"none"));
    assert_eq!(list(&document, "response_types_supported"), ["code"]);
    assert_eq!(
        list(&document, "code_challenge_methods_supported"),
        ["S256"]
    );
    assert_eq!(
        document["authorization_response_iss_parameter_supported"],
        true
    );
    assert!(list(&document, "scopes_supported").contains(&"openid"));
    assert!(!list(&document, "grant_types_supported").contains(&"password"));
    assert!(!list(&document, "grant_types_supported").contains(&"implicit"));
}

async fn discovery_endpoints_live_under_the_issuer(app: common::App) {
    let builder = config::Settings::builder("unused", "https://id.example.com/");
    let settings = builder
        .master_key(config::MasterKey::new([7; 32]))
        .build()
        .unwrap();
    let router = server::router(app.state(settings));
    let response = common::get(&router, oauth::OPENID_CONFIGURATION_PATH).await;
    let document = common::json(response).await;

    assert_eq!(document["issuer"], "https://id.example.com");
    assert_eq!(document["jwks_uri"], "https://id.example.com/oauth/jwks");

    for (member, value) in document.as_object().unwrap() {
        if member.ends_with("_endpoint") {
            let address = value.as_str().unwrap();

            assert!(
                address.starts_with("https://id.example.com/oauth/"),
                "{member}: {address}"
            );
        }
    }
}

async fn both_discovery_routes_answer_the_same_document(app: common::App) {
    let router = app.router();
    let openid = common::get(&router, oauth::OPENID_CONFIGURATION_PATH).await;
    let oauth = common::get(&router, oauth::AUTHORIZATION_SERVER_PATH).await;

    assert_eq!(common::json(openid).await, common::json(oauth).await);
}

async fn readyz_is_not_ready_before_the_keys_are_loaded(app: common::App) {
    let settings = common::settings("unused").build().unwrap();
    let router = server::router(server::State::new(settings, app.store.clone()));
    let response = common::get(&router, "/readyz").await;

    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        common::text(response).await,
        "the signing keys are not loaded yet"
    );
}
