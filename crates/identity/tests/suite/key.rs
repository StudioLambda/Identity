//! Signing keys: generated pairs, the first keys of a store, and what the store holds.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use hiqlite::macros::params;
use identity::config;
use identity::key;
use identity::secret;

use crate::common;

crate::harness![
    es256_pair_is_named_by_its_thumbprint,
    rs256_pair_is_named_by_its_thumbprint,
    pair_publishes_no_private_member,
    two_pairs_never_match,
    ensure_creates_one_active_key_per_algorithm,
    ensure_called_again_changes_nothing,
    loaded_keys_sign_what_their_public_part_verifies,
    stored_private_key_is_sealed_under_its_row,
    keys_do_not_load_with_another_master_key,
];

/// The master key of [`common::settings`].
fn master_key() -> config::MasterKey {
    config::MasterKey::new([7; 32])
}

/// Recomputes the RFC 7638 thumbprint of a public JWK from its required members.
fn thumbprint(jwk: &serde_json::Value) -> String {
    let member = |name: &str| jwk[name].as_str().unwrap().to_owned();

    let canonical = match jwk["kty"].as_str().unwrap() {
        "EC" => format!(
            r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
            member("crv"),
            member("x"),
            member("y")
        ),
        _ => format!(
            r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#,
            member("e"),
            member("n")
        ),
    };

    secret::encode(secret::Digest::of(&canonical).as_bytes())
}

async fn es256_pair_is_named_by_its_thumbprint(_app: common::App) {
    let pair = key::Pair::generate(key::Algorithm::Es256).unwrap();
    let jwk = pair.public_jwk();

    assert_eq!(pair.id(), thumbprint(jwk));
    assert_eq!(jwk["kid"], pair.id());
    assert_eq!(jwk["alg"], "ES256");
    assert_eq!(jwk["crv"], "P-256");
    assert_eq!(
        secret::decode(jwk["x"].as_str().unwrap()).unwrap().len(),
        32
    );
    assert_eq!(
        secret::decode(jwk["y"].as_str().unwrap()).unwrap().len(),
        32
    );
}

async fn rs256_pair_is_named_by_its_thumbprint(_app: common::App) {
    let pair = key::Pair::generate(key::Algorithm::Rs256).unwrap();
    let jwk = pair.public_jwk();

    assert_eq!(pair.id(), thumbprint(jwk));
    assert_eq!(jwk["kid"], pair.id());
    assert_eq!(jwk["alg"], "RS256");
    assert_eq!(jwk["e"], "AQAB");
    assert_eq!(
        secret::decode(jwk["n"].as_str().unwrap()).unwrap().len(),
        256
    );
}

async fn pair_publishes_no_private_member(_app: common::App) {
    for algorithm in key::Algorithm::ALL {
        let pair = key::Pair::generate(algorithm).unwrap();
        let members = pair.public_jwk().as_object().unwrap();

        // The private members of an EC or RSA JWK, from RFC 7518.
        for private in ["d", "p", "q", "dp", "dq", "qi", "oth"] {
            assert!(
                !members.contains_key(private),
                "{algorithm} publishes `{private}`"
            );
        }

        assert_eq!(format!("{pair:?}"), format!("Pair({})", pair.id()));
    }
}

async fn two_pairs_never_match(_app: common::App) {
    let first = key::Pair::generate(key::Algorithm::Es256).unwrap();
    let second = key::Pair::generate(key::Algorithm::Es256).unwrap();

    assert_ne!(first.id(), second.id());
}

/// Returns the active keys of `algorithm` in the shared store.
async fn active(app: &common::App, algorithm: key::Algorithm) -> Vec<key::Signing> {
    let keys = key::load(&app.store, &master_key()).await.unwrap();
    let wanted = |key: &key::Signing| key.algorithm == algorithm && key.state == key::State::Active;

    keys.into_iter().filter(wanted).collect()
}

async fn ensure_creates_one_active_key_per_algorithm(app: common::App) {
    key::ensure(&app.store, &master_key()).await.unwrap();

    for algorithm in key::Algorithm::ALL {
        let keys = active(&app, algorithm).await;

        assert_eq!(keys.len(), 1, "{algorithm}");
        assert_eq!(keys[0].activated_at, Some(keys[0].created_at));
        assert_eq!(keys[0].retired_at, None);
        assert_eq!(keys[0].public_jwk["kid"], keys[0].id.as_str());
    }
}

async fn ensure_called_again_changes_nothing(app: common::App) {
    key::ensure(&app.store, &master_key()).await.unwrap();

    let before = active(&app, key::Algorithm::Es256).await;
    let again = (0..4).map(|_| async { key::ensure(&app.store, &master_key()).await });

    for outcome in futures_util::future::join_all(again).await {
        outcome.unwrap();
    }

    let after = active(&app, key::Algorithm::Es256).await;

    assert_eq!(after.len(), 1);
    assert_eq!(after[0].id, before[0].id);
}

async fn loaded_keys_sign_what_their_public_part_verifies(app: common::App) {
    key::ensure(&app.store, &master_key()).await.unwrap();

    for (algorithm, jose) in [
        (key::Algorithm::Es256, jsonwebtoken::Algorithm::ES256),
        (key::Algorithm::Rs256, jsonwebtoken::Algorithm::RS256),
    ] {
        let signing = active(&app, algorithm).await.remove(0);
        let claims = serde_json::json!({ "sub": "someone", "exp": 4_000_000_000_u64 });
        let token =
            jsonwebtoken::encode(&jsonwebtoken::Header::new(jose), &claims, &signing.encoding)
                .unwrap();
        let validation = jsonwebtoken::Validation::new(jose);
        let verified =
            jsonwebtoken::decode::<serde_json::Value>(&token, &signing.decoding, &validation)
                .unwrap();

        assert_eq!(verified.claims["sub"], "someone", "{algorithm}");
    }
}

async fn stored_private_key_is_sealed_under_its_row(app: common::App) {
    key::ensure(&app.store, &master_key()).await.unwrap();

    let query = "SELECT id, sealed_private_key FROM signing_keys";
    let mut rows = app
        .store
        .client()
        .query_raw(query, params!())
        .await
        .unwrap();

    assert!(rows.len() >= 2);

    for row in &mut rows {
        let id: String = row.get("id");
        let sealed: Vec<u8> = row.get("sealed_private_key");
        let own = format!("signing_key:{id}");

        assert!(secret::open(&master_key(), &own, &sealed).is_ok());
        assert_eq!(
            secret::open(&master_key(), "signing_key:another", &sealed).unwrap_err(),
            secret::Error::Open
        );
    }
}

async fn keys_do_not_load_with_another_master_key(app: common::App) {
    key::ensure(&app.store, &master_key()).await.unwrap();

    let other = config::MasterKey::new([8; 32]);
    let error = key::load(&app.store, &other).await.unwrap_err();

    assert!(matches!(error, key::Error::Secret(secret::Error::Open)));
    assert!(!format!("{error:?}").contains("PRIVATE"));
}
