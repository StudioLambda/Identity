//! Tokens: what Identity signs, and what it accepts back.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use identity::key;
use identity::secret;
use identity::token;

use crate::common;

crate::harness![
    access_token_verifies_and_returns_its_claims,
    access_token_names_its_type_its_key_and_its_algorithm,
    access_token_signed_with_rs256_verifies,
    id_token_verifies_against_the_published_key,
    id_token_leaves_out_the_claims_without_a_value,
    at_hash_is_the_left_half_of_the_sha_256,
    signing_without_an_active_key_fails,
    token_with_alg_none_is_rejected,
    token_signed_with_hs256_from_the_public_key_is_rejected,
    token_with_another_audience_is_rejected,
    token_with_another_issuer_is_rejected,
    token_past_its_expiry_is_rejected,
    id_token_is_not_accepted_as_an_access_token,
    token_with_a_changed_claim_is_rejected,
    token_that_names_an_unknown_key_is_rejected,
    token_whose_algorithm_differs_from_its_key_is_rejected,
    text_that_is_not_a_token_is_rejected,
];

const ISSUER: &str = "https://id.example.com";

const NOW: i64 = 1_800_000_000;

/// Returns access claims that [`expected`] accepts.
fn access_claims() -> token::AccessClaims {
    token::AccessClaims {
        iss: ISSUER.to_owned(),
        sub: "a-user".to_owned(),
        aud: ISSUER.to_owned(),
        client_id: "an-app".to_owned(),
        scope: "openid profile".to_owned(),
        iat: NOW,
        exp: NOW + 300,
        jti: common::unique(),
        sid: Some("a-session".to_owned()),
        groups: None,
        act: None,
    }
}

/// Returns what the tests expect of an access token.
fn expected() -> token::Expected<'static> {
    token::Expected {
        issuer: ISSUER,
        audience: Some(ISSUER),
        now: NOW,
    }
}

/// Signs `claims` with the active ES256 key.
fn signed(app: &common::App, claims: &token::AccessClaims) -> String {
    token::sign_access(&app.keys.snapshot(), key::Algorithm::Es256, claims).unwrap()
}

/// Returns the reason `presented` is rejected, and panics when it is accepted.
fn rejection(
    app: &common::App,
    expected: &token::Expected<'_>,
    presented: &str,
) -> token::Rejection {
    match token::verify_access(&app.keys.snapshot(), expected, presented) {
        Err(token::Error::Rejected(rejection)) => rejection,
        other => panic!("the token was not rejected: {other:?}"),
    }
}

/// Builds a token from a header, claims and a signature, each as given.
fn forged(header: &serde_json::Value, claims: &impl serde::Serialize, signature: &[u8]) -> String {
    let header = secret::encode(header.to_string().as_bytes());
    let claims = secret::encode(&serde_json::to_vec(claims).unwrap());

    format!("{header}.{claims}.{}", secret::encode(signature))
}

/// Returns the part of a token at `index`, decoded as JSON.
fn part(token: &str, index: usize) -> serde_json::Value {
    let encoded = token.split('.').nth(index).unwrap();

    serde_json::from_slice(&secret::decode(encoded).unwrap()).unwrap()
}

async fn access_token_verifies_and_returns_its_claims(app: common::App) {
    let claims = access_claims();
    let verified = token::verify_access(&app.keys.snapshot(), &expected(), &signed(&app, &claims));

    assert_eq!(verified.unwrap(), claims);
}

async fn access_token_names_its_type_its_key_and_its_algorithm(app: common::App) {
    let snapshot = app.keys.snapshot();
    let header = part(&signed(&app, &access_claims()), 0);

    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(header["alg"], "ES256");
    assert_eq!(
        header["kid"],
        snapshot.active(key::Algorithm::Es256).unwrap().id.as_str()
    );
}

async fn access_token_signed_with_rs256_verifies(app: common::App) {
    let snapshot = app.keys.snapshot();
    let claims = access_claims();
    let presented = token::sign_access(&snapshot, key::Algorithm::Rs256, &claims).unwrap();

    assert_eq!(part(&presented, 0)["alg"], "RS256");
    assert_eq!(
        token::verify_access(&snapshot, &expected(), &presented).unwrap(),
        claims
    );
}

/// Returns ID claims with every required member and one optional one.
fn id_claims() -> token::IdClaims {
    token::IdClaims {
        iss: ISSUER.to_owned(),
        sub: "a-user".to_owned(),
        aud: "an-app".to_owned(),
        iat: NOW,
        exp: 4_000_000_000,
        auth_time: NOW - 60,
        nonce: Some("a-nonce".to_owned()),
        amr: vec!["pwd".to_owned()],
        ..token::IdClaims::default()
    }
}

async fn id_token_verifies_against_the_published_key(app: common::App) {
    let snapshot = app.keys.snapshot();

    for (algorithm, jose) in [
        (key::Algorithm::Es256, jsonwebtoken::Algorithm::ES256),
        (key::Algorithm::Rs256, jsonwebtoken::Algorithm::RS256),
    ] {
        let id_token = token::sign_id(&snapshot, algorithm, &id_claims()).unwrap();
        let header = part(&id_token, 0);
        let published = snapshot.find(header["kid"].as_str().unwrap()).unwrap();
        let mut validation = jsonwebtoken::Validation::new(jose);

        validation.set_audience(&["an-app"]);
        validation.set_issuer(&[ISSUER]);

        let verified =
            jsonwebtoken::decode::<token::IdClaims>(&id_token, &published.decoding, &validation);

        assert_eq!(verified.unwrap().claims, id_claims(), "{algorithm}");
        assert_eq!(header["typ"], "JWT");
    }
}

async fn id_token_leaves_out_the_claims_without_a_value(app: common::App) {
    let id_token =
        token::sign_id(&app.keys.snapshot(), key::Algorithm::Es256, &id_claims()).unwrap();
    let claims = part(&id_token, 1);
    let mut members: Vec<&str> = claims
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();

    members.sort_unstable();

    assert_eq!(
        members,
        [
            "amr",
            "aud",
            "auth_time",
            "exp",
            "iat",
            "iss",
            "nonce",
            "sub"
        ]
    );
}

async fn at_hash_is_the_left_half_of_the_sha_256(_app: common::App) {
    // The example of OpenID Connect Core 1.0, appendix A.3 and A.4.
    let access_token = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y";

    assert_eq!(
        token::access_token_hash(access_token),
        "77QmUPtjPfzWtF2AnpK9RQ"
    );
}

async fn signing_without_an_active_key_fails(_app: common::App) {
    let empty = key::Cache::new().snapshot();
    let error = token::sign_access(&empty, key::Algorithm::Es256, &access_claims()).unwrap_err();

    assert!(matches!(
        error,
        token::Error::NoActiveKey(key::Algorithm::Es256)
    ));
}

async fn token_with_alg_none_is_rejected(app: common::App) {
    let snapshot = app.keys.snapshot();
    let kid = snapshot.active(key::Algorithm::Es256).unwrap().id.clone();

    for alg in ["none", "None", "NONE"] {
        let header = serde_json::json!({ "alg": alg, "typ": "at+jwt", "kid": kid });
        let presented = forged(&header, &access_claims(), b"");

        assert_eq!(
            rejection(&app, &expected(), &presented),
            token::Rejection::Algorithm,
            "{alg}"
        );
    }
}

async fn token_signed_with_hs256_from_the_public_key_is_rejected(app: common::App) {
    let snapshot = app.keys.snapshot();

    for algorithm in key::Algorithm::ALL {
        // The attack: use the public key, which everyone has, as an HMAC secret.
        let published = snapshot.active(algorithm).unwrap();
        let hmac_secret = published.public_jwk.to_string();
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);

        header.typ = Some("at+jwt".to_owned());
        header.kid = Some(published.id.clone());

        let hmac_key = jsonwebtoken::EncodingKey::from_secret(hmac_secret.as_bytes()).unwrap();
        let presented = jsonwebtoken::encode(&header, &access_claims(), &hmac_key).unwrap();

        assert_eq!(
            rejection(&app, &expected(), &presented),
            token::Rejection::Algorithm,
            "{algorithm}"
        );
    }
}

async fn token_with_another_audience_is_rejected(app: common::App) {
    let claims = token::AccessClaims {
        aud: "https://api.example.com".to_owned(),
        ..access_claims()
    };

    assert_eq!(
        rejection(&app, &expected(), &signed(&app, &claims)),
        token::Rejection::Audience
    );
}

async fn token_with_another_issuer_is_rejected(app: common::App) {
    let claims = token::AccessClaims {
        iss: "https://evil.example.com".to_owned(),
        ..access_claims()
    };

    assert_eq!(
        rejection(&app, &expected(), &signed(&app, &claims)),
        token::Rejection::Issuer
    );
}

async fn token_past_its_expiry_is_rejected(app: common::App) {
    let presented = signed(&app, &access_claims());
    let last_second = token::Expected {
        now: NOW + 299,
        ..expected()
    };
    let at_expiry = token::Expected {
        now: NOW + 300,
        ..expected()
    };

    assert!(token::verify_access(&app.keys.snapshot(), &last_second, &presented).is_ok());
    assert_eq!(
        rejection(&app, &at_expiry, &presented),
        token::Rejection::Expired
    );
}

async fn id_token_is_not_accepted_as_an_access_token(app: common::App) {
    let claims = token::IdClaims {
        aud: ISSUER.to_owned(),
        ..id_claims()
    };
    let id_token = token::sign_id(&app.keys.snapshot(), key::Algorithm::Es256, &claims).unwrap();

    assert_eq!(
        rejection(&app, &expected(), &id_token),
        token::Rejection::Type
    );
}

async fn token_with_a_changed_claim_is_rejected(app: common::App) {
    let presented = signed(&app, &access_claims());
    let parts: Vec<&str> = presented.split('.').collect();
    let changed = token::AccessClaims {
        scope: "openid identity:manage".to_owned(),
        ..access_claims()
    };
    let claims = secret::encode(&serde_json::to_vec(&changed).unwrap());
    let tampered = format!("{}.{claims}.{}", parts[0], parts[2]);

    assert_eq!(
        rejection(&app, &expected(), &tampered),
        token::Rejection::Signature
    );
}

async fn token_that_names_an_unknown_key_is_rejected(app: common::App) {
    for header in [
        serde_json::json!({ "alg": "ES256", "typ": "at+jwt", "kid": "not-a-key-of-ours" }),
        serde_json::json!({ "alg": "ES256", "typ": "at+jwt" }),
    ] {
        let presented = forged(&header, &access_claims(), &[0; 64]);

        assert_eq!(
            rejection(&app, &expected(), &presented),
            token::Rejection::UnknownKey
        );
    }
}

async fn token_whose_algorithm_differs_from_its_key_is_rejected(app: common::App) {
    let snapshot = app.keys.snapshot();
    let rsa = snapshot.active(key::Algorithm::Rs256).unwrap();
    let header = serde_json::json!({ "alg": "ES256", "typ": "at+jwt", "kid": rsa.id });
    let presented = forged(&header, &access_claims(), &[0; 64]);

    assert_eq!(
        rejection(&app, &expected(), &presented),
        token::Rejection::Algorithm
    );
}

async fn text_that_is_not_a_token_is_rejected(app: common::App) {
    for presented in ["", "not a token", "a.b.c", "e30.e30.e30"] {
        assert_eq!(
            rejection(&app, &expected(), presented),
            token::Rejection::Malformed,
            "{presented:?}"
        );
    }
}
