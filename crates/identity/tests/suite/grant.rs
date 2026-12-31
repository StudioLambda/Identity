//! Authorization codes: issuing them, using one up, and the PKCE check.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::time::Duration;

use hiqlite::macros::params;
use identity::grant;
use identity::session;
use identity::store;

use crate::common;

crate::harness![
    code_is_redeemed_with_everything_it_was_issued_for,
    code_is_stored_as_a_digest,
    code_works_once_and_the_second_use_is_a_reuse,
    replayed_code_stops_the_trade_that_is_on_its_way,
    expired_code_is_refused,
    code_lives_as_long_as_the_setting_says,
    code_of_another_client_is_refused_and_stays_usable,
    unknown_code_is_refused,
    code_dies_with_its_session,
    code_is_issued_only_for_rows_that_exist,
    verifier_must_match_the_challenge,
    challenge_has_one_shape,
];

/// A login that is ready to be granted: a client, a user with a session, and a challenge.
struct Scene {
    approval: grant::Approval,
    pkce: common::Pkce,
    session: session::Session,
}

async fn scene(app: &common::App) -> Scene {
    let client = common::web_client(&app.store).await.client;
    let person = common::person(&app.store).await;
    let session = common::session_of(&app.store, &person.user.id)
        .await
        .session;
    let pkce = common::pkce();

    let approval = grant::Approval {
        client_id: client.id,
        user_id: person.user.id,
        session_id: session.id.clone(),
        redirect_uri: common::REDIRECT_URI.to_owned(),
        scope: "openid email".to_owned(),
        nonce: Some("n-0S6_WzA2Mj".to_owned()),
        code_challenge: pkce.challenge.clone(),
        api_id: None,
    };

    Scene {
        approval,
        pkce,
        session,
    }
}

/// Issues a code for a scene with the default settings.
async fn issue(app: &common::App, scene: &Scene, now: i64) -> String {
    let settings = common::settings("unused").build().unwrap();
    let code = grant::issue_code(&app.store, &settings, &scene.approval, now)
        .await
        .unwrap();

    code.expose().to_owned()
}

async fn code_is_redeemed_with_everything_it_was_issued_for(app: common::App) {
    let scene = scene(&app).await;
    let now = store::now();
    let code = issue(&app, &scene, now).await;
    let outcome = grant::redeem_code(&app.store, &code, &scene.approval.client_id, now + 5)
        .await
        .unwrap();

    let grant::Redemption::Redeemed(granted) = outcome else {
        panic!("the code was not redeemed: {outcome:?}");
    };

    assert_eq!(code.len(), identity::secret::TOKEN_LENGTH);
    assert_eq!(granted.client_id, scene.approval.client_id);
    assert_eq!(granted.user_id, scene.approval.user_id);
    assert_eq!(granted.session_id, scene.approval.session_id);
    assert_eq!(granted.redirect_uri, scene.approval.redirect_uri);
    assert_eq!(granted.scope, "openid email");
    assert_eq!(granted.nonce.as_deref(), Some("n-0S6_WzA2Mj"));
    assert_eq!(granted.code_challenge, scene.pkce.challenge);
    assert_eq!(granted.created_at, now);
    assert_eq!(granted.expires_at, now + 60);
    assert_eq!(granted.used_at, Some(now + 5));
    assert_eq!(
        uuid::Uuid::parse_str(&granted.id)
            .unwrap()
            .get_version_num(),
        7
    );
    assert!(granted.verifies(&scene.pkce.verifier));
}

/// Returns the digests of the codes of a client, as the table holds them.
async fn stored_digests(app: &common::App, client_id: &str) -> Vec<String> {
    let query = "SELECT code_digest FROM authorization_codes WHERE client_id = ?1";
    let rows = app
        .store
        .client()
        .query_raw(query, params!(client_id.to_owned()))
        .await
        .unwrap();

    rows.into_iter()
        .map(|mut row| row.get("code_digest"))
        .collect()
}

async fn code_is_stored_as_a_digest(app: common::App) {
    let scene = scene(&app).await;
    let code = issue(&app, &scene, store::now()).await;
    let stored = stored_digests(&app, &scene.approval.client_id).await;

    assert_eq!(stored, [identity::secret::Digest::of(&code).to_hex()]);
}

async fn code_works_once_and_the_second_use_is_a_reuse(app: common::App) {
    let scene = scene(&app).await;
    let now = store::now();
    let client_id = &scene.approval.client_id;
    let code = issue(&app, &scene, now).await;
    let first = grant::redeem_code(&app.store, &code, client_id, now)
        .await
        .unwrap();
    let second = grant::redeem_code(&app.store, &code, client_id, now + 1)
        .await
        .unwrap();
    let much_later = grant::redeem_code(&app.store, &code, client_id, now + 3600)
        .await
        .unwrap();

    let grant::Redemption::Redeemed(granted) = first else {
        panic!("the code was not redeemed");
    };

    // The reuse names the grant of the first trade, so its tokens can be ended.
    assert_eq!(second, grant::Redemption::Reused(granted.clone()));
    assert_eq!(much_later, grant::Redemption::Reused(granted));
}

async fn replayed_code_stops_the_trade_that_is_on_its_way(app: common::App) {
    let scene = scene(&app).await;
    let now = store::now();
    let client_id = &scene.approval.client_id;
    let code = issue(&app, &scene, now).await;
    let redeemed = grant::redeem_code(&app.store, &code, client_id, now)
        .await
        .unwrap();

    let grant::Redemption::Redeemed(granted) = redeemed else {
        panic!("the code was not redeemed");
    };

    // The second use of the code ends the family before its first refresh token is made.
    grant::revoke_family(&app.store, &granted.id).await.unwrap();

    let issued = grant::issue_refresh(&app.store, &granted.origin(), now + 3600, now)
        .await
        .unwrap();

    assert!(issued.is_none());
}

async fn expired_code_is_refused(app: common::App) {
    let scene = scene(&app).await;
    let now = store::now();
    let client_id = &scene.approval.client_id;
    let code = issue(&app, &scene, now).await;
    let at_expiry = grant::redeem_code(&app.store, &code, client_id, now + 60)
        .await
        .unwrap();
    let after = grant::redeem_code(&app.store, &code, client_id, now + 600)
        .await
        .unwrap();
    let just_before = grant::redeem_code(&app.store, &code, client_id, now + 59)
        .await
        .unwrap();

    assert_eq!(at_expiry, grant::Redemption::Refused);
    assert_eq!(after, grant::Redemption::Refused);
    assert!(matches!(just_before, grant::Redemption::Redeemed(_)));
}

async fn code_lives_as_long_as_the_setting_says(app: common::App) {
    let scene = scene(&app).await;
    let now = store::now();
    let dead_at_birth = common::settings("unused")
        .authorization_code_ttl(Duration::ZERO)
        .build()
        .unwrap();
    let code = grant::issue_code(&app.store, &dead_at_birth, &scene.approval, now)
        .await
        .unwrap();
    let outcome = grant::redeem_code(&app.store, code.expose(), &scene.approval.client_id, now)
        .await
        .unwrap();

    assert_eq!(outcome, grant::Redemption::Refused);
}

async fn code_of_another_client_is_refused_and_stays_usable(app: common::App) {
    let scene = scene(&app).await;
    let thief = common::web_client(&app.store).await.client;
    let now = store::now();
    let code = issue(&app, &scene, now).await;
    let stolen = grant::redeem_code(&app.store, &code, &thief.id, now)
        .await
        .unwrap();
    let again = grant::redeem_code(&app.store, &code, &thief.id, now)
        .await
        .unwrap();
    let rightful = grant::redeem_code(&app.store, &code, &scene.approval.client_id, now)
        .await
        .unwrap();
    let after = grant::redeem_code(&app.store, &code, &thief.id, now)
        .await
        .unwrap();

    assert_eq!(stolen, grant::Redemption::Refused);
    assert_eq!(again, grant::Redemption::Refused);
    assert!(matches!(rightful, grant::Redemption::Redeemed(_)));
    assert_eq!(after, grant::Redemption::Refused);
}

async fn unknown_code_is_refused(app: common::App) {
    let scene = scene(&app).await;
    let never_issued = identity::secret::Token::generate().unwrap();

    for code in ["", "short", never_issued.expose()] {
        let outcome = grant::redeem_code(&app.store, code, &scene.approval.client_id, store::now())
            .await
            .unwrap();

        assert_eq!(outcome, grant::Redemption::Refused, "{code}");
    }
}

async fn code_dies_with_its_session(app: common::App) {
    let scene = scene(&app).await;
    let now = store::now();
    let code = issue(&app, &scene, now).await;

    session::revoke(&app.store, &scene.session.id)
        .await
        .unwrap();

    let outcome = grant::redeem_code(&app.store, &code, &scene.approval.client_id, now)
        .await
        .unwrap();

    assert_eq!(outcome, grant::Redemption::Refused);
}

async fn code_is_issued_only_for_rows_that_exist(app: common::App) {
    let scene = scene(&app).await;
    let settings = common::settings("unused").build().unwrap();
    let missing = uuid::Uuid::now_v7().to_string();
    let no_client = grant::Approval {
        client_id: missing.clone(),
        ..scene.approval.clone()
    };
    let no_user = grant::Approval {
        user_id: missing.clone(),
        ..scene.approval.clone()
    };
    let no_session = grant::Approval {
        session_id: missing,
        ..scene.approval.clone()
    };

    for approval in [no_client, no_user, no_session] {
        let refused = grant::issue_code(&app.store, &settings, &approval, store::now()).await;

        assert!(matches!(refused, Err(grant::Error::Store(_))));
    }
}

async fn verifier_must_match_the_challenge(app: common::App) {
    let scene = scene(&app).await;
    let now = store::now();
    let code = issue(&app, &scene, now).await;
    let outcome = grant::redeem_code(&app.store, &code, &scene.approval.client_id, now)
        .await
        .unwrap();

    let grant::Redemption::Redeemed(granted) = outcome else {
        panic!("the code was not redeemed");
    };

    let other = common::pkce();
    let too_long = "v".repeat(129);

    assert!(granted.verifies(&scene.pkce.verifier));
    assert!(!granted.verifies(&other.verifier));
    assert!(!granted.verifies(""));
    assert!(!granted.verifies("short"));
    assert!(!granted.verifies(&too_long));
    // The `plain` method, where the verifier is the challenge itself, does not exist.
    assert!(!granted.verifies(&scene.pkce.challenge));
}

async fn challenge_has_one_shape(_app: common::App) {
    let pkce = common::pkce();
    let padded = format!("{}=", &pkce.challenge[..42]);
    let other_alphabet = format!("{}+", &pkce.challenge[..42]);
    let longer = format!("{}a", pkce.challenge);

    assert!(grant::is_challenge(&pkce.challenge));
    assert_eq!(grant::challenge_of(&pkce.verifier), pkce.challenge);

    for text in [
        "",
        "plain",
        padded.as_str(),
        other_alphabet.as_str(),
        longer.as_str(),
    ] {
        assert!(!grant::is_challenge(text), "{text}");
    }
}
