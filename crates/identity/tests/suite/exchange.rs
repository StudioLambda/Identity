//! The token endpoint: client authentication and the authorization code grant.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use base64::Engine;
use identity::client;
use identity::key;
use identity::session;
use identity::store;
use identity::token;
use identity::user;
use p256::ecdsa::signature::Verifier;

use crate::common;

crate::harness![
    code_is_traded_for_an_access_token_and_an_id_token,
    access_token_follows_rfc_9068,
    id_token_carries_the_login,
    id_token_verifies_against_the_published_keys_without_our_code,
    client_that_asks_for_rs256_gets_rs256,
    secret_in_the_form_is_accepted,
    public_client_sends_no_secret,
    public_client_with_a_secret_is_refused,
    wrong_secret_is_refused,
    missing_secret_is_refused,
    unknown_client_is_refused,
    client_that_authenticates_twice_is_refused,
    malformed_basic_credentials_are_refused,
    wrong_verifier_is_refused_and_spends_the_code,
    missing_verifier_is_refused_and_keeps_the_code,
    wrong_redirect_uri_is_refused,
    code_of_another_client_is_refused,
    code_is_traded_once,
    unknown_code_is_refused,
    grant_types_that_do_not_exist_are_refused,
    grant_type_the_client_is_not_registered_for_is_refused,
    repeated_parameter_is_refused,
    code_of_a_revoked_session_is_refused,
    code_of_a_disabled_user_is_refused,
    parameters_in_the_query_are_ignored,
    endpoint_only_answers_post,
    machine_gets_an_access_token_for_itself,
    machine_token_verifies_and_has_no_session,
    machine_gets_only_the_scopes_it_asks_for,
    machine_cannot_ask_for_an_unregistered_scope,
    public_client_cannot_use_client_credentials,
    machine_needs_its_secret,
];

async fn scene_with(app: &common::App, more: &[(&str, &str)]) -> common::Scene {
    common::scene_with(app, more).await
}

async fn scene(app: &common::App) -> common::Scene {
    common::scene_with(app, &[]).await
}

/// The form of a correct token request for a scene.
fn form(scene: &common::Scene) -> Vec<(&str, &str)> {
    vec![
        ("grant_type", "authorization_code"),
        ("code", scene.code.as_str()),
        ("redirect_uri", common::REDIRECT_URI),
        ("code_verifier", scene.pkce.verifier.as_str()),
    ]
}

/// Sends a token request with the secret of the scene in the header.
async fn trade(
    app: &common::App,
    scene: &common::Scene,
    fields: &[(&str, &str)],
) -> http::Response<axum::body::Body> {
    common::token_request(app, scene, fields).await
}

/// Replaces or removes one field of a form. A value of `""` removes it.
fn with<'a>(
    mut fields: Vec<(&'a str, &'a str)>,
    name: &'a str,
    value: &'a str,
) -> Vec<(&'a str, &'a str)> {
    fields.retain(|(existing, _)| *existing != name);

    if !value.is_empty() {
        fields.push((name, value));
    }

    fields
}

/// Asserts that a response is an OAuth error with the given status and code.
async fn assert_error(
    response: http::Response<axum::body::Body>,
    status: http::StatusCode,
    error: &str,
) {
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["content-type"], "application/json");

    let body = common::json(response).await;

    assert_eq!(body["error"], error, "{body}");
    assert!(body["error_description"].is_string());
    assert!(body.get("access_token").is_none());
}

async fn code_is_traded_for_an_access_token_and_an_id_token(app: common::App) {
    let scene = scene_with(&app, &[("scope", "openid email")]).await;
    let response = trade(&app, &scene, &form(&scene)).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["content-type"], "application/json");

    let body = common::json(response).await;

    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["expires_in"], 300);
    assert_eq!(body["scope"], "openid email");
    assert_eq!(body["access_token"].as_str().unwrap().split('.').count(), 3);
    assert_eq!(body["id_token"].as_str().unwrap().split('.').count(), 3);
    assert_eq!(
        body["refresh_token"].as_str().unwrap().len(),
        identity::secret::TOKEN_LENGTH
    );
}

async fn access_token_follows_rfc_9068(app: common::App) {
    let scene = scene_with(&app, &[("scope", "openid profile")]).await;
    let body = common::json(trade(&app, &scene, &form(&scene)).await).await;
    let access_token = body["access_token"].as_str().unwrap();
    let now = store::now();
    let expected = token::Expected {
        issuer: "http://localhost:8080",
        audience: Some("http://localhost:8080"),
        now,
    };
    let claims = token::verify_access(&app.keys.snapshot(), &expected, access_token).unwrap();
    let header = common::jwt_part(access_token, 0);

    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(header["alg"], "ES256");
    assert_eq!(claims.sub, scene.person.user.id);
    assert_eq!(claims.client_id, scene.client.id);
    assert_eq!(claims.scope, "openid profile");
    assert_eq!(claims.exp - claims.iat, 300);
    assert!((now - 5..=now).contains(&claims.iat));
    assert_eq!(
        uuid::Uuid::parse_str(&claims.jti)
            .unwrap()
            .get_version_num(),
        7
    );
    assert!(claims.sid.is_some());
}

async fn id_token_carries_the_login(app: common::App) {
    let scene = scene_with(&app, &[("nonce", "n-0S6_WzA2Mj")]).await;
    let body = common::json(trade(&app, &scene, &form(&scene)).await).await;
    let access_token = body["access_token"].as_str().unwrap();
    let id_token = body["id_token"].as_str().unwrap();
    let header = common::jwt_part(id_token, 0);
    let claims = common::jwt_part(id_token, 1);
    let settings = common::settings("unused").build().unwrap();
    let cookie = scene.browser.cookie("identity").unwrap();
    let current = session::find(&app.store, &settings, cookie, store::now())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(header["typ"], "JWT");
    assert_eq!(claims["iss"], "http://localhost:8080");
    assert_eq!(claims["sub"], scene.person.user.id);
    assert_eq!(claims["aud"], scene.client.id);
    assert_eq!(claims["nonce"], "n-0S6_WzA2Mj");
    assert_eq!(claims["auth_time"], current.created_at);
    assert_eq!(claims["amr"], serde_json::json!(["pwd"]));
    assert_eq!(claims["sid"], current.id);
    assert_eq!(claims["at_hash"], token::access_token_hash(access_token));
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        300
    );

    // The access token names the same person and the same session.
    let access = common::jwt_part(access_token, 1);

    assert_eq!(access["sub"], claims["sub"]);
    assert_eq!(access["sid"], claims["sid"]);
}

/// Decodes base64url without padding.
fn decode(text: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .unwrap()
}

/// Fetches the published keys and returns the one a token names in its header.
async fn published_key(app: &common::App, jwt: &str) -> serde_json::Value {
    let jwks = common::json(common::get(&app.router(), "/oauth/jwks").await).await;
    let kid = common::jwt_part(jwt, 0)["kid"].clone();
    let keys = jwks["keys"].as_array().unwrap();

    keys.iter().find(|key| key["kid"] == kid).unwrap().clone()
}

// The check a client library does, written out with the curve library alone: none of our
// token code and none of the JWT library that signed it. A second JWT crate would bring
// some twenty crates into the tree for this one test.
async fn id_token_verifies_against_the_published_keys_without_our_code(app: common::App) {
    let scene = scene(&app).await;
    let body = common::json(trade(&app, &scene, &form(&scene)).await).await;
    let id_token = body["id_token"].as_str().unwrap();
    let jwk = published_key(&app, id_token).await;
    let (signed, signature) = id_token.rsplit_once('.').unwrap();

    assert_eq!(jwk["kty"], "EC");
    assert_eq!(jwk["crv"], "P-256");

    // RFC 7518, section 3.4: the key is the point (x, y), the signature is r then s.
    let mut point = vec![4_u8];

    point.extend(decode(jwk["x"].as_str().unwrap()));
    point.extend(decode(jwk["y"].as_str().unwrap()));

    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).unwrap();
    let signature = p256::ecdsa::Signature::from_slice(&decode(signature)).unwrap();

    key.verify(signed.as_bytes(), &signature).unwrap();

    // The same key refuses the token once a claim is changed.
    let forged = signed.replace(signed.split('.').nth(1).unwrap(), "e30");

    assert!(key.verify(forged.as_bytes(), &signature).is_err());
}

async fn client_that_asks_for_rs256_gets_rs256(app: common::App) {
    let scene = scene(&app).await;
    let changes = client::Changes {
        signing_algorithm: Some(key::Algorithm::Rs256),
        ..client::Changes::default()
    };

    client::update(&app.store, &scene.client.id, &changes, store::now())
        .await
        .unwrap()
        .unwrap();

    let body = common::json(trade(&app, &scene, &form(&scene)).await).await;
    let id_token = body["id_token"].as_str().unwrap();
    let access_token = body["access_token"].as_str().unwrap();
    let jwk = published_key(&app, id_token).await;
    let expected = token::Expected {
        issuer: "http://localhost:8080",
        audience: Some("http://localhost:8080"),
        now: store::now(),
    };

    assert_eq!(common::jwt_part(id_token, 0)["alg"], "RS256");
    assert_eq!(common::jwt_part(access_token, 0)["alg"], "RS256");
    assert_eq!(jwk["kty"], "RSA");
    assert!(token::verify_access(&app.keys.snapshot(), &expected, access_token).is_ok());
}

async fn secret_in_the_form_is_accepted(app: common::App) {
    let scene = scene(&app).await;
    let mut fields = form(&scene);

    fields.push(("client_id", scene.client.id.as_str()));
    fields.push(("client_secret", scene.secret.as_str()));

    let response = common::post_form(
        &app.router(),
        "/oauth/token",
        &common::ClientAuth::Form,
        &fields,
    )
    .await;

    assert_eq!(response.status(), http::StatusCode::OK);
}

/// Registers a public client and brings a login of it to its code.
async fn public_scene(app: &common::App) -> common::Scene {
    let draft = client::Draft::new("Phone app", client::Kind::Public)
        .trusted(true)
        .redirect_uri(common::REDIRECT_URI)
        .scope("openid")
        .grant(client::Grant::AuthorizationCode);
    let client = client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
        .client;
    let (mut browser, person) = common::signed_in_browser(app).await;
    let pkce = common::pkce();
    let code = common::code_for(&mut browser, &client.id, &pkce.challenge, &[]).await;

    common::Scene {
        client,
        secret: String::new(),
        person,
        browser,
        pkce,
        code,
    }
}

async fn public_client_sends_no_secret(app: common::App) {
    let scene = public_scene(&app).await;
    let mut fields = form(&scene);

    fields.push(("client_id", scene.client.id.as_str()));

    let response = common::post_form(
        &app.router(),
        "/oauth/token",
        &common::ClientAuth::Form,
        &fields,
    )
    .await;
    let body = common::json(response).await;

    assert_eq!(body["token_type"], "Bearer", "{body}");
    assert_eq!(
        common::jwt_part(body["id_token"].as_str().unwrap(), 1)["sub"],
        scene.person.user.id
    );
}

async fn public_client_with_a_secret_is_refused(app: common::App) {
    let scene = public_scene(&app).await;
    let mut in_form = form(&scene);

    in_form.push(("client_id", scene.client.id.as_str()));
    in_form.push(("client_secret", "anything"));

    let posted = common::post_form(
        &app.router(),
        "/oauth/token",
        &common::ClientAuth::Form,
        &in_form,
    )
    .await;
    let auth = common::ClientAuth::Basic(&scene.client.id, "anything");
    let basic = common::post_form(&app.router(), "/oauth/token", &auth, &form(&scene)).await;

    assert_error(posted, http::StatusCode::UNAUTHORIZED, "invalid_client").await;
    assert_error(basic, http::StatusCode::UNAUTHORIZED, "invalid_client").await;
}

async fn wrong_secret_is_refused(app: common::App) {
    let scene = scene(&app).await;
    let auth = common::ClientAuth::Basic(&scene.client.id, "not the secret");
    let basic = common::post_form(&app.router(), "/oauth/token", &auth, &form(&scene)).await;

    // A client that used the header is told which scheme the endpoint takes.
    assert_eq!(
        basic.headers()["www-authenticate"],
        r#"Basic realm="identity""#
    );
    assert_error(basic, http::StatusCode::UNAUTHORIZED, "invalid_client").await;

    let mut fields = form(&scene);

    fields.push(("client_id", scene.client.id.as_str()));
    fields.push(("client_secret", "not the secret"));

    let posted = common::post_form(
        &app.router(),
        "/oauth/token",
        &common::ClientAuth::Form,
        &fields,
    )
    .await;

    assert!(posted.headers().get("www-authenticate").is_none());
    assert_error(posted, http::StatusCode::UNAUTHORIZED, "invalid_client").await;

    // Neither try spent the code.
    assert_eq!(
        trade(&app, &scene, &form(&scene)).await.status(),
        http::StatusCode::OK
    );
}

async fn missing_secret_is_refused(app: common::App) {
    let scene = scene(&app).await;
    let mut fields = form(&scene);

    fields.push(("client_id", scene.client.id.as_str()));

    let named_only = common::post_form(
        &app.router(),
        "/oauth/token",
        &common::ClientAuth::Form,
        &fields,
    )
    .await;
    let nameless = common::post_form(
        &app.router(),
        "/oauth/token",
        &common::ClientAuth::Form,
        &form(&scene),
    )
    .await;

    assert_error(named_only, http::StatusCode::UNAUTHORIZED, "invalid_client").await;
    assert_error(nameless, http::StatusCode::UNAUTHORIZED, "invalid_client").await;
}

async fn unknown_client_is_refused(app: common::App) {
    let scene = scene(&app).await;
    let auth = common::ClientAuth::Basic("no-such-client", &scene.secret);
    let response = common::post_form(&app.router(), "/oauth/token", &auth, &form(&scene)).await;

    assert_error(response, http::StatusCode::UNAUTHORIZED, "invalid_client").await;
}

async fn client_that_authenticates_twice_is_refused(app: common::App) {
    let scene = scene(&app).await;
    let both = with(form(&scene), "client_secret", &scene.secret);
    let another = with(form(&scene), "client_id", "another-client");

    assert_error(
        trade(&app, &scene, &both).await,
        http::StatusCode::BAD_REQUEST,
        "invalid_request",
    )
    .await;
    assert_error(
        trade(&app, &scene, &another).await,
        http::StatusCode::BAD_REQUEST,
        "invalid_request",
    )
    .await;

    // Naming itself again in the form, as some libraries do, is not a second way.
    let same = with(form(&scene), "client_id", &scene.client.id);

    assert_eq!(
        trade(&app, &scene, &same).await.status(),
        http::StatusCode::OK
    );
}

async fn malformed_basic_credentials_are_refused(app: common::App) {
    let scene = scene(&app).await;
    let no_colon = base64::engine::general_purpose::STANDARD.encode("no-colon-here");

    for value in [
        "Basic",
        "Basic not base64!",
        &format!("Basic {no_colon}"),
        "Bearer abc",
        "Digest abc",
    ] {
        let request = http::Request::post("/oauth/token")
            .header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(http::header::AUTHORIZATION, value)
            .body(axum::body::Body::from(format!(
                "grant_type=authorization_code&code={}",
                scene.code
            )))
            .unwrap();
        let response = common::send(&app.router(), request).await;

        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED, "{value}");
        assert_eq!(common::json(response).await["error"], "invalid_client");
    }
}

async fn wrong_verifier_is_refused_and_spends_the_code(app: common::App) {
    let scene = scene(&app).await;
    let other = common::pkce();
    let wrong = with(form(&scene), "code_verifier", &other.verifier);
    let plain = with(form(&scene), "code_verifier", &scene.pkce.challenge);

    assert_error(
        trade(&app, &scene, &wrong).await,
        http::StatusCode::BAD_REQUEST,
        "invalid_grant",
    )
    .await;
    // Whoever had the code and not the verifier gets no second guess.
    assert_error(
        trade(&app, &scene, &form(&scene)).await,
        http::StatusCode::BAD_REQUEST,
        "invalid_grant",
    )
    .await;

    let scene = self::scene(&app).await;

    assert_error(
        trade(&app, &scene, &plain).await,
        http::StatusCode::BAD_REQUEST,
        "invalid_grant",
    )
    .await;
}

async fn missing_verifier_is_refused_and_keeps_the_code(app: common::App) {
    let scene = scene(&app).await;

    for missing in ["code_verifier", "redirect_uri", "code"] {
        let fields = with(form(&scene), missing, "");

        assert_error(
            trade(&app, &scene, &fields).await,
            http::StatusCode::BAD_REQUEST,
            "invalid_request",
        )
        .await;
    }

    assert_eq!(
        trade(&app, &scene, &form(&scene)).await.status(),
        http::StatusCode::OK
    );
}

async fn wrong_redirect_uri_is_refused(app: common::App) {
    let scene = scene(&app).await;

    for redirect_uri in [
        "https://app.example.com/callback/",
        "https://evil.example.com/callback",
    ] {
        let scene = self::scene(&app).await;
        let fields = with(form(&scene), "redirect_uri", redirect_uri);

        assert_error(
            trade(&app, &scene, &fields).await,
            http::StatusCode::BAD_REQUEST,
            "invalid_grant",
        )
        .await;
    }

    assert_eq!(
        trade(&app, &scene, &form(&scene)).await.status(),
        http::StatusCode::OK
    );
}

async fn code_of_another_client_is_refused(app: common::App) {
    let scene = scene(&app).await;
    let thief = common::web_client(&app.store).await;
    let auth = common::ClientAuth::Basic(&thief.client.id, thief.secret.as_ref().unwrap().expose());
    let stolen = common::post_form(&app.router(), "/oauth/token", &auth, &form(&scene)).await;

    assert_error(stolen, http::StatusCode::BAD_REQUEST, "invalid_grant").await;
    assert_eq!(
        trade(&app, &scene, &form(&scene)).await.status(),
        http::StatusCode::OK
    );
}

async fn code_is_traded_once(app: common::App) {
    let scene = scene(&app).await;

    assert_eq!(
        trade(&app, &scene, &form(&scene)).await.status(),
        http::StatusCode::OK
    );
    assert_error(
        trade(&app, &scene, &form(&scene)).await,
        http::StatusCode::BAD_REQUEST,
        "invalid_grant",
    )
    .await;
}

async fn unknown_code_is_refused(app: common::App) {
    let scene = scene(&app).await;
    let never_issued = identity::secret::Token::generate().unwrap();

    for code in ["short", never_issued.expose()] {
        let fields = with(form(&scene), "code", code);

        assert_error(
            trade(&app, &scene, &fields).await,
            http::StatusCode::BAD_REQUEST,
            "invalid_grant",
        )
        .await;
    }
}

async fn grant_types_that_do_not_exist_are_refused(app: common::App) {
    let scene = scene(&app).await;

    for grant_type in [
        "password",
        "implicit",
        "urn:ietf:params:oauth:grant-type:device_code",
    ] {
        let fields = with(form(&scene), "grant_type", grant_type);

        assert_error(
            trade(&app, &scene, &fields).await,
            http::StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
        )
        .await;
    }

    let missing = with(form(&scene), "grant_type", "");

    assert_error(
        trade(&app, &scene, &missing).await,
        http::StatusCode::BAD_REQUEST,
        "invalid_request",
    )
    .await;
}

async fn grant_type_the_client_is_not_registered_for_is_refused(app: common::App) {
    let scene = scene(&app).await;
    let fields = with(form(&scene), "grant_type", "client_credentials");

    assert_error(
        trade(&app, &scene, &fields).await,
        http::StatusCode::BAD_REQUEST,
        "unauthorized_client",
    )
    .await;
}

async fn repeated_parameter_is_refused(app: common::App) {
    let scene = scene(&app).await;
    let mut fields = form(&scene);

    fields.push(("code", "another"));

    assert_error(
        trade(&app, &scene, &fields).await,
        http::StatusCode::BAD_REQUEST,
        "invalid_request",
    )
    .await;
}

async fn code_of_a_revoked_session_is_refused(app: common::App) {
    let scene = scene(&app).await;
    let settings = common::settings("unused").build().unwrap();
    let cookie = scene.browser.cookie("identity").unwrap();
    let current = session::find(&app.store, &settings, cookie, store::now())
        .await
        .unwrap()
        .unwrap();

    session::revoke(&app.store, &current.id).await.unwrap();

    assert_error(
        trade(&app, &scene, &form(&scene)).await,
        http::StatusCode::BAD_REQUEST,
        "invalid_grant",
    )
    .await;
}

async fn code_of_a_disabled_user_is_refused(app: common::App) {
    let scene = scene(&app).await;

    user::set_disabled(&app.store, &scene.person.user.id, true, store::now())
        .await
        .unwrap();

    assert_error(
        trade(&app, &scene, &form(&scene)).await,
        http::StatusCode::BAD_REQUEST,
        "invalid_grant",
    )
    .await;
}

async fn parameters_in_the_query_are_ignored(app: common::App) {
    let scene = scene(&app).await;
    let auth = common::ClientAuth::Basic(&scene.client.id, &scene.secret);
    let path = format!(
        "/oauth/token?grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}",
        scene.code,
        common::percent_encode(common::REDIRECT_URI),
        scene.pkce.verifier
    );
    let response = common::post_form(&app.router(), &path, &auth, &[]).await;

    assert_error(response, http::StatusCode::BAD_REQUEST, "invalid_request").await;
}

async fn endpoint_only_answers_post(app: common::App) {
    let response = common::get(&app.router(), "/oauth/token").await;

    assert_eq!(response.status(), http::StatusCode::METHOD_NOT_ALLOWED);
}

/// Registers a machine: a confidential client with the grant and the scope of the API.
async fn machine(app: &common::App) -> client::Created {
    let draft = client::Draft::new("Billing job", client::Kind::Confidential)
        .scope("identity:manage")
        .scope("identity:account")
        .grant(client::Grant::ClientCredentials);

    client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
}

/// Sends a `client_credentials` request for a machine, with its secret in the header.
async fn ask_as(
    app: &common::App,
    machine: &client::Created,
    more: &[(&str, &str)],
) -> http::Response<axum::body::Body> {
    let secret = machine.secret.as_ref().unwrap().expose();
    let auth = common::ClientAuth::Basic(&machine.client.id, secret);
    let mut fields = vec![("grant_type", "client_credentials")];

    fields.extend_from_slice(more);

    common::post_form(&app.router(), "/oauth/token", &auth, &fields).await
}

async fn machine_gets_an_access_token_for_itself(app: common::App) {
    let machine = machine(&app).await;
    let response = ask_as(&app, &machine, &[]).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");

    let body = common::json(response).await;

    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["expires_in"], 300);
    assert_eq!(body["scope"], "identity:manage identity:account");
    assert!(body.get("id_token").is_none());
    assert!(body.get("refresh_token").is_none());
}

async fn machine_token_verifies_and_has_no_session(app: common::App) {
    let machine = machine(&app).await;
    let body = common::json(ask_as(&app, &machine, &[]).await).await;
    let access_token = body["access_token"].as_str().unwrap();
    let now = store::now();
    let expected = token::Expected {
        issuer: "http://localhost:8080",
        audience: Some("http://localhost:8080"),
        now,
    };
    let claims = token::verify_access(&app.keys.snapshot(), &expected, access_token).unwrap();

    assert_eq!(common::jwt_part(access_token, 0)["typ"], "at+jwt");
    assert_eq!(claims.sub, machine.client.id);
    assert_eq!(claims.client_id, machine.client.id);
    assert_eq!(claims.sid, None);
    assert_eq!(claims.exp - claims.iat, 300);
    assert!(claims.has_scope("identity:manage"));
}

async fn machine_gets_only_the_scopes_it_asks_for(app: common::App) {
    let machine = machine(&app).await;
    let more = [("scope", "identity:account  identity:account")];
    let body = common::json(ask_as(&app, &machine, &more).await).await;
    let claims = common::jwt_part(body["access_token"].as_str().unwrap(), 1);

    assert_eq!(body["scope"], "identity:account");
    assert_eq!(claims["scope"], "identity:account");
}

async fn machine_cannot_ask_for_an_unregistered_scope(app: common::App) {
    let machine = machine(&app).await;

    for scope in ["openid", "identity:manage groups", "everything"] {
        let response = ask_as(&app, &machine, &[("scope", scope)]).await;

        assert_error(response, http::StatusCode::BAD_REQUEST, "invalid_scope").await;
    }
}

async fn public_client_cannot_use_client_credentials(app: common::App) {
    // A public client cannot even be registered for the grant.
    let draft = client::Draft::new("Phone app", client::Kind::Public)
        .grant(client::Grant::ClientCredentials);
    let refused = client::create(&app.store, &draft, store::now()).await;

    assert!(matches!(refused, Err(client::Error::InvalidGrants(_))));

    // And one that is registered for other grants is not let through.
    let scene = public_scene(&app).await;
    let fields = [
        ("grant_type", "client_credentials"),
        ("client_id", scene.client.id.as_str()),
    ];
    let response = common::post_form(
        &app.router(),
        "/oauth/token",
        &common::ClientAuth::Form,
        &fields,
    )
    .await;

    assert_error(
        response,
        http::StatusCode::BAD_REQUEST,
        "unauthorized_client",
    )
    .await;
}

async fn machine_needs_its_secret(app: common::App) {
    let machine = machine(&app).await;
    let fields = [
        ("grant_type", "client_credentials"),
        ("client_id", machine.client.id.as_str()),
    ];
    let nameless = common::post_form(
        &app.router(),
        "/oauth/token",
        &common::ClientAuth::Form,
        &fields,
    )
    .await;
    let auth = common::ClientAuth::Basic(&machine.client.id, "not the secret");
    let wrong = common::post_form(&app.router(), "/oauth/token", &auth, &fields[..1]).await;

    assert_error(nameless, http::StatusCode::UNAUTHORIZED, "invalid_client").await;
    assert_error(wrong, http::StatusCode::UNAUTHORIZED, "invalid_client").await;
}
