//! Attacks the server over HTTP, the way RFC 9700 (the best practice for OAuth 2.0
//! security) describes them. Every test is one attack that must fail.
//!
//! The other targets test each part from the inside. This one only uses what an attacker
//! has: a browser, a client of their own, and whatever leaked.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::body::Body;
use axum::http;
use identity::client;
use identity::key;
use identity::link;
use identity::secret;
use identity::store;
use identity::throttle;
use identity::user;

use crate::common;

crate::harness![
    // RFC 9700, 4.1: the redirect address is compared character by character.
    redirect_uri_in_another_case_is_refused,
    redirect_uri_with_a_trailing_slash_is_refused,
    redirect_uri_with_an_extra_path_is_refused,
    redirect_uri_that_climbs_the_path_is_refused,
    redirect_uri_on_a_subdomain_is_refused,
    redirect_uri_on_a_lookalike_host_is_refused,
    redirect_uri_over_http_is_refused,
    redirect_uri_on_another_port_is_refused,
    redirect_uri_with_an_extra_query_is_refused,
    redirect_uri_with_a_fragment_is_refused,
    // 4.8 and 2.1.1: PKCE cannot be left out or weakened.
    login_request_without_pkce_is_refused,
    login_request_with_plain_pkce_is_refused,
    code_without_its_verifier_is_worth_nothing,
    // 4.2 and 4.5: a stolen code.
    replayed_code_is_refused_and_ends_the_login,
    stolen_code_is_worth_nothing_to_another_client,
    stolen_code_injected_into_another_login_is_refused,
    stolen_code_is_worth_nothing_at_another_address,
    // 4.14: a stolen refresh token.
    reused_refresh_token_ends_the_login_for_the_thief_too,
    stolen_refresh_token_is_worth_nothing_to_another_client,
    refresh_token_cannot_gain_a_scope,
    // Tokens we did not sign, and tokens of another kind.
    token_with_no_signature_is_refused,
    token_signed_with_the_public_key_is_refused,
    token_that_brings_its_own_key_is_refused,
    token_that_names_a_key_of_another_algorithm_is_refused,
    id_token_is_not_an_access_token,
    // 4.7: cross-site request forgery, on every form.
    login_form_cannot_be_forged,
    code_form_cannot_be_forged,
    passkey_forms_cannot_be_forged,
    link_form_cannot_be_forged,
    consent_form_cannot_be_forged,
    logout_form_cannot_be_forged,
    // 4.16: clickjacking, and what pages may load and leak.
    no_page_can_be_framed,
    no_page_leaks_its_address,
    // Caches.
    token_answers_are_never_cached,
    pages_are_never_cached,
    // User enumeration.
    failed_logins_all_look_the_same,
    // Password guessing: many tries that arrive together.
    burst_of_guesses_gets_no_more_tries_than_a_queue,
    // 4.11: open redirects. 4.12: a redirect that repeats a form. 4.4: mix-up.
    login_never_sends_the_browser_away,
    errors_for_an_unknown_client_never_redirect,
    no_redirect_repeats_the_form,
    every_answer_to_a_client_names_the_issuer,
];

/// Asserts that a login request with `redirect_uri` ends at our own error page, for a
/// person who is signed in and would otherwise be sent on at once.
async fn assert_redirect_refused(app: &common::App, redirect_uri: &str) {
    let client = common::web_client(&app.store).await.client;
    let (mut browser, _person) = common::signed_in_browser(app).await;
    let challenge = common::pkce().challenge;

    // The registered address works, so a refusal below is about the address alone.
    common::code_for(&mut browser, &client.id, &challenge, &[]).await;

    let url = common::authorize_url(&client.id, &challenge, &[("redirect_uri", redirect_uri)]);
    let response = browser.get(&url).await;

    assert_eq!(
        response.status(),
        http::StatusCode::BAD_REQUEST,
        "{redirect_uri}"
    );
    assert!(
        response.headers().get("location").is_none(),
        "{redirect_uri}"
    );
    assert_eq!(
        common::page_data(&common::text(response).await)["page"],
        "notice"
    );
}

async fn redirect_uri_in_another_case_is_refused(app: common::App) {
    assert_redirect_refused(&app, "https://app.example.com/Callback").await;
    assert_redirect_refused(&app, "https://APP.example.com/callback").await;
    assert_redirect_refused(&app, "HTTPS://app.example.com/callback").await;
}

async fn redirect_uri_with_a_trailing_slash_is_refused(app: common::App) {
    assert_redirect_refused(&app, "https://app.example.com/callback/").await;
}

async fn redirect_uri_with_an_extra_path_is_refused(app: common::App) {
    assert_redirect_refused(&app, "https://app.example.com/callback/evil").await;
    assert_redirect_refused(&app, "https://app.example.com/callbackevil").await;
    assert_redirect_refused(&app, "https://app.example.com/").await;
}

async fn redirect_uri_that_climbs_the_path_is_refused(app: common::App) {
    assert_redirect_refused(&app, "https://app.example.com/x/../callback").await;
    assert_redirect_refused(&app, "https://app.example.com/callback/../open?to=evil").await;
    assert_redirect_refused(&app, "https://app.example.com/%63allback").await;
}

async fn redirect_uri_on_a_subdomain_is_refused(app: common::App) {
    assert_redirect_refused(&app, "https://evil.app.example.com/callback").await;
    assert_redirect_refused(&app, "https://example.com/callback").await;
}

async fn redirect_uri_on_a_lookalike_host_is_refused(app: common::App) {
    assert_redirect_refused(&app, "https://app.example.com.evil.example/callback").await;
    assert_redirect_refused(&app, "https://app.example.com@evil.example/callback").await;
    assert_redirect_refused(&app, r"https://evil.example\@app.example.com/callback").await;
}

async fn redirect_uri_over_http_is_refused(app: common::App) {
    assert_redirect_refused(&app, "http://app.example.com/callback").await;
}

async fn redirect_uri_on_another_port_is_refused(app: common::App) {
    assert_redirect_refused(&app, "https://app.example.com:8443/callback").await;
    assert_redirect_refused(&app, "https://app.example.com:443/callback").await;
}

async fn redirect_uri_with_an_extra_query_is_refused(app: common::App) {
    assert_redirect_refused(&app, "https://app.example.com/callback?next=evil").await;
}

async fn redirect_uri_with_a_fragment_is_refused(app: common::App) {
    assert_redirect_refused(&app, "https://app.example.com/callback#evil").await;
}

/// Asserts that a login request of a signed-in person gets an error and no code.
async fn assert_no_code(app: &common::App, more: &[(&str, &str)]) {
    let client = common::web_client(&app.store).await.client;
    let (mut browser, _person) = common::signed_in_browser(app).await;
    let url = common::authorize_url(&client.id, &common::pkce().challenge, more);
    let answer = common::location_query(&browser.get(&url).await);

    assert_eq!(answer["error"], "invalid_request", "{more:?}");
    assert!(!answer.contains_key("code"), "{more:?}");
}

async fn login_request_without_pkce_is_refused(app: common::App) {
    assert_no_code(
        &app,
        &[("code_challenge", ""), ("code_challenge_method", "")],
    )
    .await;
    assert_no_code(&app, &[("code_challenge", "")]).await;
}

async fn login_request_with_plain_pkce_is_refused(app: common::App) {
    assert_no_code(&app, &[("code_challenge_method", "plain")]).await;
    // Without a method the specification reads the challenge as plain.
    assert_no_code(&app, &[("code_challenge_method", "")]).await;
}

/// Trades a code with the credentials of a client, and returns the response.
async fn trade(
    app: &common::App,
    id: &str,
    secret: &str,
    code: &str,
    redirect_uri: &str,
    verifier: Option<&str>,
) -> http::Response<Body> {
    let mut fields = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
    ];

    fields.extend(verifier.map(|verifier| ("code_verifier", verifier)));

    let auth = common::ClientAuth::Basic(id, secret);

    common::post_form(&app.router(), "/oauth/token", &auth, &fields).await
}

/// Asserts that a token request failed with `error` and gave nothing away.
async fn assert_no_tokens(response: http::Response<Body>, error: &str) {
    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);

    let body = common::json(response).await;

    assert_eq!(body["error"], error, "{body}");

    for name in ["access_token", "id_token", "refresh_token"] {
        assert!(body.get(name).is_none(), "{name}");
    }
}

async fn code_without_its_verifier_is_worth_nothing(app: common::App) {
    let scene = common::scene_with(&app, &[]).await;
    let (id, secret) = (&scene.client.id, &scene.secret);
    let guess = common::pkce().verifier;
    let uri = common::REDIRECT_URI;

    // Nothing, the challenge itself, which travelled through the browser, and a guess.
    assert_no_tokens(
        trade(&app, id, secret, &scene.code, uri, None).await,
        "invalid_request",
    )
    .await;

    let challenge = Some(scene.pkce.challenge.as_str());

    assert_no_tokens(
        trade(&app, id, secret, &scene.code, uri, challenge).await,
        "invalid_grant",
    )
    .await;

    let other = common::scene_with(&app, &[]).await;
    let guessed = trade(
        &app,
        &other.client.id,
        &other.secret,
        &other.code,
        uri,
        Some(&guess),
    )
    .await;

    assert_no_tokens(guessed, "invalid_grant").await;
}

/// Tries to refresh with a token as the client of a scene.
async fn refresh(app: &common::App, scene: &common::Scene, token: &str) -> http::Response<Body> {
    let fields = [("grant_type", "refresh_token"), ("refresh_token", token)];

    common::token_request(app, scene, &fields).await
}

async fn replayed_code_is_refused_and_ends_the_login(app: common::App) {
    let scene = common::scene_with(&app, &[]).await;
    let tokens = common::tokens_of(&app, &scene).await;
    let verifier = Some(scene.pkce.verifier.as_str());
    let replay = trade(
        &app,
        &scene.client.id,
        &scene.secret,
        &scene.code,
        common::REDIRECT_URI,
        verifier,
    )
    .await;

    assert_no_tokens(replay, "invalid_grant").await;

    // One of the two who held the code is a thief, so neither keeps the login.
    let refreshed = refresh(&app, &scene, tokens["refresh_token"].as_str().unwrap()).await;

    assert_no_tokens(refreshed, "invalid_grant").await;
}

async fn stolen_code_is_worth_nothing_to_another_client(app: common::App) {
    let victim = common::scene_with(&app, &[]).await;
    let thief = common::web_client(&app.store).await;
    let secret = thief.secret.unwrap();
    let verifier = Some(victim.pkce.verifier.as_str());
    let response = trade(
        &app,
        &thief.client.id,
        secret.expose(),
        &victim.code,
        common::REDIRECT_URI,
        verifier,
    )
    .await;

    assert_no_tokens(response, "invalid_grant").await;

    // And the attempt does not take the login away from its owner.
    common::tokens_of(&app, &victim).await;
}

async fn stolen_code_injected_into_another_login_is_refused(app: common::App) {
    let victim = common::scene_with(&app, &[]).await;

    // The attacker starts a login of their own at the same client, and swaps the code on
    // the way back. The client then sends the verifier of the attacker's login.
    let (mut attacker, _person) = common::signed_in_browser(&app).await;
    let pkce = common::pkce();

    common::code_for(&mut attacker, &victim.client.id, &pkce.challenge, &[]).await;

    let response = trade(
        &app,
        &victim.client.id,
        &victim.secret,
        &victim.code,
        common::REDIRECT_URI,
        Some(&pkce.verifier),
    );

    assert_no_tokens(response.await, "invalid_grant").await;
}

async fn stolen_code_is_worth_nothing_at_another_address(app: common::App) {
    let scene = common::scene_with(&app, &[]).await;
    let verifier = Some(scene.pkce.verifier.as_str());
    let elsewhere = "https://evil.example.com/callback";
    let response = trade(
        &app,
        &scene.client.id,
        &scene.secret,
        &scene.code,
        elsewhere,
        verifier,
    )
    .await;

    assert_no_tokens(response, "invalid_grant").await;
}

async fn reused_refresh_token_ends_the_login_for_the_thief_too(app: common::App) {
    let scene = common::scene_with(&app, &[]).await;
    let tokens = common::tokens_of(&app, &scene).await;
    let stolen = tokens["refresh_token"].as_str().unwrap();

    // The thief is first and gets new tokens. Then the owner uses the token they hold.
    let thief = common::json(refresh(&app, &scene, stolen).await).await;
    let owner = refresh(&app, &scene, stolen).await;
    let again = refresh(&app, &scene, thief["refresh_token"].as_str().unwrap()).await;

    assert_no_tokens(owner, "invalid_grant").await;
    assert_no_tokens(again, "invalid_grant").await;
}

async fn stolen_refresh_token_is_worth_nothing_to_another_client(app: common::App) {
    let victim = common::scene_with(&app, &[]).await;
    let tokens = common::tokens_of(&app, &victim).await;
    let stolen = tokens["refresh_token"].as_str().unwrap();
    let thief = common::scene_with(&app, &[]).await;

    assert_no_tokens(refresh(&app, &thief, stolen).await, "invalid_grant").await;
    assert_eq!(
        refresh(&app, &victim, stolen).await.status(),
        http::StatusCode::OK
    );
}

async fn refresh_token_cannot_gain_a_scope(app: common::App) {
    // The client is registered for `groups`, and the person was not asked for it.
    let scene = common::scene_with(&app, &[("scope", "openid email")]).await;
    let tokens = common::tokens_of(&app, &scene).await;
    let fields = [
        ("grant_type", "refresh_token"),
        ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
        ("scope", "openid email groups"),
    ];

    assert_no_tokens(
        common::token_request(&app, &scene, &fields).await,
        "invalid_scope",
    )
    .await;
}

/// Asserts that `UserInfo` refuses a token.
async fn assert_token_refused(app: &common::App, token: &str) {
    let request = http::Request::get("/oauth/userinfo")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = common::send(&app.router(), request).await;

    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(common::text(response).await, "");
}

/// Signs a person in and returns the claims of their access token, which are good: only
/// the signature is left to attack.
async fn good_claims(app: &common::App) -> serde_json::Value {
    let scene = common::scene_with(app, &[]).await;
    let tokens = common::tokens_of(app, &scene).await;

    common::jwt_part(tokens["access_token"].as_str().unwrap(), 1)
}

/// Puts a token together from a header, claims and any signature.
fn assemble(header: &serde_json::Value, claims: &serde_json::Value, signature: &[u8]) -> String {
    let header = secret::encode(header.to_string().as_bytes());
    let claims = secret::encode(claims.to_string().as_bytes());

    format!("{header}.{claims}.{}", secret::encode(signature))
}

async fn token_with_no_signature_is_refused(app: common::App) {
    let claims = good_claims(&app).await;
    let kid = app
        .keys
        .snapshot()
        .active(key::Algorithm::Es256)
        .unwrap()
        .id
        .clone();

    for alg in ["none", "None", "NONE", "nOnE", "ES256", "RS256"] {
        let header = serde_json::json!({ "alg": alg, "typ": "at+jwt", "kid": kid });

        assert_token_refused(&app, &assemble(&header, &claims, b"")).await;
    }
}

async fn token_signed_with_the_public_key_is_refused(app: common::App) {
    let claims = good_claims(&app).await;

    for algorithm in key::Algorithm::ALL {
        let snapshot = app.keys.snapshot();
        let published = snapshot.active(algorithm).unwrap();
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);

        header.typ = Some("at+jwt".to_owned());
        header.kid = Some(published.id.clone());

        // Everyone has the public key. Used as an HMAC secret it must open nothing.
        let hmac_secret = published.public_jwk.to_string();
        let hmac_key = jsonwebtoken::EncodingKey::from_secret(hmac_secret.as_bytes()).unwrap();
        let token = jsonwebtoken::encode(&header, &claims, &hmac_key).unwrap();

        assert_token_refused(&app, &token).await;
    }
}

async fn token_that_brings_its_own_key_is_refused(app: common::App) {
    use p256::ecdsa::signature::Signer;

    let claims = good_claims(&app).await;
    let attacker = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let point = attacker.verifying_key().to_sec1_point(false);
    let jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": secret::encode(point.x().unwrap()),
        "y": secret::encode(point.y().unwrap()),
    });
    let kid = app
        .keys
        .snapshot()
        .active(key::Algorithm::Es256)
        .unwrap()
        .id
        .clone();

    for header in [
        serde_json::json!({ "alg": "ES256", "typ": "at+jwt", "kid": kid, "jwk": jwk }),
        serde_json::json!({ "alg": "ES256", "typ": "at+jwt", "jwk": jwk }),
        serde_json::json!({ "alg": "ES256", "typ": "at+jwt", "kid": "evil", "jku": "https://evil.example.com/jwks" }),
    ] {
        let unsigned = assemble(&header, &claims, b"");
        let input = unsigned.trim_end_matches('.');
        let signature: p256::ecdsa::Signature = attacker.sign(input.as_bytes());
        let token = format!("{input}.{}", secret::encode(&signature.to_bytes()));

        assert_token_refused(&app, &token).await;
    }
}

async fn token_that_names_a_key_of_another_algorithm_is_refused(app: common::App) {
    let claims = good_claims(&app).await;
    let snapshot = app.keys.snapshot();
    let signing = snapshot.active(key::Algorithm::Es256).unwrap();
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);

    // Signed by us, and labelled with the id of our RSA key.
    header.typ = Some("at+jwt".to_owned());
    header.kid = Some(snapshot.active(key::Algorithm::Rs256).unwrap().id.clone());

    let token = jsonwebtoken::encode(&header, &claims, &signing.encoding).unwrap();

    assert_token_refused(&app, &token).await;
}

async fn id_token_is_not_an_access_token(app: common::App) {
    let scene = common::scene_with(&app, &[]).await;
    let tokens = common::tokens_of(&app, &scene).await;

    assert_token_refused(&app, tokens["id_token"].as_str().unwrap()).await;
}

/// Posts a form as another site would make the browser do it, in every way that site can:
/// from its own origin, from an opaque one, with no origin, and from ours without the
/// field it cannot read. Asserts that each one is refused.
async fn assert_form_cannot_be_forged(
    browser: &mut common::Browser,
    path: &str,
    csrf: &str,
    fields: &[(&str, &str)],
) {
    let mut with_field = vec![("csrf", csrf)];
    let mut with_guess = vec![("csrf", "a-guess")];

    with_field.extend_from_slice(fields);
    with_guess.extend_from_slice(fields);

    // Even with the right field, which the other site cannot know.
    for origin in [Some("https://evil.example.com"), Some("null"), None] {
        let response = browser.post_from(path, origin, &with_field).await;

        assert_eq!(
            response.status(),
            http::StatusCode::FORBIDDEN,
            "{path} from {origin:?}"
        );
    }

    for form in [fields, &with_guess] {
        let response = browser.post(path, form).await;

        assert_eq!(
            response.status(),
            http::StatusCode::FORBIDDEN,
            "{path} without the field"
        );
    }
}

async fn passkey_forms_cannot_be_forged(app: common::App) {
    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get("/login").await).await;
    let csrf = common::hidden_field(&page, "csrf");

    for path in ["/login/passkey/options", "/login/passkey"] {
        assert_form_cannot_be_forged(&mut browser, path, &csrf, &[]).await;
    }
}

async fn code_form_cannot_be_forged(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get("/login").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let password = [
        ("csrf", csrf.as_str()),
        ("email", guarded.person.user.email.as_str()),
        ("password", guarded.person.password.as_str()),
    ];

    browser.post("/login", &password).await;

    let fields = [("code", guarded.recovery_codes[0].as_str())];

    assert_form_cannot_be_forged(&mut browser, "/login/totp", &csrf, &fields).await;
}

async fn login_form_cannot_be_forged(app: common::App) {
    let person = common::person(&app.store).await;
    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get("/login").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [
        ("email", person.user.email.as_str()),
        ("password", person.password.as_str()),
    ];

    // The attack signs the victim in as the attacker, whose account then gets their data.
    assert_form_cannot_be_forged(&mut browser, "/login", &csrf, &fields).await;
    assert_eq!(browser.cookie("identity"), None);
}

/// Issues a link for a user and returns its path.
async fn link_path(app: &common::App, user_id: &str) -> String {
    let issued = link::issue(&app.store, user_id, link::Purpose::Recovery, store::now()).await;

    format!("{}{}", link::PATH_PREFIX, issued.unwrap().token.expose())
}

async fn link_form_cannot_be_forged(app: common::App) {
    let person = common::person(&app.store).await;
    let path = link_path(&app, &person.user.id).await;
    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get(&path).await).await;
    let csrf = common::hidden_field(&page, "csrf");

    assert_form_cannot_be_forged(
        &mut browser,
        &path,
        &csrf,
        &[("password", "a password of the attacker")],
    )
    .await;

    // The link is still open, so the password was not set.
    assert_eq!(browser.get(&path).await.status(), http::StatusCode::OK);
}

/// Registers a client that is not trusted, so that its first login asks for consent.
async fn untrusted_client(app: &common::App) -> client::Client {
    let draft = client::Draft::new("Stranger", client::Kind::Public)
        .redirect_uri(common::REDIRECT_URI)
        .scope("openid")
        .grant(client::Grant::AuthorizationCode);

    client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
        .client
}

/// Returns the address of the consent page for a login at a client.
async fn consent_url(browser: &mut common::Browser, client_id: &str) -> String {
    let url = common::authorize_url(client_id, &common::pkce().challenge, &[]);
    let response = browser.get(&url).await;

    response.headers()["location"].to_str().unwrap().to_owned()
}

async fn consent_form_cannot_be_forged(app: common::App) {
    let client = untrusted_client(&app).await;
    let (mut browser, _person) = common::signed_in_browser(&app).await;
    let url = consent_url(&mut browser, &client.id).await;
    let page = common::text(browser.get(&url).await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let return_to = common::hidden_field(&page, "return_to");
    let fields = [("return_to", return_to.as_str()), ("decision", "approve")];

    assert_form_cannot_be_forged(&mut browser, "/consent", &csrf, &fields).await;

    // Nothing was approved: the next login asks again.
    assert!(
        consent_url(&mut browser, &client.id)
            .await
            .starts_with("/consent?")
    );
}

async fn logout_form_cannot_be_forged(app: common::App) {
    let (mut browser, person) = common::signed_in_browser(&app).await;
    let page = common::text(browser.get("/oauth/logout").await).await;
    let csrf = common::hidden_field(&page, "csrf");

    assert_form_cannot_be_forged(&mut browser, "/oauth/logout", &csrf, &[("confirm", "yes")]).await;
    assert_eq!(
        common::session_in(&app, &browser).await.user_id,
        person.user.id
    );
}

/// Opens every kind of page the server has, and returns each with its name.
async fn every_page(app: &common::App) -> Vec<(&'static str, http::Response<Body>)> {
    let (mut browser, person) = common::signed_in_browser(app).await;
    let mut anonymous = common::Browser::new(app.router());
    let client = untrusted_client(app).await;
    let consent = consent_url(&mut browser, &client.id).await;
    let link = link_path(app, &person.user.id).await;
    let form = common::text(anonymous.get("/login").await).await;
    let csrf = common::hidden_field(&form, "csrf");
    let failed = [
        ("csrf", csrf.as_str()),
        ("email", "nobody@example.com"),
        ("password", "wrong"),
    ];

    vec![
        ("login", anonymous.get("/login").await),
        ("failed login", anonymous.post("/login", &failed).await),
        ("signed in", browser.get("/login").await),
        ("consent", browser.get(&consent).await),
        ("set password", anonymous.get(&link).await),
        ("link that is gone", anonymous.get("/link/unknown").await),
        ("sign out", browser.get("/oauth/logout").await),
        ("signed out", anonymous.get("/oauth/logout").await),
        ("invalid request", anonymous.get("/oauth/authorize").await),
    ]
}

async fn no_page_can_be_framed(app: common::App) {
    for (name, page) in every_page(&app).await {
        let policy = page.headers()["content-security-policy"].to_str().unwrap();

        assert_eq!(page.headers()["x-frame-options"], "DENY", "{name}");
        assert!(
            policy.contains("frame-ancestors 'none'"),
            "{name}: {policy}"
        );
        // And nothing on it may run a script of someone else or post a form elsewhere.
        assert!(policy.contains("default-src 'none'"), "{name}: {policy}");
        assert!(policy.contains("script-src 'self';"), "{name}: {policy}");
        assert!(policy.contains("form-action 'self'"), "{name}: {policy}");
        assert!(!policy.contains("unsafe"), "{name}: {policy}");
    }
}

async fn no_page_leaks_its_address(app: common::App) {
    // The address of a link page is a credential, and that of a login names the client.
    // Our own origin may see it: a stricter policy makes browsers hide the origin of a form.
    for (name, page) in every_page(&app).await {
        assert_eq!(page.headers()["referrer-policy"], "same-origin", "{name}");
    }
}

async fn pages_are_never_cached(app: common::App) {
    for (name, page) in every_page(&app).await {
        assert_eq!(page.headers()["cache-control"], "no-store", "{name}");
    }
}

async fn token_answers_are_never_cached(app: common::App) {
    let scene = common::scene_with(&app, &[]).await;
    let verifier = Some(scene.pkce.verifier.as_str());
    let (id, uri) = (&scene.client.id, common::REDIRECT_URI);
    let granted = trade(&app, id, &scene.secret, &scene.code, uri, verifier).await;
    let refused = trade(&app, id, &scene.secret, &scene.code, uri, verifier).await;
    let unproven = trade(&app, id, "wrong", &scene.code, uri, verifier).await;

    assert_eq!(granted.status(), http::StatusCode::OK);

    for response in [granted, refused, unproven] {
        assert_eq!(response.headers()["cache-control"], "no-store");
        // No page of another origin may read the answer of a client's backend.
        assert!(
            !response
                .headers()
                .contains_key("access-control-allow-origin")
        );
    }
}

/// Signs in with an address and a password that fail, and returns what the browser sees,
/// without the parts that differ for every visitor.
async fn failed_login(
    app: &common::App,
    email: &str,
    password: &str,
) -> (http::StatusCode, Vec<String>, String) {
    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get("/login").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", email),
        ("password", password),
    ];
    let response = browser.post("/login", &fields).await;
    let status = response.status();
    let mut headers: Vec<String> = response
        .headers()
        .iter()
        .filter(|(name, _)| !["x-request-id", "content-length"].contains(&name.as_str()))
        .map(|(name, value)| format!("{name}: {}", value.to_str().unwrap()))
        .collect();

    headers.sort_unstable();

    let body = common::text(response)
        .await
        .replace(&csrf, "CSRF")
        .replace(email, "EMAIL");

    (status, headers, body)
}

async fn failed_logins_all_look_the_same(_: common::App) {
    // The page has a button for each provider, and other tests add some while this one compares.
    let (app, _directory) = common::App::private().await;
    let known = common::person(&app.store).await;
    let disabled = common::person(&app.store).await;
    let locked = common::person(&app.store).await;
    let invited = common::unique_email();
    let now = store::now();

    user::set_disabled(&app.store, &disabled.user.id, true, now)
        .await
        .unwrap();
    user::create(&app.store, &user::Draft::new(&invited), now)
        .await
        .unwrap();

    for _ in 0..throttle::LOCK_AFTER {
        throttle::fail(&app.store, &locked.user.email, now)
            .await
            .unwrap();
    }

    let wrong = failed_login(&app, &known.user.email, "not the password at all").await;

    assert_eq!(wrong.0, http::StatusCode::UNAUTHORIZED);

    // Nobody, someone who never set a password, and the right password of someone who may
    // not come in: from the outside each is a wrong password.
    let nobody = common::unique_email();

    assert_eq!(
        failed_login(&app, &nobody, "not the password at all").await,
        wrong
    );
    assert_eq!(
        failed_login(&app, &invited, "not the password at all").await,
        wrong
    );
    assert_eq!(
        failed_login(&app, &disabled.user.email, &disabled.password).await,
        wrong
    );
    assert_eq!(
        failed_login(&app, &locked.user.email, &locked.password).await,
        wrong
    );
}

/// Addresses that a careless check takes for a path of ours.
const AWAY: [&str; 9] = [
    "https://evil.example.com/",
    "//evil.example.com/",
    "/\\evil.example.com/",
    "\\\\evil.example.com/",
    "/\t/evil.example.com/",
    "/\n/evil.example.com/",
    "javascript:alert(1)",
    "http:evil.example.com",
    " //evil.example.com",
];

async fn burst_of_guesses_gets_no_more_tries_than_a_queue(app: common::App) {
    let person = common::person(&app.store).await;
    let router = app.router();
    let guesses = (0..24).map(async |_| {
        let mut browser = common::Browser::new(router.clone());
        let page = common::text(browser.get("/login").await).await;
        let csrf = common::hidden_field(&page, "csrf");
        let fields = [
            ("csrf", csrf.as_str()),
            ("email", person.user.email.as_str()),
            ("password", "not the password at all"),
        ];

        browser.post("/login", &fields).await.status()
    });

    for status in futures_util::future::join_all(guesses).await {
        assert_eq!(status, http::StatusCode::UNAUTHORIZED);
    }

    // The gate was open for every one of them, and only the free ones were compared with the
    // password. The first try that costs a wait may still have been the only one of its count.
    let metrics = common::text(common::get(&router, "/metrics").await).await;
    let failed = r#"identity_logins_total{outcome="failed"} "#;
    let tried = metrics.lines().find_map(|line| line.strip_prefix(failed));
    let tried: i64 = tried.unwrap().parse().unwrap();

    assert!(tried <= throttle::FREE_FAILURES + 1, "{tried} tries");
}

async fn login_never_sends_the_browser_away(app: common::App) {
    let person = common::person(&app.store).await;

    for away in AWAY {
        let mut browser = common::Browser::new(app.router());
        let url = format!("/login?return_to={}", common::percent_encode(away));
        let page = common::text(browser.get(&url).await).await;
        let csrf = common::hidden_field(&page, "csrf");
        let fields = [
            ("csrf", csrf.as_str()),
            ("email", person.user.email.as_str()),
            ("password", person.password.as_str()),
            ("return_to", away),
        ];
        let submitted = browser.post("/login", &fields).await;

        assert!(!page.contains("evil"), "{away:?}");
        assert_eq!(submitted.status(), http::StatusCode::SEE_OTHER, "{away:?}");
        assert_eq!(submitted.headers()["location"], "/login", "{away:?}");

        // The same for someone who is signed in already.
        let signed_in = browser.get(&url).await;

        assert_eq!(signed_in.status(), http::StatusCode::OK, "{away:?}");
        assert!(!common::text(signed_in).await.contains("evil"), "{away:?}");
    }
}

async fn errors_for_an_unknown_client_never_redirect(app: common::App) {
    let challenge = common::pkce().challenge;
    let (mut browser, _person) = common::signed_in_browser(&app).await;

    // An error that is sent to an address nobody registered is an open redirect.
    for more in [
        &[("redirect_uri", "https://evil.example.com/")][..],
        &[
            ("redirect_uri", "https://evil.example.com/"),
            ("prompt", "none"),
        ][..],
        &[
            ("redirect_uri", "https://evil.example.com/"),
            ("response_type", "bogus"),
        ][..],
    ] {
        let url = common::authorize_url("no-such-client", &challenge, more);
        let response = browser.get(&url).await;

        assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
        assert!(response.headers().get("location").is_none());
    }
}

async fn no_redirect_repeats_the_form(app: common::App) {
    let person = common::person(&app.store).await;
    let client = common::web_client(&app.store).await.client;
    let mut browser = common::Browser::new(app.router());
    let request = common::authorize_url(&client.id, &common::pkce().challenge, &[]);
    let page = common::text(browser.get("/login").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", person.user.email.as_str()),
        ("password", person.password.as_str()),
    ];
    let mut to_the_client = fields.to_vec();

    to_the_client.push(("return_to", request.as_str()));

    let plain = browser.post("/login", &fields).await;
    let onward = browser.post("/login", &to_the_client).await;
    let answered = browser.get(&request).await;

    // 307 and 308 make a browser post the password again, to the next address.
    for response in [plain, onward, answered] {
        assert_ne!(response.status(), http::StatusCode::TEMPORARY_REDIRECT);
        assert_ne!(response.status(), http::StatusCode::PERMANENT_REDIRECT);
    }
}

async fn every_answer_to_a_client_names_the_issuer(app: common::App) {
    let client = common::web_client(&app.store).await.client;
    let (mut browser, _person) = common::signed_in_browser(&app).await;
    let challenge = common::pkce().challenge;

    // A code, and errors from the first check to the last. A client that talks to several
    // providers tells them apart by this.
    for more in [
        &[][..],
        &[("response_type", "token")][..],
        &[("code_challenge", "")][..],
        &[("scope", "openid unknown")][..],
    ] {
        let url = common::authorize_url(&client.id, &challenge, more);
        let answer = common::location_query(&browser.get(&url).await);

        assert_eq!(answer["iss"], "http://localhost:8080", "{more:?}");
        assert_eq!(answer["state"], "af0ifjsldkj", "{more:?}");
    }
}
