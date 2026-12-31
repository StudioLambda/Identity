//! Signing in with an account at a provider, connecting one, and managing the providers.
//!
//! The provider of most tests is a stand-in that says whatever the test wants: the code it gives
//! out is the claims themselves, so it remembers nothing.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::collections::HashMap;

use axum::extract;
use axum::http;
use axum::response::IntoResponse;
use axum::routing;
use identity::bootstrap;
use identity::connection;
use identity::forgot;
use identity::link;
use identity::passkey;
use identity::provider;
use identity::secret;
use identity::session;
use identity::store;
use identity::user;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    a_new_person_gets_an_account_where_the_provider_may,
    a_person_from_another_domain_gets_none,
    a_person_is_known_by_the_subject_and_not_by_the_address,
    a_verified_address_finds_its_user_where_the_provider_is_trusted,
    an_address_never_finds_an_administrator_or_an_unverified_user,
    a_second_factor_is_still_asked_for,
    a_disabled_user_stays_out,
    whoever_proves_an_address_gets_the_account_alone,
    the_first_administrator_shares_the_account_with_nobody,
    claims_that_are_wrong_sign_nobody_in,
    an_answer_needs_the_browser_and_the_provider_it_started_with,
    a_login_can_go_on_at_another_instance,
    a_client_that_wants_a_new_login_has_the_provider_ask_again,
    a_profile_can_come_from_the_userinfo_endpoint,
    whoever_changes_their_mind_is_back_at_the_login,
    an_invite_is_accepted_without_a_password,
    a_user_connects_an_account_and_removes_it,
    an_account_of_somebody_else_cannot_be_connected,
    a_connection_starts_only_in_the_browser_that_asked,
    the_last_way_in_stays,
    an_account_without_a_password_needs_a_recent_login,
    github_tells_who_somebody_is_through_its_api,
    another_identity_is_a_provider,
    an_administrator_manages_providers,
    an_issuer_that_does_not_answer_or_match_is_refused,
];

/// The client that Identity is at every provider here.
const CLIENT_ID: &str = "identity at the stand-in";

/// Its secret.
const CLIENT_SECRET: &str = "a secret: 100%";

/// Answers `/token` of the stand-in with the claims that the code is made of.
async fn exchange(
    headers: http::HeaderMap,
    extract::Form(form): extract::Form<HashMap<String, String>>,
) -> axum::response::Response {
    let expected = "Basic aWRlbnRpdHkrYXQrdGhlK3N0YW5kLWluOmErc2VjcmV0JTNBKzEwMCUyNQ==";

    assert_eq!(headers["authorization"], expected);
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["code_verifier"].len(), secret::TOKEN_LENGTH);

    if form["code"] == "refused" {
        let refusal = json!({ "error": "invalid_grant" });

        return (http::StatusCode::BAD_REQUEST, axum::Json(refusal)).into_response();
    }

    let id_token = format!("e30.{}.c2ln", form["code"]);

    axum::Json(json!({ "id_token": id_token, "access_token": "profile" })).into_response()
}

/// Starts a stand-in for a provider of `OpenID` Connect, and returns its issuer.
async fn stand_in() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());

    let document = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize?tenant=1"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
    });
    let profile = json!({
        "sub": "from the profile",
        "email": "Profile@Example.com",
        "email_verified": "true",
        "name": "Pro File",
    });

    let router = axum::Router::new()
        .route(
            "/.well-known/openid-configuration",
            routing::get(async || axum::Json(document)),
        )
        .route("/token", routing::post(exchange))
        .route("/userinfo", routing::get(async || axum::Json(profile)));

    tokio::spawn(async move { axum::serve(listener, router).await });

    issuer
}

/// Returns a router that may call servers on this machine.
fn router(app: &common::App) -> axum::Router {
    app.router_with(|builder| builder.outbound_network("127.0.0.0/8".parse().unwrap()))
}

/// Adds a provider with what `adjust` decides about it.
async fn provider_at(
    app: &common::App,
    kind: provider::Kind,
    issuer: &str,
    adjust: impl FnOnce(&mut provider::Choices),
) -> provider::Provider {
    let mut choices = provider::Choices::new("Stand-in", kind);

    adjust(&mut choices);

    let draft = provider::Draft {
        kind,
        issuer: issuer.to_owned(),
        client_id: CLIENT_ID.to_owned(),
        client_secret: CLIENT_SECRET.to_owned(),
        choices,
    };
    let settings = common::settings("unused").build().unwrap();

    provider::create(&app.store, &settings, draft, store::now())
        .await
        .unwrap()
}

/// Adds a provider that is a stand-in.
async fn provider(
    app: &common::App,
    adjust: impl FnOnce(&mut provider::Choices),
) -> provider::Provider {
    let issuer = stand_in().await;

    provider_at(app, provider::Kind::Openid, &issuer, adjust).await
}

/// A browser at the provider.
struct There {
    /// What it was sent there with.
    query: HashMap<String, String>,
}

impl There {
    /// Follows an address of ours to the provider.
    async fn through(browser: &mut common::Browser, path: &str) -> Self {
        let answer = browser.get(path).await;

        assert_eq!(answer.status(), http::StatusCode::SEE_OTHER, "{path}");

        let location = answer.headers()["location"].to_str().unwrap();
        let (_, query) = location.split_once('?').unwrap();

        Self {
            query: query
                .split('&')
                .map(|pair| pair.split_once('=').unwrap())
                .map(|(name, value)| {
                    let value = common::percent_decode(&value.replace('+', " "));

                    (name.to_owned(), value)
                })
                .collect(),
        }
    }

    /// Returns the claims of a person who signed in there, with `more` over the usual ones.
    fn claims(&self, provider: &provider::Provider, subject: &str, more: &Value) -> Value {
        let now = store::now();
        let mut claims = json!({
            "iss": provider.issuer,
            "aud": CLIENT_ID,
            "sub": subject,
            "exp": now + 300,
            "iat": now,
            "nonce": self.query["nonce"],
            "email": format!("{subject}@example.com"),
            "email_verified": true,
            "name": "Ada Lovelace",
        });

        for (name, value) in more.as_object().unwrap() {
            claims[name] = value.clone();
        }

        claims
    }

    /// Sends the browser back with these claims.
    async fn back(
        &self,
        browser: &mut common::Browser,
        provider: &provider::Provider,
        claims: &Value,
    ) -> http::Response<axum::body::Body> {
        let code = secret::encode(claims.to_string().as_bytes());

        browser.get(&self.callback(provider, &code)).await
    }

    /// Returns the address the provider sends the browser back to.
    fn callback(&self, provider: &provider::Provider, code: &str) -> String {
        let state = &self.query["state"];

        format!(
            "/login/with/{}/callback?code={code}&state={state}",
            provider.id
        )
    }
}

/// Signs in at a provider and comes back, in a new browser.
async fn sign_in(
    app: &common::App,
    provider: &provider::Provider,
    subject: &str,
    more: Value,
) -> (common::Browser, http::Response<axum::body::Body>) {
    let mut browser = common::Browser::new(router(app));
    let path = format!("/login/with/{}", provider.id);
    let there = There::through(&mut browser, &path).await;
    let claims = there.claims(provider, subject, &more);
    let answer = there.back(&mut browser, provider, &claims).await;

    (browser, answer)
}

/// Returns the user who is signed in with a browser.
async fn user_in(app: &common::App, browser: &common::Browser) -> user::User {
    let session = common::session_in(app, browser).await;

    user::find(&app.store, &session.user_id)
        .await
        .unwrap()
        .unwrap()
}

/// Returns a user whose address is verified, and the subject that has it at the stand-in.
async fn verified_user(app: &common::App) -> (user::User, String) {
    let subject = common::unique();
    let draft = user::Draft::new(format!("{subject}@example.com")).email_verified(true);
    let created = user::create(&app.store, &draft, store::now()).await;

    (created.unwrap(), subject)
}

/// Lets a provider make accounts.
fn open(choices: &mut provider::Choices) {
    choices.creates_users = true;
}

async fn a_new_person_gets_an_account_where_the_provider_may(app: common::App) {
    let subject = common::unique();
    let closed = provider(&app, |_| {}).await;
    let (browser, answer) = sign_in(&app, &closed, &subject, json!({})).await;

    assert_eq!(answer.status(), http::StatusCode::FORBIDDEN);
    assert!(browser.cookie("identity").is_none());

    let provider = provider(&app, open).await;
    let (browser, answer) = sign_in(&app, &provider, &subject, json!({})).await;

    assert_eq!(answer.status(), http::StatusCode::SEE_OTHER);

    let session = common::session_in(&app, &browser).await;
    let user = user_in(&app, &browser).await;

    assert_eq!(session.amr, ["fed"]);
    assert_eq!(user.email, format!("{subject}@example.com"));
    assert_eq!(user.name, "Ada Lovelace");
    assert!(!user.has_password);
    // The provider is not trusted with addresses, so this one is not proven here.
    assert!(!user.email_verified);

    let (again, _) = sign_in(&app, &provider, &subject, json!({})).await;

    assert_eq!(user_in(&app, &again).await.id, user.id);

    let unverified = json!({ "email_verified": false });
    let (_, answer) = sign_in(&app, &provider, &common::unique(), unverified).await;

    assert_eq!(answer.status(), http::StatusCode::FORBIDDEN);
}

async fn a_person_from_another_domain_gets_none(app: common::App) {
    let provider = provider(&app, |choices| {
        choices.creates_users = true;
        choices.domains = vec!["Example.org".to_owned()];
    })
    .await;
    let subject = common::unique();
    let (_, answer) = sign_in(&app, &provider, &subject, json!({})).await;

    assert_eq!(answer.status(), http::StatusCode::FORBIDDEN);

    let own = json!({ "email": format!("{subject}@example.org") });
    let (browser, _) = sign_in(&app, &provider, &subject, own).await;

    assert!(browser.cookie("identity").is_some());
}

async fn a_person_is_known_by_the_subject_and_not_by_the_address(app: common::App) {
    let provider = provider(&app, open).await;
    let (subject, other) = (common::unique(), common::unique());
    let (browser, _) = sign_in(&app, &provider, &subject, json!({})).await;
    let user = user_in(&app, &browser).await;
    let moved = json!({ "email": format!("{other}@example.com") });
    let (browser, _) = sign_in(&app, &provider, &subject, moved).await;

    assert_eq!(user_in(&app, &browser).await, user);

    // Somebody else who has the address there now is not that user.
    let taken = json!({ "email": user.email });
    let (_, answer) = sign_in(&app, &provider, &other, taken).await;

    assert_eq!(answer.status(), http::StatusCode::FORBIDDEN);
}

/// Lets a provider vouch for addresses.
fn trusted(choices: &mut provider::Choices) {
    choices.trusts_email = true;
}

async fn a_verified_address_finds_its_user_where_the_provider_is_trusted(app: common::App) {
    let (user, subject) = verified_user(&app).await;
    let careful = provider(&app, open).await;
    let (_, answer) = sign_in(&app, &careful, &subject, json!({})).await;

    assert_eq!(answer.status(), http::StatusCode::FORBIDDEN);

    let provider = provider(&app, trusted).await;
    let unproven = json!({ "email_verified": false });
    let (_, answer) = sign_in(&app, &provider, &subject, unproven).await;

    assert_eq!(answer.status(), http::StatusCode::FORBIDDEN);

    let (browser, _) = sign_in(&app, &provider, &subject, json!({})).await;

    assert_eq!(user_in(&app, &browser).await.id, user.id);
}

async fn an_address_never_finds_an_administrator_or_an_unverified_user(app: common::App) {
    let provider = provider(&app, |choices| {
        choices.trusts_email = true;
        choices.creates_users = true;
    })
    .await;
    let (admin, subject) = verified_user(&app).await;

    common::join_admins(&app, &admin.id).await;

    let (_, answer) = sign_in(&app, &provider, &subject, json!({})).await;

    assert_eq!(answer.status(), http::StatusCode::FORBIDDEN);

    let subject = common::unique();
    let draft = user::Draft::new(format!("{subject}@example.com"));

    user::create(&app.store, &draft, store::now())
        .await
        .unwrap();

    let (_, answer) = sign_in(&app, &provider, &subject, json!({})).await;

    assert_eq!(answer.status(), http::StatusCode::FORBIDDEN);
}

/// Returns the path on this server that starts a connection.
fn path_of(started: &Value) -> String {
    let url = started["url"].as_str().unwrap();

    url.strip_prefix("http://localhost:8080")
        .unwrap()
        .to_owned()
}

/// Connects a subject of a provider to a user, by coming back from it as they would.
async fn connect(
    app: &common::App,
    scene: &mut common::Scene,
    provider: &provider::Provider,
    subject: &str,
) -> http::Response<axum::body::Body> {
    let api = common::api_of(app, scene).await;
    let body = json!({
        "provider_id": provider.id,
        "current_password": scene.person.password,
        "return_to": "/console/account",
    });
    let started = api.send("POST", "/account/connections", body).await;

    assert_eq!(started.status(), http::StatusCode::CREATED);

    let started = common::json(started).await;
    let path = path_of(&started);
    let there = There::through(&mut scene.browser, &path).await;
    let claims = there.claims(provider, subject, &json!({}));

    there.back(&mut scene.browser, provider, &claims).await
}

/// Signs a user in with a password, in a browser that may go to a provider.
async fn scene(app: &common::App) -> common::Scene {
    let mut scene = common::console_scene(app, false).await;
    let cookie = scene.browser.cookie("identity").unwrap().to_owned();

    scene.browser = common::Browser::new(router(app));
    scene.browser.set_cookie("identity", &cookie);

    scene
}

async fn a_second_factor_is_still_asked_for(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let provider = provider(&app, trusted).await;
    let subject = common::unique();
    let id = &guarded.person.user.id;
    let changes = user::Changes {
        email_verified: Some(true),
        ..user::Changes::default()
    };

    user::update(&app.store, id, &changes, store::now())
        .await
        .unwrap();

    let email = json!({ "email": guarded.person.user.email });
    let (mut browser, answer) = sign_in(&app, &provider, &subject, email).await;

    assert_eq!(answer.headers()["location"], "/login/totp");
    assert!(browser.cookie("identity").is_none());

    let page = common::text(browser.get("/login/totp").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let code = common::totp_code(&guarded.secret, store::now());
    let fields = [("csrf", csrf.as_str()), ("code", code.as_str())];

    browser.post("/login/totp", &fields).await;

    let session = common::session_in(&app, &browser).await;

    assert_eq!(session.amr, ["fed", "otp", "mfa"]);
    assert!(session.has_second_factor());
}

async fn whoever_proves_an_address_gets_the_account_alone(app: common::App) {
    let server = common::MailServer::start().await;
    let provider = provider(&app, open).await;
    let subject = common::unique();

    // Somebody who says there that the address is theirs, and adds another way in.
    let (stranger, _) = sign_in(&app, &provider, &subject, json!({})).await;
    let user = user_in(&app, &stranger).await;

    common::add_passkey(&app.store, &user, false).await;

    assert!(!user.email_verified);

    let router = app.router_with(|builder| builder.mail_server(server.setting()));
    let mut owner = common::Browser::new(router);
    let page = common::text(owner.get(forgot::PATH).await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [("csrf", csrf.as_str()), ("email", user.email.as_str())];

    owner.post(forgot::PATH, &fields).await;

    let path = common::link_in(&server.letter(&user.email, 1).await);
    let csrf = common::hidden_field(&common::text(owner.get(&path).await).await, "csrf");
    let password = "four quiet words together";
    let fields = [("csrf", csrf.as_str()), ("password", password)];
    let set = owner.post(&path, &fields).await;

    assert_eq!(set.status(), http::StatusCode::OK);
    assert!(is_only_theirs(&app, &user.id).await);

    let (_, answer) = sign_in(&app, &provider, &subject, json!({})).await;

    assert_eq!(answer.status(), http::StatusCode::FORBIDDEN);

    // The address is proven now, so what the owner adds stays when they forget the password.
    let user = user::find(&app.store, &user.id).await.unwrap().unwrap();

    common::add_passkey(&app.store, &user, false).await;

    let page = common::text(owner.get(forgot::PATH).await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [("csrf", csrf.as_str()), ("email", user.email.as_str())];

    owner.post(forgot::PATH, &fields).await;

    let path = common::link_in(&server.letter(&user.email, 2).await);
    let csrf = common::hidden_field(&common::text(owner.get(&path).await).await, "csrf");
    let fields = [("csrf", csrf.as_str()), ("password", password)];

    owner.post(&path, &fields).await;

    assert!(!is_only_theirs(&app, &user.id).await);
}

/// Returns whether a user has no connection and no passkey.
async fn is_only_theirs(app: &common::App, user_id: &str) -> bool {
    let connections = connection::list(&app.store, user_id).await.unwrap();
    let passkeys = passkey::list(&app.store, user_id).await.unwrap();

    connections.is_empty() && passkeys.is_empty()
}

async fn the_first_administrator_shares_the_account_with_nobody(_: common::App) {
    let (app, _directory) = common::App::private().await;
    let provider = provider(&app, open).await;
    let subject = common::unique();
    let (stranger, _) = sign_in(&app, &provider, &subject, json!({})).await;
    let user = user_in(&app, &stranger).await;
    let settings = common::settings("unused")
        .bootstrap_email(user.email.as_str())
        .build()
        .unwrap();
    let invite = bootstrap::run(&app.store, &settings, store::now()).await;

    assert!(invite.unwrap().is_some());
    assert!(
        user::is_member(&app.store, user::ADMINS, &user.id)
            .await
            .unwrap()
    );
    assert!(is_only_theirs(&app, &user.id).await);

    let (_, answer) = sign_in(&app, &provider, &subject, json!({})).await;

    assert_eq!(answer.status(), http::StatusCode::FORBIDDEN);

    let page = store::Page::first(10);
    let sessions = session::list(&app.store, &settings, &user.id, &page, store::now()).await;

    assert_eq!(sessions.unwrap().len(), 0);
}

async fn a_disabled_user_stays_out(app: common::App) {
    let provider = provider(&app, open).await;
    let subject = common::unique();
    let (browser, _) = sign_in(&app, &provider, &subject, json!({})).await;
    let user = user_in(&app, &browser).await;

    user::set_disabled(&app.store, &user.id, true, store::now())
        .await
        .unwrap();

    let (browser, answer) = sign_in(&app, &provider, &subject, json!({})).await;

    assert_eq!(answer.status(), http::StatusCode::FORBIDDEN);
    assert!(browser.cookie("identity").is_none());
}

async fn claims_that_are_wrong_sign_nobody_in(app: common::App) {
    let provider = provider(&app, open).await;
    let now = store::now();

    let wrong = [
        json!({ "iss": "https://other.example.com" }),
        json!({ "aud": "another client" }),
        json!({ "aud": [CLIENT_ID, "another client"] }),
        json!({ "aud": [CLIENT_ID, "another client"], "azp": "another client" }),
        json!({ "azp": "another client" }),
        json!({ "nonce": "another login" }),
        json!({ "nonce": null }),
        json!({ "exp": now - 120 }),
        json!({ "iat": now + 120 }),
        json!({ "sub": "" }),
        json!({ "sub": "x".repeat(256) }),
    ];

    for claims in wrong {
        let (browser, answer) = sign_in(&app, &provider, &common::unique(), claims.clone()).await;

        assert_eq!(answer.status(), http::StatusCode::BAD_GATEWAY, "{claims}");
        assert!(browser.cookie("identity").is_none(), "{claims}");
    }

    let shared = json!({ "aud": [CLIENT_ID, "another client"], "azp": CLIENT_ID });
    let (browser, _) = sign_in(&app, &provider, &common::unique(), shared).await;

    assert!(browser.cookie("identity").is_some());
}

async fn an_answer_needs_the_browser_and_the_provider_it_started_with(app: common::App) {
    let provider = provider(&app, open).await;
    let other = provider_at(&app, provider.kind, &provider.issuer, open).await;
    let path = format!("/login/with/{}", provider.id);
    let mut browser = common::Browser::new(router(&app));
    let there = There::through(&mut browser, &path).await;
    let claims = there.claims(&provider, &common::unique(), &json!({}));

    // A browser that never left, and the callback of another provider.
    let mut stranger = common::Browser::new(router(&app));
    let answer = there.back(&mut stranger, &provider, &claims).await;

    assert_eq!(answer.status(), http::StatusCode::BAD_REQUEST);

    let answer = there.back(&mut browser, &other, &claims).await;

    assert_eq!(answer.status(), http::StatusCode::BAD_REQUEST);

    // Another state, and an issuer in the answer that is not the one of the provider.
    let forged = format!("{path}/callback?code=x&state=another");

    assert_eq!(
        browser.get(&forged).await.status(),
        http::StatusCode::BAD_REQUEST
    );

    let code = secret::encode(claims.to_string().as_bytes());
    let own = there.callback(&provider, &code);
    let mixed = format!("{own}&iss=https%3A%2F%2Fother.example.com");

    assert_eq!(
        browser.get(&mixed).await.status(),
        http::StatusCode::BAD_GATEWAY
    );

    // That ended the trip, so the answer that was right before is worth nothing now.
    assert_eq!(
        browser.get(&own).await.status(),
        http::StatusCode::BAD_REQUEST
    );

    let there = There::through(&mut browser, &path).await;
    let refused = there.callback(&provider, "refused");

    assert_eq!(
        browser.get(&refused).await.status(),
        http::StatusCode::BAD_GATEWAY
    );
}

async fn a_login_can_go_on_at_another_instance(app: common::App) {
    let provider = provider(&app, open).await;
    let mut first = common::Browser::new(router(&app));
    let path = format!("/login/with/{}", provider.id);
    let there = There::through(&mut first, &path).await;
    let cookie = first.cookie("identity-trip").unwrap().to_owned();

    // What another router has in memory is its own, as with another instance.
    let mut second = common::Browser::new(router(&app));

    second.set_cookie("identity-trip", &cookie);

    let claims = there.claims(&provider, &common::unique(), &json!({}));

    there.back(&mut second, &provider, &claims).await;

    assert!(second.cookie("identity").is_some());
}

async fn a_client_that_wants_a_new_login_has_the_provider_ask_again(app: common::App) {
    let provider = provider(&app, open).await;
    let mut browser = common::Browser::new(router(&app));
    let page = common::text(browser.get("/login?reauth=1&return_to=%2Fnext").await).await;
    let data = common::page_data(&page);
    let buttons = data["providers"].as_array().unwrap();
    let own = |button: &&Value| button["href"].as_str().unwrap().contains(&provider.id);
    let path = buttons.iter().find(own).unwrap()["href"].as_str().unwrap();
    let there = There::through(&mut browser, path).await;

    assert_eq!(there.query["prompt"], "login");
    assert_eq!(there.query["max_age"], "0");
    assert_eq!(there.query["tenant"], "1");

    let before = json!({ "auth_time": store::now() - 3600 });
    let claims = there.claims(&provider, &common::unique(), &before);
    let answer = there.back(&mut browser, &provider, &claims).await;

    assert_eq!(answer.status(), http::StatusCode::BAD_GATEWAY);

    let there = There::through(&mut browser, path).await;
    let after = json!({ "auth_time": store::now() });
    let claims = there.claims(&provider, &common::unique(), &after);
    let answer = there.back(&mut browser, &provider, &claims).await;
    let page = common::text(answer).await;

    assert_eq!(common::forward_target(&page), "/next");
}

async fn a_profile_can_come_from_the_userinfo_endpoint(app: common::App) {
    let provider = provider(&app, open).await;
    let without = json!({ "email": null, "name": null });
    let (_, answer) = sign_in(&app, &provider, &common::unique(), without.clone()).await;

    // The profile is about somebody else.
    assert_eq!(answer.status(), http::StatusCode::BAD_GATEWAY);

    let (browser, _) = sign_in(&app, &provider, "from the profile", without).await;
    let user = user_in(&app, &browser).await;

    assert_eq!(user.email, "profile@example.com");
    assert_eq!(user.name, "Pro File");
}

async fn whoever_changes_their_mind_is_back_at_the_login(app: common::App) {
    let provider = provider(&app, open).await;
    let mut browser = common::Browser::new(router(&app));
    let path = format!("/login/with/{}?return_to=%2Fnext", provider.id);
    let there = There::through(&mut browser, &path).await;
    let state = &there.query["state"];
    let back = format!(
        "/login/with/{}/callback?error=access_denied&state={state}",
        provider.id
    );
    let answer = browser.get(&back).await;

    assert_eq!(answer.headers()["location"], "/login?return_to=%2Fnext");
}

async fn an_invite_is_accepted_without_a_password(app: common::App) {
    let provider = provider(&app, |_| {}).await;
    let draft = user::Draft::new(common::unique_email());
    let user = user::create(&app.store, &draft, store::now())
        .await
        .unwrap();
    let issued = link::issue(&app.store, &user.id, link::Purpose::Invite, store::now()).await;
    let token = issued.unwrap().token.expose().to_owned();
    let mut browser = common::Browser::new(router(&app));
    let page = common::text(browser.get(&format!("/link/{token}")).await).await;
    let path = format!("/login/with/{}?invite={token}", provider.id);

    assert!(page.contains(&path));

    // Whatever address the person has there.
    let there = There::through(&mut browser, &path).await;
    let claims = there.claims(&provider, &common::unique(), &json!({}));
    let answer = there.back(&mut browser, &provider, &claims).await;

    assert_eq!(answer.status(), http::StatusCode::SEE_OTHER);
    assert_eq!(user_in(&app, &browser).await.id, user.id);

    let gone = browser.get(&format!("/link/{token}")).await;

    assert_eq!(gone.status(), http::StatusCode::NOT_FOUND);

    let gone = browser.get(&path).await;

    assert_eq!(gone.status(), http::StatusCode::BAD_REQUEST);

    // A recovery link does not connect anything.
    let issued = link::issue(&app.store, &user.id, link::Purpose::Recovery, store::now()).await;
    let token = issued.unwrap().token.expose().to_owned();
    let path = format!("/login/with/{}?invite={token}", provider.id);

    assert_eq!(
        browser.get(&path).await.status(),
        http::StatusCode::BAD_REQUEST
    );
}

async fn a_user_connects_an_account_and_removes_it(app: common::App) {
    let provider = provider(&app, |_| {}).await;
    let subject = common::unique();
    let mut scene = scene(&app).await;
    let user_id = scene.person.user.id.clone();
    let answer = connect(&app, &mut scene, &provider, &subject).await;
    let page = common::text(answer).await;

    assert_eq!(common::forward_target(&page), "/console/account");

    let (browser, _) = sign_in(&app, &provider, &subject, json!({})).await;

    assert_eq!(user_in(&app, &browser).await.id, user_id);

    let listed = connection::list(&app.store, &user_id).await.unwrap();

    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].label, format!("{subject}@example.com"));
    assert!(listed[0].last_used_at.is_some());

    let removed = connection::remove(&app.store, &user_id, &listed[0].id).await;

    assert_eq!(removed.unwrap(), connection::Removal::Removed);

    let (_, answer) = sign_in(&app, &provider, &subject, json!({})).await;

    assert_eq!(answer.status(), http::StatusCode::FORBIDDEN);
}

async fn an_account_of_somebody_else_cannot_be_connected(app: common::App) {
    let provider = provider(&app, |_| {}).await;
    let subject = common::unique();
    let mut first = scene(&app).await;
    let mut second = scene(&app).await;

    connect(&app, &mut first, &provider, &subject).await;

    let answer = connect(&app, &mut second, &provider, &subject).await;

    assert_eq!(answer.status(), http::StatusCode::CONFLICT);

    let page = common::text(answer).await;

    assert!(!page.contains(&first.person.user.email));

    let (browser, _) = sign_in(&app, &provider, &subject, json!({})).await;

    assert_eq!(user_in(&app, &browser).await.id, first.person.user.id);
}

async fn a_connection_starts_only_in_the_browser_that_asked(app: common::App) {
    let provider = provider(&app, |_| {}).await;
    let mut victim = scene(&app).await;
    let attacker = scene(&app).await;
    let api = common::api_of(&app, &attacker).await;
    let mut body = json!({ "provider_id": provider.id, "current_password": "wrong" });
    let (kind, _) = api
        .problem("POST", "/account/connections", body.clone())
        .await;

    assert_eq!(kind, "invalid");

    body["current_password"] = attacker.person.password.clone().into();

    let started = api.send("POST", "/account/connections", body.clone()).await;
    let started = common::json(started).await;
    let path = path_of(&started);

    // The victim would connect their account at the provider to the user of the attacker.
    let answer = victim.browser.get(&path).await;

    assert_eq!(answer.status(), http::StatusCode::BAD_REQUEST);

    body["return_to"] = "https://elsewhere.example.com".into();

    let (kind, _) = api.problem("POST", "/account/connections", body).await;

    assert_eq!(kind, "invalid");
}

async fn the_last_way_in_stays(app: common::App) {
    let provider = provider(&app, open).await;
    let (browser, _) = sign_in(&app, &provider, &common::unique(), json!({})).await;
    let user = user_in(&app, &browser).await;
    let connections = connection::list(&app.store, &user.id).await.unwrap();
    let id = &connections[0].id;

    let removed = connection::remove(&app.store, &user.id, id).await;

    assert_eq!(removed.unwrap(), connection::Removal::LastWayIn);

    let device = common::add_passkey(&app.store, &user, true).await;
    let removed = connection::remove(&app.store, &user.id, id).await;

    assert_eq!(removed.unwrap(), connection::Removal::Removed);

    drop(device);

    // Now the passkey is the last one, and with another connection it is not.
    let passkeys = identity::passkey::list(&app.store, &user.id).await.unwrap();
    let removed = identity::passkey::remove(&app.store, &user.id, &passkeys[0].id).await;

    assert_eq!(removed.unwrap(), identity::passkey::Removal::LastWayIn);
    assert!(!connection::revoke(&app.store, &user.id, id).await.unwrap());
}

async fn an_account_without_a_password_needs_a_recent_login(app: common::App) {
    let provider = provider(&app, |_| {}).await;
    let scene = common::console_scene(&app, false).await;
    let session = common::session_in(&app, &scene.browser).await;
    let api = common::api_of(&app, &scene).await;
    let client = app.store.client();
    let forget = "UPDATE users SET password_hash = NULL WHERE id = ?1";
    let age = "UPDATE sessions SET created_at = created_at - 601 WHERE id = ?1";
    let body = json!({ "provider_id": provider.id });

    client
        .execute(forget, hiqlite::params!(scene.person.user.id.clone()))
        .await
        .unwrap();

    let recent = api.send("POST", "/account/connections", body.clone()).await;

    assert_eq!(recent.status(), http::StatusCode::CREATED);

    client
        .execute(age, hiqlite::params!(session.id))
        .await
        .unwrap();

    let (kind, _) = api.problem("POST", "/account/connections", body).await;

    assert_eq!(kind, "login-required");
}

/// Starts a stand-in for GitHub. The code is the number of the user, with `!` when none of their
/// addresses is verified.
async fn github() -> String {
    async fn exchange(
        extract::Form(form): extract::Form<HashMap<String, String>>,
    ) -> axum::Json<Value> {
        assert_eq!(form["client_id"], CLIENT_ID);
        assert_eq!(form["client_secret"], CLIENT_SECRET);

        // GitHub says no with a status of 200.
        if form["code"] == "refused" {
            return axum::Json(json!({ "error": "bad_verification_code" }));
        }

        axum::Json(json!({ "access_token": form["code"], "token_type": "bearer" }))
    }

    async fn user(headers: http::HeaderMap) -> axum::Json<Value> {
        let token = headers["authorization"].to_str().unwrap();
        let id: u64 = token
            .trim_start_matches("Bearer ")
            .trim_end_matches('!')
            .parse()
            .unwrap();

        axum::Json(json!({ "id": id, "login": "ada", "name": null }))
    }

    async fn emails(headers: http::HeaderMap) -> axum::Json<Value> {
        let token = headers["authorization"].to_str().unwrap();
        let id = token.trim_start_matches("Bearer ").trim_end_matches('!');

        axum::Json(json!([
            { "email": "other@example.com", "primary": false, "verified": true },
            {
                "email": format!("{id}@github.example.com"),
                "primary": true,
                "verified": !token.ends_with('!'),
            },
        ]))
    }

    let router = axum::Router::new()
        .route("/login/oauth/access_token", routing::post(exchange))
        .route("/api/v3/user", routing::get(user))
        .route("/api/v3/user/emails", routing::get(emails));

    common::listen(router).await
}

async fn github_tells_who_somebody_is_through_its_api(app: common::App) {
    let site = github().await;
    let provider = provider_at(&app, provider::Kind::Github, &site, open).await;
    let mut browser = common::Browser::new(router(&app));
    let path = format!("/login/with/{}?reauth=1", provider.id);

    for (code, status) in [
        ("refused", http::StatusCode::BAD_GATEWAY),
        ("1815!", http::StatusCode::FORBIDDEN),
        ("1815", http::StatusCode::SEE_OTHER),
    ] {
        let there = There::through(&mut browser, &path).await;

        assert_eq!(there.query["scope"], "read:user user:email");
        assert_eq!(there.query["prompt"], "select_account");
        assert!(!there.query.contains_key("nonce"));

        let answer = browser.get(&there.callback(&provider, code)).await;

        assert_eq!(answer.status(), status, "{code}");
    }

    let user = user_in(&app, &browser).await;

    assert_eq!(user.email, "1815@github.example.com");
    assert_eq!(user.name, "ada");
}

async fn another_identity_is_a_provider(app: common::App) {
    // It has a store of its own, as another deployment does.
    let (other, _directory) = common::App::private().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let settings = identity::config::Settings::builder("unused", issuer.as_str())
        .master_key(identity::config::MasterKey::new([7; 32]))
        .build()
        .unwrap();
    let there = identity::server::router(other.state(settings));
    let service = there
        .clone()
        .into_make_service_with_connect_info::<std::net::SocketAddr>();

    tokio::spawn(async move { axum::serve(listener, service).await });

    // Each side is registered at the other, and the callback has the id of the provider.
    let draft = identity::client::Draft::new("Identity", identity::client::Kind::Confidential)
        .grant(identity::client::Grant::AuthorizationCode)
        .redirect_uri("http://localhost:8080/placeholder")
        .scope("openid")
        .scope("profile")
        .scope("email")
        .trusted(true);
    let client = identity::client::create(&other.store, &draft, store::now())
        .await
        .unwrap();
    let mut choices = provider::Choices::new("Headquarters", provider::Kind::Openid);

    choices.creates_users = true;

    let draft = provider::Draft {
        kind: provider::Kind::Openid,
        issuer,
        client_id: client.client.id.clone(),
        client_secret: client.secret.unwrap().expose().to_owned(),
        choices,
    };
    let settings = common::settings("unused").build().unwrap();
    let provider = provider::create(&app.store, &settings, draft, store::now())
        .await
        .unwrap();
    let changes = identity::client::Changes {
        redirect_uris: Some(vec![provider.callback_url(&settings)]),
        ..identity::client::Changes::default()
    };

    identity::client::update(&other.store, &client.client.id, &changes, store::now())
        .await
        .unwrap();

    // Somebody who is signed in there, with a verified address.
    let subject = common::unique();
    let draft = user::Draft::new(format!("{subject}@example.com")).email_verified(true);
    let person = user::create(&other.store, &draft, store::now())
        .await
        .unwrap();
    let session = common::session_of(&other.store, &person.id).await;
    let mut away = common::Browser::new(there);

    away.set_cookie("identity", session.token.expose());

    let mut browser = common::Browser::new(router(&app));
    let answer = browser.get(&format!("/login/with/{}", provider.id)).await;
    let location = answer.headers()["location"].to_str().unwrap();
    let path = &location[provider.issuer.len()..];
    let answer = away.get(path).await;
    let location = answer.headers()["location"].to_str().unwrap();
    let path = location.strip_prefix("http://localhost:8080").unwrap();

    assert!(path.contains("iss="));

    browser.get(path).await;

    assert_eq!(user_in(&app, &browser).await.email, person.email);
}

async fn an_administrator_manages_providers(app: common::App) {
    let mut api = common::manager(&app).await;

    api.router = router(&app);

    let issuer = stand_in().await;
    let body = json!({
        "name": " Stand-in ",
        "issuer": format!("{issuer}/"),
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
    });
    let created = api.send("POST", "/providers", body.clone()).await;

    assert_eq!(created.status(), http::StatusCode::CREATED);

    let text = common::text(created).await;
    let created: Value = serde_json::from_str(&text).unwrap();
    let id = created["id"].as_str().unwrap();
    let path = format!("/providers/{id}");

    assert!(!text.contains(CLIENT_SECRET));
    assert_eq!(created["name"], "Stand-in");
    // As the provider writes it, or no token of it would be accepted.
    assert_eq!(created["issuer"], issuer);
    assert_eq!(created["creates_users"], false);
    assert_eq!(created["trusts_email"], false);
    assert_eq!(
        created["callback_url"],
        format!("http://localhost:8080/login/with/{id}/callback")
    );

    let change = json!({ "creates_users": true, "domains": ["Example.com"] });
    let changed = common::json(api.send("PATCH", &path, change).await).await;

    assert_eq!(changed["domains"], json!(["example.com"]));

    let (_, answer) = {
        let found = provider::find(&app.store, id).await.unwrap().unwrap();

        sign_in(&app, &found, &common::unique(), json!({})).await
    };

    assert_eq!(answer.status(), http::StatusCode::SEE_OTHER);
    assert_eq!(api.get(&path).await["connections"], 1);

    let wrong = [
        ("name", json!("")),
        ("scopes", json!(["email"])),
        ("scopes", json!(["openid", "two words"])),
        ("domains", json!(["@example.com"])),
        ("client_id", json!(" ")),
        ("client_secret", json!("")),
    ];

    for (field, value) in wrong {
        let (kind, problem) = api.problem("PATCH", &path, json!({ field: value })).await;

        assert_eq!(kind, "invalid", "{field}");
        assert_eq!(problem["errors"][0]["field"], field);
    }

    let events = api.get(&format!("/events?subject={id}")).await;

    assert!(!events.to_string().contains(CLIENT_SECRET));
    assert_eq!(events["data"][0]["kind"], "provider_updated");

    let gone = api.send("DELETE", &path, Value::Null).await;

    assert_eq!(gone.status(), http::StatusCode::NO_CONTENT);
    assert_eq!(api.problem("GET", &path, Value::Null).await.0, "not-found");
}

async fn an_issuer_that_does_not_answer_or_match_is_refused(app: common::App) {
    let mut api = common::manager(&app).await;

    api.router = router(&app);

    let other = json!({
        "issuer": "https://other.example.com",
        "authorization_endpoint": "https://other.example.com/authorize",
        "token_endpoint": "https://other.example.com/token",
    });
    let liar = common::listen(axum::Router::new().route(
        "/.well-known/openid-configuration",
        routing::get(async || axum::Json(other)),
    ))
    .await;
    let nobody = format!("http://127.0.0.1:{}", common::free_port());

    // The last one is private and in no network that the settings allow.
    for issuer in [&liar, &nobody, "http://10.0.0.1", "not an address"] {
        let body = json!({
            "name": "Stand-in",
            "issuer": issuer,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        });
        let (kind, problem) = api.problem("POST", "/providers", body).await;

        assert_eq!(kind, "invalid", "{issuer}");
        assert_eq!(problem["errors"][0]["field"], "issuer", "{issuer}");
    }

    let found = provider::all(&app.store).await.unwrap();

    assert!(found.iter().all(|provider| provider.issuer != liar));
}
