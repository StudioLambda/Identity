//! Passkeys, with an authenticator in software: adding them over the management API, and
//! what a login with one is checked for.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::config;
use identity::passkey;
use identity::store;
use identity::user;
use serde_json::Value;
use serde_json::json;

use crate::common;
use crate::common::authenticator::Authenticator;

crate::harness![
    options_ask_for_a_passkey_that_signs_in_alone,
    passkey_is_added_listed_renamed_and_removed,
    adding_needs_the_current_password,
    registration_is_finished_once,
    registration_of_another_user_is_gone,
    registration_expires,
    answer_to_another_registration_is_refused,
    answer_from_another_origin_is_refused,
    passkey_that_does_not_check_the_person_is_refused,
    passkey_is_registered_once,
    known_passkeys_are_excluded,
    name_is_checked_before_the_registration_is_used,
    passkeys_of_others_are_not_found,
    last_passkey_without_a_password_stays,
    issuer_without_a_host_name_has_no_passkeys,
    login_names_its_user,
    login_with_a_synced_passkey_says_so,
    login_is_answered_once,
    login_expires,
    registration_is_no_login,
    login_with_an_unknown_passkey_is_refused,
    login_with_a_signature_of_another_key_is_refused,
    login_without_a_check_of_the_person_is_refused,
    copy_of_a_key_is_refused,
    removed_passkey_signs_nobody_in,
];

const REGISTRATIONS: &str = "/account/passkeys/registrations";

fn settings() -> config::Settings {
    common::settings("unused").build().unwrap()
}

fn ttl() -> i64 {
    i64::try_from(passkey::CEREMONY_TTL.as_secs()).unwrap()
}

/// Starts a registration over the API.
async fn start(api: &common::Api, scene: &common::Scene) -> Value {
    let body = json!({ "current_password": scene.person.password });
    let response = api.send("POST", REGISTRATIONS, body).await;

    assert_eq!(response.status(), http::StatusCode::CREATED);

    common::json(response).await
}

fn create(registration: &Value, name: &str, credential: &Value) -> Value {
    json!({ "registration_id": registration["id"], "name": name, "credential": credential })
}

/// Adds a passkey over the API and returns the device and the view of the passkey.
async fn add(api: &common::Api, scene: &common::Scene) -> (Authenticator, Value) {
    let registration = start(api, scene).await;
    let (device, credential) = Authenticator::register(&registration["options"]);
    let body = create(&registration, "Laptop", &credential);
    let response = api.send("POST", "/account/passkeys", body).await;

    assert_eq!(response.status(), http::StatusCode::CREATED);

    (device, common::json(response).await)
}

/// Finishes a registration that must fail, and returns the kind and the field.
async fn refused(api: &common::Api, body: Value) -> (String, Value) {
    let (kind, problem) = api.problem("POST", "/account/passkeys", body).await;

    (kind, problem["errors"][0]["field"].clone())
}

/// A user with one passkey, made without the API.
async fn owner(app: &common::App, is_synced: bool) -> (user::User, Authenticator) {
    let user = common::person(&app.store).await.user;
    let device = common::add_passkey(&app.store, &user, is_synced).await;

    (user, device)
}

async fn start_login(app: &common::App) -> passkey::Ceremony {
    passkey::start_login(&app.store, &settings(), store::now())
        .await
        .unwrap()
}

async fn finish_login(
    app: &common::App,
    ceremony: &passkey::Ceremony,
    credential: Value,
    now: i64,
) -> Option<passkey::Login> {
    let answer = passkey::Answer::new(&ceremony.id, credential);

    passkey::finish_login(&app.store, &settings(), answer, now)
        .await
        .unwrap()
}

/// Signs in with a device and returns who that is.
async fn login(app: &common::App, device: &mut Authenticator) -> Option<passkey::Login> {
    let ceremony = start_login(app).await;
    let credential = device.sign(&ceremony.options);

    finish_login(app, &ceremony, credential, store::now()).await
}

async fn options_ask_for_a_passkey_that_signs_in_alone(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let registration = start(&api, &scene).await;
    let options = &registration["options"];
    let selection = &options["authenticatorSelection"];

    assert_eq!(options["rp"]["id"], "localhost");
    assert_eq!(options["user"]["name"], scene.person.user.email);
    assert_eq!(options["user"]["displayName"], "Ada Lovelace");
    assert_eq!(selection["residentKey"], "required");
    assert_eq!(selection["requireResidentKey"], true);
    assert_eq!(selection["userVerification"], "required");
    assert!(registration["expires_at"].as_str().unwrap().ends_with('Z'));

    let ceremony = start_login(&app).await;

    assert_eq!(ceremony.options["rpId"], "localhost");
    assert_eq!(ceremony.options["userVerification"], "required");
    assert_eq!(ceremony.options["allowCredentials"], json!([]));
}

async fn passkey_is_added_listed_renamed_and_removed(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;

    assert_eq!(
        api.get("/account/passkeys").await,
        json!({ "data": [], "next": null })
    );

    let (_, first) = add(&api, &scene).await;
    let (_, second) = add(&api, &scene).await;
    let path = format!("/account/passkeys/{}", first["id"].as_str().unwrap());

    assert_eq!(first["name"], "Laptop");
    assert_eq!(first["last_used_at"], Value::Null);
    assert_eq!(
        api.get("/account/passkeys").await["data"],
        json!([first, second])
    );

    let renamed = api
        .send("PATCH", &path, json!({ "name": " Old laptop " }))
        .await;

    assert_eq!(common::json(renamed).await["name"], "Old laptop");

    let unchanged = api.send("PATCH", &path, json!({})).await;

    assert_eq!(common::json(unchanged).await["name"], "Old laptop");

    let removed = api.send("DELETE", &path, json!({})).await;

    assert_eq!(removed.status(), http::StatusCode::NO_CONTENT);
    assert_eq!(api.get("/account/passkeys").await["data"], json!([second]));
    assert_eq!(api.problem("DELETE", &path, json!({})).await.0, "not-found");

    let manager = common::manager(&app).await;
    let path = format!("/events?subject={}", scene.person.user.id);
    let events = manager.get(&path).await;
    let about = events["data"].as_array().unwrap().iter();
    let details = json!({ "factor": "passkey" });
    let kinds: Vec<&Value> = about
        .filter(|event| event["details"] == details)
        .map(|event| &event["kind"])
        .collect();

    assert_eq!(kinds, ["factor_removed", "factor_added", "factor_added"]);
}

async fn adding_needs_the_current_password(app: common::App) {
    let (api, _) = common::signed_in_api(&app, false).await;

    for body in [json!({}), json!({ "current_password": "not the password" })] {
        let (kind, problem) = api.problem("POST", REGISTRATIONS, body).await;

        assert_eq!(kind, "invalid");
        assert_eq!(problem["errors"][0]["field"], "current_password");
    }
}

async fn registration_is_finished_once(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let registration = start(&api, &scene).await;
    let (_, credential) = Authenticator::register(&registration["options"]);
    let (_, other) = Authenticator::register(&registration["options"]);

    api.send(
        "POST",
        "/account/passkeys",
        create(&registration, "Laptop", &credential),
    )
    .await;

    let again = refused(&api, create(&registration, "Phone", &other)).await;

    assert_eq!(again, ("invalid".to_owned(), json!("registration_id")));
}

async fn registration_of_another_user_is_gone(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let (thief, _) = common::signed_in_api(&app, false).await;
    let registration = start(&api, &scene).await;
    let (_, credential) = Authenticator::register(&registration["options"]);
    let body = create(&registration, "Laptop", &credential);

    assert_eq!(
        refused(&thief, body.clone()).await,
        ("invalid".to_owned(), json!("registration_id"))
    );

    // The try of the other user leaves it good.
    let finished = api.send("POST", "/account/passkeys", body).await;

    assert_eq!(finished.status(), http::StatusCode::CREATED);
}

async fn registration_expires(app: common::App) {
    let user = common::person(&app.store).await.user;
    let now = store::now();
    let ceremony = passkey::start_registration(&app.store, &settings(), &user, now)
        .await
        .unwrap();
    let (_, credential) = Authenticator::register(&ceremony.options);
    let answer = passkey::Answer::new(&ceremony.id, credential);
    let late = passkey::finish_registration(
        &app.store,
        &settings(),
        &user.id,
        "Laptop",
        answer,
        now + ttl(),
    )
    .await;

    assert_eq!(ceremony.expires_at, now + ttl());
    assert_eq!(late.unwrap(), passkey::Registered::Gone);
}

async fn answer_to_another_registration_is_refused(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let first = start(&api, &scene).await;
    let second = start(&api, &scene).await;
    let (_, credential) = Authenticator::register(&first["options"]);

    assert_eq!(
        refused(&api, create(&second, "Laptop", &credential)).await,
        ("invalid".to_owned(), json!("credential"))
    );
    assert_eq!(
        refused(&api, create(&first, "Laptop", &json!({ "id": "x" }))).await,
        ("invalid".to_owned(), json!("credential"))
    );
}

async fn answer_from_another_origin_is_refused(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;

    for origin in ["https://evil.example.com", "http://localhost:9090"] {
        let registration = start(&api, &scene).await;
        let (mut device, _) = Authenticator::register(&registration["options"]);

        origin.clone_into(&mut device.origin);

        let credential = device.registration(&registration["options"]);

        assert_eq!(
            refused(&api, create(&registration, "Laptop", &credential)).await,
            ("invalid".to_owned(), json!("credential")),
            "{origin}"
        );
    }
}

async fn passkey_that_does_not_check_the_person_is_refused(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let registration = start(&api, &scene).await;
    let (mut device, _) = Authenticator::register(&registration["options"]);

    device.verifies_the_person = false;

    let credential = device.registration(&registration["options"]);

    assert_eq!(
        refused(&api, create(&registration, "Laptop", &credential)).await,
        ("invalid".to_owned(), json!("credential"))
    );
}

async fn passkey_is_registered_once(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let (other_api, other_scene) = common::signed_in_api(&app, false).await;
    let (device, _) = add(&api, &scene).await;
    let registration = start(&other_api, &other_scene).await;
    let credential = device.registration(&registration["options"]);

    assert_eq!(
        refused(&other_api, create(&registration, "Mine now", &credential))
            .await
            .0,
        "conflict"
    );
}

async fn known_passkeys_are_excluded(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let (device, _) = add(&api, &scene).await;
    let registration = start(&api, &scene).await;
    let excluded = &registration["options"]["excludeCredentials"];

    assert_eq!(excluded.as_array().unwrap().len(), 1);
    assert_eq!(
        excluded[0]["id"],
        identity::secret::encode(&device.credential_id)
    );
}

async fn name_is_checked_before_the_registration_is_used(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let registration = start(&api, &scene).await;
    let (_, credential) = Authenticator::register(&registration["options"]);

    for name in ["", "   ", &"x".repeat(65)] {
        assert_eq!(
            refused(&api, create(&registration, name, &credential)).await,
            ("invalid".to_owned(), json!("name"))
        );
    }

    let body = create(&registration, &"x".repeat(64), &credential);
    let added = api.send("POST", "/account/passkeys", body).await;

    assert_eq!(added.status(), http::StatusCode::CREATED);
}

async fn passkeys_of_others_are_not_found(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let (other, _) = common::signed_in_api(&app, false).await;
    let (_, added) = add(&api, &scene).await;
    let path = format!("/account/passkeys/{}", added["id"].as_str().unwrap());

    for (method, body) in [
        ("PATCH", json!({ "name": "Mine" })),
        ("PATCH", json!({})),
        ("DELETE", json!({})),
    ] {
        assert_eq!(other.problem(method, &path, body).await.0, "not-found");
    }

    assert_eq!(api.get("/account/passkeys").await["data"], json!([added]));
}

async fn last_passkey_without_a_password_stays(app: common::App) {
    let draft = user::Draft::new(common::unique_email());
    let user = user::create(&app.store, &draft, store::now())
        .await
        .unwrap();

    common::add_passkey(&app.store, &user, false).await;
    common::add_passkey(&app.store, &user, false).await;

    let ids: Vec<String> = passkey::list(&app.store, &user.id)
        .await
        .unwrap()
        .into_iter()
        .map(|passkey| passkey.id)
        .collect();

    // Both at once: one goes, and the other is the last one then.
    let removals = ids
        .iter()
        .map(|id| passkey::remove(&app.store, &user.id, id));
    let mut outcomes: Vec<String> = futures_util::future::join_all(removals)
        .await
        .into_iter()
        .map(|outcome| format!("{:?}", outcome.unwrap()))
        .collect();

    outcomes.sort();

    assert_eq!(outcomes, ["LastWayIn", "Removed"]);
}

async fn issuer_without_a_host_name_has_no_passkeys(app: common::App) {
    let settings = config::Settings::builder("unused", "http://127.0.0.1:8080")
        .master_key(config::MasterKey::new([7; 32]))
        .build()
        .unwrap();
    let refused = passkey::start_login(&app.store, &settings, store::now()).await;

    assert!(!passkey::is_available(&settings));
    assert!(matches!(refused, Err(passkey::Error::Unavailable)));
}

async fn login_names_its_user(app: common::App) {
    let (user, mut device) = owner(&app, false).await;
    let first = login(&app, &mut device).await.unwrap();
    let second = login(&app, &mut device).await.unwrap();
    let passkeys = passkey::list(&app.store, &user.id).await.unwrap();

    assert_eq!(first.user_id, user.id);
    assert_eq!(first.methods(), ["hwk", "mfa"]);
    assert_eq!(second, first);
    assert!(passkeys[0].last_used_at.is_some());
}

async fn login_with_a_synced_passkey_says_so(app: common::App) {
    let (_, mut device) = owner(&app, true).await;

    // The counter of such a passkey stays at zero, which is fine.
    login(&app, &mut device).await.unwrap();

    let again = login(&app, &mut device).await.unwrap();

    assert_eq!(again.methods(), ["swk", "mfa"]);
}

async fn login_is_answered_once(app: common::App) {
    let (_, mut device) = owner(&app, true).await;
    let ceremony = start_login(&app).await;
    let credential = device.sign(&ceremony.options);
    let now = store::now();
    let racers = (0..4).map(|_| finish_login(&app, &ceremony, credential.clone(), now));
    let outcomes = futures_util::future::join_all(racers).await;

    assert_eq!(outcomes.iter().flatten().count(), 1);

    // The same signature does not answer another challenge.
    let next = start_login(&app).await;

    assert_eq!(finish_login(&app, &next, credential, now).await, None);
}

async fn login_expires(app: common::App) {
    let (_, mut device) = owner(&app, false).await;
    let ceremony = start_login(&app).await;
    let credential = device.sign(&ceremony.options);

    assert_eq!(
        finish_login(&app, &ceremony, credential, ceremony.expires_at).await,
        None
    );
}

async fn registration_is_no_login(app: common::App) {
    let (user, mut device) = owner(&app, false).await;
    let ceremony = passkey::start_registration(&app.store, &settings(), &user, store::now())
        .await
        .unwrap();
    let credential = device.sign(&ceremony.options);

    assert_eq!(
        finish_login(&app, &ceremony, credential, store::now()).await,
        None
    );
}

async fn login_with_an_unknown_passkey_is_refused(app: common::App) {
    let (_, mut device) = owner(&app, false).await;

    device.credential_id[0] ^= 1;

    assert_eq!(login(&app, &mut device).await, None);
}

async fn login_with_a_signature_of_another_key_is_refused(app: common::App) {
    let (_, victim) = owner(&app, false).await;
    let (_, mut attacker) = owner(&app, false).await;

    attacker.credential_id.clone_from(&victim.credential_id);

    assert_eq!(login(&app, &mut attacker).await, None);
}

async fn login_without_a_check_of_the_person_is_refused(app: common::App) {
    let (_, mut device) = owner(&app, false).await;

    device.verifies_the_person = false;

    assert_eq!(login(&app, &mut device).await, None);

    device.verifies_the_person = true;
    "https://evil.example.com".clone_into(&mut device.origin);

    assert_eq!(login(&app, &mut device).await, None);
}

async fn copy_of_a_key_is_refused(app: common::App) {
    let (_, mut device) = owner(&app, false).await;

    login(&app, &mut device).await.unwrap();
    login(&app, &mut device).await.unwrap();

    // The copy was made before the second login, so its counter is behind.
    device.counter = 1;

    assert_eq!(login(&app, &mut device).await, None);
}

async fn removed_passkey_signs_nobody_in(app: common::App) {
    let (user, mut device) = owner(&app, false).await;
    let passkeys = passkey::list(&app.store, &user.id).await.unwrap();
    let removed = passkey::remove(&app.store, &user.id, &passkeys[0].id).await;

    assert_eq!(removed.unwrap(), passkey::Removal::Removed);
    assert_eq!(login(&app, &mut device).await, None);
}
