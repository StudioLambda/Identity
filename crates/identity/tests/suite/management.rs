//! Users, groups and clients over the management API.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::session;
use identity::store;
use identity::user;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    user_is_created_read_changed_and_deleted,
    users_are_listed_in_pages_and_searched,
    address_that_is_taken_is_a_conflict,
    invalid_address_names_its_field,
    unknown_user_is_not_found_on_every_route,
    disabling_a_user_ends_sessions_and_refresh_tokens,
    sessions_of_a_user_are_listed_and_ended,
    invite_link_sets_a_password_once,
    last_administrator_is_never_lost,
    group_is_created_renamed_and_deleted,
    admins_can_be_neither_renamed_nor_deleted,
    members_come_and_go_and_show_in_the_claim,
    unknown_group_is_not_found_on_every_route,
    client_is_created_read_changed_and_deleted,
    public_client_has_no_secret,
    rotated_secret_works_and_the_old_one_does_not,
    old_secret_can_be_kept_for_a_while_and_ended,
    broken_client_rules_name_their_field,
    client_id_that_is_taken_is_a_conflict,
    unknown_client_is_not_found_on_every_route,
    answers_never_hold_a_digest_or_a_hash,
];

/// The status of a change that has nothing to say.
const DONE: http::StatusCode = http::StatusCode::NO_CONTENT;

/// Sends a request that has to succeed with `status`, and returns the JSON.
async fn answer(
    api: &common::Api,
    method: &str,
    path: &str,
    body: Value,
    status: http::StatusCode,
) -> Value {
    let response = api.send(method, path, body).await;

    assert_eq!(response.status(), status, "{method} {path}");

    common::json(response).await
}

/// Creates something, and returns it.
async fn create(api: &common::Api, path: &str, body: Value) -> Value {
    answer(api, "POST", path, body, http::StatusCode::CREATED).await
}

/// Changes something, and returns it as it is after that.
async fn change(api: &common::Api, path: &str, body: Value) -> Value {
    answer(api, "PATCH", path, body, http::StatusCode::OK).await
}

/// Sends a request that has to succeed and say nothing.
async fn done(api: &common::Api, method: &str, path: &str) {
    let response = api.send(method, path, Value::Null).await;

    assert_eq!(response.status(), DONE, "{method} {path}");
}

/// Returns the ids of the entries of a list.
fn ids(list: &Value) -> Vec<&str> {
    let entries = list["data"].as_array().unwrap().iter();

    entries.map(|entry| entry["id"].as_str().unwrap()).collect()
}

/// Checks that every one of the requests answers that nothing has the id.
async fn all_not_found(api: &common::Api, requests: &[(&str, &str, Value)]) {
    for (method, path, body) in requests {
        let refused = api.problem(method, path, body.clone()).await;

        assert_eq!(refused.0, "not-found", "{method} {path}");
    }
}

async fn user_is_created_read_changed_and_deleted(app: common::App) {
    let api = common::manager(&app).await;
    let email = common::unique_email();
    let body = json!({ "email": email.to_uppercase(), "name": "Ada", "email_verified": true });
    let created = create(&api, "/users", body).await;
    let path = format!("/users/{}", created["id"].as_str().unwrap());

    assert_eq!(created["email"], email);
    assert_eq!(created["email_verified"], true);
    assert_eq!(created["has_password"], false);
    assert_eq!(created["disabled"], false);
    assert_eq!(created["disabled_at"], Value::Null);
    assert_eq!(api.get(&path).await, created);

    let changed = change(&api, &path, json!({ "name": "Ada King" })).await;

    assert_eq!(changed["name"], "Ada King");
    assert_eq!(changed["email"], email);

    done(&api, "DELETE", &path).await;

    assert_eq!(api.problem("GET", &path, Value::Null).await.0, "not-found");
}

async fn users_are_listed_in_pages_and_searched(app: common::App) {
    let api = common::manager(&app).await;
    let word = common::unique();
    let mut created = Vec::new();

    for index in 0..3 {
        let body = json!({ "email": common::unique_email(), "name": format!("{word} {index}") });
        let user = create(&api, "/users", body).await;

        created.push(user["id"].as_str().unwrap().to_owned());
    }

    let path = format!("/users?limit=2&search={}", word.to_uppercase());
    let first = api.get(&path).await;
    let after = first["next"].as_str().unwrap();
    let second = api.get(&format!("{path}&after={after}")).await;

    assert_eq!(ids(&first), created[..2]);
    assert_eq!(ids(&second), created[2..]);
    assert_eq!(second["next"], Value::Null);

    // The characters that mean something to SQL do not mean it here.
    assert_eq!(ids(&api.get("/users?search=%25_%27").await).len(), 0);
}

async fn address_that_is_taken_is_a_conflict(app: common::App) {
    let api = common::manager(&app).await;
    let taken = common::person(&app.store).await.user.email;
    let other = common::person(&app.store).await.user.id;
    let body = json!({ "email": taken });
    let path = format!("/users/{other}");

    assert_eq!(
        api.problem("POST", "/users", body.clone()).await.0,
        "conflict"
    );
    assert_eq!(api.problem("PATCH", &path, body).await.0, "conflict");
}

async fn invalid_address_names_its_field(app: common::App) {
    let api = common::manager(&app).await;
    let body = json!({ "email": "not an address" });
    let (kind, problem) = api.problem("POST", "/users", body).await;

    assert_eq!(kind, "invalid");
    assert_eq!(problem["errors"][0]["field"], "email");
}

async fn unknown_user_is_not_found_on_every_route(app: common::App) {
    let api = common::manager(&app).await;
    let link = json!({ "purpose": "invite" });
    let group = api.get("/groups?limit=1").await;
    let member = format!("/groups/{}/members/no-such-id", ids(&group)[0]);

    let requests = [
        ("GET", "/users/no-such-id", Value::Null),
        ("PATCH", "/users/no-such-id", json!({ "name": "Nobody" })),
        ("DELETE", "/users/no-such-id", Value::Null),
        ("GET", "/users/no-such-id/groups", Value::Null),
        ("GET", "/users/no-such-id/sessions", Value::Null),
        ("DELETE", "/users/no-such-id/sessions", Value::Null),
        ("DELETE", "/users/no-such-id/sessions/none", Value::Null),
        ("POST", "/users/no-such-id/links", link),
        ("PUT", &member, Value::Null),
        ("DELETE", &member, Value::Null),
    ];

    all_not_found(&api, &requests).await;
}

async fn disabling_a_user_ends_sessions_and_refresh_tokens(app: common::App) {
    let api = common::manager(&app).await;
    let scene = common::scene_with(&app, &[]).await;
    let tokens = common::tokens_of(&app, &scene).await;
    let path = format!("/users/{}", scene.person.user.id);
    let disabled = change(&api, &path, json!({ "disabled": true })).await;

    assert_eq!(disabled["disabled"], true);
    assert!(disabled["disabled_at"].is_string());

    // Enabling the user again does not bring the login back.
    let enabled = change(&api, &path, json!({ "disabled": false })).await;

    assert_eq!(enabled["disabled_at"], Value::Null);

    let refresh = tokens["refresh_token"].as_str().unwrap();
    let fields = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
    let refused = common::token_request(&app, &scene, &fields).await;

    assert_eq!(refused.status(), http::StatusCode::BAD_REQUEST);
    assert_eq!(
        api.get(&format!("{path}/sessions")).await["data"],
        json!([])
    );
}

async fn sessions_of_a_user_are_listed_and_ended(app: common::App) {
    let api = common::manager(&app).await;
    let person = common::person(&app.store).await;
    let stranger = common::person(&app.store).await;
    let first = common::session_of(&app.store, &person.user.id)
        .await
        .session;
    let second = common::session_of(&app.store, &person.user.id)
        .await
        .session;
    let path = format!("/users/{}/sessions", person.user.id);

    assert_eq!(ids(&api.get(&path).await), [&second.id, &first.id]);
    assert_eq!(api.get(&path).await["data"][0]["current"], false);

    // The session has to be one of the user in the address.
    let wrong = format!("/users/{}/sessions/{}", stranger.user.id, first.id);

    all_not_found(&api, &[("DELETE", &wrong, Value::Null)]).await;
    done(&api, "DELETE", &format!("{path}/{}", first.id)).await;

    assert_eq!(ids(&api.get(&path).await), [&second.id]);

    done(&api, "DELETE", &path).await;

    assert_eq!(api.get(&path).await["data"], json!([]));
}

async fn invite_link_sets_a_password_once(app: common::App) {
    let api = common::manager(&app).await;
    let user = create(&api, "/users", json!({ "email": common::unique_email() })).await;
    let path = format!("/users/{}", user["id"].as_str().unwrap());
    let links = format!("{path}/links");
    let link = create(&api, &links, json!({ "purpose": "invite" })).await;
    let url = link["url"].as_str().unwrap();
    let local = &url[url.find("/link/").unwrap()..];

    assert_eq!(link["purpose"], "invite");
    assert!(link["expires_at"].is_string());

    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get(local).await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("password", "a password of the invited user"),
    ];
    let response = browser.post(local, &fields).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(api.get(&path).await["has_password"], true);

    let wrong = json!({ "purpose": "party" });
    let (kind, problem) = api.problem("POST", &links, wrong).await;

    assert_eq!(kind, "invalid");
    assert_eq!(problem["errors"][0]["field"], "purpose");
}

async fn last_administrator_is_never_lost(_app: common::App) {
    // Every administrator counts, so the test needs a store without the ones of the others.
    let (app, _directory) = common::App::private().await;
    let api = common::manager(&app).await;
    let first = common::person(&app.store).await.user.id;
    let second = common::person(&app.store).await.user.id;
    let admins = api.get("/groups").await;
    let members = format!("/groups/{}/members", ids(&admins)[0]);
    let user = format!("/users/{first}");
    let membership = format!("{members}/{first}");

    done(&api, "PUT", &membership).await;

    let requests = [
        ("PATCH", &user, json!({ "disabled": true })),
        ("DELETE", &user, Value::Null),
        ("DELETE", &membership, Value::Null),
    ];

    for (method, path, body) in requests.clone() {
        assert_eq!(api.problem(method, path, body).await.0, "conflict");
    }

    // An administrator who is disabled cannot take over.
    done(&api, "PUT", &format!("{members}/{second}")).await;
    change(
        &api,
        &format!("/users/{second}"),
        json!({ "disabled": true }),
    )
    .await;

    for (method, path, body) in requests {
        assert_eq!(api.problem(method, path, body).await.0, "conflict");
    }

    // Everything else about the last one can change.
    let renamed = change(
        &api,
        &user,
        json!({ "name": "Still here", "disabled": false }),
    )
    .await;

    assert_eq!(renamed["name"], "Still here");

    // The other one can go, and with another one who can sign in, so can the first.
    done(&api, "DELETE", &format!("{members}/{second}")).await;
    change(
        &api,
        &format!("/users/{second}"),
        json!({ "disabled": false }),
    )
    .await;
    done(&api, "PUT", &format!("{members}/{second}")).await;
    done(&api, "DELETE", &membership).await;
    done(&api, "DELETE", &user).await;

    assert_eq!(ids(&api.get(&members).await), [second]);
}

async fn group_is_created_renamed_and_deleted(app: common::App) {
    let api = common::manager(&app).await;
    let name = common::unique();
    let created = create(&api, "/groups", json!({ "name": name })).await;
    let path = format!("/groups/{}", created["id"].as_str().unwrap());

    assert_eq!(api.get(&path).await, created);
    assert_eq!(
        api.problem("POST", "/groups", json!({ "name": name }))
            .await
            .0,
        "conflict"
    );
    assert_eq!(
        api.problem("PATCH", &path, json!({ "name": "admins" }))
            .await
            .0,
        "conflict"
    );
    assert_eq!(
        api.problem("PATCH", &path, json!({ "name": " " })).await.0,
        "invalid"
    );

    let renamed = change(&api, &path, json!({ "name": format!("{name} two") })).await;

    assert_eq!(renamed["name"], format!("{name} two"));
    assert_eq!(api.get(&path).await, renamed);
    assert_eq!(change(&api, &path, json!({})).await, renamed);

    done(&api, "DELETE", &path).await;

    assert_eq!(api.problem("GET", &path, Value::Null).await.0, "not-found");
}

async fn admins_can_be_neither_renamed_nor_deleted(app: common::App) {
    let api = common::manager(&app).await;
    let groups = api.get("/groups?limit=1").await;
    let path = format!("/groups/{}", ids(&groups)[0]);

    assert_eq!(groups["data"][0]["name"], user::ADMINS);
    assert_eq!(
        api.problem("DELETE", &path, Value::Null).await.0,
        "conflict"
    );
    assert_eq!(
        api.problem("PATCH", &path, json!({ "name": "others" }))
            .await
            .0,
        "conflict"
    );
}

async fn members_come_and_go_and_show_in_the_claim(app: common::App) {
    let api = common::manager(&app).await;
    let more = [("scope", "openid groups")];
    let scene = common::scene_with(&app, &more).await;
    let user_id = scene.person.user.id.clone();
    let name = common::unique();
    let group = create(&api, "/groups", json!({ "name": name })).await;
    let members = format!("/groups/{}/members", group["id"].as_str().unwrap());
    let member = format!("{members}/{user_id}");

    // Twice is as good as once.
    done(&api, "PUT", &member).await;
    done(&api, "PUT", &member).await;

    let groups = api.get(&format!("/users/{user_id}/groups")).await;

    assert_eq!(ids(&api.get(&members).await), [user_id.as_str()]);
    assert_eq!(groups["data"], json!([group]));

    let tokens = common::tokens_of(&app, &scene).await;
    let claims = common::jwt_part(tokens["id_token"].as_str().unwrap(), 1);

    assert_eq!(claims["groups"], json!([name]));

    done(&api, "DELETE", &member).await;

    assert_eq!(api.get(&members).await["data"], json!([]));
    assert_eq!(
        api.problem("DELETE", &member, Value::Null).await.0,
        "not-found"
    );
}

async fn unknown_group_is_not_found_on_every_route(app: common::App) {
    let api = common::manager(&app).await;
    let person = common::person(&app.store).await;
    let member = format!("/groups/no-such-id/members/{}", person.user.id);

    let requests = [
        ("GET", "/groups/no-such-id", Value::Null),
        ("PATCH", "/groups/no-such-id", json!({ "name": "None" })),
        ("DELETE", "/groups/no-such-id", Value::Null),
        ("GET", "/groups/no-such-id/members", Value::Null),
        ("PUT", &member, Value::Null),
        ("DELETE", &member, Value::Null),
    ];

    all_not_found(&api, &requests).await;
}

/// The body that registers a client with every field.
fn wiki(id: &str) -> Value {
    json!({
        "id": id,
        "name": "Wiki",
        "kind": "confidential",
        "redirect_uris": ["https://wiki.example.com/callback"],
        "post_logout_redirect_uris": ["https://wiki.example.com/"],
        "backchannel_logout_uri": "https://wiki.example.com/logged-out",
        "scopes": ["openid", "email"],
        "grants": ["authorization_code", "refresh_token"],
        "signing_algorithm": "RS256",
        "trusted": true,
    })
}

async fn client_is_created_read_changed_and_deleted(app: common::App) {
    let api = common::manager(&app).await;
    let id = common::unique_client();
    let created = create(&api, "/clients", wiki(&id)).await;
    let path = format!("/clients/{id}");
    let mut expected = wiki(&id);

    expected["registered"] = true.into();
    expected["groups"] = Value::Null;
    expected["requires_second_factor"] = false.into();
    expected["old_secret_expires_at"] = Value::Null;
    expected["created_at"] = created["client"]["created_at"].clone();
    expected["updated_at"] = created["client"]["updated_at"].clone();

    assert_eq!(created["client"], expected);
    assert!(created["secret"].as_str().unwrap().len() >= 43);
    assert_eq!(api.get(&path).await, expected);

    let list = api.get("/clients?limit=200").await;

    assert!(ids(&list).contains(&id.as_str()) || list["next"].is_string());

    let body = json!({ "scopes": ["openid"], "trusted": false });
    let changed = change(&api, &path, body).await;

    assert_eq!(changed["scopes"], json!(["openid"]));
    assert_eq!(changed["trusted"], false);
    assert_eq!(changed["name"], "Wiki");
    assert_eq!(changed["signing_algorithm"], "RS256");

    // What a client is never changes.
    let kind = json!({ "kind": "public" });

    assert_eq!(api.problem("PATCH", &path, kind).await.0, "malformed");

    done(&api, "DELETE", &path).await;

    assert_eq!(api.problem("GET", &path, Value::Null).await.0, "not-found");
}

async fn public_client_has_no_secret(app: common::App) {
    let api = common::manager(&app).await;
    let body = json!({
        "name": "Phone",
        "kind": "public",
        "redirect_uris": ["http://127.0.0.1/callback"],
        "scopes": ["openid"],
        "grants": ["authorization_code"],
    });
    let created = create(&api, "/clients", body).await;
    let path = format!(
        "/clients/{}/secret",
        created["client"]["id"].as_str().unwrap()
    );

    assert_eq!(created["secret"], Value::Null);
    assert_eq!(created["client"]["signing_algorithm"], "ES256");
    assert_eq!(api.problem("POST", &path, Value::Null).await.0, "conflict");
}

/// Asks for a token as a client that acts for itself, and returns the status.
async fn try_secret(app: &common::App, id: &str, secret: &Value) -> http::StatusCode {
    let auth = common::ClientAuth::Basic(id, secret.as_str().unwrap());
    let fields = [("grant_type", "client_credentials")];

    common::post_form(&app.router(), "/oauth/token", &auth, &fields)
        .await
        .status()
}

async fn rotated_secret_works_and_the_old_one_does_not(app: common::App) {
    let api = common::manager(&app).await;
    let body = json!({
        "name": "Machine",
        "kind": "confidential",
        "scopes": ["identity:manage"],
        "grants": ["client_credentials"],
    });
    let created = create(&api, "/clients", body).await;
    let id = created["client"]["id"].as_str().unwrap();
    let path = format!("/clients/{id}/secret");

    assert_eq!(
        try_secret(&app, id, &created["secret"]).await,
        http::StatusCode::OK
    );

    let rotated = answer(&api, "POST", &path, Value::Null, http::StatusCode::OK).await;

    assert_eq!(
        try_secret(&app, id, &rotated["secret"]).await,
        http::StatusCode::OK
    );
    assert_eq!(
        try_secret(&app, id, &created["secret"]).await,
        http::StatusCode::UNAUTHORIZED
    );
}

async fn old_secret_can_be_kept_for_a_while_and_ended(app: common::App) {
    let api = common::manager(&app).await;
    let body = json!({
        "name": "Machine",
        "kind": "confidential",
        "scopes": ["identity:manage"],
        "grants": ["client_credentials"],
    });
    let created = create(&api, "/clients", body).await;
    let id = created["client"]["id"].as_str().unwrap();
    let path = format!("/clients/{id}");
    let secret = format!("{path}/secret");
    let old = format!("{path}/old-secret");

    for keep in [json!(-1), json!(604_801)] {
        let (kind, problem) = api
            .problem("POST", &secret, json!({ "keep_old_for": keep }))
            .await;

        assert_eq!(kind, "invalid");
        assert_eq!(problem["errors"][0]["field"], "keep_old_for");
    }

    assert_eq!(api.get(&path).await["old_secret_expires_at"], Value::Null);

    let keep = json!({ "keep_old_for": 3600 });
    let rotated = answer(&api, "POST", &secret, keep, http::StatusCode::OK).await;

    assert!(api.get(&path).await["old_secret_expires_at"].is_string());

    for works in [&created["secret"], &rotated["secret"]] {
        assert_eq!(try_secret(&app, id, works).await, http::StatusCode::OK);
    }

    for _ in 0..2 {
        let ended = api.send("DELETE", &old, Value::Null).await;

        assert_eq!(ended.status(), http::StatusCode::NO_CONTENT);
    }

    assert_eq!(
        try_secret(&app, id, &created["secret"]).await,
        http::StatusCode::UNAUTHORIZED
    );
    assert_eq!(api.get(&path).await["old_secret_expires_at"], Value::Null);
}

async fn broken_client_rules_name_their_field(app: common::App) {
    let api = common::manager(&app).await;
    let id = common::unique_client();
    let good = "https://wiki.example.com/callback";

    create(&api, "/clients", wiki(&id)).await;

    let broken = [
        ("id", json!("two words"), "id"),
        ("name", json!(""), "name"),
        ("kind", json!("secret"), "kind"),
        (
            "redirect_uris",
            json!([good, "http://wiki.example.com/callback"]),
            "redirect_uris/1",
        ),
        (
            "post_logout_redirect_uris",
            json!(["https://*.example.com/"]),
            "post_logout_redirect_uris/0",
        ),
        ("scopes", json!(["openid", "phone"]), "scopes/1"),
        ("grants", json!(["password"]), "grants/0"),
        ("grants", json!([]), "grants"),
        ("signing_algorithm", json!("none"), "signing_algorithm"),
    ];

    for (field, value, expected) in broken {
        let mut body = wiki(&common::unique_client());

        body[field] = value.clone();

        let (kind, problem) = api.problem("POST", "/clients", body).await;

        assert_eq!(kind, "invalid", "{field}");
        assert_eq!(problem["errors"][0]["field"], expected);

        if field == "id" || field == "kind" {
            continue;
        }

        let path = format!("/clients/{id}");
        let (kind, problem) = api.problem("PATCH", &path, json!({ field: value })).await;

        assert_eq!(kind, "invalid", "{field}");
        assert_eq!(problem["errors"][0]["field"], expected);
    }
}

async fn client_id_that_is_taken_is_a_conflict(app: common::App) {
    let api = common::manager(&app).await;
    let id = common::unique_client();

    create(&api, "/clients", wiki(&id)).await;

    assert_eq!(
        api.problem("POST", "/clients", wiki(&id)).await.0,
        "conflict"
    );
}

async fn unknown_client_is_not_found_on_every_route(app: common::App) {
    let api = common::manager(&app).await;

    let requests = [
        ("GET", "/clients/no-such-id", Value::Null),
        ("PATCH", "/clients/no-such-id", json!({ "name": "None" })),
        ("DELETE", "/clients/no-such-id", Value::Null),
        ("POST", "/clients/no-such-id/secret", Value::Null),
        ("DELETE", "/clients/no-such-id/old-secret", Value::Null),
    ];

    all_not_found(&api, &requests).await;
}

async fn answers_never_hold_a_digest_or_a_hash(app: common::App) {
    let api = common::manager(&app).await;
    let person = common::person(&app.store).await;
    let settings = common::settings("unused").build().unwrap();
    let login = session::Login::new(person.user.id.clone(), ["pwd"]);
    let client = create(&api, "/clients", wiki(&common::unique_client())).await;

    session::start(&app.store, &settings, &login, store::now())
        .await
        .unwrap();

    let paths = [
        format!("/users/{}", person.user.id),
        format!("/users/{}/sessions", person.user.id),
        format!("/clients/{}", client["client"]["id"].as_str().unwrap()),
        "/clients".to_owned(),
        "/keys".to_owned(),
    ];

    for path in paths {
        // This name of a time is the one place where the word may be.
        let text = api.get(&path).await.to_string();
        let text = text.replace("old_secret_expires_at", "");

        for word in ["argon2", "digest", "secret", "hash", "private", "sealed"] {
            assert!(!text.contains(word), "{path} has {word}: {text}");
        }
    }
}
