//! Who may use a client: everyone, or the members of its groups, at every step of a login.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::bootstrap;
use identity::change;
use identity::client;
use identity::store;
use identity::user;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    client_lets_everyone_in_until_it_is_limited,
    groups_come_back_once_and_in_order,
    group_that_does_not_exist_is_refused,
    deleting_the_last_group_leaves_the_client_closed,
    taking_an_id_that_is_used_leaves_the_groups_alone,
    clients_of_a_group_are_listed,
    member_signs_in_and_somebody_else_sees_a_page,
    prompt_none_shows_no_page,
    consent_page_is_not_for_somebody_without_access,
    code_is_worth_nothing_after_leaving_the_group,
    refresh_ends_after_leaving_the_group,
    introspection_knows_who_lost_access,
    machine_is_not_limited,
    refusal_is_recorded,
    administrator_always_gets_into_the_console,
];

/// Creates a group with a name of its own.
async fn group(app: &common::App) -> user::Group {
    user::create_group(&app.store, &common::unique(), store::now())
        .await
        .unwrap()
}

/// Limits a client to groups, or opens it to everyone.
async fn limit(app: &common::App, id: &str, groups: change::Field<Vec<String>>) -> client::Client {
    let changes = client::Changes {
        groups,
        ..client::Changes::default()
    };

    client::update(&app.store, id, &changes, store::now())
        .await
        .unwrap()
        .unwrap()
}

/// Limits a client to one new group with the user as its member, and returns the group.
async fn limit_to_group_of(app: &common::App, id: &str, user_id: &str) -> user::Group {
    let group = group(app).await;

    user::add_member(&app.store, &group.name, user_id, store::now())
        .await
        .unwrap();
    limit(app, id, change::Field::Set(vec![group.id.clone()])).await;

    group
}

/// Takes the user of a scene out of a group.
async fn leave(app: &common::App, scene: &common::Scene, group: &user::Group) {
    let left = user::remove_member(&app.store, &group.name, &scene.person.user.id).await;

    assert!(left.unwrap());
}

/// Asks for a code with the browser of a scene.
async fn ask(scene: &mut common::Scene, more: &[(&str, &str)]) -> http::Response<axum::body::Body> {
    let url = common::authorize_url(&scene.client.id, &scene.pkce.challenge, more);

    scene.browser.get(&url).await
}

/// Trades a refresh token with the client of a scene.
async fn refresh(
    app: &common::App,
    scene: &common::Scene,
    tokens: &Value,
) -> http::Response<axum::body::Body> {
    let token = tokens["refresh_token"].as_str().unwrap();
    let fields = [("grant_type", "refresh_token"), ("refresh_token", token)];

    common::token_request(app, scene, &fields).await
}

/// Asserts that a token request was refused with `invalid_grant`.
async fn assert_refused(response: http::Response<axum::body::Body>) {
    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
    assert_eq!(common::json(response).await["error"], "invalid_grant");
}

/// Tells whether introspection finds a token of a scene active.
async fn is_active(app: &common::App, scene: &common::Scene, token: &Value) -> bool {
    let auth = common::ClientAuth::Basic(&scene.client.id, &scene.secret);
    let fields = [("token", token.as_str().unwrap())];
    let response = common::post_form(&app.router(), "/oauth/introspect", &auth, &fields).await;

    common::json(response).await["active"].as_bool().unwrap()
}

async fn client_lets_everyone_in_until_it_is_limited(app: common::App) {
    let client = common::web_client(&app.store).await.client;
    let person = common::person(&app.store).await.user;

    assert_eq!(client.groups, None);
    assert!(
        client::admits(&app.store, &client, &person.id)
            .await
            .unwrap()
    );

    let closed = limit(&app, &client.id, change::Field::Set(vec![])).await;

    assert_eq!(closed.groups, Some(vec![]));
    assert!(
        !client::admits(&app.store, &closed, &person.id)
            .await
            .unwrap()
    );

    let open = limit(&app, &client.id, change::Field::Remove).await;

    assert_eq!(open.groups, None);
}

async fn groups_come_back_once_and_in_order(app: common::App) {
    let api = common::manager(&app).await;
    let (first, second) = (group(&app).await.id, group(&app).await.id);
    let mut both = vec![first.clone(), second.clone()];
    let body = json!({
        "name": "Wiki",
        "kind": "confidential",
        "grants": ["client_credentials"],
        "groups": [second, first, second],
    });

    both.sort_unstable();

    let created = common::json(api.send("POST", "/clients", body).await).await;
    let path = format!("/clients/{}", created["client"]["id"].as_str().unwrap());

    assert_eq!(created["client"]["groups"], json!(both));
    assert_eq!(api.get(&path).await["groups"], json!(both));

    // A change of something else keeps them.
    let renamed = api.send("PATCH", &path, json!({ "name": "W" })).await;

    assert_eq!(common::json(renamed).await["groups"], json!(both));
    assert_eq!(api.get(&path).await["groups"], json!(both));
}

async fn group_that_does_not_exist_is_refused(app: common::App) {
    let api = common::manager(&app).await;
    let known = group(&app).await.id;
    let id = common::web_client(&app.store).await.client.id;
    let groups = json!({ "groups": [known, "nothing"] });
    let mut new = json!({ "name": "A", "kind": "confidential", "grants": ["client_credentials"] });

    new["groups"] = groups["groups"].clone();

    for (method, path, body) in [
        ("PATCH", format!("/clients/{id}"), groups),
        ("POST", "/clients".to_owned(), new),
    ] {
        let refused = api.send(method, &path, body).await;
        let status = refused.status();
        let problem = common::json(refused).await;

        assert_eq!(status, http::StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(problem["errors"][0]["field"], "groups/1");
    }
}

async fn deleting_the_last_group_leaves_the_client_closed(app: common::App) {
    let api = common::manager(&app).await;
    let id = common::web_client(&app.store).await.client.id;
    let group = group(&app).await;

    limit(&app, &id, change::Field::Set(vec![group.id.clone()])).await;

    let path = format!("/groups/{}", group.id);
    let deleted = api.send("DELETE", &path, Value::Null).await;

    assert_eq!(deleted.status(), http::StatusCode::NO_CONTENT);

    let client = client::find(&app.store, &id).await.unwrap().unwrap();

    assert_eq!(client.groups, Some(vec![]));
}

async fn taking_an_id_that_is_used_leaves_the_groups_alone(app: common::App) {
    let id = common::web_client(&app.store).await.client.id;
    let (kept, other) = (group(&app).await.id, group(&app).await.id);

    limit(&app, &id, change::Field::Set(vec![kept.clone()])).await;

    let draft = client::Draft::new("Thief", client::Kind::Confidential)
        .id(id.as_str())
        .grant(client::Grant::ClientCredentials)
        .groups([other]);
    let taken = client::create(&app.store, &draft, store::now()).await;

    assert!(matches!(taken, Err(client::Error::IdTaken)));

    let client = client::find(&app.store, &id).await.unwrap().unwrap();

    assert_eq!(client.groups, Some(vec![kept]));
}

async fn clients_of_a_group_are_listed(app: common::App) {
    let api = common::manager(&app).await;
    let id = common::web_client(&app.store).await.client.id;
    let group = group(&app).await.id;
    let path = format!("/groups/{group}/clients");

    assert_eq!(api.get(&path).await["data"], json!([]));

    limit(&app, &id, change::Field::Set(vec![group])).await;

    let listed = api.get(&path).await;

    assert_eq!(listed["data"].as_array().unwrap().len(), 1);
    assert_eq!(listed["data"][0]["id"], id);
}

async fn member_signs_in_and_somebody_else_sees_a_page(app: common::App) {
    let mut member = common::scene_with(&app, &[]).await;
    let id = member.client.id.clone();

    limit_to_group_of(&app, &id, &member.person.user.id).await;

    let answer = ask(&mut member, &[]).await;

    assert!(common::location_query(&answer).contains_key("code"));

    let (mut browser, stranger) = common::signed_in_browser(&app).await;
    let url = common::authorize_url(&id, &member.pkce.challenge, &[("state", "s1")]);
    let refused = browser.get(&url).await;

    assert_eq!(refused.status(), http::StatusCode::FORBIDDEN);

    let page = common::page_data(&common::text(refused).await);
    let back = page["back"].as_str().unwrap();
    let switch = page["switch"].as_str().unwrap();

    assert_eq!(page["page"], "no-access");
    assert_eq!(page["client"], "Test app");
    assert_eq!(page["email"], stranger.user.email);
    assert!(back.starts_with(common::REDIRECT_URI));
    assert!(back.contains("error=access_denied"));
    assert!(back.contains("state=s1"));

    // The way to another account shows the login, although somebody is signed in.
    let login = browser.get(switch).await;
    let login = common::page_data(&common::text(login).await);

    assert_eq!(login["page"], "login");
}

async fn prompt_none_shows_no_page(app: common::App) {
    let mut scene = common::scene_with(&app, &[]).await;
    let id = scene.client.id.clone();
    let group = limit_to_group_of(&app, &id, &scene.person.user.id).await;
    let silent = [("prompt", "none")];

    let member = ask(&mut scene, &silent).await;

    assert!(common::location_query(&member).contains_key("code"));

    leave(&app, &scene, &group).await;

    let refused = ask(&mut scene, &silent).await;

    assert_eq!(refused.status(), http::StatusCode::FOUND);
    assert_eq!(common::location_query(&refused)["error"], "access_denied");
}

async fn consent_page_is_not_for_somebody_without_access(app: common::App) {
    let draft = client::Draft::new("Asks first", client::Kind::Public)
        .redirect_uri(common::REDIRECT_URI)
        .scope("openid")
        .grant(client::Grant::AuthorizationCode);
    let created = client::create(&app.store, &draft, store::now()).await;
    let client = created.unwrap().client;
    let (mut browser, _) = common::signed_in_browser(&app).await;
    let url = common::authorize_url(&client.id, &common::pkce().challenge, &[]);
    let asked = browser.get(&url).await;
    let consent = asked.headers()["location"].to_str().unwrap().to_owned();
    let page = common::text(browser.get(&consent).await).await;

    limit(&app, &client.id, change::Field::Set(vec![])).await;

    // The page was open while the access went away.
    let csrf = common::hidden_field(&page, "csrf");
    let return_to = common::hidden_field(&page, "return_to");
    let fields = [
        ("csrf", csrf.as_str()),
        ("return_to", return_to.as_str()),
        ("decision", "approve"),
    ];
    let answer = common::text(browser.post("/consent", &fields).await).await;
    let refused = browser.get(&common::forward_target(&answer)).await;

    assert_eq!(refused.status(), http::StatusCode::FORBIDDEN);
    assert_eq!(
        browser.get(&consent).await.status(),
        http::StatusCode::SEE_OTHER
    );
}

async fn code_is_worth_nothing_after_leaving_the_group(app: common::App) {
    let scene = common::scene_with(&app, &[]).await;
    let group = limit_to_group_of(&app, &scene.client.id, &scene.person.user.id).await;

    leave(&app, &scene, &group).await;

    let fields = [
        ("grant_type", "authorization_code"),
        ("code", scene.code.as_str()),
        ("redirect_uri", common::REDIRECT_URI),
        ("code_verifier", scene.pkce.verifier.as_str()),
    ];

    assert_refused(common::token_request(&app, &scene, &fields).await).await;
}

async fn refresh_ends_after_leaving_the_group(app: common::App) {
    let scene = common::scene_with(&app, &[]).await;
    let group = limit_to_group_of(&app, &scene.client.id, &scene.person.user.id).await;
    let tokens = common::tokens_of(&app, &scene).await;
    let refreshed = refresh(&app, &scene, &tokens).await;

    assert_eq!(refreshed.status(), http::StatusCode::OK);

    let tokens = common::json(refreshed).await;

    leave(&app, &scene, &group).await;
    assert_refused(refresh(&app, &scene, &tokens).await).await;
}

async fn introspection_knows_who_lost_access(app: common::App) {
    let scene = common::scene_with(&app, &[]).await;
    let group = limit_to_group_of(&app, &scene.client.id, &scene.person.user.id).await;
    let tokens = common::tokens_of(&app, &scene).await;

    for name in ["access_token", "refresh_token"] {
        assert!(is_active(&app, &scene, &tokens[name]).await, "{name}");
    }

    leave(&app, &scene, &group).await;

    for name in ["access_token", "refresh_token"] {
        assert!(!is_active(&app, &scene, &tokens[name]).await, "{name}");
    }
}

async fn machine_is_not_limited(app: common::App) {
    let machine = common::machine(&app.store).await;
    let secret = machine.secret.unwrap();

    limit(&app, &machine.client.id, change::Field::Set(vec![])).await;

    let auth = common::ClientAuth::Basic(&machine.client.id, secret.expose());
    let fields = [("grant_type", "client_credentials")];
    let answer = common::post_form(&app.router(), "/oauth/token", &auth, &fields).await;

    assert_eq!(answer.status(), http::StatusCode::OK);
}

async fn refusal_is_recorded(app: common::App) {
    let api = common::manager(&app).await;
    let mut scene = common::scene_with(&app, &[]).await;

    limit(&app, &scene.client.id, change::Field::Set(vec![])).await;
    ask(&mut scene, &[]).await;

    let path = format!("/events?kind=access_denied&subject={}", scene.client.id);
    let events = api.get(&path).await;

    assert_eq!(events["data"].as_array().unwrap().len(), 1);
    assert_eq!(events["data"][0]["actor"], scene.person.user.id);
}

async fn administrator_always_gets_into_the_console(_app: common::App) {
    // The console has one id, so it cannot be on the store that the tests share.
    let (app, _directory) = common::App::private().await;
    let draft = client::Draft::new("Console", client::Kind::Public)
        .id(bootstrap::CONSOLE_CLIENT_ID)
        .redirect_uri(common::REDIRECT_URI)
        .scope("openid")
        .grant(client::Grant::AuthorizationCode)
        .groups([]);
    let created = client::create(&app.store, &draft, store::now()).await;
    let console = created.unwrap().client;
    let other = common::web_client(&app.store).await.client.id;
    let other = limit(&app, &other, change::Field::Set(vec![])).await;
    let admin = common::person(&app.store).await.user.id;
    let somebody = common::person(&app.store).await.user.id;

    common::join_admins(&app, &admin).await;

    for (client, user_id, expected) in [
        (&console, &admin, true),
        (&console, &somebody, false),
        (&other, &admin, false),
    ] {
        let admitted = client::admits(&app.store, client, user_id).await.unwrap();

        assert_eq!(admitted, expected, "{} {user_id}", client.name);
    }
}
