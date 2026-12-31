//! Links that go out by email through the management API.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    an_invite_by_email_proves_the_address,
    a_link_that_was_shown_proves_no_address,
    a_changed_address_is_not_proven_by_an_old_link,
    a_refused_message_is_a_problem_and_leaves_no_link,
    nothing_is_sent_without_a_mail_server,
];

/// A caller of a deployment that sends email.
async fn manager(app: &common::App, server: &common::MailServer) -> common::Api {
    let mut api = common::manager(app).await;

    api.router = app.router_with(|builder| builder.mail_server(server.setting()));

    api
}

/// Creates a user without a password and returns their path.
async fn invited(api: &common::Api, email: &str) -> String {
    let user = api.send("POST", "/users", json!({ "email": email })).await;
    let user = common::json(user).await;

    format!("/users/{}", user["id"].as_str().unwrap())
}

/// Sets a password behind a link.
async fn open(api: &common::Api, path: &str) {
    let mut browser = common::Browser::new(api.router.clone());
    let page = common::text(browser.get(path).await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("password", "four quiet words together"),
    ];

    assert_eq!(
        browser.post(path, &fields).await.status(),
        http::StatusCode::OK
    );
}

async fn an_invite_by_email_proves_the_address(app: common::App) {
    let server = common::MailServer::start().await;
    let api = manager(&app, &server).await;
    let email = common::unique_email();
    let user = invited(&api, &email).await;
    let body = json!({ "purpose": "invite", "send": true });
    let answer = api.send("POST", &format!("{user}/links"), body).await;

    assert_eq!(answer.status(), http::StatusCode::CREATED);
    assert_eq!(common::json(answer).await["url"], Value::Null);
    assert_eq!(api.get(&user).await["email_verified"], false);

    let letter = server.letter(&email, 1).await;

    assert!(letter.contains("From: Example <id@example.com>"));
    assert!(letter.contains("Subject: Your account at localhost:8080"));

    open(&api, &common::link_in(&letter)).await;

    assert_eq!(api.get(&user).await["email_verified"], true);

    let subject = user.trim_start_matches("/users/");
    let query = format!("/events?subject={subject}&kind=email_sent");
    let sent = api.get(&query).await;

    assert_eq!(sent["data"][0]["details"], json!({ "message": "invite" }));
    assert_eq!(api.get("/instance").await["can_send_email"], true);
}

async fn a_link_that_was_shown_proves_no_address(app: common::App) {
    let api = common::manager(&app).await;
    let user = invited(&api, &common::unique_email()).await;
    let link = api
        .send(
            "POST",
            &format!("{user}/links"),
            json!({ "purpose": "invite" }),
        )
        .await;
    let link = common::json(link).await;

    open(
        &api,
        &common::link_in(&format!("{} ", link["url"].as_str().unwrap())),
    )
    .await;

    assert_eq!(api.get(&user).await["has_password"], true);
    assert_eq!(api.get(&user).await["email_verified"], false);
}

async fn a_changed_address_is_not_proven_by_an_old_link(app: common::App) {
    let server = common::MailServer::start().await;
    let api = manager(&app, &server).await;
    let email = common::unique_email();
    let user = invited(&api, &email).await;
    let body = json!({ "purpose": "invite", "send": true });

    api.send("POST", &format!("{user}/links"), body).await;
    api.send("PATCH", &user, json!({ "email": common::unique_email() }))
        .await;

    let link = common::link_in(&server.letter(&email, 1).await);
    let page = common::get(&api.router, &link).await;

    assert_eq!(page.status(), http::StatusCode::NOT_FOUND);
    assert_eq!(api.get(&user).await["email_verified"], false);
}

async fn a_refused_message_is_a_problem_and_leaves_no_link(app: common::App) {
    let server = common::MailServer::start().await;
    let api = manager(&app, &server).await;
    let user = invited(&api, &format!("refused-{}", common::unique_email())).await;
    let body = json!({ "purpose": "invite", "send": true });
    let (kind, _) = api.problem("POST", &format!("{user}/links"), body).await;
    let subject = user.trim_start_matches("/users/");
    let events = api.get(&format!("/events?subject={subject}")).await;
    let kinds: Vec<&Value> = events["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| &event["kind"])
        .collect();

    assert_eq!(kind, "email-failed");
    assert_eq!(kinds, ["email_failed", "user_created"]);

    let query = "SELECT COUNT(*) AS count FROM links WHERE user_id = $1";
    let rows = app
        .store
        .client()
        .query_raw(query, hiqlite::params!(subject.to_owned()))
        .await
        .unwrap();

    assert_eq!(rows.into_iter().next().unwrap().get::<i64>("count"), 0);
}

async fn nothing_is_sent_without_a_mail_server(app: common::App) {
    let api = common::manager(&app).await;
    let user = invited(&api, &common::unique_email()).await;
    let body = json!({ "purpose": "invite", "send": true });
    let (kind, _) = api.problem("POST", &format!("{user}/links"), body).await;

    assert_eq!(kind, "conflict");
    assert_eq!(api.get("/instance").await["can_send_email"], false);
}
