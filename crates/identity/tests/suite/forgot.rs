//! The page that has a recovery link sent.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::net::SocketAddr;

use axum::extract;
use axum::http;
use identity::forgot;
use identity::user;

use crate::common;

crate::harness![
    the_link_that_arrives_sets_a_password,
    every_address_gets_the_same_answer,
    a_disabled_user_gets_nothing,
    a_person_gets_three_links_an_hour,
    a_network_address_can_only_ask_so_often,
    there_is_no_page_without_a_mail_server,
    a_post_from_elsewhere_is_refused,
];

/// Asks for a link with a new browser, and returns the status and the page.
async fn ask(router: &axum::Router, email: &str) -> (http::StatusCode, String) {
    let mut browser = common::Browser::new(router.clone());
    let page = common::text(browser.get(forgot::PATH).await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [("csrf", csrf.as_str()), ("email", email)];
    let answer = browser.post(forgot::PATH, &fields).await;

    (answer.status(), common::text(answer).await)
}

/// Builds the router of a deployment that sends email.
fn router(app: &common::App, server: &common::MailServer) -> axum::Router {
    app.router_with(|builder| builder.mail_server(server.setting()))
}

async fn the_link_that_arrives_sets_a_password(app: common::App) {
    let server = common::MailServer::start().await;
    let router = router(&app, &server);
    let person = common::person(&app.store).await;
    let login = common::text(common::get(&router, "/login").await).await;

    assert_eq!(common::page_data(&login)["can_recover"], true);

    let (status, _) = ask(&router, &person.user.email.to_uppercase()).await;

    assert_eq!(status, http::StatusCode::OK);

    let path = common::link_in(&server.letter(&person.user.email, 1).await);
    let mut browser = common::Browser::new(router);
    let page = common::text(browser.get(&path).await).await;

    assert_eq!(common::page_data(&page)["page"], "set-password");

    let csrf = common::hidden_field(&page, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("password", "four quiet words together"),
    ];

    assert_eq!(
        browser.post(&path, &fields).await.status(),
        http::StatusCode::OK
    );
}

async fn every_address_gets_the_same_answer(app: common::App) {
    let server = common::MailServer::start().await;
    let router = router(&app, &server);
    let person = common::person(&app.store).await;
    let nobody = common::unique_email();
    let known = ask(&router, &person.user.email).await;

    assert_eq!(known, ask(&router, &nobody).await);
    assert_eq!(known, ask(&router, "no address").await);

    server.letter(&person.user.email, 1).await;

    assert_eq!(server.letters_to(&nobody).len(), 0);
}

async fn a_disabled_user_gets_nothing(app: common::App) {
    let server = common::MailServer::start().await;
    let router = router(&app, &server);
    let disabled = common::person(&app.store).await;
    let person = common::person(&app.store).await;
    let api = common::manager(&app).await;
    let path = format!("/users/{}", disabled.user.id);

    api.send("PATCH", &path, serde_json::json!({ "disabled": true }))
        .await;
    ask(&router, &disabled.user.email).await;
    ask(&router, &person.user.email).await;
    server.letter(&person.user.email, 1).await;

    assert_eq!(server.letters_to(&disabled.user.email).len(), 0);
}

async fn a_person_gets_three_links_an_hour(app: common::App) {
    let server = common::MailServer::start().await;
    let router = router(&app, &server);
    let person = common::person(&app.store).await;
    let email = &person.user.email;

    for count in 1..=3 {
        ask(&router, email).await;
        server.letter(email, count).await;
    }

    let last = common::link_in(&server.letters_to(email)[2]);

    ask(&router, email).await;

    // Another person who asks later is served, so the fourth link had its time.
    let other = common::person(&app.store).await;

    ask(&router, &other.user.email).await;
    server.letter(&other.user.email, 1).await;

    assert_eq!(server.letters_to(email).len(), 3);
    assert_eq!(
        common::get(&router, &last).await.status(),
        http::StatusCode::OK
    );
}

async fn a_network_address_can_only_ask_so_often(app: common::App) {
    let server = common::MailServer::start().await;
    let network = uuid::Uuid::now_v7().as_u128().rotate_left(64) >> 64 << 64;
    let from = |host: u128| {
        let address = std::net::Ipv6Addr::from_bits(network | host);
        let peer = extract::ConnectInfo(SocketAddr::new(address.into(), 50_000));

        app.router_with(|builder| builder.mail_server(server.setting()).email_limit(2))
            .layer(axum::Extension(peer))
    };
    let nobody = common::unique_email();

    assert_eq!(ask(&from(1), &nobody).await.0, http::StatusCode::OK);
    // The rest of the same network counts as one.
    assert_eq!(ask(&from(2), &nobody).await.0, http::StatusCode::OK);
    assert_eq!(
        ask(&from(3), &nobody).await.0,
        http::StatusCode::TOO_MANY_REQUESTS
    );
}

async fn there_is_no_page_without_a_mail_server(app: common::App) {
    let router = app.router();
    let login = common::text(common::get(&router, "/login").await).await;

    assert_eq!(common::page_data(&login)["can_recover"], false);
    assert_eq!(
        common::get(&router, forgot::PATH).await.status(),
        http::StatusCode::NOT_FOUND
    );
}

async fn a_post_from_elsewhere_is_refused(app: common::App) {
    let server = common::MailServer::start().await;
    let person = common::person(&app.store).await;
    let mut browser = common::Browser::new(router(&app, &server));
    let answer = browser
        .post(forgot::PATH, &[("email", &person.user.email)])
        .await;

    assert_eq!(answer.status(), http::StatusCode::FORBIDDEN);

    let found = user::find_by_email(&app.store, &person.user.email).await;

    assert!(found.unwrap().is_some());
    assert_eq!(server.letters_to(&person.user.email).len(), 0);
}
