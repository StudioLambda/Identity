//! People who make an account on their own, and who decides whether they can.
//!
//! There is one policy in a store, so a test that changes it opens a store of its own.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::sign_up;
use identity::store;
use identity::user;
use serde_json::json;

use crate::common;

crate::harness![
    a_person_makes_an_account_and_goes_on_to_the_app,
    an_address_with_an_account_gets_the_same_answer,
    only_addresses_of_the_domains_get_a_link,
    nobody_signs_up_until_someone_opens_it,
    a_link_works_once_and_for_an_hour,
    an_address_taken_in_between_makes_no_second_user,
    closing_it_ends_the_links_that_are_out,
    a_bad_name_or_password_is_asked_again,
    an_address_gets_three_messages_an_hour,
    an_administrator_opens_and_closes_it,
    what_the_settings_fix_cannot_be_changed,
    it_stays_closed_without_a_mail_server,
];

/// The password of the new people: long enough, and on no list.
const PASSWORD: &str = "four quiet words together";

/// Builds the router of a deployment with a policy in its settings.
fn router(app: &common::App, server: &common::MailServer, policy: &str) -> axum::Router {
    app.router_with(|builder| {
        builder
            .mail_server(server.setting())
            .sign_up(policy.parse().unwrap())
    })
}

/// Asks for an account, and returns the status and the page.
async fn ask(router: &axum::Router, email: &str, return_to: &str) -> (http::StatusCode, String) {
    let mut browser = common::Browser::new(router.clone());
    let page = common::text(browser.get(sign_up::PATH).await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", email),
        ("return_to", return_to),
    ];
    let answer = browser.post(sign_up::PATH, &fields).await;

    (answer.status(), common::text(answer).await)
}

/// Sends the form behind a link with a browser.
async fn finish(
    browser: &mut common::Browser,
    path: &str,
    name: &str,
    password: &str,
) -> http::Response<axum::body::Body> {
    let page = common::text(browser.get(path).await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("name", name),
        ("password", password),
    ];

    browser.post(path, &fields).await
}

async fn a_person_makes_an_account_and_goes_on_to_the_app(app: common::App) {
    let server = common::MailServer::start().await;
    let router = router(&app, &server, "open");
    let email = common::unique_email();
    let login = common::text(common::get(&router, "/login").await).await;

    assert_eq!(common::page_data(&login)["can_sign_up"], true);

    ask(&router, &email.to_uppercase(), "/oauth/authorize?a=b").await;

    let path = common::link_in(&server.letter(&email, 1).await);

    // Nobody is there until the person finishes.
    assert!(
        user::find_by_email(&app.store, &email)
            .await
            .unwrap()
            .is_none()
    );

    let mut browser = common::Browser::new(router);
    let done = finish(&mut browser, &path, " Ada ", PASSWORD).await;

    assert_eq!(done.status(), http::StatusCode::OK);
    assert_eq!(
        common::forward_target(&common::text(done).await),
        "/oauth/authorize?a=b"
    );

    let created = user::find_by_email(&app.store, &email)
        .await
        .unwrap()
        .unwrap();
    let session = common::session_in(&app, &browser).await;
    let groups = user::groups_of(&app.store, &created.id).await.unwrap();

    assert_eq!(session.user_id, created.id);
    assert_eq!(created.name, "Ada");
    assert!(created.email_verified);
    assert_eq!(groups.len(), 0);
}

async fn an_address_with_an_account_gets_the_same_answer(app: common::App) {
    let server = common::MailServer::start().await;
    let router = router(&app, &server, "open");
    let person = common::person(&app.store).await;
    let email = common::unique_email();
    let known = ask(&router, &person.user.email, "").await;

    assert_eq!(known, ask(&router, &email, "").await);

    let letter = server.letter(&person.user.email, 1).await;

    assert!(letter.contains("you have one"));
    assert!(letter.contains("/login"));
    assert!(server.letter(&email, 1).await.contains("/sign-up/"));
}

async fn only_addresses_of_the_domains_get_a_link(app: common::App) {
    let server = common::MailServer::start().await;
    let domain = format!("{}.example", common::unique());
    let router = router(&app, &server, &format!("other.example, {domain}"));

    for email in [
        format!("ada@mail.{domain}"),
        "ada@example.net".to_owned(),
        domain.clone(),
    ] {
        let (status, page) = ask(&router, &email, "").await;

        assert_eq!(status, http::StatusCode::UNPROCESSABLE_ENTITY, "{email}");
        assert_eq!(common::hidden_field(&page, "email"), email);
    }

    let email = format!("ada@{domain}");

    assert_eq!(ask(&router, &email, "").await.0, http::StatusCode::OK);

    server.letter(&email, 1).await;
}

async fn nobody_signs_up_until_someone_opens_it(app: common::App) {
    let server = common::MailServer::start().await;
    let router = router(&app, &server, "closed");
    let login = common::text(common::get(&router, "/login").await).await;

    assert_eq!(common::page_data(&login)["can_sign_up"], false);
    assert_eq!(
        common::get(&router, sign_up::PATH).await.status(),
        http::StatusCode::NOT_FOUND
    );
}

async fn a_link_works_once_and_for_an_hour(app: common::App) {
    let email = common::unique_email();
    let now = store::now();
    let token = sign_up::issue(&app.store, &email, "", now).await.unwrap();
    let token = token.expose();
    let end = now + 3_600;
    let late = sign_up::complete(&app.store, token, "Ada", "hash", end);

    assert!(
        sign_up::find(&app.store, token, end - 1)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(sign_up::find(&app.store, token, end).await.unwrap(), None);
    assert_eq!(late.await.unwrap(), None);

    let token = sign_up::issue(&app.store, &email, "", now).await.unwrap();
    let first = sign_up::complete(&app.store, token.expose(), "Ada", "hash", now);
    let second = sign_up::complete(&app.store, token.expose(), "Eve", "hash", now);

    assert!(first.await.unwrap().is_some());
    assert_eq!(second.await.unwrap(), None);
}

async fn an_address_taken_in_between_makes_no_second_user(app: common::App) {
    let email = common::unique_email();
    let now = store::now();
    let token = sign_up::issue(&app.store, &email, "", now).await.unwrap();
    let draft = user::Draft::new(email.clone());
    let invited = user::create(&app.store, &draft, now).await.unwrap();
    let made = sign_up::complete(&app.store, token.expose(), "Eve", "hash", now).await;

    assert_eq!(made.unwrap(), None);

    let found = user::find_by_email(&app.store, &email).await.unwrap();

    assert_eq!(found.unwrap(), invited);
}

async fn closing_it_ends_the_links_that_are_out(app: common::App) {
    let server = common::MailServer::start().await;
    let email = common::unique_email();
    let token = sign_up::issue(&app.store, &email, "", store::now())
        .await
        .unwrap();
    let path = format!("/sign-up/{}", token.expose());

    for (policy, status) in [
        ("open", http::StatusCode::OK),
        ("example.net", http::StatusCode::NOT_FOUND),
        ("closed", http::StatusCode::NOT_FOUND),
    ] {
        let answer = common::get(&router(&app, &server, policy), &path).await;

        assert_eq!(answer.status(), status, "{policy}");
    }
}

async fn a_bad_name_or_password_is_asked_again(app: common::App) {
    let server = common::MailServer::start().await;
    let email = common::unique_email();
    let token = sign_up::issue(&app.store, &email, "", store::now())
        .await
        .unwrap();
    let path = format!("/sign-up/{}", token.expose());
    let mut browser = common::Browser::new(router(&app, &server, "open"));

    for (name, password) in [(" ", PASSWORD), ("Ada", "short")] {
        let answer = finish(&mut browser, &path, name, password).await;

        assert_eq!(answer.status(), http::StatusCode::UNPROCESSABLE_ENTITY);
    }

    let done = finish(&mut browser, &path, "Ada", PASSWORD).await;

    assert_eq!(done.status(), http::StatusCode::SEE_OTHER);
}

async fn an_address_gets_three_messages_an_hour(app: common::App) {
    let server = common::MailServer::start().await;
    let router = router(&app, &server, "open");
    let email = common::unique_email();

    for count in 1..=3 {
        ask(&router, &email, "").await;
        server.letter(&email, count).await;
    }

    let last = common::link_in(&server.letters_to(&email)[2]);
    let other = common::unique_email();

    ask(&router, &email, "").await;
    // The next message is there, so the fourth had its time.
    ask(&router, &other, "").await;
    server.letter(&other, 1).await;

    assert_eq!(server.letters_to(&email).len(), 3);
    assert_eq!(
        common::get(&router, &last).await.status(),
        http::StatusCode::OK
    );
}

async fn an_administrator_opens_and_closes_it(_: common::App) {
    let (app, _directory) = common::App::private().await;
    let server = common::MailServer::start().await;
    let mut api = common::manager(&app).await;

    api.router = app.router_with(|builder| builder.mail_server(server.setting()));

    assert_eq!(
        api.get("/sign-up").await,
        json!({ "mode": "closed", "domains": [], "fixed": false })
    );

    let (_, problem) = api
        .problem("PATCH", "/sign-up", json!({ "mode": "domains" }))
        .await;

    assert_eq!(problem["errors"][0]["field"], "domains");

    let body = json!({ "mode": "domains", "domains": ["Example.com", "example.com"] });

    api.send("PATCH", "/sign-up", body).await;

    let page = common::text(common::get(&api.router, sign_up::PATH).await).await;

    assert_eq!(common::page_data(&page)["domains"], json!(["example.com"]));

    // The domains are still there when it opens again.
    api.send("PATCH", "/sign-up", json!({ "mode": "closed" }))
        .await;

    assert_eq!(
        common::get(&api.router, sign_up::PATH).await.status(),
        http::StatusCode::NOT_FOUND
    );
    assert_eq!(api.get("/sign-up").await["domains"], json!(["example.com"]));

    let events = api.get("/events?kind=sign_up_updated").await;

    assert_eq!(events["data"].as_array().unwrap().len(), 2);
}

async fn what_the_settings_fix_cannot_be_changed(app: common::App) {
    let server = common::MailServer::start().await;
    let mut api = common::manager(&app).await;

    api.router = router(&app, &server, "example.com");

    let (kind, _) = api
        .problem("PATCH", "/sign-up", json!({ "mode": "open" }))
        .await;

    assert_eq!(kind, "conflict");
    assert_eq!(
        api.get("/sign-up").await,
        json!({ "mode": "domains", "domains": ["example.com"], "fixed": true })
    );
}

async fn it_stays_closed_without_a_mail_server(app: common::App) {
    let api = common::manager(&app).await;
    let (kind, _) = api
        .problem("PATCH", "/sign-up", json!({ "mode": "open" }))
        .await;

    assert_eq!(kind, "conflict");
}
