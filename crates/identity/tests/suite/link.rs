//! One-time links: issuing them, the set-password page, and using one up.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::link;
use identity::session;
use identity::store;
use identity::user;

use crate::common;

crate::harness![
    link_shows_the_form_for_its_user,
    link_sets_a_password_that_signs_in,
    link_works_once,
    link_never_works_after_its_expiry,
    unknown_link_is_not_found,
    weak_password_is_refused_and_the_link_stays_open,
    recovery_ends_the_sessions_of_the_user,
    new_link_closes_the_one_before_it,
    post_without_the_csrf_field_leaves_the_link_open,
    links_of_a_deleted_user_are_gone,
    link_is_issued_only_for_a_user_that_exists,
    purposes_last_as_long_as_they_say,
];

/// The password every test sets: long enough, and on no list.
const PASSWORD: &str = "four quiet words together";

/// A new user without a password.
async fn invited(app: &common::App) -> user::User {
    let draft = user::Draft::new(common::unique_email());

    user::create(&app.store, &draft, store::now())
        .await
        .unwrap()
}

/// Issues a link for a user and returns its path.
async fn issue(app: &common::App, user: &user::User, purpose: link::Purpose) -> String {
    let issued = link::issue(&app.store, &user.id, purpose, store::now())
        .await
        .unwrap();

    format!("/link/{}", issued.token.expose())
}

/// Opens a link in a new browser and posts the form with a password.
async fn set_password(
    app: &common::App,
    path: &str,
    password: &str,
) -> http::Response<axum::body::Body> {
    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get(path).await).await;
    let csrf = common::hidden_field(&page, "csrf");

    browser
        .post(path, &[("csrf", csrf.as_str()), ("password", password)])
        .await
}

/// Tells whether an address and a password sign in.
async fn signs_in(app: &common::App, email: &str, password: &str) -> bool {
    let mut browser = common::Browser::new(app.router());
    let csrf = common::hidden_field(&common::text(browser.get("/login").await).await, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", email),
        ("password", password),
    ];

    browser.post("/login", &fields).await.status() == http::StatusCode::SEE_OTHER
}

async fn link_shows_the_form_for_its_user(app: common::App) {
    let user = invited(&app).await;
    let path = issue(&app, &user, link::Purpose::Invite).await;
    let response = common::get(&app.router(), &path).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.headers()["referrer-policy"], "same-origin");
    assert_eq!(response.headers()["cache-control"], "no-store");

    let page = common::text(response).await;

    assert!(page.contains(&format!(r#"<form action="{path}" method="post">"#)));
    assert!(page.contains(&format!("Choose a password for {}.", user.email)));
    assert!(
        page.contains(r#"autoComplete="new-password""#)
            || page.contains(r#"autocomplete="new-password""#)
    );
    assert!(!page.contains("<script"));
}

async fn link_sets_a_password_that_signs_in(app: common::App) {
    let user = invited(&app).await;
    let path = issue(&app, &user, link::Purpose::Invite).await;

    assert!(!signs_in(&app, &user.email, PASSWORD).await);

    let response = set_password(&app, &path, PASSWORD).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert!(response.headers().get("set-cookie").is_none());
    assert!(
        common::text(response)
            .await
            .contains("Your password is set")
    );
    assert!(signs_in(&app, &user.email, PASSWORD).await);
}

async fn link_works_once(app: common::App) {
    let user = invited(&app).await;
    let path = issue(&app, &user, link::Purpose::Invite).await;
    let mut browser = common::Browser::new(app.router());
    let csrf = common::hidden_field(&common::text(browser.get(&path).await).await, "csrf");
    let first = browser
        .post(&path, &[("csrf", csrf.as_str()), ("password", PASSWORD)])
        .await;
    let second = browser
        .post(
            &path,
            &[
                ("csrf", csrf.as_str()),
                ("password", "another long password"),
            ],
        )
        .await;

    assert_eq!(first.status(), http::StatusCode::OK);
    assert_eq!(second.status(), http::StatusCode::NOT_FOUND);
    assert!(
        common::text(second)
            .await
            .contains("This link does not work")
    );
    assert_eq!(
        browser.get(&path).await.status(),
        http::StatusCode::NOT_FOUND
    );
    assert!(signs_in(&app, &user.email, PASSWORD).await);
    assert!(!signs_in(&app, &user.email, "another long password").await);

    let token = path.trim_start_matches("/link/");

    assert!(
        !link::redeem(&app.store, token, "$argon2id$unused", store::now())
            .await
            .unwrap()
    );
}

async fn link_never_works_after_its_expiry(app: common::App) {
    let user = invited(&app).await;
    let now = store::now();
    let long_ago = now - 2 * 60 * 60;
    let issued = link::issue(&app.store, &user.id, link::Purpose::Recovery, long_ago)
        .await
        .unwrap();
    let token = issued.token.expose();
    let path = format!("/link/{token}");

    assert_eq!(issued.expires_at, long_ago + 60 * 60);
    assert_eq!(link::find(&app.store, token, now).await.unwrap(), None);
    assert!(
        link::find(&app.store, token, issued.expires_at - 1)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        link::find(&app.store, token, issued.expires_at)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        common::get(&app.router(), &path).await.status(),
        http::StatusCode::NOT_FOUND
    );
    assert!(
        !link::redeem(&app.store, token, "$argon2id$unused", issued.expires_at)
            .await
            .unwrap()
    );

    let found = user::find_credentials(&app.store, &user.email)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.password_hash, None);
}

async fn unknown_link_is_not_found(app: common::App) {
    let never_issued = identity::secret::Token::generate().unwrap();

    for token in ["short", never_issued.expose()] {
        let response = common::get(&app.router(), &format!("/link/{token}")).await;

        assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
        assert!(
            common::text(response)
                .await
                .contains("This link does not work")
        );
    }
}

async fn weak_password_is_refused_and_the_link_stays_open(app: common::App) {
    let user = invited(&app).await;
    let path = issue(&app, &user, link::Purpose::Invite).await;

    for (password, hint) in [
        ("too short", "Use at least 15 characters."),
        (
            "Films+Pic+Galeries",
            "This password is too common, choose another.",
        ),
    ] {
        let response = set_password(&app, &path, password).await;

        assert_eq!(
            response.status(),
            http::StatusCode::UNPROCESSABLE_ENTITY,
            "{password}"
        );

        let page = common::text(response).await;

        assert!(page.contains(hint), "{password}");
        assert!(!page.contains(&format!("value=\"{password}\"")));
    }

    assert_eq!(
        set_password(&app, &path, PASSWORD).await.status(),
        http::StatusCode::OK
    );
}

async fn recovery_ends_the_sessions_of_the_user(app: common::App) {
    let person = common::person(&app.store).await;
    let bystander = common::person(&app.store).await;
    let settings = common::settings("unused").build().unwrap();
    let now = store::now();
    let mut tokens = Vec::new();

    for owner in [&person, &person, &bystander] {
        let login = session::Login::new(owner.user.id.clone(), ["pwd"]);
        let started = session::start(&app.store, &settings, &login, now)
            .await
            .unwrap();

        tokens.push(started.token);
    }

    let path = issue(&app, &person.user, link::Purpose::Recovery).await;

    assert_eq!(
        set_password(&app, &path, PASSWORD).await.status(),
        http::StatusCode::OK
    );

    let mut alive = Vec::new();

    for token in &tokens {
        let found = session::find(&app.store, &settings, token.expose(), now)
            .await
            .unwrap();

        alive.push(found.is_some());
    }

    assert_eq!(alive, [false, false, true]);
    assert!(!signs_in(&app, &person.user.email, &person.password).await);
    assert!(signs_in(&app, &person.user.email, PASSWORD).await);
}

async fn new_link_closes_the_one_before_it(app: common::App) {
    let user = invited(&app).await;
    let first = issue(&app, &user, link::Purpose::Invite).await;
    let second = issue(&app, &user, link::Purpose::Recovery).await;

    assert_eq!(
        common::get(&app.router(), &first).await.status(),
        http::StatusCode::NOT_FOUND
    );
    assert_eq!(
        common::get(&app.router(), &second).await.status(),
        http::StatusCode::OK
    );

    let found = link::find(
        &app.store,
        second.trim_start_matches("/link/"),
        store::now(),
    )
    .await
    .unwrap()
    .unwrap();

    assert_eq!(found.user_id, user.id);
    assert_eq!(found.purpose, link::Purpose::Recovery);
}

async fn post_without_the_csrf_field_leaves_the_link_open(app: common::App) {
    let user = invited(&app).await;
    let path = issue(&app, &user, link::Purpose::Invite).await;
    let mut browser = common::Browser::new(app.router());
    let csrf = common::hidden_field(&common::text(browser.get(&path).await).await, "csrf");
    let missing = browser.post(&path, &[("password", PASSWORD)]).await;
    let fields = [("csrf", csrf.as_str()), ("password", PASSWORD)];
    let foreign = browser
        .post_from(&path, Some("https://evil.example.com"), &fields)
        .await;

    assert_eq!(missing.status(), http::StatusCode::FORBIDDEN);
    assert_eq!(foreign.status(), http::StatusCode::FORBIDDEN);
    assert!(!signs_in(&app, &user.email, PASSWORD).await);
    assert_eq!(
        browser.post(&path, &fields).await.status(),
        http::StatusCode::OK
    );
}

async fn links_of_a_deleted_user_are_gone(app: common::App) {
    let user = invited(&app).await;
    let path = issue(&app, &user, link::Purpose::Invite).await;

    user::delete(&app.store, &user.id).await.unwrap();

    assert_eq!(
        common::get(&app.router(), &path).await.status(),
        http::StatusCode::NOT_FOUND
    );
}

async fn link_is_issued_only_for_a_user_that_exists(app: common::App) {
    let nobody = uuid::Uuid::now_v7().to_string();
    let refused = link::issue(&app.store, &nobody, link::Purpose::Invite, store::now()).await;

    assert!(matches!(refused, Err(link::Error::Store(_))));
}

async fn purposes_last_as_long_as_they_say(app: common::App) {
    let user = invited(&app).await;
    let now = store::now();
    let invite = link::issue(&app.store, &user.id, link::Purpose::Invite, now)
        .await
        .unwrap();
    let recovery = link::issue(&app.store, &user.id, link::Purpose::Recovery, now)
        .await
        .unwrap();

    assert_eq!(invite.expires_at - now, 7 * 24 * 60 * 60);
    assert_eq!(recovery.expires_at - now, 60 * 60);
}
