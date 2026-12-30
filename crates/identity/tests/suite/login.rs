//! The login page: the form, its protections, and what a login leaves behind.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::login;
use identity::page;
use identity::password;
use identity::session;
use identity::store;
use identity::user;

use crate::common;

crate::harness![
    login_page_is_a_form_with_no_script,
    login_page_sets_the_policy_for_html,
    right_password_starts_a_session,
    login_returns_to_a_local_destination,
    login_never_leaves_the_origin,
    wrong_password_is_refused_with_the_form_again,
    unknown_email_gets_the_same_answer_as_a_wrong_password,
    disabled_user_is_refused_like_a_wrong_password,
    user_without_a_password_is_refused,
    post_without_the_csrf_field_is_refused,
    post_with_a_csrf_field_of_another_browser_is_refused,
    post_from_another_origin_is_refused,
    post_without_an_origin_is_refused,
    answer_to_the_form_is_never_stored,
    typed_email_is_escaped_in_the_page,
    new_login_ends_the_session_the_browser_had,
    signed_in_browser_is_sent_on_from_the_login_page,
    weaker_hash_is_upgraded_at_login,
    stylesheet_is_served_for_good,
];

/// A browser that has opened the login page, and the CSRF field of its form.
async fn open(app: &common::App) -> (common::Browser, String) {
    let mut browser = common::Browser::new(app.router());
    let response = browser.get("/login").await;

    assert_eq!(response.status(), http::StatusCode::OK);

    let csrf = common::hidden_field(&common::text(response).await, "csrf");

    (browser, csrf)
}

/// Opens the login page and posts the form with an address and a password.
async fn sign_in(
    app: &common::App,
    email: &str,
    password: &str,
) -> (common::Browser, http::Response<axum::body::Body>) {
    let (mut browser, csrf) = open(app).await;
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", email),
        ("password", password),
    ];
    let response = browser.post("/login", &fields).await;

    (browser, response)
}

async fn login_page_is_a_form_with_no_script(app: common::App) {
    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get("/login").await).await;

    assert!(page.contains(r#"<form action="/login" method="post">"#));
    assert!(page.contains(r#"name="email""#));
    assert!(page.contains(r#"type="password""#));
    assert!(!page.contains("<script"));
    assert!(!page.contains(" style="));
    assert!(!page.contains(login::FAILED));
    assert_eq!(common::hidden_field(&page, "csrf").len(), 64);
    assert!(browser.cookie("identity-csrf").is_some());
}

async fn login_page_sets_the_policy_for_html(app: common::App) {
    let response = common::get(&app.router(), "/login").await;
    let headers = response.headers();
    let cookie = headers["set-cookie"].to_str().unwrap();

    assert_eq!(
        headers["content-security-policy"],
        page::CONTENT_SECURITY_POLICY
    );
    assert_eq!(headers["content-type"], "text/html; charset=utf-8");
    assert_eq!(headers["x-frame-options"], "DENY");
    assert_eq!(headers["cache-control"], "no-store");
    assert!(
        cookie.ends_with("; Path=/; HttpOnly; SameSite=Lax"),
        "{cookie}"
    );
}

async fn right_password_starts_a_session(app: common::App) {
    let person = common::person(&app.store).await;
    let (mut browser, response) = sign_in(&app, &person.user.email, &person.password).await;

    assert_eq!(response.status(), http::StatusCode::SEE_OTHER);
    assert_eq!(response.headers()["location"], "/login");

    let cookie = response.headers()["set-cookie"].to_str().unwrap();

    assert!(cookie.starts_with("identity="));
    assert!(cookie.contains("; HttpOnly; SameSite=Lax; Max-Age=1209600"));

    let settings = common::settings("unused").build().unwrap();
    let value = browser.cookie("identity").unwrap().to_owned();
    let current = session::find(&app.store, &settings, &value, store::now())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(current.user_id, person.user.id);
    assert_eq!(current.amr, ["pwd"]);

    let page = common::text(browser.get("/login").await).await;

    assert!(page.contains(&format!("You are signed in as {}.", person.user.email)));
}

async fn login_returns_to_a_local_destination(app: common::App) {
    let person = common::person(&app.store).await;
    let mut browser = common::Browser::new(app.router());
    let page = common::text(
        browser
            .get("/login?return_to=%2Foauth%2Fauthorize%3Fclient_id%3Dapp%26state%3Dx")
            .await,
    )
    .await;
    let csrf = common::hidden_field(&page, "csrf");
    let return_to = common::hidden_field(&page, "return_to");

    assert_eq!(return_to, "/oauth/authorize?client_id=app&state=x");

    let fields = [
        ("csrf", csrf.as_str()),
        ("email", person.user.email.as_str()),
        ("password", person.password.as_str()),
        ("return_to", return_to.as_str()),
    ];
    let response = browser.post("/login", &fields).await;

    // A page sends the browser on, because a redirect after a form cannot end at a client.
    assert_eq!(response.status(), http::StatusCode::OK);
    assert!(response.headers().get("location").is_none());
    assert!(browser.cookie("identity").is_some());

    let page = common::text(response).await;

    assert_eq!(
        common::forward_target(&page),
        "/oauth/authorize?client_id=app&state=x"
    );
    assert!(page.contains(r#"href="/oauth/authorize?client_id=app&#38;state=x""#));
}

async fn login_never_leaves_the_origin(app: common::App) {
    let person = common::person(&app.store).await;

    for destination in [
        "https://evil.example.com/",
        "//evil.example.com",
        "/\\evil.example.com",
        "evil",
    ] {
        let (mut browser, csrf) = open(&app).await;
        let fields = [
            ("csrf", csrf.as_str()),
            ("email", person.user.email.as_str()),
            ("password", person.password.as_str()),
            ("return_to", destination),
        ];
        let response = browser.post("/login", &fields).await;

        assert_eq!(response.headers()["location"], "/login", "{destination}");
    }

    let mut browser = common::Browser::new(app.router());
    let page = common::text(
        browser
            .get("/login?return_to=https%3A%2F%2Fevil.example.com")
            .await,
    )
    .await;

    assert_eq!(common::hidden_field(&page, "return_to"), "");
}

async fn wrong_password_is_refused_with_the_form_again(app: common::App) {
    let person = common::person(&app.store).await;
    let (browser, response) = sign_in(&app, &person.user.email, "not the password at all").await;

    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert!(response.headers().get("set-cookie").is_none());
    assert_eq!(browser.cookie("identity"), None);

    let page = common::text(response).await;

    assert!(page.contains(login::FAILED));
    assert!(page.contains(&format!(r#"value="{}""#, person.user.email)));
    assert!(!page.contains("not the password at all"));
}

async fn unknown_email_gets_the_same_answer_as_a_wrong_password(app: common::App) {
    let person = common::person(&app.store).await;
    let unknown = common::unique_email();
    let (_, wrong) = sign_in(&app, &person.user.email, "not the password at all").await;
    let (_, nobody) = sign_in(&app, &unknown, "not the password at all").await;

    assert_eq!(nobody.status(), wrong.status());

    // The pages differ only in what each visitor typed and in the CSRF field of each.
    let strip = |page: String, email: &str| {
        let csrf = common::hidden_field(&page, "csrf");

        page.replace(email, "").replace(&csrf, "")
    };
    let wrong = strip(common::text(wrong).await, &person.user.email);
    let nobody = strip(common::text(nobody).await, &unknown);

    assert_eq!(nobody, wrong);
}

async fn disabled_user_is_refused_like_a_wrong_password(app: common::App) {
    let person = common::person(&app.store).await;

    user::set_disabled(&app.store, &person.user.id, true, store::now())
        .await
        .unwrap();

    let (browser, response) = sign_in(&app, &person.user.email, &person.password).await;

    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(browser.cookie("identity"), None);
    assert!(common::text(response).await.contains(login::FAILED));
}

async fn user_without_a_password_is_refused(app: common::App) {
    let draft = user::Draft::new(common::unique_email());
    let created = user::create(&app.store, &draft, store::now())
        .await
        .unwrap();

    for password in ["", "any password whatsoever"] {
        let (_, response) = sign_in(&app, &created.email, password).await;

        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    }
}

async fn post_without_the_csrf_field_is_refused(app: common::App) {
    let person = common::person(&app.store).await;
    let (mut browser, _) = open(&app).await;
    let fields = [
        ("email", person.user.email.as_str()),
        ("password", person.password.as_str()),
    ];
    let response = browser.post("/login", &fields).await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    assert_eq!(browser.cookie("identity"), None);
}

async fn post_with_a_csrf_field_of_another_browser_is_refused(app: common::App) {
    let person = common::person(&app.store).await;
    let (_, field_of_the_attacker) = open(&app).await;
    let (mut victim, _) = open(&app).await;
    let fields = [
        ("csrf", field_of_the_attacker.as_str()),
        ("email", person.user.email.as_str()),
        ("password", person.password.as_str()),
    ];
    let response = victim.post("/login", &fields).await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);

    // A browser with no CSRF cookie at all is refused too, whatever the field says.
    let mut fresh = common::Browser::new(app.router());
    let response = fresh.post("/login", &fields).await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
}

async fn post_from_another_origin_is_refused(app: common::App) {
    let person = common::person(&app.store).await;

    for origin in [
        "https://evil.example.com",
        "http://localhost:8081",
        "https://localhost:8080",
        "null",
    ] {
        let (mut browser, csrf) = open(&app).await;
        let fields = [
            ("csrf", csrf.as_str()),
            ("email", person.user.email.as_str()),
            ("password", person.password.as_str()),
        ];
        let response = browser.post_from("/login", Some(origin), &fields).await;

        assert_eq!(response.status(), http::StatusCode::FORBIDDEN, "{origin}");
        assert_eq!(browser.cookie("identity"), None);
    }
}

async fn post_without_an_origin_is_refused(app: common::App) {
    let person = common::person(&app.store).await;
    let (mut browser, csrf) = open(&app).await;
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", person.user.email.as_str()),
        ("password", person.password.as_str()),
    ];
    let response = browser.post_from("/login", None, &fields).await;

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
}

async fn answer_to_the_form_is_never_stored(app: common::App) {
    let person = common::person(&app.store).await;
    let (_, accepted) = sign_in(&app, &person.user.email, &person.password).await;
    let (_, refused) = sign_in(&app, &person.user.email, "not the password at all").await;

    assert_eq!(accepted.headers()["cache-control"], "no-store");
    assert_eq!(refused.headers()["cache-control"], "no-store");
}

async fn typed_email_is_escaped_in_the_page(app: common::App) {
    let typed = r#""><script>alert(1)</script>"#;
    let (_, response) = sign_in(&app, typed, "any password whatsoever").await;
    let page = common::text(response).await;

    assert!(!page.contains("<script"));
    assert!(page.contains("&#60;script&#62;"));
}

async fn new_login_ends_the_session_the_browser_had(app: common::App) {
    let person = common::person(&app.store).await;
    let settings = common::settings("unused").build().unwrap();
    let (mut browser, _) = sign_in(&app, &person.user.email, &person.password).await;
    let first = browser.cookie("identity").unwrap().to_owned();
    let csrf = common::hidden_field(&login_form(&app, &browser).await, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", person.user.email.as_str()),
        ("password", person.password.as_str()),
    ];

    browser.post("/login", &fields).await;

    let second = browser.cookie("identity").unwrap().to_owned();

    assert_ne!(first, second);
    assert_eq!(
        session::find(&app.store, &settings, &first, store::now())
            .await
            .unwrap(),
        None
    );
    assert!(
        session::find(&app.store, &settings, &second, store::now())
            .await
            .unwrap()
            .is_some()
    );
}

/// Returns the login form as a browser without a session sees it, with the CSRF cookie
/// of `browser`.
async fn login_form(app: &common::App, browser: &common::Browser) -> String {
    let mut anonymous = common::Browser::new(app.router());

    anonymous.set_cookie("identity-csrf", browser.cookie("identity-csrf").unwrap());

    common::text(anonymous.get("/login").await).await
}

async fn signed_in_browser_is_sent_on_from_the_login_page(app: common::App) {
    let person = common::person(&app.store).await;
    let (mut browser, _) = sign_in(&app, &person.user.email, &person.password).await;
    let response = browser
        .get("/login?return_to=%2Foauth%2Fauthorize%3Fclient_id%3Dapp")
        .await;

    assert_eq!(response.status(), http::StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers()["location"],
        "/oauth/authorize?client_id=app"
    );

    let response = browser
        .get("/login?return_to=https%3A%2F%2Fevil.example.com")
        .await;

    assert_eq!(response.status(), http::StatusCode::OK);
}

async fn weaker_hash_is_upgraded_at_login(app: common::App) {
    let person = common::person(&app.store).await;
    let stronger = password::Cost::new(16, 2, 1).unwrap();
    let router = app.router_with(|builder| builder.password_cost(stronger));
    let mut browser = common::Browser::new(router);
    let csrf = common::hidden_field(&common::text(browser.get("/login").await).await, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", person.user.email.as_str()),
        ("password", person.password.as_str()),
    ];
    let response = browser.post("/login", &fields).await;

    assert_eq!(response.status(), http::StatusCode::SEE_OTHER);

    let credentials = user::find_credentials(&app.store, &person.user.email)
        .await
        .unwrap()
        .unwrap();

    assert!(
        credentials
            .password_hash
            .unwrap()
            .starts_with("$argon2id$v=19$m=16,t=2,p=1$")
    );
}

async fn stylesheet_is_served_for_good(app: common::App) {
    let page = common::text(common::get(&app.router(), "/login").await).await;
    let start = page.find("/assets/login.css?v=").unwrap();
    let end = page[start..].find('"').unwrap();
    let response = common::get(&app.router(), &page[start..start + end]).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "text/css; charset=utf-8"
    );
    assert_eq!(
        response.headers()["cache-control"],
        "public, max-age=31536000, immutable"
    );
    assert!(common::text(response).await.starts_with("@layer"));
}
