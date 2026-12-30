//! The numbers an operator scrapes from `/metrics`.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::body::Body;
use axum::http;

use crate::common;

crate::harness![
    logins_and_tokens_are_counted,
    login_with_a_second_step_counts_once,
    requests_are_counted_by_route_and_never_by_path,
    durations_form_a_histogram,
    a_ready_leader_says_so,
];

async fn scrape(router: &axum::Router) -> String {
    let response = common::get(router, "/metrics").await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "text/plain; version=0.0.4; charset=utf-8"
    );

    common::text(response).await
}

#[track_caller]
fn assert_line(text: &str, line: &str) {
    assert!(text.lines().any(|found| found == line), "{line}\n\n{text}");
}

async fn logins_and_tokens_are_counted(app: common::App) {
    let router = app.router();
    let mut browser = common::Browser::new(router.clone());
    let person = common::person(&app.store).await;

    for password in ["not the password", &person.password] {
        let page = browser.get("/login").await;
        let csrf = common::hidden_field(&common::text(page).await, "csrf");
        let fields = [
            ("csrf", csrf.as_str()),
            ("email", person.user.email.as_str()),
            ("password", password),
        ];

        browser.post("/login", &fields).await;
    }

    let created = common::machine(&app.store).await;
    let secret = created.secret.unwrap();
    let auth = common::ClientAuth::Basic(&created.client.id, secret.expose());
    let fields = [("grant_type", "client_credentials")];
    let answer = common::post_form(&router, "/oauth/token", &auth, &fields).await;

    assert_eq!(answer.status(), http::StatusCode::OK);

    let text = scrape(&router).await;

    assert_line(&text, r#"identity_logins_total{outcome="failed"} 1"#);
    assert_line(&text, r#"identity_logins_total{outcome="succeeded"} 1"#);
    assert_line(&text, r#"identity_logins_total{outcome="locked"} 0"#);
    assert_line(
        &text,
        r#"identity_tokens_issued_total{grant="client_credentials"} 1"#,
    );
    assert!(!text.contains(&person.user.email));
    assert!(!text.contains(&created.client.id));
}

async fn login_with_a_second_step_counts_once(app: common::App) {
    let router = app.router();
    let mut browser = common::Browser::new(router.clone());
    let guarded = common::guarded(&app.store).await;
    let page = common::text(browser.get("/login").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let password = [
        ("csrf", csrf.as_str()),
        ("email", guarded.person.user.email.as_str()),
        ("password", guarded.person.password.as_str()),
    ];

    browser.post("/login", &password).await;

    assert_line(
        &scrape(&router).await,
        r#"identity_logins_total{outcome="succeeded"} 0"#,
    );

    for code in ["not a code", &guarded.recovery_codes[0]] {
        let fields = [("csrf", csrf.as_str()), ("code", code)];

        browser.post("/login/totp", &fields).await;
    }

    browser
        .post("/login/passkey", &[("csrf", csrf.as_str())])
        .await;

    let text = scrape(&router).await;

    assert_line(&text, r#"identity_logins_total{outcome="succeeded"} 1"#);
    assert_line(&text, r#"identity_logins_total{outcome="failed"} 2"#);
}

async fn requests_are_counted_by_route_and_never_by_path(app: common::App) {
    let router = app.router();
    let strange = http::Request::builder()
        .method("BREW")
        .uri("/another-made-up-path")
        .body(Body::empty())
        .unwrap();

    common::get(&router, "/healthz").await;
    common::get(&router, "/healthz").await;
    common::get(&router, "/a-made-up-path").await;
    common::send(&router, strange).await;
    common::get(&router, "/link/not-a-real-token").await;

    let text = scrape(&router).await;

    assert_line(
        &text,
        r#"identity_http_requests_total{route="/healthz",method="GET",status="200"} 2"#,
    );
    assert_line(
        &text,
        r#"identity_http_requests_total{route="unmatched",method="GET",status="404"} 1"#,
    );
    assert_line(
        &text,
        r#"identity_http_requests_total{route="unmatched",method="OTHER",status="404"} 1"#,
    );
    assert!(text.contains(r#"route="/link/{token}""#), "{text}");
    assert!(!text.contains("made-up-path"));
    assert!(!text.contains("not-a-real-token"));
}

async fn durations_form_a_histogram(app: common::App) {
    let router = app.router();

    common::get(&router, "/healthz").await;

    let text = scrape(&router).await;
    let name = "identity_http_request_duration_seconds";

    assert_line(
        &text,
        &format!(r#"{name}_bucket{{route="/healthz",le="+Inf"}} 1"#),
    );
    assert_line(&text, &format!(r#"{name}_count{{route="/healthz"}} 1"#));
    assert!(text.contains(&format!(r#"{name}_sum{{route="/healthz"}} 0"#)));
}

async fn a_ready_leader_says_so(app: common::App) {
    let text = scrape(&app.router()).await;

    assert_line(&text, "identity_store_leader 1");
    assert_line(&text, "identity_store_ready 1");
    assert_line(&text, "identity_password_hashes_in_flight 0");
}
