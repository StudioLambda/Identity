//! The console inside the binary. It needs the feature `console` and the built files of
//! `ui/console`.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::console;

use crate::common;

crate::harness![
    console_is_served_only_when_the_setting_is_on,
    page_loads_under_a_policy_that_names_no_other_origin,
    hashed_files_are_kept_and_the_others_are_not,
    path_that_is_no_file_is_404,
];

/// Returns a header of a response as text.
fn header(response: &http::Response<axum::body::Body>, name: &str) -> String {
    response.headers()[name].to_str().unwrap().to_owned()
}

async fn console_is_served_only_when_the_setting_is_on(app: common::App) {
    for path in ["/console", "/console/", "/console/config.json"] {
        let response = common::get(&app.router(), path).await;

        assert_eq!(response.status(), http::StatusCode::NOT_FOUND, "{path}");
    }

    let on = app.router_with(|builder| builder.console(true));
    let redirect = common::get(&on, "/console").await;

    assert_eq!(redirect.status(), http::StatusCode::PERMANENT_REDIRECT);
    assert_eq!(header(&redirect, "location"), "/console/");
    assert_eq!(
        common::get(&on, "/console/").await.status(),
        http::StatusCode::OK
    );
}

async fn page_loads_under_a_policy_that_names_no_other_origin(app: common::App) {
    let on = app.router_with(|builder| builder.console(true));
    let page = common::get(&on, "/console/").await;

    assert_eq!(header(&page, "content-type"), "text/html; charset=utf-8");
    assert_eq!(
        header(&page, "content-security-policy"),
        console::CONTENT_SECURITY_POLICY
    );
    assert!(!console::CONTENT_SECURITY_POLICY.contains("http"));

    // The policy refuses an inline script, so the page must have none.
    let html = common::text(page).await;

    assert!(html.contains("<script type=\"module\" src=\"./assets/"));
    assert_eq!(html.matches("<script").count(), 1);
}

async fn hashed_files_are_kept_and_the_others_are_not(app: common::App) {
    let on = app.router_with(|builder| builder.console(true));
    let html = common::text(common::get(&on, "/console/").await).await;
    let start = html.find("assets/").unwrap();
    let name = html[start..].split('"').next().unwrap();
    let hashed = common::get(&on, &format!("/console/{name}")).await;

    assert_eq!(hashed.status(), http::StatusCode::OK);
    assert!(header(&hashed, "cache-control").contains("immutable"));

    for name in ["", "index.rsc", "config.json"] {
        let response = common::get(&on, &format!("/console/{name}")).await;

        assert_eq!(response.status(), http::StatusCode::OK, "{name}");
        assert_eq!(header(&response, "cache-control"), "no-store", "{name}");
    }
}

async fn path_that_is_no_file_is_404(app: common::App) {
    let on = app.router_with(|builder| builder.console(true));

    for path in [
        "/console/nothing",
        "/console/assets/",
        "/console/../Cargo.toml",
    ] {
        let response = common::get(&on, path).await;

        assert_eq!(response.status(), http::StatusCode::NOT_FOUND, "{path}");
    }
}
