//! The brand: where it comes from, who changes it, and what the pages get of it.
//!
//! There is one brand in a store, so a test that depends on it opens a store of its own.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::brand;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    a_change_is_on_the_next_page_and_can_be_undone,
    what_the_settings_fix_cannot_be_changed,
    what_is_no_color_or_logo_names_its_field,
    only_an_administrator_changes_it_and_anyone_reads_it,
    every_page_links_the_brand,
];

/// An SVG with a script, which must never run.
const SVG: &str = "<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>";

/// The same as the `data:` address that a browser makes of it.
const SVG_ADDRESS: &str = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0naHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmcnPjxzY3JpcHQ+YWxlcnQoMSk8L3NjcmlwdD48L3N2Zz4=";

/// Returns the stylesheet of the brand.
async fn stylesheet(router: &axum::Router) -> String {
    let response = common::get(router, brand::STYLESHEET_PATH).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");

    common::text(response).await
}

async fn a_change_is_on_the_next_page_and_can_be_undone(_: common::App) {
    let (app, _directory) = common::App::private().await;
    let api = common::manager(&app).await;

    assert_eq!(stylesheet(&api.router).await, ":root{}");

    let body = json!({ "primary_color": "#4F46E5", "logo": SVG_ADDRESS });
    let changed = common::json(api.send("PATCH", "/brand", body).await).await;
    let address = changed["logo_url"].as_str().unwrap();

    assert_eq!(changed["primary_color"], "#4f46e5");
    assert_eq!(changed["primary_color_fixed"], false);
    assert_eq!(api.get("/brand").await, changed);
    assert_eq!(
        stylesheet(&api.router).await,
        format!(
            ":root{{--λ-color-primary:#4f46e5;--identity-logo:url(\"{address}\");--identity-logo-display:block;}}"
        )
    );

    let logo = common::get(&api.router, address).await;

    assert_eq!(logo.headers()["content-type"], "image/svg+xml");
    assert_eq!(
        logo.headers()["content-security-policy"],
        brand::LOGO_CONTENT_SECURITY_POLICY
    );
    assert!(
        logo.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    assert_eq!(common::text(logo).await, SVG);

    // Under the digest of another logo, no browser may keep this one.
    let other = common::get(&api.router, "/assets/logo?v=other").await;

    assert_eq!(other.headers()["cache-control"], "no-store");

    // What is not in the body stays.
    let undone = api
        .send("PATCH", "/brand", json!({ "primary_color": null }))
        .await;
    let undone = common::json(undone).await;

    assert_eq!(undone["primary_color"], Value::Null);
    assert_eq!(undone["logo_url"], address);

    api.send("PATCH", "/brand", json!({ "logo": null })).await;

    let gone = common::get(&api.router, address).await;

    assert_eq!(gone.status(), http::StatusCode::NOT_FOUND);
    assert_eq!(stylesheet(&api.router).await, ":root{}");

    let events = api.get("/events?kind=brand_updated").await;

    assert_eq!(events["data"].as_array().unwrap().len(), 3);
    assert_eq!(
        events["data"][2]["details"]["fields"],
        json!(["primary_color", "logo"])
    );
}

async fn what_the_settings_fix_cannot_be_changed(app: common::App) {
    let mut api = common::manager(&app).await;

    api.router = app.router_with(|builder| {
        builder
            .primary_color("#facc15".parse().unwrap())
            .logo(brand::Logo::new(SVG.into()).unwrap())
    });

    for body in [
        json!({ "primary_color": "#4f46e5" }),
        json!({ "logo": null }),
    ] {
        let (kind, _) = api.problem("PATCH", "/brand", body).await;

        assert_eq!(kind, "conflict");
    }

    let shown = api.get("/brand").await;
    let logo = common::get(&api.router, shown["logo_url"].as_str().unwrap()).await;

    assert_eq!(shown["primary_color"], "#facc15");
    assert_eq!(shown["primary_color_fixed"], true);
    assert_eq!(shown["logo_fixed"], true);
    assert_eq!(common::text(logo).await, SVG);
    assert!(stylesheet(&api.router).await.contains("#facc15"));
}

async fn what_is_no_color_or_logo_names_its_field(app: common::App) {
    let api = common::manager(&app).await;

    let refused = [
        ("primary_color", "red"),
        ("primary_color", "#fff"),
        ("primary_color", "#000000;}body{display:none"),
        ("logo", "https://example.com/logo.svg"),
        ("logo", "data:image/png;base64,not base64"),
        // It says that it is a PNG, and is a GIF.
        ("logo", "data:image/png;base64,R0lGODlh"),
    ];

    for (field, value) in refused {
        let (kind, problem) = api
            .problem("PATCH", "/brand", json!({ field: value }))
            .await;

        assert_eq!(kind, "invalid", "{value}");
        assert_eq!(problem["errors"][0]["field"], field, "{value}");
    }
}

async fn only_an_administrator_changes_it_and_anyone_reads_it(app: common::App) {
    let (person, _) = common::signed_in_api(&app, false).await;
    let body = json!({ "primary_color": "#4f46e5" });
    let (kind, _) = person.problem("PATCH", "/brand", body).await;
    let read = common::get(&app.router(), "/api/v1/brand").await;

    assert_eq!(kind, "forbidden");
    assert_eq!(read.status(), http::StatusCode::OK);
}

async fn every_page_links_the_brand(app: common::App) {
    let page = common::text(common::get(&app.router(), "/login").await).await;

    assert!(page.contains(r#"<link rel="stylesheet" href="/assets/brand.css">"#));
}
