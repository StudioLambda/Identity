//! The limit on requests per client address, and how that address is found.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::time::Duration;

use axum::body::Body;
use axum::extract;
use axum::http;
use identity::config;
use identity::limiter;
use identity::session;
use identity::store;

use crate::common;

crate::harness![
    address_over_the_limit_gets_429,
    refusal_is_a_page_at_the_login_and_json_elsewhere,
    addresses_are_counted_apart,
    limited_paths_share_one_count,
    other_paths_are_not_limited,
    limit_of_zero_is_no_limit,
    spoofed_header_from_an_untrusted_peer_is_ignored,
    clients_behind_a_trusted_proxy_are_counted_apart,
    client_behind_a_trusted_proxy_cannot_choose_its_address,
    session_records_the_address_of_the_client,
    header_is_read_from_its_end,
    header_that_is_malformed_ends_the_reading,
    mapped_addresses_are_read_as_ipv4,
    share_comes_back_with_time,
    memory_stays_bounded_under_many_addresses,
];

/// Builds a router that lets every address send `per_minute` requests, behind the
/// proxies of 10.0.0.0/8.
fn router(app: &common::App, per_minute: u32) -> axum::Router {
    app.router_with(|builder| {
        builder
            .address_request_limit(per_minute)
            .trusted_proxy("10.0.0.0/8".parse().unwrap())
    })
}

/// Sends a request over a connection from `peer`, with an `X-Forwarded-For` header.
async fn send_from(
    router: &axum::Router,
    peer: &str,
    forwarded: Option<&str>,
    method: &str,
    path: &str,
) -> http::Response<Body> {
    let peer = SocketAddr::new(peer.parse().unwrap(), 50_000);
    let mut request = http::Request::builder().method(method).uri(path);

    if let Some(forwarded) = forwarded {
        request = request.header("x-forwarded-for", forwarded);
    }

    let mut request = request.body(Body::empty()).unwrap();

    request.extensions_mut().insert(extract::ConnectInfo(peer));

    common::send(router, request).await
}

/// Opens the login page over a connection from `peer` and returns the status.
async fn open_login(
    router: &axum::Router,
    peer: &str,
    forwarded: Option<&str>,
) -> http::StatusCode {
    send_from(router, peer, forwarded, "GET", "/login")
        .await
        .status()
}

/// Finds the client of a request with the given header lines, behind 10.0.0.0/8.
fn client_of(peer: &str, lines: &[&str]) -> String {
    let trusted: [config::Network; 1] = ["10.0.0.0/8".parse().unwrap()];
    let mut headers = http::HeaderMap::new();

    for line in lines {
        headers.append("x-forwarded-for", line.parse().unwrap());
    }

    limiter::client_address(&trusted, peer.parse().unwrap(), &headers).to_string()
}

async fn address_over_the_limit_gets_429(app: common::App) {
    let router = router(&app, 3);

    for _ in 0..3 {
        assert_eq!(
            open_login(&router, "203.0.113.7", None).await,
            http::StatusCode::OK
        );
    }

    let refused = send_from(&router, "203.0.113.7", None, "GET", "/login").await;
    let wait: u64 = refused.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();

    assert_eq!(refused.status(), http::StatusCode::TOO_MANY_REQUESTS);
    // Three a minute is one every twenty seconds.
    assert!((1..=20).contains(&wait), "{wait}");
    // The refusal still has what every response has.
    assert_eq!(refused.headers()["cache-control"], "no-store");
    assert!(refused.headers().contains_key("x-request-id"));
}

async fn refusal_is_a_page_at_the_login_and_json_elsewhere(app: common::App) {
    let router = router(&app, 1);

    open_login(&router, "203.0.113.7", None).await;

    let api = send_from(&router, "203.0.113.7", None, "GET", "/api/v1/users").await;

    assert!(api.headers().contains_key("retry-after"));
    assert_eq!(common::problem_of(api).await.0, "throttled");

    let page = send_from(&router, "203.0.113.7", None, "GET", "/login").await;
    let token = send_from(&router, "203.0.113.7", None, "POST", "/oauth/token").await;

    assert_eq!(token.status(), http::StatusCode::TOO_MANY_REQUESTS);
    assert!(token.headers().contains_key("retry-after"));
    assert_eq!(
        common::json(token).await["error"],
        "temporarily_unavailable"
    );
    assert!(common::text(page).await.contains("Too many requests"));
}

async fn addresses_are_counted_apart(app: common::App) {
    let router = router(&app, 1);

    assert_eq!(
        open_login(&router, "203.0.113.7", None).await,
        http::StatusCode::OK
    );
    assert_eq!(
        open_login(&router, "203.0.113.8", None).await,
        http::StatusCode::OK
    );
    assert_eq!(
        open_login(&router, "203.0.113.7", None).await,
        http::StatusCode::TOO_MANY_REQUESTS
    );
}

async fn limited_paths_share_one_count(app: common::App) {
    let router = router(&app, 2);

    for (method, path) in [("GET", "/login"), ("POST", "/oauth/token")] {
        let response = send_from(&router, "203.0.113.7", None, method, path).await;

        assert_ne!(
            response.status(),
            http::StatusCode::TOO_MANY_REQUESTS,
            "{path}"
        );
    }

    let api = send_from(&router, "203.0.113.7", None, "GET", "/api/v1/users").await;

    assert_eq!(api.status(), http::StatusCode::TOO_MANY_REQUESTS);
}

async fn other_paths_are_not_limited(app: common::App) {
    let router = router(&app, 1);

    for _ in 0..5 {
        for path in [
            "/healthz",
            "/oauth/jwks",
            "/.well-known/openid-configuration",
        ] {
            let response = send_from(&router, "203.0.113.7", None, "GET", path).await;

            assert_eq!(response.status(), http::StatusCode::OK, "{path}");
        }
    }

    // And they use up nothing.
    assert_eq!(
        open_login(&router, "203.0.113.7", None).await,
        http::StatusCode::OK
    );
}

async fn limit_of_zero_is_no_limit(app: common::App) {
    let router = router(&app, 0);

    for _ in 0..50 {
        assert_eq!(
            open_login(&router, "203.0.113.7", None).await,
            http::StatusCode::OK
        );
    }
}

async fn spoofed_header_from_an_untrusted_peer_is_ignored(app: common::App) {
    let router = router(&app, 1);

    // A new address in the header each time, over connections from one untrusted address.
    let first = open_login(&router, "203.0.113.7", Some("198.51.100.1")).await;
    let second = open_login(&router, "203.0.113.7", Some("198.51.100.2")).await;

    // Nor can it use up the share of someone else.
    let victim = open_login(&router, "198.51.100.1", None).await;

    assert_eq!(first, http::StatusCode::OK);
    assert_eq!(second, http::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(victim, http::StatusCode::OK);
}

async fn clients_behind_a_trusted_proxy_are_counted_apart(app: common::App) {
    let router = router(&app, 1);

    assert_eq!(
        open_login(&router, "10.0.0.2", Some("198.51.100.1")).await,
        http::StatusCode::OK
    );
    assert_eq!(
        open_login(&router, "10.0.0.2", Some("198.51.100.2")).await,
        http::StatusCode::OK
    );
    // The same client through another proxy is still the same client.
    assert_eq!(
        open_login(&router, "10.0.0.3", Some("198.51.100.1")).await,
        http::StatusCode::TOO_MANY_REQUESTS
    );
}

async fn client_behind_a_trusted_proxy_cannot_choose_its_address(app: common::App) {
    let router = router(&app, 1);

    // The client sent the first entry. The proxy added the second.
    let first = open_login(&router, "10.0.0.2", Some("1.1.1.1, 198.51.100.1")).await;
    let second = open_login(&router, "10.0.0.2", Some("2.2.2.2, 198.51.100.1")).await;

    assert_eq!(first, http::StatusCode::OK);
    assert_eq!(second, http::StatusCode::TOO_MANY_REQUESTS);
}

async fn session_records_the_address_of_the_client(app: common::App) {
    let person = common::person(&app.store).await;
    let router = router(&app, 100);
    let mut browser = common::Browser::new(router.clone());
    let page = common::text(browser.get("/login").await).await;

    let form = format!(
        "csrf={}&email={}&password={}",
        common::percent_encode(&common::hidden_field(&page, "csrf")),
        common::percent_encode(&person.user.email),
        common::percent_encode(&person.password),
    );
    let cookie = format!("identity-csrf={}", browser.cookie("identity-csrf").unwrap());
    let peer: SocketAddr = "10.0.0.2:50000".parse().unwrap();
    let request = http::Request::post("/login")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("origin", "http://localhost:8080")
        .header("cookie", cookie)
        .header("x-forwarded-for", "198.51.100.1")
        .extension(extract::ConnectInfo(peer))
        .body(Body::from(form))
        .unwrap();
    let response = common::send(&router, request).await;

    assert_eq!(response.status(), http::StatusCode::SEE_OTHER);

    let settings = common::settings("unused").build().unwrap();
    let page = store::Page::first(1);
    let now = store::now();
    let sessions = session::list(&app.store, &settings, &person.user.id, &page, now);

    assert_eq!(sessions.await.unwrap()[0].address, "198.51.100.1");
}

async fn header_is_read_from_its_end(_app: common::App) {
    // Two proxies, and an entry the client made up before them.
    assert_eq!(
        client_of("10.0.0.2", &["1.1.1.1, 198.51.100.1, 10.0.0.9"]),
        "198.51.100.1"
    );
    // The same list over several header lines.
    assert_eq!(
        client_of("10.0.0.2", &["1.1.1.1", "198.51.100.1", "10.0.0.9"]),
        "198.51.100.1"
    );
    // Only proxies: the farthest of them is the best answer.
    assert_eq!(client_of("10.0.0.2", &["10.0.0.8, 10.0.0.9"]), "10.0.0.8");
    assert_eq!(client_of("10.0.0.2", &[]), "10.0.0.2");
    assert_eq!(client_of("203.0.113.7", &["198.51.100.1"]), "203.0.113.7");
}

async fn header_that_is_malformed_ends_the_reading(_app: common::App) {
    assert_eq!(
        client_of("10.0.0.2", &["198.51.100.1, unknown"]),
        "10.0.0.2"
    );
    assert_eq!(
        client_of("10.0.0.2", &["198.51.100.1, garbage, 10.0.0.9"]),
        "10.0.0.9"
    );
    assert_eq!(client_of("10.0.0.2", &[""]), "10.0.0.2");
    // Some proxies write the port too.
    assert_eq!(
        client_of("10.0.0.2", &["198.51.100.1:4711"]),
        "198.51.100.1"
    );
    assert_eq!(
        client_of("10.0.0.2", &["[2001:db8::1]:4711"]),
        "2001:db8::1"
    );
}

async fn mapped_addresses_are_read_as_ipv4(_app: common::App) {
    // A server that listens on [::] sees its IPv4 peers like this.
    assert_eq!(
        client_of("::ffff:10.0.0.2", &["198.51.100.1"]),
        "198.51.100.1"
    );
    assert_eq!(
        client_of("::ffff:203.0.113.7", &["198.51.100.1"]),
        "203.0.113.7"
    );
    assert_eq!(
        client_of("10.0.0.2", &["::ffff:198.51.100.1"]),
        "198.51.100.1"
    );
}

async fn share_comes_back_with_time(_app: common::App) {
    // One request every fifty milliseconds.
    let limiter = limiter::Limiter::new(NonZeroU32::new(1_200).unwrap());
    let address: IpAddr = "203.0.113.7".parse().unwrap();

    while limiter.check(address).is_ok() {}

    let wait = limiter.check(address).unwrap_err();

    assert!(wait <= Duration::from_millis(50), "{wait:?}");
    tokio::time::sleep(wait).await;
    assert!(limiter.check(address).is_ok());
}

async fn memory_stays_bounded_under_many_addresses(_app: common::App) {
    let limiter = limiter::Limiter::new(NonZeroU32::new(1).unwrap());
    let amount = u32::try_from(limiter::MAX_ADDRESSES).unwrap() * 2 + 10;

    for number in 0..amount {
        // Every address is new, and is let through.
        let address = IpAddr::V4(Ipv4Addr::from_bits(number));

        assert!(limiter.check(address).is_ok(), "{address}");
    }

    assert!(limiter.tracked() <= limiter::MAX_ADDRESSES);
}
