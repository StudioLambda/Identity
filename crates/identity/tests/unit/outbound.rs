//! Calls to other servers: which addresses they reach, and what ends them early.

use axum::http;
use axum::response::IntoResponse;
use axum::routing;
use identity::outbound;

use crate::common;

#[test]
fn reserved_addresses_are_not_public() {
    let reserved = [
        "0.0.0.0",
        "10.1.2.3",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.31.255.255",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.1.1",
        "198.19.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
        "64:ff9b:1::1",
        "2001::1",
        "2001:db8::1",
        "2002:a00:1::",
        "3fff::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "ff02::1",
    ];

    for address in reserved {
        assert!(!outbound::is_public(address.parse().unwrap()), "{address}");
    }
}

#[test]
fn addresses_next_to_the_reserved_ones_are_public() {
    let public = [
        "9.255.255.255",
        "11.0.0.0",
        "100.128.0.0",
        "172.32.0.0",
        "192.169.0.0",
        "198.20.0.0",
        "223.255.255.255",
        "::ffff:1.1.1.1",
        "64:ff9b::101:101",
        "2001:200::1",
        "2606:4700:4700::1111",
    ];

    for address in public {
        assert!(outbound::is_public(address.parse().unwrap()), "{address}");
    }
}

#[test]
fn addresses_that_no_call_may_use_are_refused() {
    let wrong = [
        "example.com",
        "ftp://example.com",
        "http://example.com",
        "https://user@example.com",
        "https://example.com/#fragment",
    ];

    for address in wrong {
        let error = outbound::check(address, false).unwrap_err();

        assert!(matches!(error, outbound::Error::Address(_)), "{address}");
    }
}

#[tokio::test]
async fn private_addresses_are_refused_by_default() {
    let client = outbound::Client::new(&[]);

    // The last one is a name, which only the resolver can tell.
    for address in [
        "https://127.0.0.1",
        "https://2130706433",
        "https://[::ffff:127.0.0.1]",
        "https://localhost",
    ] {
        let error = client.send(outbound::Request::get(address)).await;

        assert!(
            matches!(error, Err(outbound::Error::Refused)),
            "{address}: {error:?}"
        );
    }
}

#[tokio::test]
async fn a_stranger_never_reaches_the_networks_of_the_settings() {
    let client = common::outbound_client();

    for address in ["https://127.0.0.1", "https://localhost"] {
        let request = outbound::Request::get(address).chosen_by_stranger();
        let error = client.send(request).await;

        assert!(
            matches!(error, Err(outbound::Error::Refused)),
            "{address}: {error:?}"
        );
    }

    let request = outbound::Request::get("http://localhost").chosen_by_stranger();

    assert!(matches!(
        client.send(request).await,
        Err(outbound::Error::Address(_))
    ));
}

#[tokio::test]
async fn http_reaches_only_the_networks_of_the_settings() {
    let request = outbound::Request::get("http://1.1.1.1");

    assert!(matches!(
        common::outbound_client().send(request).await,
        Err(outbound::Error::Refused)
    ));
}

/// Answers with the kind and the body of what a call sent.
async fn echo(headers: http::HeaderMap, body: String) -> impl IntoResponse {
    let kind = headers.get(http::header::CONTENT_TYPE).cloned();
    let kind = kind.map(|kind| String::from_utf8_lossy(kind.as_bytes()).into_owned());

    axum::Json(serde_json::json!({"kind": kind, "body": body}))
}

#[tokio::test]
async fn an_answer_arrives_and_a_redirect_is_not_followed() {
    let router = axum::Router::new()
        .route("/echo", routing::post(echo))
        .route(
            "/away",
            routing::get(|| async { axum::response::Redirect::to("/echo") }),
        );
    let server = common::listen(router).await;
    let client = common::outbound_client();

    let form = outbound::Request::post_form(format!("{server}/echo"), &[("a", "b c")]);
    let answer = client.send(form).await.unwrap().success().unwrap();
    let echoed: serde_json::Value = answer.json().unwrap();

    assert_eq!(echoed["kind"], "application/x-www-form-urlencoded");
    assert_eq!(echoed["body"], "a=b+c");

    let away = outbound::Request::get(format!("{server}/away"));
    let answer = client.send(away).await.unwrap();

    assert_eq!(answer.status, http::StatusCode::SEE_OTHER);
    assert!(matches!(
        answer.success(),
        Err(outbound::Error::Status(http::StatusCode::SEE_OTHER))
    ));
}

#[tokio::test]
async fn an_answer_over_the_limit_is_dropped() {
    // One says how long it is, and the other never ends.
    let endless = || async {
        let pieces =
            futures_util::stream::repeat_with(|| Ok::<_, std::io::Error>("x".repeat(1024)));

        axum::body::Body::from_stream(pieces)
    };
    let router = axum::Router::new()
        .route("/large", routing::get(|| async { "x".repeat(2000) }))
        .route("/endless", routing::get(endless));
    let server = common::listen(router).await;

    for path in ["large", "endless"] {
        let request = outbound::Request::get(format!("{server}/{path}")).largest(1999);

        assert!(
            matches!(
                common::outbound_client().send(request).await,
                Err(outbound::Error::TooLarge)
            ),
            "{path}"
        );
    }
}

#[tokio::test]
async fn nobody_listening_is_a_failed_connection() {
    let address = format!("http://127.0.0.1:{}", common::free_port());
    let outcome = common::outbound_client()
        .send(outbound::Request::get(address))
        .await;

    assert!(matches!(outcome, Err(outbound::Error::Connect(_))));
}
