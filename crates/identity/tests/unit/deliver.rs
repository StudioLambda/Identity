//! What an answer to a call means, and how long to wait for the next try.

use axum::http;
use identity::deliver;

/// Says what an answer to a logout notice means, with the `Retry-After` it came with.
fn verdict(status: http::StatusCode, retry_after: Option<&'static str>) -> deliver::Verdict {
    let mut headers = http::HeaderMap::new();

    if let Some(value) = retry_after {
        let value = http::HeaderValue::from_static(value);

        headers.insert(http::header::RETRY_AFTER, value);
    }

    deliver::verdict(deliver::Kind::Logout, status, &headers)
}

#[test]
fn every_success_ends_the_call() {
    for status in [
        http::StatusCode::OK,
        http::StatusCode::ACCEPTED,
        http::StatusCode::NO_CONTENT,
    ] {
        assert_eq!(verdict(status, None), deliver::Verdict::Done);
    }
}

#[test]
fn a_failure_is_tried_again() {
    for status in [
        http::StatusCode::FOUND,
        http::StatusCode::NOT_FOUND,
        http::StatusCode::TOO_MANY_REQUESTS,
        http::StatusCode::INTERNAL_SERVER_ERROR,
        http::StatusCode::SERVICE_UNAVAILABLE,
    ] {
        assert_eq!(verdict(status, None), deliver::Verdict::Retry(None));
    }
}

#[test]
fn a_receiver_can_ask_for_a_wait() {
    let expected = deliver::Verdict::Retry(Some(120));

    assert_eq!(
        verdict(http::StatusCode::SERVICE_UNAVAILABLE, Some("120")),
        expected
    );
}

#[test]
fn a_wait_that_is_no_number_of_seconds_is_not_read() {
    let date = "Wed, 21 Oct 2026 07:28:00 GMT";

    assert_eq!(
        verdict(http::StatusCode::SERVICE_UNAVAILABLE, Some(date)),
        deliver::Verdict::Retry(None)
    );
}

#[test]
fn the_wait_grows_and_stays_within_a_quarter() {
    for tries in 1..100 {
        let middle = deliver::pause(tries, 128);

        assert!(middle <= deliver::pause(tries + 1, 128));
        assert!(deliver::pause(tries, 0) >= middle * 3 / 4);
        assert!(deliver::pause(tries, 255) <= middle * 5 / 4);
    }
}
