//! The codes that people type, and who asks too often.

#![allow(
    clippy::missing_docs_in_private_items,
    reason = "a test is its own documentation"
)]

use identity::device;

#[test]
fn typed_codes_are_read_whatever_their_case_and_dashes() {
    let read = |text| device::read_user_code(text).unwrap_or_default();

    assert_eq!(read("wdjb-mjht"), "WDJBMJHT");
    assert_eq!(read(" WDJB MJHT "), "WDJBMJHT");
}

#[test]
fn anything_else_is_no_code() {
    for text in ["", "WDJB-MJH", "WDJB-MJHTT", "WDJB-MJHA", "ééééééééé"] {
        assert_eq!(device::read_user_code(text), None, "{text}");
    }
}

#[test]
fn device_that_asks_too_often_has_to_wait_longer() {
    let polls = device::Polls::default();

    assert!(!polls.is_early("a", 100));
    assert!(!polls.is_early("a", 104));
    assert!(polls.is_early("a", 105));
    assert!(polls.is_early("a", 110));
    assert!(!polls.is_early("a", 125));
    assert!(!polls.is_early("b", 105));
}

#[test]
fn waiting_devices_never_fill_the_memory() {
    let polls = device::Polls::default();

    for id in 0..=device::MAX_POLLS {
        polls.is_early(&id.to_string(), 100);
    }

    assert!(polls.tracked() <= device::MAX_POLLS);
}
