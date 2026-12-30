//! The limit on failed logins per account.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::login;
use identity::store;
use identity::throttle;

use crate::common;

crate::harness![
    first_failures_cost_no_wait,
    waits_grow_and_end_in_a_lock,
    blocked_account_opens_again_when_the_wait_is_over,
    clearing_forgets_the_failures,
    old_count_starts_again_from_one,
    accounts_are_counted_apart,
    failures_counted_at_once_are_all_counted,
    claims_made_at_once_get_no_more_tries_than_a_queue,
    released_claim_leaves_the_failures_before_it,
    claim_is_not_released_over_the_failure_of_another,
    login_counts_wrong_passwords,
    login_counts_unknown_addresses_too,
    waiting_account_gets_the_answer_of_a_wrong_password,
    login_that_works_forgets_the_failures,
];

/// A time far from the clock, so no test depends on when it runs.
const START: i64 = 1_900_000_000;

/// Counts `amount` failures of an account, one second apart, and returns the last count.
async fn fail(app: &common::App, key: &str, amount: i64) -> throttle::Count {
    let mut count = throttle::Count::default();

    for offset in 0..amount {
        count = throttle::fail(&app.store, key, START + offset)
            .await
            .unwrap();
    }

    count
}

/// Opens the login page and posts the form.
async fn sign_in(
    app: &common::App,
    email: &str,
    password: &str,
) -> http::Response<axum::body::Body> {
    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get("/login").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", email),
        ("password", password),
    ];

    browser.post("/login", &fields).await
}

/// Returns the count of an account as the gate sees it now, or `None` while it waits.
async fn open_count(app: &common::App, key: &str) -> Option<throttle::Count> {
    match throttle::check(&app.store, key, store::now())
        .await
        .unwrap()
    {
        throttle::Gate::Open(count) => Some(count),
        throttle::Gate::Blocked(_) => None,
    }
}

async fn first_failures_cost_no_wait(app: common::App) {
    let key = common::unique_email();

    assert_eq!(
        throttle::check(&app.store, &key, START).await.unwrap(),
        throttle::Gate::Open(throttle::Count::default())
    );

    let count = fail(&app, &key, throttle::FREE_FAILURES).await;
    let gate = throttle::check(&app.store, &key, count.last_failure_at)
        .await
        .unwrap();

    assert_eq!(count.failures, throttle::FREE_FAILURES);
    assert_eq!(gate, throttle::Gate::Open(count));
}

async fn waits_grow_and_end_in_a_lock(app: common::App) {
    let key = common::unique_email();
    let mut waits = Vec::new();

    for _ in 0..12 {
        let count = throttle::fail(&app.store, &key, START).await.unwrap();

        waits.push(count.blocked_until() - START);
    }

    assert_eq!(waits, [0, 0, 0, 0, 2, 4, 8, 16, 32, 900, 900, 900]);
}

async fn blocked_account_opens_again_when_the_wait_is_over(app: common::App) {
    let key = common::unique_email();
    let count = fail(&app, &key, 5).await;
    let until = count.blocked_until();
    let during = throttle::check(&app.store, &key, until - 1).await.unwrap();
    let after = throttle::check(&app.store, &key, until).await.unwrap();

    assert_eq!(until, count.last_failure_at + 2);
    assert_eq!(during, throttle::Gate::Blocked(until));
    assert!(during.is_blocked());
    // The failures are still counted: the next one waits longer.
    assert_eq!(after, throttle::Gate::Open(count));
}

async fn clearing_forgets_the_failures(app: common::App) {
    let key = common::unique_email();

    fail(&app, &key, 12).await;
    throttle::clear(&app.store, &key).await.unwrap();
    // Clearing what is not there is fine.
    throttle::clear(&app.store, &key).await.unwrap();

    let gate = throttle::check(&app.store, &key, START).await.unwrap();
    let again = throttle::fail(&app.store, &key, START).await.unwrap();

    assert_eq!(gate, throttle::Gate::Open(throttle::Count::default()));
    assert_eq!(again.failures, 1);
}

async fn old_count_starts_again_from_one(app: common::App) {
    let key = common::unique_email();
    let day = i64::try_from(throttle::FORGET_AFTER.as_secs()).unwrap();
    let last = fail(&app, &key, 3).await;
    let within = throttle::fail(&app.store, &key, last.last_failure_at + day - 1)
        .await
        .unwrap();
    let forgotten_at = within.last_failure_at + day;
    let gate = throttle::check(&app.store, &key, forgotten_at)
        .await
        .unwrap();
    let after = throttle::fail(&app.store, &key, forgotten_at)
        .await
        .unwrap();

    assert_eq!(within.failures, 4);
    assert_eq!(gate, throttle::Gate::Open(throttle::Count::default()));
    assert_eq!(after.failures, 1);
}

async fn accounts_are_counted_apart(app: common::App) {
    let locked = common::unique_email();
    let other = common::unique_email();

    fail(&app, &locked, 10).await;

    assert!(
        throttle::check(&app.store, &locked, START + 10)
            .await
            .unwrap()
            .is_blocked()
    );
    assert!(
        !throttle::check(&app.store, &other, START + 10)
            .await
            .unwrap()
            .is_blocked()
    );
}

async fn failures_counted_at_once_are_all_counted(app: common::App) {
    let key = common::unique_email();
    let racers = (0..8).map(|_| throttle::fail(&app.store, &key, START));
    let counts = futures_util::future::join_all(racers).await;
    let mut seen: Vec<i64> = counts
        .into_iter()
        .map(|count| count.unwrap().failures)
        .collect();

    seen.sort_unstable();

    assert_eq!(seen, [1, 2, 3, 4, 5, 6, 7, 8]);
}

async fn claims_made_at_once_get_no_more_tries_than_a_queue(app: common::App) {
    let key = common::unique_email();
    let racers = (0..16).map(|_| throttle::claim(&app.store, &key, START));
    let claims = futures_util::future::join_all(racers).await;
    let granted = claims
        .into_iter()
        .filter(|claim| matches!(claim, Ok(throttle::Claim::Granted(_))))
        .count();

    // The fifth is granted only to a claim that saw the four before it.
    assert!((4..=5).contains(&granted), "{granted} granted");
}

/// Claims a try that must be granted.
async fn claim(app: &common::App, key: &str, now: i64) -> throttle::Ticket {
    let claim = throttle::claim(&app.store, key, now).await.unwrap();

    let throttle::Claim::Granted(ticket) = claim else {
        panic!("the try was refused: {claim:?}");
    };

    ticket
}

async fn released_claim_leaves_the_failures_before_it(app: common::App) {
    let key = common::unique_email();
    let before = fail(&app, &key, 5).await;
    let later = before.blocked_until();
    let ticket = claim(&app, &key, later).await;

    throttle::release(&app.store, &key, &ticket).await.unwrap();

    let gate = throttle::check(&app.store, &key, later).await.unwrap();

    assert_eq!(ticket.count.failures, 6);
    assert_eq!(gate, throttle::Gate::Open(before));
}

async fn claim_is_not_released_over_the_failure_of_another(app: common::App) {
    let key = common::unique_email();
    let ticket = claim(&app, &key, START).await;
    let other = throttle::fail(&app.store, &key, START).await.unwrap();

    throttle::release(&app.store, &key, &ticket).await.unwrap();

    let gate = throttle::check(&app.store, &key, START).await.unwrap();

    assert_eq!(gate, throttle::Gate::Open(other));
}

async fn login_counts_wrong_passwords(app: common::App) {
    let person = common::person(&app.store).await;

    for _ in 0..3 {
        sign_in(&app, &person.user.email, "not the password at all").await;
    }

    // The address is counted in the form the user table holds it.
    let shouted = person.user.email.to_uppercase();

    sign_in(&app, &format!("  {shouted} "), "not the password at all").await;

    assert_eq!(
        open_count(&app, &person.user.email).await.unwrap().failures,
        4
    );
}

async fn login_counts_unknown_addresses_too(app: common::App) {
    let nobody = common::unique_email();

    for _ in 0..2 {
        sign_in(&app, &nobody, "not the password at all").await;
    }

    sign_in(&app, "not an address", "not the password at all").await;

    assert_eq!(open_count(&app, &nobody).await.unwrap().failures, 2);
}

async fn waiting_account_gets_the_answer_of_a_wrong_password(app: common::App) {
    let person = common::person(&app.store).await;
    let now = store::now();

    for _ in 0..throttle::LOCK_AFTER {
        throttle::fail(&app.store, &person.user.email, now)
            .await
            .unwrap();
    }

    let wrong = sign_in(&app, &person.user.email, "not the password at all").await;
    let right = sign_in(&app, &person.user.email, &person.password).await;

    assert_eq!(right.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(right.status(), wrong.status());
    assert!(right.headers().get("set-cookie").is_none());

    let page = common::text(right).await;

    assert!(page.contains(login::FAILED));
    assert!(!page.to_lowercase().contains("locked"));

    // A try during the wait is not counted, so the wait does not grow with every try.
    let count = throttle::check(&app.store, &person.user.email, now + 16 * 60)
        .await
        .unwrap();

    assert!(matches!(count, throttle::Gate::Open(count) if count.failures == throttle::LOCK_AFTER));
}

async fn login_that_works_forgets_the_failures(app: common::App) {
    let person = common::person(&app.store).await;

    for _ in 0..3 {
        sign_in(&app, &person.user.email, "not the password at all").await;
    }

    let response = sign_in(&app, &person.user.email, &person.password).await;

    assert_eq!(response.status(), http::StatusCode::SEE_OTHER);
    assert_eq!(
        open_count(&app, &person.user.email).await.unwrap().failures,
        0
    );
}
