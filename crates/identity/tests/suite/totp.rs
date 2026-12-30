//! The second factor in the store: adding an app, checking codes and using them up.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use identity::config;
use identity::totp;

use crate::common;

crate::harness![
    enrollment_carries_the_key_and_the_account,
    pending_factor_is_not_confirmed_and_accepts_nothing,
    enrolling_again_replaces_a_pending_key,
    first_code_confirms_and_hands_out_recovery_codes,
    wrong_first_code_leaves_the_factor_pending,
    confirmed_factor_cannot_be_enrolled_or_confirmed_again,
    factor_confirmed_twice_at_once_has_one_set_of_codes,
    code_works_in_its_step_and_the_next,
    code_works_once,
    code_from_before_the_last_one_is_refused,
    code_used_twice_at_once_works_once,
    code_that_confirmed_cannot_sign_in,
    recovery_code_works_once,
    recovery_code_is_read_as_people_type_it,
    recovery_code_belongs_to_one_user,
    removing_takes_the_factor_and_its_codes,
    stored_key_needs_the_master_key,
];

/// A time far from the clock, at the start of a step.
const START: i64 = 1_900_000_020;

/// One step of the app, in seconds.
const STEP: i64 = 30;

fn settings() -> config::Settings {
    common::settings("unused").build().unwrap()
}

/// Starts to add an app for a new user, and returns the id of the user and the key.
async fn enrolled(app: &common::App) -> (String, totp::Enrollment) {
    let user = common::person(&app.store).await.user;
    let started = totp::enroll(&app.store, &settings(), &user.id, &user.email, START)
        .await
        .unwrap();

    (user.id, started.unwrap())
}

async fn accept(app: &common::App, user_id: &str, code: &str, now: i64) -> bool {
    totp::accept(&app.store, &settings(), user_id, code, now)
        .await
        .unwrap()
}

async fn confirm(app: &common::App, user_id: &str, code: &str, now: i64) -> totp::Confirmation {
    totp::confirm(&app.store, &settings(), user_id, code, now)
        .await
        .unwrap()
}

/// A user with a confirmed app, one step after [`START`] so that a code of `START` is used.
struct Confirmed {
    user_id: String,
    secret: String,
    codes: Vec<String>,
}

async fn confirmed(app: &common::App) -> Confirmed {
    let (user_id, enrollment) = enrolled(app).await;
    let code = common::totp_code(&enrollment.secret, START);

    let totp::Confirmation::Confirmed(codes) = confirm(app, &user_id, &code, START).await else {
        panic!("the first code was refused");
    };

    Confirmed {
        user_id,
        secret: enrollment.secret.clone(),
        codes: codes.iter().map(|code| code.expose().to_owned()).collect(),
    }
}

async fn enrollment_carries_the_key_and_the_account(app: common::App) {
    let user = common::person(&app.store).await.user;
    let started = totp::enroll(&app.store, &settings(), &user.id, &user.email, START)
        .await
        .unwrap()
        .unwrap();
    let uri = url::Url::parse(&started.uri).unwrap();
    let label = common::percent_decode(uri.path());
    let query: std::collections::BTreeMap<String, String> =
        uri.query_pairs().into_owned().collect();

    assert_eq!(uri.scheme(), "otpauth");
    assert_eq!(uri.host_str(), Some("totp"));
    assert_eq!(label, format!("/localhost:{}", user.email));
    assert_eq!(query["secret"], started.secret);
    assert_eq!(query["issuer"], "localhost");
    // 160 bits in base 32.
    assert_eq!(started.secret.len(), 32);
    assert_eq!(format!("{started:?}"), "Enrollment(..)");
}

async fn pending_factor_is_not_confirmed_and_accepts_nothing(app: common::App) {
    let (user_id, enrollment) = enrolled(&app).await;
    let factor = totp::find(&app.store, &user_id).await.unwrap().unwrap();
    let code = common::totp_code(&enrollment.secret, START);

    assert!(!factor.is_confirmed());
    assert_eq!(factor.recovery_codes_left, 0);
    assert!(!accept(&app, &user_id, &code, START).await);
}

async fn enrolling_again_replaces_a_pending_key(app: common::App) {
    let (user_id, first) = enrolled(&app).await;
    let second = totp::enroll(&app.store, &settings(), &user_id, "ada@example.com", START)
        .await
        .unwrap()
        .unwrap();
    let old = common::totp_code(&first.secret, START);
    let new = common::totp_code(&second.secret, START);

    assert_ne!(first.secret, second.secret);
    assert!(matches!(
        confirm(&app, &user_id, &old, START).await,
        totp::Confirmation::WrongCode
    ));
    assert!(matches!(
        confirm(&app, &user_id, &new, START).await,
        totp::Confirmation::Confirmed(_)
    ));
}

async fn first_code_confirms_and_hands_out_recovery_codes(app: common::App) {
    let user = confirmed(&app).await;
    let factor = totp::find(&app.store, &user.user_id)
        .await
        .unwrap()
        .unwrap();
    let distinct: std::collections::BTreeSet<&String> = user.codes.iter().collect();

    assert_eq!(factor.confirmed_at, Some(START));
    assert_eq!(factor.recovery_codes_left, 10);
    assert_eq!(distinct.len(), totp::RECOVERY_CODES);
    assert!(user.codes.iter().all(|code| code.len() == 19));
}

async fn wrong_first_code_leaves_the_factor_pending(app: common::App) {
    let (user_id, enrollment) = enrolled(&app).await;
    // A code of an hour ago is a wrong one now.
    let stale = common::totp_code(&enrollment.secret, START - 3600);

    for code in [stale.as_str(), "", "abcdef", "12345678"] {
        assert!(matches!(
            confirm(&app, &user_id, code, START).await,
            totp::Confirmation::WrongCode
        ));
    }

    let factor = totp::find(&app.store, &user_id).await.unwrap().unwrap();

    assert!(!factor.is_confirmed());
}

async fn confirmed_factor_cannot_be_enrolled_or_confirmed_again(app: common::App) {
    let user = confirmed(&app).await;
    let again = totp::enroll(&app.store, &settings(), &user.user_id, "a@b.c", START)
        .await
        .unwrap();
    let code = common::totp_code(&user.secret, START + STEP);

    assert!(again.is_none());
    assert!(matches!(
        confirm(&app, &user.user_id, &code, START + STEP).await,
        totp::Confirmation::NotPending
    ));
    // The key is still the first one.
    assert!(accept(&app, &user.user_id, &code, START + STEP).await);
}

async fn factor_confirmed_twice_at_once_has_one_set_of_codes(app: common::App) {
    let (user_id, enrollment) = enrolled(&app).await;
    let code = common::totp_code(&enrollment.secret, START);
    let racers = (0..4).map(|_| confirm(&app, &user_id, &code, START));
    let outcomes = futures_util::future::join_all(racers).await;
    let winners = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, totp::Confirmation::Confirmed(_)))
        .count();
    let factor = totp::find(&app.store, &user_id).await.unwrap().unwrap();

    assert_eq!(winners, 1);
    assert_eq!(factor.recovery_codes_left, 10);
}

async fn code_works_in_its_step_and_the_next(app: common::App) {
    let user = confirmed(&app).await;
    let code = common::totp_code(&user.secret, START + 10 * STEP);
    let at = |steps: i64| START + steps * STEP;

    assert!(!accept(&app, &user.user_id, &code, at(9)).await);
    assert!(!accept(&app, &user.user_id, &code, at(12)).await);
    assert!(accept(&app, &user.user_id, &code, at(12) - 1).await);

    let code = common::totp_code(&user.secret, at(20));

    assert!(accept(&app, &user.user_id, &code, at(20)).await);
}

async fn code_works_once(app: common::App) {
    let user = confirmed(&app).await;
    let now = START + 2 * STEP;
    let code = common::totp_code(&user.secret, now);

    assert!(accept(&app, &user.user_id, &code, now).await);
    assert!(!accept(&app, &user.user_id, &code, now).await);
    assert!(!accept(&app, &user.user_id, &code, now + STEP).await);

    let factor = totp::find(&app.store, &user.user_id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(factor.last_used_at, Some(now));
}

async fn code_from_before_the_last_one_is_refused(app: common::App) {
    let user = confirmed(&app).await;
    let now = START + 5 * STEP;
    let previous = common::totp_code(&user.secret, now - STEP);
    let current = common::totp_code(&user.secret, now);

    assert!(accept(&app, &user.user_id, &current, now).await);
    assert!(!accept(&app, &user.user_id, &previous, now).await);
}

async fn code_used_twice_at_once_works_once(app: common::App) {
    let user = confirmed(&app).await;
    let now = START + 2 * STEP;
    let code = common::totp_code(&user.secret, now);
    let racers = (0..8).map(|_| accept(&app, &user.user_id, &code, now));
    let accepted = futures_util::future::join_all(racers).await;

    assert_eq!(accepted.iter().filter(|accepted| **accepted).count(), 1);
}

async fn code_that_confirmed_cannot_sign_in(app: common::App) {
    let user = confirmed(&app).await;
    let code = common::totp_code(&user.secret, START);

    assert!(!accept(&app, &user.user_id, &code, START).await);
}

async fn recovery_code_works_once(app: common::App) {
    let user = confirmed(&app).await;

    assert!(accept(&app, &user.user_id, &user.codes[0], START).await);
    assert!(!accept(&app, &user.user_id, &user.codes[0], START).await);
    assert!(accept(&app, &user.user_id, &user.codes[1], START).await);

    let factor = totp::find(&app.store, &user.user_id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(factor.recovery_codes_left, 8);
}

async fn recovery_code_is_read_as_people_type_it(app: common::App) {
    let user = confirmed(&app).await;
    let shouted = user.codes[0].to_uppercase().replace('-', " ");
    let mistaken = user.codes[1].replace('0', "O").replace('1', "l");

    assert!(accept(&app, &user.user_id, &shouted, START).await);
    assert!(accept(&app, &user.user_id, &mistaken, START).await);
}

async fn recovery_code_belongs_to_one_user(app: common::App) {
    let user = confirmed(&app).await;
    let other = confirmed(&app).await;

    assert!(!accept(&app, &other.user_id, &user.codes[0], START).await);
    assert!(accept(&app, &user.user_id, &user.codes[0], START).await);
}

async fn removing_takes_the_factor_and_its_codes(app: common::App) {
    let user = confirmed(&app).await;
    let now = START + STEP;
    let code = common::totp_code(&user.secret, now);

    assert!(totp::remove(&app.store, &user.user_id).await.unwrap());
    assert!(!totp::remove(&app.store, &user.user_id).await.unwrap());
    assert_eq!(totp::find(&app.store, &user.user_id).await.unwrap(), None);
    assert!(!accept(&app, &user.user_id, &code, now).await);
    assert!(!accept(&app, &user.user_id, &user.codes[0], now).await);
}

async fn stored_key_needs_the_master_key(app: common::App) {
    let user = confirmed(&app).await;
    let code = common::totp_code(&user.secret, START + STEP);
    let stranger = common::settings("unused")
        .master_key(config::MasterKey::new([8; 32]))
        .build()
        .unwrap();
    let refused = totp::accept(&app.store, &stranger, &user.user_id, &code, START + STEP).await;

    assert!(matches!(refused, Err(totp::Error::Secret(_))));
}
