//! The second page of a login: the code of an authenticator app, or a recovery code.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::link;
use identity::login;
use identity::store;
use identity::throttle;
use identity::totp;
use identity::user;

use crate::common;

crate::harness![
    password_alone_starts_no_session,
    right_code_finishes_the_login,
    login_keeps_its_destination_over_both_pages,
    id_token_says_how_the_user_signed_in,
    half_a_login_cannot_authorize,
    wrong_code_is_refused_with_the_form_again,
    replayed_code_is_refused,
    recovery_code_signs_in_once,
    pending_factor_is_not_asked_for,
    code_without_a_password_goes_back_to_the_start,
    forged_pending_login_is_refused,
    pending_login_ends_with_a_new_password,
    pending_login_of_a_disabled_user_is_refused,
    pending_login_expires,
    wrong_codes_are_throttled_like_passwords,
    right_password_does_not_forget_wrong_codes,
    finished_login_forgets_the_failures,
    refused_burst_uses_no_code_up,
    short_password_is_enough_with_a_second_factor,
];

/// The cookie of a pending login in the tests, whose issuer has no TLS.
const PENDING: &str = login::INSECURE_PENDING_COOKIE;

type Response = http::Response<axum::body::Body>;

/// Posts the password of a user from a new browser.
async fn password_step(
    app: &common::App,
    person: &common::Person,
    return_to: &str,
) -> (common::Browser, Response) {
    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get("/login").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", person.user.email.as_str()),
        ("password", person.password.as_str()),
        ("return_to", return_to),
    ];
    let response = browser.post("/login", &fields).await;

    (browser, response)
}

/// Opens the second page and posts a code on it.
async fn code_step(browser: &mut common::Browser, code: &str) -> Response {
    let page = common::text(browser.get("/login/totp").await).await;
    let csrf = common::hidden_field(&page, "csrf");

    browser
        .post("/login/totp", &[("csrf", &csrf), ("code", code)])
        .await
}

/// The code the app shows now.
fn code_now(guarded: &common::Guarded) -> String {
    common::totp_code(&guarded.secret, store::now())
}

/// A code that is wrong now: the one of an hour ago.
fn wrong_code(guarded: &common::Guarded) -> String {
    common::totp_code(&guarded.secret, store::now() - 3600)
}

async fn failures(app: &common::App, email: &str) -> i64 {
    match throttle::check(&app.store, email, store::now())
        .await
        .unwrap()
    {
        throttle::Gate::Open(count) => count.failures,
        throttle::Gate::Blocked(_) => panic!("the account is blocked"),
    }
}

async fn password_alone_starts_no_session(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let (mut browser, response) = password_step(&app, &guarded.person, "").await;

    assert_eq!(response.status(), http::StatusCode::SEE_OTHER);
    assert_eq!(response.headers()["location"], "/login/totp");
    assert_eq!(browser.cookie("identity"), None);

    let cookie = response.headers()["set-cookie"].to_str().unwrap();

    assert!(cookie.starts_with("identity-login="));
    assert!(cookie.ends_with("; Path=/; HttpOnly; SameSite=Lax; Max-Age=300"));
    assert!(!cookie.contains(&guarded.person.user.id));

    let page = common::text(browser.get("/login/totp").await).await;

    let data = common::page_data(&page);

    assert_eq!(data["page"], "totp");
    assert_eq!(data["email"], guarded.person.user.email);
    assert_eq!(data["error"], serde_json::Value::Null);
}

async fn right_code_finishes_the_login(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let (mut browser, _) = password_step(&app, &guarded.person, "").await;
    let response = code_step(&mut browser, &code_now(&guarded)).await;

    assert_eq!(response.status(), http::StatusCode::SEE_OTHER);
    assert_eq!(response.headers()["location"], "/login");
    assert_eq!(browser.cookie(PENDING), None);

    let session = common::session_in(&app, &browser).await;

    assert_eq!(session.user_id, guarded.person.user.id);
    assert_eq!(session.amr, ["pwd", "otp", "mfa"]);
}

async fn login_keeps_its_destination_over_both_pages(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let destination = "/oauth/authorize?client_id=app&state=x";
    let (mut browser, response) = password_step(&app, &guarded.person, destination).await;
    let location = response.headers()["location"].to_str().unwrap().to_owned();
    let page = common::text(browser.get(&location).await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let return_to = common::hidden_field(&page, "return_to");

    assert_eq!(return_to, destination);

    let code = code_now(&guarded);
    let fields = [
        ("csrf", csrf.as_str()),
        ("code", code.as_str()),
        ("return_to", return_to.as_str()),
    ];
    let response = browser.post("/login/totp", &fields).await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        common::forward_target(&common::text(response).await),
        destination
    );

    // Neither page sends the browser to another origin.
    let (mut browser, response) = password_step(&app, &guarded.person, "//evil.example.com").await;

    assert_eq!(response.headers()["location"], "/login/totp");

    let page = browser
        .get("/login/totp?return_to=https%3A%2F%2Fevil.example.com")
        .await;

    assert_eq!(
        common::hidden_field(&common::text(page).await, "return_to"),
        ""
    );
}

async fn id_token_says_how_the_user_signed_in(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let created = common::web_client(&app.store).await;
    let pkce = common::pkce();
    let (mut browser, _) = password_step(&app, &guarded.person, "").await;

    code_step(&mut browser, &code_now(&guarded)).await;

    let code = common::code_for(&mut browser, &created.client.id, &pkce.challenge, &[]).await;
    let scene = common::Scene {
        client: created.client,
        secret: created.secret.unwrap().expose().to_owned(),
        person: guarded.person,
        browser,
        pkce,
        code,
    };
    let tokens = common::tokens_of(&app, &scene).await;
    let claims = common::jwt_part(tokens["id_token"].as_str().unwrap(), 1);

    assert_eq!(claims["amr"], serde_json::json!(["pwd", "otp", "mfa"]));
}

async fn half_a_login_cannot_authorize(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let client = common::web_client(&app.store).await.client;
    let (mut browser, _) = password_step(&app, &guarded.person, "").await;
    let url = common::authorize_url(&client.id, &common::pkce().challenge, &[]);

    assert!(browser.cookie(PENDING).is_some());

    // Neither as it is, nor with the pending login passed off as a session.
    for _ in 0..2 {
        let response = browser.get(&url).await;
        let location = response.headers()["location"].to_str().unwrap();

        assert!(location.starts_with("/login?"), "{location}");

        let pending = browser.cookie(PENDING).unwrap().to_owned();

        browser.set_cookie("identity", &pending);
    }
}

async fn wrong_code_is_refused_with_the_form_again(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let (mut browser, _) = password_step(&app, &guarded.person, "").await;

    for code in [wrong_code(&guarded).as_str(), "", "not a code"] {
        let response = code_step(&mut browser, code).await;

        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
        assert!(common::text(response).await.contains(login::CODE_FAILED));
        assert_eq!(browser.cookie("identity"), None);
    }

    // The password does not have to be typed again.
    let response = code_step(&mut browser, &code_now(&guarded)).await;

    assert_eq!(response.status(), http::StatusCode::SEE_OTHER);
}

async fn replayed_code_is_refused(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let code = code_now(&guarded);
    let (mut first, _) = password_step(&app, &guarded.person, "").await;
    let (mut second, _) = password_step(&app, &guarded.person, "").await;

    code_step(&mut first, &code).await;

    let replayed = code_step(&mut second, &code).await;

    assert!(first.cookie("identity").is_some());
    assert_eq!(replayed.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(second.cookie("identity"), None);
}

async fn recovery_code_signs_in_once(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let (mut first, _) = password_step(&app, &guarded.person, "").await;
    let (mut second, _) = password_step(&app, &guarded.person, "").await;

    code_step(&mut first, &guarded.recovery_codes[3]).await;

    let again = code_step(&mut second, &guarded.recovery_codes[3]).await;

    assert!(first.cookie("identity").is_some());
    assert_eq!(again.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(second.cookie("identity"), None);
}

async fn pending_factor_is_not_asked_for(app: common::App) {
    let person = common::person(&app.store).await;
    let settings = common::settings("unused").build().unwrap();

    totp::enroll(
        &app.store,
        &settings,
        &person.user.id,
        &person.user.email,
        store::now(),
    )
    .await
    .unwrap();

    let (browser, response) = password_step(&app, &person, "").await;

    assert_eq!(response.headers()["location"], "/login");
    assert_eq!(common::session_in(&app, &browser).await.amr, ["pwd"]);
}

async fn code_without_a_password_goes_back_to_the_start(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let mut browser = common::Browser::new(app.router());
    let page = common::text(browser.get("/login").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let shown = browser.get("/login/totp?return_to=%2Fnext").await;
    let code = code_now(&guarded);
    let posted = browser
        .post("/login/totp", &[("csrf", &csrf), ("code", &code)])
        .await;

    assert_eq!(shown.status(), http::StatusCode::SEE_OTHER);
    assert_eq!(shown.headers()["location"], "/login?return_to=%2Fnext");
    assert_eq!(posted.headers()["location"], "/login");
    assert_eq!(browser.cookie("identity"), None);
}

async fn forged_pending_login_is_refused(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let settings = common::settings("unused").build().unwrap();
    let plain = pending_words(&app, &guarded, store::now()).await;
    let seal = |context: &str| {
        let sealed =
            identity::secret::seal(&settings.master_key, context, plain.as_bytes()).unwrap();

        identity::secret::encode(&sealed)
    };

    // In the clear, garbage, and sealed for something else.
    let forged = [
        identity::secret::encode(plain.as_bytes()),
        "x".to_owned(),
        seal("signing_key:x"),
    ];

    for value in forged {
        let mut browser = common::Browser::new(app.router());

        browser.set_cookie(PENDING, &value);

        let response = browser.get("/login/totp").await;

        assert_eq!(response.headers()["location"], "/login");
    }

    // The same words sealed for a login are one, so the cases above fail for their reason.
    let mut browser = common::Browser::new(app.router());

    browser.set_cookie(PENDING, &seal("login:pending"));

    assert_eq!(
        browser.get("/login/totp").await.status(),
        http::StatusCode::OK
    );
}

/// Returns what the cookie of a pending login says before it is sealed.
async fn pending_words(app: &common::App, guarded: &common::Guarded, checked_at: i64) -> String {
    let user = &guarded.person.user;
    let found = user::find_credentials(&app.store, &user.email).await;
    let hash = found.unwrap().unwrap().password_hash.unwrap();
    let digest = identity::secret::Digest::of(&hash).to_hex();

    format!("{checked_at} {} {digest}", user.id)
}

/// Returns a browser that typed the password `ago` seconds ago, by sealing the pending
/// login the way the server does.
async fn pending_since(app: &common::App, guarded: &common::Guarded, ago: i64) -> common::Browser {
    let settings = common::settings("unused").build().unwrap();
    let plain = pending_words(app, guarded, store::now() - ago).await;
    let sealed =
        identity::secret::seal(&settings.master_key, "login:pending", plain.as_bytes()).unwrap();
    let mut browser = common::Browser::new(app.router());

    browser.set_cookie(PENDING, &identity::secret::encode(&sealed));

    browser
}

async fn pending_login_ends_with_a_new_password(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let (mut browser, _) = password_step(&app, &guarded.person, "").await;
    let page = common::text(browser.get("/login/totp").await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let now = store::now();

    // In the same second as the first step, which no comparison of times can tell apart.
    user::set_password_hash(&app.store, &guarded.person.user.id, "a new hash", now)
        .await
        .unwrap();

    let code = code_now(&guarded);
    let response = browser
        .post("/login/totp", &[("csrf", &csrf), ("code", &code)])
        .await;

    assert_eq!(response.headers()["location"], "/login");
    assert_eq!(browser.cookie("identity"), None);
}

async fn pending_login_of_a_disabled_user_is_refused(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let (mut browser, _) = password_step(&app, &guarded.person, "").await;

    user::set_disabled(&app.store, &guarded.person.user.id, true, store::now())
        .await
        .unwrap();

    let response = code_step(&mut browser, &code_now(&guarded)).await;

    assert_eq!(response.headers()["location"], "/login");
    assert_eq!(browser.cookie("identity"), None);
}

async fn pending_login_expires(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let ttl = i64::try_from(login::PENDING_TTL.as_secs()).unwrap();
    let mut late = pending_since(&app, &guarded, ttl).await;
    let mut in_time = pending_since(&app, &guarded, ttl - 30).await;

    assert_eq!(
        late.get("/login/totp").await.status(),
        http::StatusCode::SEE_OTHER
    );
    assert_eq!(
        in_time.get("/login/totp").await.status(),
        http::StatusCode::OK
    );
}

async fn wrong_codes_are_throttled_like_passwords(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let (mut browser, _) = password_step(&app, &guarded.person, "").await;
    let now = store::now();

    code_step(&mut browser, &wrong_code(&guarded)).await;

    assert_eq!(failures(&app, &guarded.person.user.email).await, 1);

    for _ in 1..throttle::LOCK_AFTER {
        throttle::fail(&app.store, &guarded.person.user.email, now)
            .await
            .unwrap();
    }

    let response = code_step(&mut browser, &code_now(&guarded)).await;

    // Even the right code waits, and it gets the words of a wrong one.
    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert!(common::text(response).await.contains(login::CODE_FAILED));
    assert_eq!(browser.cookie("identity"), None);
}

async fn right_password_does_not_forget_wrong_codes(app: common::App) {
    let guarded = common::guarded(&app.store).await;

    for expected in 1..=3 {
        let (mut browser, _) = password_step(&app, &guarded.person, "").await;

        code_step(&mut browser, &wrong_code(&guarded)).await;

        assert_eq!(failures(&app, &guarded.person.user.email).await, expected);
    }
}

async fn finished_login_forgets_the_failures(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let (mut browser, _) = password_step(&app, &guarded.person, "").await;

    code_step(&mut browser, &wrong_code(&guarded)).await;
    code_step(&mut browser, &code_now(&guarded)).await;

    assert!(browser.cookie("identity").is_some());
    assert_eq!(failures(&app, &guarded.person.user.email).await, 0);
}

async fn refused_burst_uses_no_code_up(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let mut browsers = Vec::new();

    for _ in 0..8 {
        browsers.push(password_step(&app, &guarded.person, "").await.0);
    }

    // Eight different recovery codes, all of them right, sent at the same time.
    let tries = browsers
        .iter_mut()
        .zip(&guarded.recovery_codes)
        .map(|(browser, code)| code_step(browser, code));

    futures_util::future::join_all(tries).await;

    let factor = totp::find(&app.store, &guarded.person.user.id)
        .await
        .unwrap()
        .unwrap();
    let signed_in = browsers
        .iter()
        .filter(|browser| browser.cookie("identity").is_some())
        .count();
    let used = 10 - factor.recovery_codes_left;

    // A code is only looked at by a request that signs in with it.
    assert!(signed_in >= 1);
    assert_eq!(i64::try_from(signed_in).unwrap(), used);
}

async fn short_password_is_enough_with_a_second_factor(app: common::App) {
    let guarded = common::guarded(&app.store).await;
    let person = common::person(&app.store).await;

    for (user_id, minimum, status) in [
        (&guarded.person.user.id, 8, http::StatusCode::OK),
        (&person.user.id, 15, http::StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let issued = link::issue(&app.store, user_id, link::Purpose::Recovery, store::now())
            .await
            .unwrap();
        let path = format!("{}{}", link::PATH_PREFIX, issued.token.expose());
        let mut browser = common::Browser::new(app.router());
        let page = common::text(browser.get(&path).await).await;
        let csrf = common::hidden_field(&page, "csrf");
        let fields = [("csrf", csrf.as_str()), ("password", "vexing-owl")];
        let response = browser.post(&path, &fields).await;

        assert_eq!(common::page_data(&page)["minimum"], minimum);
        assert_eq!(response.status(), status);
    }
}
