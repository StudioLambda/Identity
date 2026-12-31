//! Proving an address and moving an account to another one.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::config;
use identity::mailbox;
use identity::session;
use identity::store;
use identity::user;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    an_address_is_proven_with_a_click_and_not_by_opening_the_link,
    an_account_moves_and_the_old_address_hears_of_it,
    a_taken_address_gets_the_same_answer_and_no_message,
    an_address_taken_in_between_is_not_given_twice,
    a_link_ends_with_time_and_with_the_address_it_replaces,
    a_new_password_ends_an_open_change,
    a_wrong_password_sends_nothing,
    only_an_administrator_changes_it_where_the_settings_say_so,
    nothing_is_sent_without_a_mail_server,
    an_account_sends_five_an_hour,
];

/// A signed-in user of a deployment that sends email.
struct Signed {
    server: common::MailServer,
    api: common::Api,
    person: common::Person,
}

impl Signed {
    async fn with(
        app: &common::App,
        adjust: impl FnOnce(config::Builder) -> config::Builder,
    ) -> Self {
        let server = common::MailServer::start().await;
        let (mut api, scene) = common::signed_in_api(app, false).await;

        api.router = app.router_with(|builder| adjust(builder.mail_server(server.setting())));

        Self {
            server,
            api,
            person: scene.person,
        }
    }

    async fn new(app: &common::App) -> Self {
        Self::with(app, |builder| builder).await
    }

    fn change(&self, email: &str) -> Value {
        json!({ "email": email, "current_password": self.person.password })
    }

    /// Asks for a link to an address.
    async fn ask(&self, email: &str) {
        let body = self.change(email);
        let answer = self.api.send("POST", "/account/email", body).await;

        assert_eq!(answer.status(), http::StatusCode::NO_CONTENT);
    }

    /// Opens a link and presses the button, and returns the status of that.
    async fn confirm(&self, path: &str) -> http::StatusCode {
        let mut browser = common::Browser::new(self.api.router.clone());
        let page = common::text(browser.get(path).await).await;

        assert_eq!(common::page_data(&page)["page"], "confirm-email");

        let csrf = common::hidden_field(&page, "csrf");

        browser
            .post(path, &[("csrf", csrf.as_str())])
            .await
            .status()
    }

    async fn stored(&self, app: &common::App) -> user::User {
        user::find(&app.store, &self.person.user.id)
            .await
            .unwrap()
            .unwrap()
    }
}

/// Tells whether a session still works.
async fn is_alive(app: &common::App, started: &session::Started) -> bool {
    let settings = common::settings("unused").build().unwrap();
    let found = session::find(&app.store, &settings, started.token.expose(), store::now());

    found.await.unwrap().is_some()
}

/// Issues a link for a person, as if a session of theirs had asked at `now`.
async fn issue(app: &common::App, person: &common::Person, email: &str, now: i64) -> String {
    let session = common::session_of(&app.store, &person.user.id)
        .await
        .session;
    let token = mailbox::issue(&app.store, &person.user, &session, email, now)
        .await
        .unwrap();

    token.expose().to_owned()
}

async fn an_address_is_proven_with_a_click_and_not_by_opening_the_link(app: common::App) {
    let signed = Signed::new(&app).await;
    let email = signed.person.user.email.clone();

    // Another browser of theirs stays, because the address stays.
    let other = common::session_of(&app.store, &signed.person.user.id).await;

    signed.ask(&email).await;

    let path = common::link_in(&signed.server.letter(&email, 1).await);

    common::get(&signed.api.router, &path).await;

    assert_eq!(signed.api.get("/account").await["email_verified"], false);
    assert_eq!(signed.confirm(&path).await, http::StatusCode::OK);
    assert_eq!(signed.api.get("/account").await["email_verified"], true);
    assert_eq!(
        common::get(&signed.api.router, &path).await.status(),
        http::StatusCode::NOT_FOUND
    );
    assert!(is_alive(&app, &other).await);
    assert_eq!(signed.server.letters_to(&email).len(), 1);
}

async fn an_account_moves_and_the_old_address_hears_of_it(app: common::App) {
    let signed = Signed::new(&app).await;
    let old = signed.person.user.email.clone();
    let new = common::unique_email();
    let other = common::session_of(&app.store, &signed.person.user.id).await;

    signed.ask(&new.to_uppercase()).await;

    let path = common::link_in(&signed.server.letter(&new, 1).await);

    assert_eq!(signed.confirm(&path).await, http::StatusCode::OK);

    // The session that asked is still good, and no other one is.
    let account = signed.api.get("/account").await;

    assert_eq!(account["email"], new);
    assert_eq!(account["email_verified"], true);
    assert!(!is_alive(&app, &other).await);

    let notice = signed.server.letter(&old, 1).await;

    assert!(notice.contains("changed"));
    assert!(!notice.contains(&new));
}

async fn a_taken_address_gets_the_same_answer_and_no_message(app: common::App) {
    let signed = Signed::new(&app).await;
    let owner = common::person(&app.store).await;

    signed.ask(&owner.user.email).await;
    // The next message is there, so the one before it had its time.
    signed.ask(&signed.person.user.email).await;
    signed.server.letter(&signed.person.user.email, 1).await;

    assert_eq!(signed.server.letters_to(&owner.user.email).len(), 0);
}

async fn an_address_taken_in_between_is_not_given_twice(app: common::App) {
    let person = common::person(&app.store).await;
    let email = common::unique_email();
    let now = store::now();
    let token = issue(&app, &person, &email, now).await;
    let draft = user::Draft::new(email.clone());
    let owner = user::create(&app.store, &draft, now).await.unwrap();

    assert!(!mailbox::confirm(&app.store, &token, now).await.unwrap());

    let found = user::find_by_email(&app.store, &email).await.unwrap();

    assert_eq!(found.unwrap().id, owner.id);
}

async fn a_link_ends_with_time_and_with_the_address_it_replaces(app: common::App) {
    let person = common::person(&app.store).await;
    let now = store::now();
    let late = now + 3_600;
    let token = issue(&app, &person, &common::unique_email(), now).await;

    assert!(
        mailbox::find(&app.store, &token, late - 1)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(mailbox::find(&app.store, &token, late).await.unwrap(), None);
    assert!(!mailbox::confirm(&app.store, &token, late).await.unwrap());

    // An administrator chose another address meanwhile.
    let token = issue(&app, &person, &common::unique_email(), now).await;
    let changes = user::Changes {
        email: Some(common::unique_email()),
        ..user::Changes::default()
    };

    user::update(&app.store, &person.user.id, &changes, now)
        .await
        .unwrap();

    assert!(!mailbox::confirm(&app.store, &token, now).await.unwrap());
}

async fn a_new_password_ends_an_open_change(app: common::App) {
    let signed = Signed::new(&app).await;
    let new = common::unique_email();

    signed.ask(&new).await;

    let path = common::link_in(&signed.server.letter(&new, 1).await);
    let body = json!({
        "current_password": signed.person.password,
        "new_password": "four quiet words together",
    });

    signed.api.send("POST", "/account/password", body).await;

    assert_eq!(
        common::get(&signed.api.router, &path).await.status(),
        http::StatusCode::NOT_FOUND
    );
    assert_eq!(signed.stored(&app).await.email, signed.person.user.email);
}

async fn a_wrong_password_sends_nothing(app: common::App) {
    let signed = Signed::new(&app).await;

    for body in [
        json!({ "email": common::unique_email() }),
        json!({ "email": common::unique_email(), "current_password": "not it" }),
    ] {
        let (_, problem) = signed.api.problem("POST", "/account/email", body).await;

        assert_eq!(problem["errors"][0]["field"], "current_password");
    }
}

async fn only_an_administrator_changes_it_where_the_settings_say_so(app: common::App) {
    let signed = Signed::with(&app, |builder| builder.account_email_change(false)).await;
    let body = signed.change(&common::unique_email());
    let (kind, _) = signed.api.problem("POST", "/account/email", body).await;

    assert_eq!(kind, "conflict");
    assert_eq!(signed.api.get("/account").await["can_change_email"], false);

    // Their own address can still be proven.
    signed.ask(&signed.person.user.email).await;
    signed.server.letter(&signed.person.user.email, 1).await;
}

async fn nothing_is_sent_without_a_mail_server(app: common::App) {
    let (api, scene) = common::signed_in_api(&app, false).await;
    let body = json!({
        "email": scene.person.user.email,
        "current_password": scene.person.password,
    });
    let (kind, _) = api.problem("POST", "/account/email", body).await;

    assert_eq!(kind, "conflict");
}

async fn an_account_sends_five_an_hour(app: common::App) {
    let signed = Signed::new(&app).await;
    let email = common::unique_email();

    for _ in 0..5 {
        signed.ask(&email).await;
    }

    let body = signed.change(&email);
    let (kind, _) = signed.api.problem("POST", "/account/email", body).await;

    assert_eq!(kind, "throttled");
}
