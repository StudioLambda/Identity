//! Users, groups and membership.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::forgot;
use identity::store;
use identity::user;

use crate::common;

crate::harness![
    created_user_has_a_version_7_id_and_a_normalized_email,
    emails_that_differ_only_in_case_cannot_both_exist,
    email_that_is_not_an_address_is_refused,
    user_is_found_by_id_and_by_email_in_any_case,
    update_changes_only_the_named_fields,
    a_new_email_is_not_verified_and_ends_the_links_of_the_old_one,
    update_to_the_email_of_another_user_is_refused,
    update_of_an_unknown_user_finds_nobody,
    disabled_user_is_still_readable_and_flagged,
    password_hash_is_only_returned_with_the_credentials,
    deleted_user_is_gone_with_its_memberships,
    admins_group_exists_from_the_start,
    group_name_is_unique_and_not_empty,
    members_are_added_once_and_removed,
    membership_of_an_unknown_user_or_group_is_refused,
];

const NOW: i64 = 1_800_000_000;

/// Creates a user with a unique address.
async fn create(app: &common::App) -> user::User {
    let draft = user::Draft::new(common::unique_email());

    user::create(&app.store, &draft, NOW).await.unwrap()
}

async fn created_user_has_a_version_7_id_and_a_normalized_email(app: common::App) {
    let local = common::unique();
    let draft = user::Draft::new(format!("  {local}@Example.COM ")).with_name(" Ada Lovelace ");
    let created = user::create(&app.store, &draft, NOW).await.unwrap();
    let id = uuid::Uuid::parse_str(&created.id).unwrap();

    assert_eq!(id.get_version_num(), 7);
    assert_eq!(
        created.email,
        format!("{}@example.com", local.to_lowercase())
    );
    assert_eq!(created.name, "Ada Lovelace");
    assert!(!created.email_verified);
    assert!(!created.has_password);
    assert_eq!(created.created_at, NOW);
    assert_eq!(
        user::find(&app.store, &created.id).await.unwrap(),
        Some(created)
    );
}

async fn emails_that_differ_only_in_case_cannot_both_exist(app: common::App) {
    let local = common::unique();
    let first = user::Draft::new(format!("{local}@example.com"));
    let second = user::Draft::new(format!("{}@EXAMPLE.com", local.to_uppercase()));

    user::create(&app.store, &first, NOW).await.unwrap();

    let error = user::create(&app.store, &second, NOW).await.unwrap_err();

    assert!(matches!(error, user::Error::EmailTaken));
}

async fn email_that_is_not_an_address_is_refused(app: common::App) {
    let too_long = format!("{}@example.com", "a".repeat(250));

    for email in [
        "",
        "ada",
        "@example.com",
        "ada@",
        "a b@example.com",
        "a@b@c",
        "a\n@example.com",
        &too_long,
    ] {
        let error = user::create(&app.store, &user::Draft::new(email), NOW)
            .await
            .unwrap_err();

        assert!(matches!(error, user::Error::InvalidEmail), "{email:?}");
    }
}

async fn user_is_found_by_id_and_by_email_in_any_case(app: common::App) {
    let created = create(&app).await;
    let shouted = created.email.to_uppercase();

    assert_eq!(
        user::find(&app.store, &created.id).await.unwrap().as_ref(),
        Some(&created)
    );
    assert_eq!(
        user::find_by_email(&app.store, &shouted)
            .await
            .unwrap()
            .as_ref(),
        Some(&created)
    );
    assert_eq!(user::find(&app.store, "no-such-id").await.unwrap(), None);
    assert_eq!(
        user::find_by_email(&app.store, &common::unique_email())
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        user::find_by_email(&app.store, "not an address")
            .await
            .unwrap(),
        None
    );
}

async fn update_changes_only_the_named_fields(app: common::App) {
    let created = create(&app).await;
    let rename = user::Changes {
        name: Some("Grace".to_owned()),
        ..user::Changes::default()
    };
    let renamed = user::update(&app.store, &created.id, &rename, NOW + 5)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(renamed.name, "Grace");
    assert_eq!(renamed.email, created.email);
    assert!(!renamed.email_verified);
    assert_eq!(renamed.updated_at, NOW + 5);
    assert_eq!(renamed.created_at, NOW);

    let address = common::unique_email().to_uppercase();
    let verify = user::Changes {
        email: Some(address.clone()),
        email_verified: Some(true),
        name: None,
        ..user::Changes::default()
    };
    let verified = user::update(&app.store, &created.id, &verify, NOW + 9)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(verified.email, address.to_lowercase());
    assert!(verified.email_verified);
    assert_eq!(verified.name, "Grace");
}

async fn a_new_email_is_not_verified_and_ends_the_links_of_the_old_one(app: common::App) {
    let server = common::MailServer::start().await;
    let router = app.router_with(|builder| builder.mail_server(server.setting()));
    let person = common::person(&app.store).await;
    let old = person.user.email.clone();
    let mut browser = common::Browser::new(router);
    let page = common::text(browser.get(forgot::PATH).await).await;
    let csrf = common::hidden_field(&page, "csrf");
    let fields = [("csrf", csrf.as_str()), ("email", old.as_str())];

    browser.post(forgot::PATH, &fields).await;

    let path = common::link_in(&server.letter(&old, 1).await);

    assert_eq!(browser.get(&path).await.status(), http::StatusCode::OK);

    let change = async |changes: user::Changes| {
        user::update(&app.store, &person.user.id, &changes, store::now())
            .await
            .unwrap()
            .unwrap()
    };
    let verify = user::Changes {
        email_verified: Some(true),
        ..user::Changes::default()
    };
    let same = user::Changes {
        email: Some(old.clone()),
        ..user::Changes::default()
    };
    let other = user::Changes {
        email: Some(common::unique_email()),
        ..user::Changes::default()
    };

    change(verify).await;

    assert!(change(same).await.email_verified);
    assert_eq!(browser.get(&path).await.status(), http::StatusCode::OK);
    assert!(!change(other).await.email_verified);
    assert_eq!(
        browser.get(&path).await.status(),
        http::StatusCode::NOT_FOUND
    );
}

async fn update_to_the_email_of_another_user_is_refused(app: common::App) {
    let first = create(&app).await;
    let second = create(&app).await;
    let steal = user::Changes {
        email: Some(first.email.to_uppercase()),
        ..user::Changes::default()
    };
    let error = user::update(&app.store, &second.id, &steal, NOW)
        .await
        .unwrap_err();

    assert!(matches!(error, user::Error::EmailTaken));

    // Writing a user's own address back is not a conflict.
    let same = user::Changes {
        email: Some(second.email.clone()),
        ..user::Changes::default()
    };

    assert!(
        user::update(&app.store, &second.id, &same, NOW)
            .await
            .unwrap()
            .is_some()
    );
}

async fn update_of_an_unknown_user_finds_nobody(app: common::App) {
    let changes = user::Changes {
        name: Some("Nobody".to_owned()),
        ..user::Changes::default()
    };

    assert_eq!(
        user::update(&app.store, "no-such-id", &changes, NOW)
            .await
            .unwrap(),
        None
    );
    assert!(
        !user::set_disabled(&app.store, "no-such-id", true, NOW)
            .await
            .unwrap()
    );
    assert!(!user::delete(&app.store, "no-such-id").await.unwrap());
}

async fn disabled_user_is_still_readable_and_flagged(app: common::App) {
    let created = create(&app).await;

    assert!(
        user::set_disabled(&app.store, &created.id, true, NOW + 10)
            .await
            .unwrap()
    );
    assert!(
        user::set_disabled(&app.store, &created.id, true, NOW + 20)
            .await
            .unwrap()
    );

    let disabled = user::find_by_email(&app.store, &created.email)
        .await
        .unwrap()
        .unwrap();

    assert!(disabled.is_disabled());
    assert_eq!(disabled.disabled_at, Some(NOW + 10));

    user::set_disabled(&app.store, &created.id, false, NOW + 30)
        .await
        .unwrap();

    let enabled = user::find(&app.store, &created.id).await.unwrap().unwrap();

    assert!(!enabled.is_disabled());
    assert_eq!(enabled.updated_at, NOW + 30);
}

async fn password_hash_is_only_returned_with_the_credentials(app: common::App) {
    let created = create(&app).await;
    let before = user::find_credentials(&app.store, &created.email)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(before.password_hash, None);
    assert!(
        user::set_password_hash(&app.store, &created.id, "$argon2id$a-hash", NOW)
            .await
            .unwrap()
    );

    let after = user::find_credentials(&app.store, &created.email)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(after.password_hash.as_deref(), Some("$argon2id$a-hash"));
    assert!(after.user.has_password);
    assert!(!format!("{:?}", after.user).contains("a-hash"));
}

async fn deleted_user_is_gone_with_its_memberships(app: common::App) {
    let created = create(&app).await;
    let group = user::create_group(&app.store, &common::unique(), NOW)
        .await
        .unwrap();

    assert!(
        user::add_member(&app.store, &group.name, &created.id, NOW)
            .await
            .unwrap()
    );
    assert!(user::delete(&app.store, &created.id).await.unwrap());
    assert_eq!(user::find(&app.store, &created.id).await.unwrap(), None);
    assert_eq!(
        user::groups_of(&app.store, &created.id).await.unwrap(),
        [""; 0]
    );

    // The address is free again.
    assert!(
        user::create(&app.store, &user::Draft::new(created.email), NOW)
            .await
            .is_ok()
    );
}

async fn admins_group_exists_from_the_start(app: common::App) {
    let admins = user::find_group(&app.store, user::ADMINS)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(admins.name, "admins");
    assert!(uuid::Uuid::parse_str(&admins.id).is_ok());
}

async fn group_name_is_unique_and_not_empty(app: common::App) {
    let name = common::unique();
    let created = user::create_group(&app.store, &format!(" {name} "), NOW)
        .await
        .unwrap();

    assert_eq!(created.name, name);
    assert_eq!(
        user::find_group(&app.store, &name).await.unwrap(),
        Some(created)
    );

    let again = user::create_group(&app.store, &name, NOW)
        .await
        .unwrap_err();
    let empty = user::create_group(&app.store, "  ", NOW).await.unwrap_err();

    assert!(matches!(again, user::Error::GroupExists));
    assert!(matches!(empty, user::Error::InvalidName));
    assert_eq!(
        user::find_group(&app.store, &common::unique())
            .await
            .unwrap(),
        None
    );
}

async fn members_are_added_once_and_removed(app: common::App) {
    let created = create(&app).await;
    let unique = common::unique();
    let later = format!("b-{unique}");
    let earlier = format!("a-{unique}");

    for name in [&later, &earlier] {
        user::create_group(&app.store, name, NOW).await.unwrap();

        assert!(
            user::add_member(&app.store, name, &created.id, NOW)
                .await
                .unwrap()
        );
        assert!(
            user::add_member(&app.store, name, &created.id, NOW)
                .await
                .unwrap()
        );
    }

    assert_eq!(
        user::groups_of(&app.store, &created.id).await.unwrap(),
        [earlier.clone(), later.clone()]
    );
    assert!(
        user::is_member(&app.store, &later, &created.id)
            .await
            .unwrap()
    );
    assert!(
        !user::is_member(&app.store, user::ADMINS, &created.id)
            .await
            .unwrap()
    );

    assert!(
        user::remove_member(&app.store, &later, &created.id)
            .await
            .unwrap()
    );
    assert!(
        !user::remove_member(&app.store, &later, &created.id)
            .await
            .unwrap()
    );
    assert_eq!(
        user::groups_of(&app.store, &created.id).await.unwrap(),
        [earlier]
    );
}

async fn membership_of_an_unknown_user_or_group_is_refused(app: common::App) {
    let created = create(&app).await;

    assert!(
        !user::add_member(&app.store, user::ADMINS, "no-such-id", NOW)
            .await
            .unwrap()
    );
    assert!(
        !user::add_member(&app.store, &common::unique(), &created.id, NOW)
            .await
            .unwrap()
    );
}
