//! Clients: registering them, their secrets, and which redirects they allow.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use hiqlite::macros::params;
use identity::client;
use identity::key;
use identity::store;

use crate::common;

crate::harness![
    created_client_is_read_back_as_it_was_registered,
    confidential_client_gets_a_secret_that_is_stored_as_a_digest,
    public_client_has_no_secret_and_accepts_none,
    chosen_id_is_kept_and_cannot_be_taken_twice,
    ids_with_other_characters_are_refused,
    names_that_are_empty_or_too_long_are_refused,
    redirect_uri_that_is_not_absolute_is_refused,
    redirect_uri_with_a_fragment_is_refused,
    redirect_uri_with_a_wildcard_is_refused,
    redirect_uri_with_credentials_is_refused,
    redirect_uri_without_tls_is_refused_unless_loopback,
    redirect_uris_that_follow_the_rules_are_accepted,
    post_logout_uris_follow_the_same_rules,
    redirect_matches_only_the_exact_string,
    loopback_redirect_matches_on_any_port,
    unknown_scope_is_refused,
    grants_that_do_not_fit_the_client_are_refused,
    repeated_items_are_stored_once,
    update_changes_only_what_is_given,
    update_is_held_against_the_rules,
    update_of_an_unknown_client_finds_nothing,
    rotated_secret_replaces_the_old_one,
    old_secret_works_until_its_time_and_never_more_than_one,
    public_client_cannot_rotate_a_secret,
    deleted_client_is_gone,
    list_pages_by_id,
];

/// A web app with a backend: the usual client.
fn web(name: &str) -> client::Draft {
    client::Draft::new(name, client::Kind::Confidential)
        .redirect_uri("https://app.example.com/callback")
        .scope("openid")
        .grant(client::Grant::AuthorizationCode)
}

/// Registers a draft and returns what the registration gave back.
async fn register(app: &common::App, draft: &client::Draft) -> client::Created {
    client::create(&app.store, draft, store::now())
        .await
        .unwrap()
}

/// Returns the secret digest of a client as the table holds it.
async fn stored_digest(app: &common::App, id: &str) -> String {
    let query = "SELECT secret_digest FROM clients WHERE id = ?1";
    let mut rows = app
        .store
        .client()
        .query_raw(query, params!(id.to_owned()))
        .await
        .unwrap();

    rows[0].get("secret_digest")
}

/// Returns the problem a redirect address is refused for.
fn problem(uri: &str) -> client::UriProblem {
    client::check_redirect_uri(uri).unwrap_err().problem
}

async fn created_client_is_read_back_as_it_was_registered(app: common::App) {
    let draft = client::Draft::new("  Wiki  ", client::Kind::Confidential)
        .redirect_uri("https://wiki.example.com/callback")
        .redirect_uri("http://127.0.0.1/callback")
        .post_logout_redirect_uri("https://wiki.example.com/")
        .scope("openid")
        .scope("email")
        .scope("offline_access")
        .grant(client::Grant::AuthorizationCode)
        .grant(client::Grant::RefreshToken)
        .signing_algorithm(key::Algorithm::Rs256)
        .trusted(true)
        .requires_second_factor(true);
    let created = register(&app, &draft).await.client;
    let found = client::find(&app.store, &created.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found, created);
    assert_eq!(found.name, "Wiki");
    assert_eq!(found.kind, client::Kind::Confidential);
    assert_eq!(
        found.redirect_uris,
        [
            "https://wiki.example.com/callback",
            "http://127.0.0.1/callback"
        ]
    );
    assert_eq!(
        found.post_logout_redirect_uris,
        ["https://wiki.example.com/"]
    );
    assert_eq!(found.scopes, ["openid", "email", "offline_access"]);
    assert_eq!(
        found.grants,
        [
            client::Grant::AuthorizationCode,
            client::Grant::RefreshToken
        ]
    );
    assert_eq!(found.signing_algorithm, key::Algorithm::Rs256);
    assert!(found.trusted);
    assert!(found.requires_second_factor);
    assert!(found.allows_grant(client::Grant::RefreshToken));
    assert!(!found.allows_grant(client::Grant::ClientCredentials));
    assert!(found.allows_scope("email"));
    assert!(!found.allows_scope("groups"));
    assert_eq!(
        uuid::Uuid::parse_str(&found.id).unwrap().get_version_num(),
        7
    );
}

async fn confidential_client_gets_a_secret_that_is_stored_as_a_digest(app: common::App) {
    let created = register(&app, &web("Wiki")).await;
    let secret = created.secret.unwrap();
    let stored = stored_digest(&app, &created.client.id).await;

    assert_eq!(secret.expose().len(), identity::secret::TOKEN_LENGTH);
    assert_eq!(stored, secret.digest().to_hex());
    assert!(!stored.contains(secret.expose()));

    let found = client::find(&app.store, &created.client.id)
        .await
        .unwrap()
        .unwrap();

    assert!(found.verify_secret(secret.expose(), store::now()));
    assert!(!found.verify_secret("a wrong secret", store::now()));
    assert!(!found.verify_secret("", store::now()));
    assert!(!found.verify_secret(&stored, store::now()));
    assert!(!format!("{found:?}").contains(secret.expose()));
}

async fn public_client_has_no_secret_and_accepts_none(app: common::App) {
    let draft = client::Draft::new("Phone app", client::Kind::Public)
        .redirect_uri("http://127.0.0.1/callback")
        .scope("openid")
        .grant(client::Grant::AuthorizationCode);
    let created = register(&app, &draft).await;

    assert!(created.secret.is_none());
    assert!(!created.client.verify_secret("", store::now()));
    assert!(!created.client.verify_secret("anything", store::now()));
}

async fn chosen_id_is_kept_and_cannot_be_taken_twice(app: common::App) {
    let id = common::unique_client();
    let created = register(&app, &web("Console").id(id.clone())).await;
    let again = client::create(&app.store, &web("Other").id(id.clone()), store::now()).await;

    assert_eq!(created.client.id, id);
    assert!(matches!(again, Err(client::Error::IdTaken)));
    assert_eq!(
        client::find(&app.store, &id).await.unwrap().unwrap().name,
        "Console"
    );
}

async fn ids_with_other_characters_are_refused(app: common::App) {
    let too_long = "a".repeat(65);

    for id in [
        "",
        "has space",
        "slash/inside",
        "ünïcode",
        "quote\"",
        too_long.as_str(),
    ] {
        let refused = client::create(&app.store, &web("App").id(id), store::now()).await;

        assert!(matches!(refused, Err(client::Error::InvalidId)), "{id}");
    }

    let longest = format!("{}.{}", common::unique_client(), "a".repeat(20));

    assert!(longest.len() <= 64);
    register(&app, &web("App").id(longest)).await;
}

async fn names_that_are_empty_or_too_long_are_refused(app: common::App) {
    let too_long = "n".repeat(65);

    for name in ["", "   ", "line\nbreak", too_long.as_str()] {
        let refused = client::create(&app.store, &web(name), store::now()).await;

        assert!(
            matches!(refused, Err(client::Error::InvalidName)),
            "{name:?}"
        );
    }
}

async fn redirect_uri_that_is_not_absolute_is_refused(_app: common::App) {
    for uri in [
        "",
        "/callback",
        "app.example.com/callback",
        "//app.example.com/callback",
        "https://",
        "https://app.example.com/call back",
        "https://app.example.com/callback\n",
        "mailto:someone@example.com",
        "data:text/html,hello",
    ] {
        assert_eq!(problem(uri), client::UriProblem::Malformed, "{uri:?}");
    }
}

async fn redirect_uri_with_a_fragment_is_refused(_app: common::App) {
    for uri in [
        "https://app.example.com/callback#token",
        "https://app.example.com/callback#",
    ] {
        assert_eq!(problem(uri), client::UriProblem::Fragment, "{uri}");
    }
}

async fn redirect_uri_with_a_wildcard_is_refused(_app: common::App) {
    for uri in [
        "https://*.example.com/callback",
        "https://app.example.com/*",
        "https://app.example.com/callback?next=*",
        "http://127.0.0.1:*/callback",
    ] {
        let refused = problem(uri);

        // A wildcard in the host or the port does not even parse as an address.
        assert!(
            matches!(
                refused,
                client::UriProblem::Wildcard | client::UriProblem::Malformed
            ),
            "{uri}: {refused:?}"
        );
    }

    assert_eq!(
        problem("https://app.example.com/*"),
        client::UriProblem::Wildcard
    );
}

async fn redirect_uri_with_credentials_is_refused(_app: common::App) {
    for uri in [
        "https://user@app.example.com/callback",
        "https://user:secret@app.example.com/callback",
    ] {
        assert_eq!(problem(uri), client::UriProblem::Credentials, "{uri}");
    }
}

async fn redirect_uri_without_tls_is_refused_unless_loopback(_app: common::App) {
    for uri in [
        "http://app.example.com/callback",
        "http://192.168.1.10/callback",
        "http://localhost.example.com/callback",
        "ftp://app.example.com/callback",
        "com.example.app://callback",
        "javascript://app.example.com/%0Aalert(1)",
    ] {
        assert_eq!(problem(uri), client::UriProblem::Insecure, "{uri}");
    }
}

async fn redirect_uris_that_follow_the_rules_are_accepted(_app: common::App) {
    for uri in [
        "https://app.example.com",
        "https://app.example.com/callback",
        "https://app.example.com:8443/callback?tenant=a&mode=b",
        "https://xn--wxa.studio/callback",
        "http://127.0.0.1/callback",
        "http://127.0.0.1:8000/callback",
        "http://[::1]/callback",
        "http://localhost:3000/callback",
        "http://app.localhost/callback",
    ] {
        assert_eq!(client::check_redirect_uri(uri), Ok(()), "{uri}");
    }
}

async fn post_logout_uris_follow_the_same_rules(app: common::App) {
    let draft = web("App").post_logout_redirect_uri("http://app.example.com/bye");
    let refused = client::create(&app.store, &draft, store::now()).await;

    let Err(client::Error::InvalidUri(error)) = refused else {
        panic!("the address was accepted");
    };

    assert_eq!(error.problem, client::UriProblem::Insecure);
    assert_eq!(error.uri, "http://app.example.com/bye");

    let draft = web("App").post_logout_redirect_uri("https://app.example.com/bye");
    let created = register(&app, &draft).await.client;

    assert!(created.allows_post_logout_redirect("https://app.example.com/bye"));
    assert!(!created.allows_post_logout_redirect("https://app.example.com/callback"));
    assert!(!created.allows_redirect("https://app.example.com/bye"));
}

async fn redirect_matches_only_the_exact_string(app: common::App) {
    let draft = web("App").redirect_uri("https://app.example.com/other?tenant=a");
    let created = register(&app, &draft).await.client;

    assert!(created.allows_redirect("https://app.example.com/callback"));
    assert!(created.allows_redirect("https://app.example.com/other?tenant=a"));

    for presented in [
        "",
        "https://app.example.com/callback/",
        "https://app.example.com/callback?extra=1",
        "https://app.example.com/Callback",
        "https://APP.example.com/callback",
        "https://app.example.com:443/callback",
        "https://app.example.com:8443/callback",
        "http://app.example.com/callback",
        "https://app.example.com/callback/../callback",
        "https://app.example.com/callback#fragment",
        "https://app.example.com.evil.example/callback",
        "https://evil.example/?https://app.example.com/callback",
        "https://app.example.com/other",
        "https://app.example.com/other?tenant=b",
    ] {
        assert!(!created.allows_redirect(presented), "{presented}");
    }
}

async fn loopback_redirect_matches_on_any_port(app: common::App) {
    let draft = client::Draft::new("Native", client::Kind::Public)
        .redirect_uri("http://127.0.0.1/callback")
        .redirect_uri("http://[::1]:9000/done")
        .scope("openid")
        .grant(client::Grant::AuthorizationCode);
    let created = register(&app, &draft).await.client;

    for presented in [
        "http://127.0.0.1/callback",
        "http://127.0.0.1:51004/callback",
        "http://[::1]/done",
        "http://[::1]:51004/done",
    ] {
        assert!(created.allows_redirect(presented), "{presented}");
    }

    for presented in [
        "http://127.0.0.1:51004/other",
        "http://127.0.0.1:51004/callback?extra=1",
        "http://127.0.0.2:51004/callback",
        "http://localhost:51004/callback",
        "https://127.0.0.1:51004/callback",
        "http://[::1]:51004/callback",
        "http://127.0.0.1.evil.example:51004/callback",
        "http://evil.example:51004/callback",
    ] {
        assert!(!created.allows_redirect(presented), "{presented}");
    }
}

async fn unknown_scope_is_refused(app: common::App) {
    let refused = client::create(&app.store, &web("App").scope("admin"), store::now()).await;

    assert!(matches!(refused, Err(client::Error::UnknownScope(scope)) if scope == "admin"));

    let draft = web("App")
        .scope("identity:manage")
        .scope("identity:account")
        .scope("groups")
        .scope("profile");

    register(&app, &draft).await;
}

async fn grants_that_do_not_fit_the_client_are_refused(app: common::App) {
    let no_grant = client::Draft::new("App", client::Kind::Confidential);
    let public_machine =
        client::Draft::new("App", client::Kind::Public).grant(client::Grant::ClientCredentials);
    let refresh_alone =
        client::Draft::new("App", client::Kind::Confidential).grant(client::Grant::RefreshToken);
    let code_without_uri =
        client::Draft::new("App", client::Kind::Public).grant(client::Grant::AuthorizationCode);

    for draft in [no_grant, public_machine, refresh_alone, code_without_uri] {
        let refused = client::create(&app.store, &draft, store::now()).await;

        assert!(
            matches!(refused, Err(client::Error::InvalidGrants(_))),
            "{draft:?}"
        );
    }

    let machine = client::Draft::new("Job", client::Kind::Confidential)
        .scope("identity:manage")
        .grant(client::Grant::ClientCredentials);
    let created = register(&app, &machine).await;

    assert!(created.secret.is_some());
    assert_eq!(created.client.redirect_uris, Vec::<String>::new());
}

async fn repeated_items_are_stored_once(app: common::App) {
    let draft = web("App")
        .redirect_uri("https://app.example.com/callback")
        .scope("openid")
        .grant(client::Grant::AuthorizationCode);
    let created = register(&app, &draft).await.client;

    assert_eq!(created.redirect_uris.len(), 1);
    assert_eq!(created.scopes, ["openid"]);
    assert_eq!(created.grants, [client::Grant::AuthorizationCode]);
}

async fn update_changes_only_what_is_given(app: common::App) {
    let created = register(&app, &web("Wiki")).await;
    let secret = created.secret.unwrap();
    let later = created.client.created_at + 60;
    let changes = client::Changes {
        name: Some("Handbook".to_owned()),
        scopes: Some(vec!["openid".to_owned(), "profile".to_owned()]),
        trusted: Some(true),
        requires_second_factor: Some(true),
        ..client::Changes::default()
    };
    let updated = client::update(&app.store, &created.client.id, &changes, later)
        .await
        .unwrap()
        .unwrap();
    let found = client::find(&app.store, &created.client.id)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found, updated);
    assert_eq!(found.name, "Handbook");
    assert_eq!(found.scopes, ["openid", "profile"]);
    assert!(found.trusted);
    assert!(found.requires_second_factor);
    assert_eq!(found.redirect_uris, created.client.redirect_uris);
    assert_eq!(found.grants, created.client.grants);
    assert_eq!(found.kind, created.client.kind);
    assert_eq!(found.created_at, created.client.created_at);
    assert_eq!(found.updated_at, later);
    assert!(found.verify_secret(secret.expose(), store::now()));
}

async fn update_is_held_against_the_rules(app: common::App) {
    let created = register(&app, &web("Wiki")).await.client;
    let now = store::now();
    let bad_uri = client::Changes {
        redirect_uris: Some(vec!["http://wiki.example.com/callback".to_owned()]),
        ..client::Changes::default()
    };
    let no_uri = client::Changes {
        redirect_uris: Some(Vec::new()),
        ..client::Changes::default()
    };
    let bad_scope = client::Changes {
        scopes: Some(vec!["root".to_owned()]),
        ..client::Changes::default()
    };
    let bad_name = client::Changes {
        name: Some(String::new()),
        ..client::Changes::default()
    };

    let refused = client::update(&app.store, &created.id, &bad_uri, now).await;
    assert!(matches!(refused, Err(client::Error::InvalidUri(_))));

    let refused = client::update(&app.store, &created.id, &no_uri, now).await;
    assert!(matches!(refused, Err(client::Error::InvalidGrants(_))));

    let refused = client::update(&app.store, &created.id, &bad_scope, now).await;
    assert!(matches!(refused, Err(client::Error::UnknownScope(_))));

    let refused = client::update(&app.store, &created.id, &bad_name, now).await;
    assert!(matches!(refused, Err(client::Error::InvalidName)));

    assert_eq!(
        client::find(&app.store, &created.id)
            .await
            .unwrap()
            .unwrap(),
        created
    );
}

async fn update_of_an_unknown_client_finds_nothing(app: common::App) {
    let changes = client::Changes {
        trusted: Some(true),
        requires_second_factor: Some(true),
        ..client::Changes::default()
    };
    let updated =
        client::update(&app.store, &common::unique_client(), &changes, store::now()).await;

    assert_eq!(updated.unwrap(), None);
}

async fn rotated_secret_replaces_the_old_one(app: common::App) {
    let created = register(&app, &web("Wiki")).await;
    let old = created.secret.unwrap();
    let id = created.client.id;
    let new = client::rotate_secret(&app.store, &id, 0, store::now())
        .await
        .unwrap()
        .unwrap();
    let found = client::find(&app.store, &id).await.unwrap().unwrap();

    assert_ne!(new.expose(), old.expose());
    assert!(found.verify_secret(new.expose(), store::now()));
    assert!(!found.verify_secret(old.expose(), store::now()));
}

async fn old_secret_works_until_its_time_and_never_more_than_one(app: common::App) {
    let created = register(&app, &web("Wiki")).await;
    let first = created.secret.unwrap();
    let id = created.client.id;
    let now = store::now();
    let rotate = |keep: i64, now: i64| client::rotate_secret(&app.store, &id, keep, now);
    let second = rotate(3600, now).await.unwrap().unwrap();
    let found = client::find(&app.store, &id).await.unwrap().unwrap();

    assert!(found.verify_secret(second.expose(), now));
    assert!(found.verify_secret(first.expose(), now + 3599));
    assert!(!found.verify_secret(first.expose(), now + 3600));
    assert!(found.verify_secret(second.expose(), now + 3600));
    assert_eq!(found.old_secret_expiry(now), Some(now + 3600));
    assert_eq!(found.old_secret_expiry(now + 3600), None);

    // Replacing again ends the first, although it had time left.
    let third = rotate(60, now).await.unwrap().unwrap();
    let found = client::find(&app.store, &id).await.unwrap().unwrap();

    assert!(!found.verify_secret(first.expose(), now));
    assert!(found.verify_secret(second.expose(), now));
    assert!(found.verify_secret(third.expose(), now));

    // Ending the old one, or keeping none, leaves one.
    assert!(client::end_old_secret(&app.store, &id, now).await.unwrap());

    let found = client::find(&app.store, &id).await.unwrap().unwrap();

    assert!(!found.verify_secret(second.expose(), now));
    assert!(found.verify_secret(third.expose(), now));
    assert!(
        !client::end_old_secret(&app.store, "nobody", now)
            .await
            .unwrap()
    );
}

async fn public_client_cannot_rotate_a_secret(app: common::App) {
    let draft = client::Draft::new("Phone app", client::Kind::Public)
        .redirect_uri("http://127.0.0.1/callback")
        .grant(client::Grant::AuthorizationCode);
    let created = register(&app, &draft).await.client;
    let now = store::now();

    assert!(
        client::rotate_secret(&app.store, &created.id, 60, now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        client::rotate_secret(&app.store, &common::unique_client(), 60, now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !client::find(&app.store, &created.id)
            .await
            .unwrap()
            .unwrap()
            .verify_secret("", store::now())
    );
}

async fn deleted_client_is_gone(app: common::App) {
    let created = register(&app, &web("Wiki")).await.client;

    assert!(client::delete(&app.store, &created.id).await.unwrap());
    assert!(!client::delete(&app.store, &created.id).await.unwrap());
    assert_eq!(client::find(&app.store, &created.id).await.unwrap(), None);
}

async fn list_pages_by_id(app: common::App) {
    let prefix = format!("page-{}", common::unique());
    let mut ids = Vec::new();

    for index in 0..5 {
        let id = format!("{prefix}-{index}");

        register(&app, &web("App").id(id.clone())).await;
        ids.push(id);
    }

    // Other tests register clients too, so the pages are read from just before ours.
    let page = |after: &str, limit| store::Page {
        after: Some(after.to_owned()),
        limit,
    };
    let first = client::list(&app.store, &page(&prefix, 2), None)
        .await
        .unwrap();
    let cursor = page(&first[1].id, 3);
    let second = client::list(&app.store, &cursor, None).await.unwrap();
    let listed: Vec<&str> = first
        .iter()
        .chain(&second)
        .map(|client| client.id.as_str())
        .collect();

    assert_eq!(first.len(), 2);
    assert_eq!(listed, ids);
}
