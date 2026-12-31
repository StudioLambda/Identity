//! Clients that nobody registered, which describe themselves at the address of their id.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use axum::http;
use axum::http::header;
use axum::response::IntoResponse;
use identity::cleanup;
use identity::client;
use identity::config;
use identity::document;
use identity::resource;
use identity::store;
use serde_json::Value;
use serde_json::json;

use crate::common;

crate::harness![
    tool_that_nobody_registered_uses_an_api_that_is_open_to_it,
    every_api_is_asked_for_once,
    clients_that_nobody_agreed_to_never_fill_the_store,
    closed_api_is_refused_and_closing_it_ends_the_logins,
    documents_that_break_a_rule_send_nobody_anywhere,
    documents_that_cannot_be_read_send_nobody_anywhere,
    hosts_that_are_not_accepted_are_never_called,
    any_host_means_public_ones_with_https,
    taking_a_host_out_ends_its_clients,
    document_is_kept_and_a_client_outlives_its_server,
    new_redirect_address_asks_everybody_again,
    unknown_client_never_gets_the_scopes_of_the_company,
    consent_page_says_where_the_answer_goes,
    administrator_blocks_one_and_changes_nothing_it_says,
    one_address_only_has_so_many_documents_read,
    forgotten_when_nobody_uses_it_unless_an_administrator_changed_it,
];

const LOCAL: &str = "http://127.0.0.1/callback";

/// What the server of a tool answers with.
#[derive(Clone)]
struct Served {
    status: http::StatusCode,
    cache: &'static str,
    location: Option<String>,
    body: String,
}

/// The server of a tool, whose document a test can change.
struct Tool {
    id: String,
    served: Arc<Mutex<Served>>,
    reads: Arc<AtomicUsize>,
}

impl Tool {
    /// Starts one that is described well.
    async fn start() -> Self {
        let served = Arc::new(Mutex::new(Served {
            status: http::StatusCode::OK,
            cache: "max-age=3600",
            location: None,
            body: String::new(),
        }));
        let reads = Arc::new(AtomicUsize::new(0));
        let shared = Arc::clone(&served);
        let counted = Arc::clone(&reads);
        let answer = move || {
            let served = shared.lock().unwrap().clone();

            counted.fetch_add(1, Ordering::SeqCst);

            async move {
                let mut response = (served.status, served.body).into_response();
                let headers = response.headers_mut();

                headers.insert(header::CACHE_CONTROL, served.cache.parse().unwrap());

                if let Some(location) = served.location {
                    headers.insert(header::LOCATION, location.parse().unwrap());
                }

                response
            }
        };
        let router = axum::Router::new().fallback(answer);
        let address = common::listen(router).await;
        let tool = Self {
            id: format!("{address}/{}.json", common::unique()),
            served,
            reads,
        };

        tool.describe(&json!({}));

        tool
    }

    /// Changes what the document says: `more` is laid over a good one.
    fn describe(&self, more: &Value) {
        let mut document = json!({
            "client_id": self.id,
            "client_name": "Notebook",
            "redirect_uris": [LOCAL],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none",
        });

        for (name, value) in more.as_object().unwrap() {
            document[name] = value.clone();
        }

        self.served.lock().unwrap().body = document.to_string();
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

/// Settings that accept the clients of this machine.
fn accepting(builder: config::Builder) -> config::Builder {
    builder
        .outbound_network(common::LOOPBACK.parse().unwrap())
        .client_host("127.0.0.1")
}

/// Returns a browser in which somebody is signed in, on a server that accepts the tools.
async fn browser(app: &common::App) -> common::Browser {
    let person = common::person(&app.store).await;
    let started = common::session_of(&app.store, &person.user.id).await;
    let mut browser = common::Browser::new(app.router_with(accepting));

    browser.set_cookie("identity", started.token.expose());

    browser
}

/// Starts a login of a tool.
async fn ask(
    browser: &mut common::Browser,
    tool: &Tool,
    pkce: &common::Pkce,
    more: &[(&str, &str)],
) -> http::Response<axum::body::Body> {
    let mut parameters = vec![("redirect_uri", "http://127.0.0.1:49152/callback")];

    parameters.extend(more);

    let url = common::authorize_url(&tool.id, &pkce.challenge, &parameters);

    browser.get(&url).await
}

/// Returns the consent page that a login leads to.
async fn consent_page(
    browser: &mut common::Browser,
    response: http::Response<axum::body::Body>,
) -> String {
    let location = response.headers()["location"].to_str().unwrap().to_owned();

    drop(response);

    assert!(location.starts_with("/consent?"), "{location}");

    common::text(browser.get(&location).await).await
}

/// Approves what a consent page asks, and returns what the tool gets.
async fn approve(
    browser: &mut common::Browser,
    page: &str,
) -> std::collections::BTreeMap<String, String> {
    let csrf = common::hidden_field(page, "csrf");
    let return_to = common::hidden_field(page, "return_to");
    let fields = [
        ("csrf", csrf.as_str()),
        ("return_to", return_to.as_str()),
        ("decision", "approve"),
    ];
    let answer = common::text(browser.post("/consent", &fields).await).await;
    let next = browser.get(&common::forward_target(&answer)).await;

    common::location_query(&next)
}

/// Signs a tool in and returns its tokens.
async fn tokens(app: &common::App, tool: &Tool, more: &[(&str, &str)]) -> Value {
    let mut browser = browser(app).await;
    let pkce = common::pkce();
    let response = ask(&mut browser, tool, &pkce, more).await;
    let page = consent_page(&mut browser, response).await;
    let answer = approve(&mut browser, &page).await;

    // The tool compares it, so that no other server can stand in for this one (RFC 9207).
    assert_eq!(answer["iss"], "http://localhost:8080");

    let resource = more.iter().find(|(name, _)| *name == "resource");
    let mut fields = vec![
        ("grant_type", "authorization_code"),
        ("client_id", tool.id.as_str()),
        ("code", answer["code"].as_str()),
        ("redirect_uri", "http://127.0.0.1:49152/callback"),
        ("code_verifier", pkce.verifier.as_str()),
    ];

    fields.extend(resource);

    let response = token(app, &fields).await;

    assert_eq!(response.status(), http::StatusCode::OK);

    common::json(response).await
}

/// Sends a request to the token endpoint of a server that accepts the tools.
async fn token(app: &common::App, fields: &[(&str, &str)]) -> http::Response<axum::body::Body> {
    let router = app.router_with(accepting);

    common::post_form(&router, "/oauth/token", &common::ClientAuth::Form, fields).await
}

/// Sends the refresh token of a tool.
async fn refresh(
    app: &common::App,
    tool: &Tool,
    tokens: &Value,
) -> http::Response<axum::body::Body> {
    let fields = [
        ("grant_type", "refresh_token"),
        ("client_id", tool.id.as_str()),
        ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
    ];

    token(app, &fields).await
}

/// Registers an API with one scope.
async fn api(app: &common::App, allows_unregistered: bool) -> resource::Api {
    let name = common::unique();
    let draft = resource::Draft {
        identifier: format!("https://{name}.example.com/mcp"),
        name: "Notes".to_owned(),
        scopes: vec![resource::Scope {
            name: format!("{name}:read"),
            description: "Read your notes".to_owned(),
            groups: None,
        }],
        client_id: None,
        allows_unregistered,
    };

    resource::create(&app.store, "http://localhost:8080", &draft, store::now())
        .await
        .unwrap()
}

/// Asserts that a login ended at a page of ours, and returns its data.
async fn stopped(response: http::Response<axum::body::Body>, status: http::StatusCode) -> Value {
    assert_eq!(response.status(), status);
    assert!(!response.headers().contains_key("location"));

    common::page_data(&common::text(response).await)
}

/// The whole flow of the Model Context Protocol: the tool reads the metadata, names itself by
/// its address and the server it wants with `resource` in both requests, and gets a token that
/// is for that server alone.
async fn tool_that_nobody_registered_uses_an_api_that_is_open_to_it(app: common::App) {
    let router = app.router_with(accepting);
    let metadata =
        common::json(common::get(&router, "/.well-known/oauth-authorization-server").await).await;

    assert_eq!(metadata["client_id_metadata_document_supported"], true);
    assert_eq!(
        metadata["authorization_response_iss_parameter_supported"],
        true
    );
    assert_eq!(metadata["code_challenge_methods_supported"][0], "S256");

    let tool = Tool::start().await;
    let api = api(&app, true).await;
    let scope = api.scopes[0].name.as_str();
    let more = [("scope", scope), ("resource", api.identifier.as_str())];
    let given = tokens(&app, &tool, &more).await;
    let claims = common::jwt_part(given["access_token"].as_str().unwrap(), 1);

    assert_eq!(claims["aud"], api.identifier);
    assert_eq!(claims["client_id"], tool.id);
    assert_eq!(claims["scope"], scope);

    let renewed = refresh(&app, &tool, &given).await;

    assert_eq!(renewed.status(), http::StatusCode::OK);

    // A tool may also leave out the scope, and then the token has none.
    let more = [("scope", ""), ("resource", api.identifier.as_str())];
    let given = tokens(&app, &tool, &more).await;
    let claims = common::jwt_part(given["access_token"].as_str().unwrap(), 1);

    assert_eq!(claims["aud"], api.identifier);
    assert_eq!(claims["scope"], "");
}

/// A token can be for an API and have none of its scopes, so the scopes do not answer for it.
async fn every_api_is_asked_for_once(app: common::App) {
    let tool = Tool::start().await;
    let (one, two) = (api(&app, true).await, api(&app, true).await);
    let mut browser = browser(&app).await;
    let pkce = common::pkce();
    let first = [("scope", ""), ("resource", one.identifier.as_str())];
    let second = [("scope", ""), ("resource", two.identifier.as_str())];

    for more in [&[("scope", "openid")], &first[..], &second[..]] {
        let response = ask(&mut browser, &tool, &pkce, more).await;
        let page = consent_page(&mut browser, response).await;

        approve(&mut browser, &page).await;
    }

    for more in [first, second] {
        let answer = ask(&mut browser, &tool, &pkce, &more).await;

        assert!(common::location_query(&answer).contains_key("code"));
    }
}

async fn clients_that_nobody_agreed_to_never_fill_the_store(_: common::App) {
    let (app, _directory) = common::App::private().await;
    let used = Tool::start().await;

    tokens(&app, &used, &[]).await;

    // As if strangers had made them up, one after the other, after that login.
    let insert = "WITH RECURSIVE made (number) AS (
            SELECT 1 UNION ALL SELECT number + 1 FROM made WHERE number < ?1
        )
        INSERT INTO clients (id, name, kind, redirect_uris, scopes, grant_types, created_at,
            updated_at, last_used_at, document_expires_at)
        SELECT 'https://made.example.com/' || number, 'Made up', 'public', '', '', '',
            ?2, ?2, ?2 + number, ?2 FROM made";
    let made = document::MOST_UNUSED + 20;
    let now = store::now() - 86_400;

    app.store
        .client()
        .execute(insert, hiqlite::params!(made, now))
        .await
        .unwrap();

    let newest = Tool::start().await;
    let mut browser = browser(&app).await;

    ask(&mut browser, &newest, &common::pkce(), &[]).await;

    let ids = "SELECT id FROM clients WHERE document_expires_at IS NOT NULL";
    let left = app.store.client().query_raw(ids, hiqlite::params!()).await;
    let expected = usize::try_from(document::MOST_UNUSED).unwrap() + 1;

    assert_eq!(left.unwrap().len(), expected);

    for (id, stays) in [
        (used.id.as_str(), true),
        (newest.id.as_str(), true),
        ("https://made.example.com/1", false),
    ] {
        let found = client::find(&app.store, id).await.unwrap();

        assert_eq!(found.is_some(), stays, "{id}");
    }
}

async fn closed_api_is_refused_and_closing_it_ends_the_logins(app: common::App) {
    let tool = Tool::start().await;
    let closed = api(&app, false).await;
    let mut browser = browser(&app).await;
    let pkce = common::pkce();
    let more = [("scope", ""), ("resource", closed.identifier.as_str())];
    let answer = ask(&mut browser, &tool, &pkce, &more).await;

    assert_eq!(common::location_query(&answer)["error"], "invalid_target");

    let more = [("scope", closed.scopes[0].name.as_str())];
    let answer = ask(&mut browser, &tool, &pkce, &more).await;

    assert_eq!(common::location_query(&answer)["error"], "invalid_scope");

    let open = api(&app, true).await;
    let given = tokens(&app, &tool, &[("scope", open.scopes[0].name.as_str())]).await;
    let changes = resource::Changes {
        allows_unregistered: Some(false),
        ..resource::Changes::default()
    };

    resource::update(&app.store, &open.id, &changes, store::now())
        .await
        .unwrap();

    let refused = refresh(&app, &tool, &given).await;

    assert_eq!(common::json(refused).await["error"], "invalid_grant");
}

async fn documents_that_break_a_rule_send_nobody_anywhere(app: common::App) {
    let tool = Tool::start().await;
    let mut browser = browser(&app).await;
    let pkce = common::pkce();
    let broken = [
        json!({ "client_id": "https://other.example.com/client.json" }),
        json!({ "client_secret": "not a secret" }),
        json!({ "token_endpoint_auth_method": "client_secret_basic" }),
        json!({ "token_endpoint_auth_method": "private_key_jwt" }),
        json!({ "redirect_uris": [] }),
        json!({ "redirect_uris": ["notebook://callback", "http://app.example.com/"] }),
        json!({ "grant_types": ["client_credentials"] }),
        json!({ "response_types": ["token"] }),
    ];

    for more in broken {
        tool.describe(&more);

        let response = ask(&mut browser, &tool, &pkce, &[]).await;
        let page = stopped(response, http::StatusCode::BAD_REQUEST).await;

        assert_eq!(page["title"], "This app cannot be used yet", "{more}");
    }

    "<html>".clone_into(&mut tool.served.lock().unwrap().body);
    stopped(
        ask(&mut browser, &tool, &pkce, &[]).await,
        http::StatusCode::BAD_REQUEST,
    )
    .await;

    // Nothing of it was kept.
    assert!(client::find(&app.store, &tool.id).await.unwrap().is_none());

    // The address of the answer has to be one of the document.
    tool.describe(&json!({}));

    let elsewhere = [("redirect_uri", "https://evil.example.com/")];
    let response = ask(&mut browser, &tool, &pkce, &elsewhere).await;

    stopped(response, http::StatusCode::BAD_REQUEST).await;
}

async fn documents_that_cannot_be_read_send_nobody_anywhere(app: common::App) {
    let good = Tool::start().await;
    let tool = Tool::start().await;
    let mut browser = browser(&app).await;
    let pkce = common::pkce();
    let statuses = [
        http::StatusCode::NOT_FOUND,
        http::StatusCode::CREATED,
        http::StatusCode::FOUND,
        http::StatusCode::INTERNAL_SERVER_ERROR,
    ];

    tool.served.lock().unwrap().location = Some(good.id.clone());

    for status in statuses {
        tool.served.lock().unwrap().status = status;

        let response = ask(&mut browser, &tool, &pkce, &[]).await;

        stopped(response, http::StatusCode::BAD_GATEWAY).await;
    }

    // The redirect was not followed.
    assert_eq!(good.reads(), 0);

    tool.served.lock().unwrap().status = http::StatusCode::OK;
    tool.describe(&json!({ "client_name": "x".repeat(6000) }));

    let response = ask(&mut browser, &tool, &pkce, &[]).await;

    stopped(response, http::StatusCode::BAD_GATEWAY).await;
}

async fn hosts_that_are_not_accepted_are_never_called(app: common::App) {
    let tool = Tool::start().await;
    let network = common::LOOPBACK.parse().unwrap();
    let router = app.router_with(|builder| {
        builder
            .outbound_network(network)
            .client_host("tool.example.com")
    });
    let url = common::authorize_url(&tool.id, "x", &[("redirect_uri", LOCAL)]);

    stopped(
        common::get(&router, &url).await,
        http::StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(tool.reads(), 0);

    // It is off without the setting, and the metadata does not mention it.
    let router = app.router();
    let metadata =
        common::json(common::get(&router, "/.well-known/openid-configuration").await).await;

    stopped(
        common::get(&router, &url).await,
        http::StatusCode::BAD_REQUEST,
    )
    .await;
    assert!(metadata["client_id_metadata_document_supported"].is_null());

    // A second spelling of an address is another client, so only the plain one is accepted.
    let router = app.router_with(accepting);

    for address in [
        tool.id.replace("/x", "/a/../x"),
        format!("{}#part", tool.id),
        tool.id.replace("http://", "http://user@"),
        tool.id.replace("http://", "HTTP://"),
        format!("{}/", tool.id.rsplit_once('/').unwrap().0),
        format!("{}/a/../b.json", tool.id.rsplit_once('/').unwrap().0),
    ] {
        if address == tool.id {
            continue;
        }

        let url = common::authorize_url(&address, "x", &[("redirect_uri", LOCAL)]);
        let response = common::get(&router, &url).await;

        assert_eq!(
            response.status(),
            http::StatusCode::BAD_REQUEST,
            "{address}"
        );
    }

    assert_eq!(tool.reads(), 0);
}

/// A network that the settings open is for the hosts that they name. `*` does not reach it.
async fn any_host_means_public_ones_with_https(app: common::App) {
    let tool = Tool::start().await;
    let network = common::LOOPBACK.parse().unwrap();
    let router = app.router_with(|builder| builder.outbound_network(network).client_host("*"));
    let url = common::authorize_url(&tool.id, "x", &[("redirect_uri", LOCAL)]);

    stopped(
        common::get(&router, &url).await,
        http::StatusCode::BAD_REQUEST,
    )
    .await;

    let hidden = tool.id.replace("http://", "https://");
    let url = common::authorize_url(&hidden, "x", &[("redirect_uri", LOCAL)]);

    stopped(
        common::get(&router, &url).await,
        http::StatusCode::BAD_GATEWAY,
    )
    .await;
    assert_eq!(tool.reads(), 0);
}

async fn taking_a_host_out_ends_its_clients(app: common::App) {
    let tool = Tool::start().await;
    let given = tokens(&app, &tool, &[]).await;
    let fields = [
        ("grant_type", "refresh_token"),
        ("client_id", tool.id.as_str()),
        ("refresh_token", given["refresh_token"].as_str().unwrap()),
    ];
    let auth = common::ClientAuth::Form;
    let refused = common::post_form(&app.router(), "/oauth/token", &auth, &fields).await;

    assert_eq!(common::json(refused).await["error"], "invalid_client");
    assert_eq!(
        refresh(&app, &tool, &given).await.status(),
        http::StatusCode::OK
    );
}

/// Makes the document of a client old enough to be read again.
async fn expire(app: &common::App, tool: &Tool) {
    let update = "UPDATE clients SET document_expires_at = 0 WHERE id = $1";
    let updated = app
        .store
        .client()
        .execute(update, hiqlite::params!(tool.id.clone()))
        .await;

    assert_eq!(updated.unwrap(), 1);
}

async fn document_is_kept_and_a_client_outlives_its_server(app: common::App) {
    let tool = Tool::start().await;
    let mut browser = browser(&app).await;
    let pkce = common::pkce();

    for _ in 0..3 {
        let response = ask(&mut browser, &tool, &pkce, &[]).await;

        consent_page(&mut browser, response).await;
    }

    assert_eq!(tool.reads(), 1);

    expire(&app, &tool).await;
    tool.served.lock().unwrap().status = http::StatusCode::BAD_GATEWAY;

    for _ in 0..3 {
        let response = ask(&mut browser, &tool, &pkce, &[]).await;

        consent_page(&mut browser, response).await;
    }

    assert_eq!(tool.reads(), 2);

    // A server that says there is no such document takes the client back.
    expire(&app, &tool).await;
    tool.served.lock().unwrap().status = http::StatusCode::NOT_FOUND;

    let response = ask(&mut browser, &tool, &pkce, &[]).await;

    stopped(response, http::StatusCode::BAD_GATEWAY).await;
}

async fn new_redirect_address_asks_everybody_again(app: common::App) {
    let tool = Tool::start().await;
    let mut browser = browser(&app).await;
    let pkce = common::pkce();
    let response = ask(&mut browser, &tool, &pkce, &[]).await;
    let page = consent_page(&mut browser, response).await;

    approve(&mut browser, &page).await;

    // Another name alone asks nobody.
    tool.describe(&json!({ "client_name": "Notebook 2" }));
    expire(&app, &tool).await;

    let response = ask(&mut browser, &tool, &pkce, &[]).await;

    assert!(common::location_query(&response).contains_key("code"));

    tool.describe(&json!({ "redirect_uris": [LOCAL, "https://new.example.com/"] }));
    expire(&app, &tool).await;

    let response = ask(&mut browser, &tool, &pkce, &[]).await;

    consent_page(&mut browser, response).await;
}

async fn unknown_client_never_gets_the_scopes_of_the_company(_: common::App) {
    // An attribute of `profile` would show up in the other tests.
    let (app, _directory) = common::App::private().await;
    let tool = Tool::start().await;
    let name = "department".to_owned();
    let draft = identity::attribute::Draft {
        name: name.clone(),
        description: "Know your department".to_owned(),
        with_profile: true,
    };

    identity::attribute::create(&app.store, &draft, store::now())
        .await
        .unwrap();

    let mut browser = browser(&app).await;
    let pkce = common::pkce();

    for scope in ["groups", "identity:manage", "identity:account", &name] {
        let scope = format!("openid {scope}");
        let answer = ask(&mut browser, &tool, &pkce, &[("scope", &scope)]).await;

        assert_eq!(common::location_query(&answer)["error"], "invalid_scope");
    }

    // With `profile` an attribute goes along, but not to an app that nobody knows.
    let response = ask(&mut browser, &tool, &pkce, &[("scope", "openid profile")]).await;
    let page = common::page_data(&consent_page(&mut browser, response).await);

    assert_eq!(
        page["scopes"],
        json!(["Know that it is you", "See your name"])
    );
}

async fn consent_page_says_where_the_answer_goes(app: common::App) {
    let tool = Tool::start().await;
    let mut browser = browser(&app).await;
    let pkce = common::pkce();

    tool.describe(&json!({
        "client_name": "Your bank",
        "redirect_uris": [LOCAL, "https://tool.example.com/callback"],
    }));

    let response = ask(&mut browser, &tool, &pkce, &[]).await;
    let page = common::page_data(&consent_page(&mut browser, response).await);

    assert_eq!(page["client"], "Your bank");
    assert_eq!(
        page["unknown"],
        json!({ "host": "127.0.0.1", "goes_to": null })
    );

    let away = [("redirect_uri", "https://tool.example.com/callback")];
    let response = ask(&mut browser, &tool, &pkce, &away).await;
    let page = common::page_data(&consent_page(&mut browser, response).await);

    assert_eq!(page["unknown"]["goes_to"], "tool.example.com");
}

async fn administrator_blocks_one_and_changes_nothing_it_says(app: common::App) {
    let tool = Tool::start().await;
    let given = tokens(&app, &tool, &[]).await;
    let manager = common::manager(&app).await;
    let path = format!("/clients/{}", common::percent_encode(&tool.id));
    let seen = manager.get(&path).await;

    assert_eq!(seen["registered"], false);
    assert_eq!(seen["trusted"], false);

    for change in [
        json!({ "trusted": true }),
        json!({ "name": "Ours" }),
        json!({ "redirect_uris": ["https://evil.example.com/"] }),
        json!({ "scopes": ["groups"] }),
    ] {
        let answer = manager.send("PATCH", &path, change).await;

        assert_eq!(answer.status(), http::StatusCode::CONFLICT);
    }

    let blocked = manager.send("PATCH", &path, json!({ "groups": [] })).await;

    assert_eq!(blocked.status(), http::StatusCode::OK);
    assert_ne!(
        refresh(&app, &tool, &given).await.status(),
        http::StatusCode::OK
    );

    // It stays blocked when its document is read again.
    expire(&app, &tool).await;

    let mut browser = browser(&app).await;
    let response = ask(&mut browser, &tool, &common::pkce(), &[]).await;

    stopped(response, http::StatusCode::FORBIDDEN).await;

    let kept = client::find(&app.store, &tool.id).await.unwrap().unwrap();

    assert_eq!(kept.groups, Some(Vec::new()));

    // Each list has only its own.
    let after = common::percent_encode(&tool.id[..tool.id.len() - 1]);
    let list = |registered| format!("/clients?registered={registered}&limit=1&after={after}");
    let others = manager.get(&list(false)).await;
    let registered = manager.get(&list(true)).await;

    assert_eq!(others["data"][0]["id"], tool.id);
    assert_ne!(registered["data"][0]["id"], tool.id);
}

async fn one_address_only_has_so_many_documents_read(app: common::App) {
    let tool = Tool::start().await;
    let router = app.router_with(accepting);
    let base = tool.id.rsplit_once('/').unwrap().0;
    let peer = std::net::SocketAddr::from(([192, 0, 2, 7], 50_000));
    let mut limited = 0;

    for turn in 0..25 {
        let address = format!("{base}/{turn}.json");
        let url = common::authorize_url(&address, "x", &[("redirect_uri", LOCAL)]);
        let request = http::Request::get(url)
            .extension(axum::extract::ConnectInfo(peer))
            .body(axum::body::Body::empty())
            .unwrap();
        let response = common::send(&router, request).await;

        limited += usize::from(response.status() == http::StatusCode::TOO_MANY_REQUESTS);
    }

    // One may be let through again while the test runs.
    assert!((4..=5).contains(&limited), "{limited}");
    assert_eq!(tool.reads(), 25 - limited);
}

async fn forgotten_when_nobody_uses_it_unless_an_administrator_changed_it(_: common::App) {
    let (app, _directory) = common::App::private().await;
    let unused = Tool::start().await;
    let blocked = Tool::start().await;
    let settings = common::settings("unused").build().unwrap();
    let ninety_days = 90 * 86_400;

    tokens(&app, &unused, &[]).await;
    tokens(&app, &blocked, &[]).await;

    let changes = client::Changes {
        groups: identity::change::Field::Set(Vec::new()),
        ..client::Changes::default()
    };

    client::update(&app.store, &blocked.id, &changes, store::now())
        .await
        .unwrap();

    let registered = common::web_client(&app.store).await;
    let early = cleanup::run_once(&app.store, &settings, store::now() + ninety_days - 600)
        .await
        .unwrap();
    let late = cleanup::run_once(&app.store, &settings, store::now() + ninety_days)
        .await
        .unwrap();

    assert_eq!((early.clients, late.clients), (0, 1));

    for (id, stays) in [
        (&unused.id, false),
        (&blocked.id, true),
        (&registered.client.id, true),
    ] {
        let found = client::find(&app.store, id).await.unwrap();

        assert_eq!(found.is_some(), stays);
    }
}
