//! The authorization endpoint: what it accepts, where it sends its answers, and the way
//! through the login page.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a harness test is a test: its name is its documentation, and it panics to fail"
)]

use axum::http;
use identity::client;
use identity::grant;
use identity::session;
use identity::store;
use identity::user;

use crate::common;

crate::harness![
    signed_in_user_goes_back_with_a_code,
    code_carries_what_the_request_asked_for,
    post_is_answered_like_get,
    unknown_client_gets_our_page_and_no_redirect,
    unregistered_redirect_uri_gets_our_page_and_no_redirect,
    repeated_client_or_redirect_uri_gets_our_page,
    missing_challenge_is_refused,
    plain_challenge_method_is_refused,
    malformed_challenge_is_refused,
    response_type_token_is_refused,
    missing_response_type_is_refused,
    scope_without_openid_is_refused,
    scope_that_is_not_registered_is_refused,
    repeated_parameter_is_refused,
    request_objects_are_refused,
    other_response_modes_are_refused,
    bad_prompt_and_max_age_are_refused,
    client_without_the_code_grant_is_refused,
    every_redirect_carries_the_issuer_and_the_state,
    prompt_none_without_a_session_says_login_required,
    prompt_none_with_a_session_answers_at_once,
    browser_without_a_session_goes_to_the_login_page_and_back,
    prompt_login_signs_in_again,
    max_age_older_than_the_login_signs_in_again,
    disabled_user_must_sign_in_again,
    endpoint_sends_no_cors_headers,
    redirect_keeps_the_query_of_the_registered_address,
];

/// A client, a browser that is signed in, and a PKCE pair.
struct Scene {
    client: client::Client,
    browser: common::Browser,
    person: common::Person,
    pkce: common::Pkce,
}

async fn scene(app: &common::App) -> Scene {
    let client = common::web_client(&app.store).await.client;
    let (browser, person) = common::signed_in_browser(app).await;

    Scene {
        client,
        browser,
        person,
        pkce: common::pkce(),
    }
}

/// Sends a login request with the signed-in browser of a scene.
async fn ask(scene: &mut Scene, more: &[(&str, &str)]) -> http::Response<axum::body::Body> {
    let url = common::authorize_url(&scene.client.id, &scene.pkce.challenge, more);

    scene.browser.get(&url).await
}

/// Asserts that a response sends the browser back to the client with an error.
fn assert_refused(response: &http::Response<axum::body::Body>, error: &str) {
    assert_eq!(response.status(), http::StatusCode::FOUND);

    let location = response.headers()["location"].to_str().unwrap();
    let answer = common::location_query(response);

    assert!(
        location.starts_with("https://app.example.com/callback?"),
        "{location}"
    );
    assert_eq!(answer["error"], error, "{location}");
    assert_eq!(answer["iss"], "http://localhost:8080");
    assert_ne!(answer["error_description"], "");
    assert!(!answer.contains_key("code"));
}

/// Asserts that a response is our own error page and sends the browser nowhere.
async fn assert_our_page(response: http::Response<axum::body::Body>) {
    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
    assert!(response.headers().get("location").is_none());
    assert!(
        common::text(response)
            .await
            .contains("This sign-in request is not valid")
    );
}

async fn signed_in_user_goes_back_with_a_code(app: common::App) {
    let mut scene = scene(&app).await;
    let response = ask(&mut scene, &[]).await;

    assert_eq!(response.status(), http::StatusCode::FOUND);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["referrer-policy"], "same-origin");

    let location = response.headers()["location"].to_str().unwrap();
    let answer = common::location_query(&response);

    assert!(
        location.starts_with("https://app.example.com/callback?code="),
        "{location}"
    );
    assert_eq!(answer["state"], "af0ifjsldkj");
    assert_eq!(answer["iss"], "http://localhost:8080");
    assert_eq!(answer["code"].len(), identity::secret::TOKEN_LENGTH);
    assert_eq!(answer.len(), 3);
}

async fn code_carries_what_the_request_asked_for(app: common::App) {
    let mut scene = scene(&app).await;
    let more = [
        ("scope", "openid email  openid profile"),
        ("nonce", "n-0S6_WzA2Mj"),
    ];
    let response = ask(&mut scene, &more).await;
    let code = common::location_query(&response)["code"].clone();
    let outcome = grant::redeem_code(&app.store, &code, &scene.client.id, store::now())
        .await
        .unwrap();

    let grant::Redemption::Redeemed(granted) = outcome else {
        panic!("the code was not redeemed: {outcome:?}");
    };

    let settings = common::settings("unused").build().unwrap();
    let token = scene.browser.cookie("identity").unwrap();
    let current = session::find(&app.store, &settings, token, store::now())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(granted.user_id, scene.person.user.id);
    assert_eq!(granted.session_id, current.id);
    assert_eq!(granted.redirect_uri, common::REDIRECT_URI);
    assert_eq!(granted.scope, "openid email profile");
    assert_eq!(granted.nonce.as_deref(), Some("n-0S6_WzA2Mj"));
    assert!(granted.verifies(&scene.pkce.verifier));
}

async fn post_is_answered_like_get(app: common::App) {
    let mut scene = scene(&app).await;
    let fields = [
        ("response_type", "code"),
        ("client_id", scene.client.id.as_str()),
        ("redirect_uri", common::REDIRECT_URI),
        ("scope", "openid"),
        ("state", "from a form"),
        ("code_challenge", scene.pkce.challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    // A form on the site of the client posts here, with the origin of that site.
    let response = scene
        .browser
        .post_from("/oauth/authorize", Some("https://app.example.com"), &fields)
        .await;
    let answer = common::location_query(&response);

    assert_eq!(response.status(), http::StatusCode::FOUND);
    assert_eq!(answer["state"], "from a form");
    assert!(answer.contains_key("code"));
}

async fn unknown_client_gets_our_page_and_no_redirect(app: common::App) {
    let mut scene = scene(&app).await;

    for client_id in ["no-such-client", ""] {
        assert_our_page(ask(&mut scene, &[("client_id", client_id)]).await).await;
    }
}

async fn unregistered_redirect_uri_gets_our_page_and_no_redirect(app: common::App) {
    let mut scene = scene(&app).await;

    for redirect_uri in [
        "",
        "https://evil.example.com/callback",
        "https://app.example.com/callback/more",
        "https://app.example.com/callback?next=https://evil.example.com",
        "https://app.example.com:8443/callback",
        "http://app.example.com/callback",
    ] {
        // Even a request that is broken in other ways is not sent to an address we do
        // not know.
        let more = [("redirect_uri", redirect_uri), ("response_type", "token")];

        assert_our_page(ask(&mut scene, &more).await).await;
    }
}

async fn repeated_client_or_redirect_uri_gets_our_page(app: common::App) {
    let mut scene = scene(&app).await;
    let url = common::authorize_url(&scene.client.id, &scene.pkce.challenge, &[]);
    let two_addresses = format!("{url}&redirect_uri=https%3A%2F%2Fevil.example.com%2F");
    let two_clients = format!("{url}&client_id=another");

    assert_our_page(scene.browser.get(&two_addresses).await).await;
    assert_our_page(scene.browser.get(&two_clients).await).await;
}

async fn missing_challenge_is_refused(app: common::App) {
    let mut scene = scene(&app).await;
    let response = ask(
        &mut scene,
        &[("code_challenge", ""), ("code_challenge_method", "")],
    )
    .await;

    assert_refused(&response, "invalid_request");
}

async fn plain_challenge_method_is_refused(app: common::App) {
    let mut scene = scene(&app).await;

    // A missing method means `plain` in RFC 7636, so it is refused like `plain` itself.
    for method in ["plain", "", "s256", "S512"] {
        let response = ask(&mut scene, &[("code_challenge_method", method)]).await;

        assert_refused(&response, "invalid_request");
    }
}

async fn malformed_challenge_is_refused(app: common::App) {
    let mut scene = scene(&app).await;

    for challenge in [
        "short",
        "has spaces in it and is as long as a real challenge",
    ] {
        let response = ask(&mut scene, &[("code_challenge", challenge)]).await;

        assert_refused(&response, "invalid_request");
    }
}

async fn response_type_token_is_refused(app: common::App) {
    let mut scene = scene(&app).await;

    for response_type in ["token", "id_token", "code token", "code id_token", "none"] {
        let response = ask(&mut scene, &[("response_type", response_type)]).await;

        assert_refused(&response, "unsupported_response_type");
    }
}

async fn missing_response_type_is_refused(app: common::App) {
    let mut scene = scene(&app).await;
    let response = ask(&mut scene, &[("response_type", "")]).await;

    assert_refused(&response, "invalid_request");
}

async fn scope_without_openid_is_refused(app: common::App) {
    let mut scene = scene(&app).await;

    for scope in ["", "email", "profile email"] {
        let response = ask(&mut scene, &[("scope", scope)]).await;

        assert_refused(&response, "invalid_scope");
    }
}

async fn scope_that_is_not_registered_is_refused(app: common::App) {
    let mut scene = scene(&app).await;

    // The test client is registered for the OIDC scopes, and not for the API.
    for scope in ["openid identity:manage", "openid unknown"] {
        let response = ask(&mut scene, &[("scope", scope)]).await;

        assert_refused(&response, "invalid_scope");
    }
}

async fn repeated_parameter_is_refused(app: common::App) {
    let mut scene = scene(&app).await;
    let url = common::authorize_url(&scene.client.id, &scene.pkce.challenge, &[]);
    let two_scopes = scene
        .browser
        .get(&format!("{url}&scope=openid+email"))
        .await;
    let two_states = scene.browser.get(&format!("{url}&state=another")).await;

    assert_refused(&two_scopes, "invalid_request");
    assert_refused(&two_states, "invalid_request");
    // With two states there is no telling which one the client expects back.
    assert!(!common::location_query(&two_states).contains_key("state"));
}

async fn request_objects_are_refused(app: common::App) {
    let mut scene = scene(&app).await;
    let by_value = ask(&mut scene, &[("request", "eyJhbGciOiJub25lIn0.e30.")]).await;
    let by_reference = ask(
        &mut scene,
        &[("request_uri", "https://app.example.com/request")],
    )
    .await;

    assert_refused(&by_value, "request_not_supported");
    assert_refused(&by_reference, "request_uri_not_supported");
}

async fn other_response_modes_are_refused(app: common::App) {
    let mut scene = scene(&app).await;

    for mode in ["fragment", "form_post"] {
        assert_refused(
            &ask(&mut scene, &[("response_mode", mode)]).await,
            "invalid_request",
        );
    }

    let response = ask(&mut scene, &[("response_mode", "query")]).await;

    assert!(common::location_query(&response).contains_key("code"));
}

async fn bad_prompt_and_max_age_are_refused(app: common::App) {
    let mut scene = scene(&app).await;

    for more in [
        ("prompt", "none login"),
        ("prompt", "sometimes"),
        ("max_age", "-1"),
        ("max_age", "soon"),
    ] {
        assert_refused(&ask(&mut scene, &[more]).await, "invalid_request");
    }

    let too_long = "n".repeat(513);

    assert_refused(
        &ask(&mut scene, &[("nonce", too_long.as_str())]).await,
        "invalid_request",
    );
}

async fn client_without_the_code_grant_is_refused(app: common::App) {
    let mut scene = scene(&app).await;
    let changes = client::Changes {
        grants: Some(vec![client::Grant::ClientCredentials]),
        ..client::Changes::default()
    };

    client::update(&app.store, &scene.client.id, &changes, store::now())
        .await
        .unwrap()
        .unwrap();

    assert_refused(&ask(&mut scene, &[]).await, "unauthorized_client");
}

async fn every_redirect_carries_the_issuer_and_the_state(app: common::App) {
    let mut scene = scene(&app).await;
    let state = "a state & with = odd/characters?";
    let accepted = ask(&mut scene, &[("state", state)]).await;
    let refused = ask(&mut scene, &[("state", state), ("response_type", "token")]).await;
    let without_state = ask(&mut scene, &[("state", ""), ("response_type", "token")]).await;

    for response in [&accepted, &refused] {
        let answer = common::location_query(response);

        assert_eq!(answer["iss"], "http://localhost:8080");
        assert_eq!(answer["state"], state);
    }

    let answer = common::location_query(&without_state);

    assert_eq!(answer["iss"], "http://localhost:8080");
    assert!(!answer.contains_key("state"));
}

async fn prompt_none_without_a_session_says_login_required(app: common::App) {
    let scene = scene(&app).await;
    let mut anonymous = common::Browser::new(app.router());
    let url = common::authorize_url(
        &scene.client.id,
        &scene.pkce.challenge,
        &[("prompt", "none")],
    );
    let response = anonymous.get(&url).await;

    assert_refused(&response, "login_required");
    assert_eq!(common::location_query(&response)["state"], "af0ifjsldkj");
}

async fn prompt_none_with_a_session_answers_at_once(app: common::App) {
    let mut scene = scene(&app).await;
    let response = ask(&mut scene, &[("prompt", "none")]).await;
    let too_old = ask(&mut scene, &[("prompt", "none"), ("max_age", "0")]).await;

    assert!(common::location_query(&response).contains_key("code"));

    // The session of the scene started this second, so only a later request finds it
    // older than zero seconds. Either answer is right, and neither shows a page.
    assert_eq!(too_old.status(), http::StatusCode::FOUND);
    assert!(
        too_old.headers()["location"]
            .to_str()
            .unwrap()
            .starts_with(common::REDIRECT_URI)
    );
}

async fn browser_without_a_session_goes_to_the_login_page_and_back(app: common::App) {
    let client = common::web_client(&app.store).await.client;
    let person = common::person(&app.store).await;
    let pkce = common::pkce();
    let mut browser = common::Browser::new(app.router());
    let url = common::authorize_url(&client.id, &pkce.challenge, &[("nonce", "n-0S6_WzA2Mj")]);

    // 1. The client sends the browser here, and nobody is signed in.
    let first = browser.get(&url).await;
    let login_url = first.headers()["location"].to_str().unwrap().to_owned();

    assert_eq!(first.status(), http::StatusCode::FOUND);
    assert!(
        login_url.starts_with("/login?reauth=1&return_to=%2Foauth%2Fauthorize%3F"),
        "{login_url}"
    );

    // 2. The login page keeps the request in its form.
    let form = common::text(browser.get(&login_url).await).await;
    let csrf = common::hidden_field(&form, "csrf");
    let return_to = common::hidden_field(&form, "return_to");

    assert!(return_to.starts_with("/oauth/authorize?response_type=code&client_id="));

    // 3. The form answers with a page that sends the browser on, not with a redirect.
    let fields = [
        ("csrf", csrf.as_str()),
        ("email", person.user.email.as_str()),
        ("password", person.password.as_str()),
        ("return_to", return_to.as_str()),
    ];
    let signed_in = browser.post("/login", &fields).await;

    assert_eq!(signed_in.status(), http::StatusCode::OK);
    assert!(signed_in.headers().get("location").is_none());
    assert!(browser.cookie("identity").is_some());

    let next = common::forward_target(&common::text(signed_in).await);

    assert_eq!(next, return_to);

    // 4. Back at the request, the browser now gets its code.
    let last = browser.get(&next).await;
    let answer = common::location_query(&last);
    let outcome = grant::redeem_code(&app.store, &answer["code"], &client.id, store::now())
        .await
        .unwrap();

    let grant::Redemption::Redeemed(granted) = outcome else {
        panic!("the code was not redeemed: {outcome:?}");
    };

    assert_eq!(answer["state"], "af0ifjsldkj");
    assert_eq!(granted.user_id, person.user.id);
    assert_eq!(granted.nonce.as_deref(), Some("n-0S6_WzA2Mj"));
    assert!(granted.verifies(&pkce.verifier));
}

async fn prompt_login_signs_in_again(app: common::App) {
    let mut scene = scene(&app).await;

    for prompt in ["login", "select_account", "login consent"] {
        let response = ask(&mut scene, &[("prompt", prompt)]).await;
        let location = response.headers()["location"].to_str().unwrap().to_owned();

        assert!(
            location.starts_with("/login?reauth=1&return_to="),
            "{location}"
        );

        // The way back does not ask for a login again, or it would never end.
        let return_to = common::location_query(&response)["return_to"].clone();

        assert!(return_to.starts_with("/oauth/authorize?"));
        assert!(!return_to.contains("prompt="), "{return_to}");

        // The login page shows its form although the browser is signed in.
        let page = scene.browser.get(&location).await;

        assert_eq!(page.status(), http::StatusCode::OK);
        assert_eq!(
            common::page_data(&common::text(page).await)["page"],
            "login"
        );
    }
}

async fn max_age_older_than_the_login_signs_in_again(app: common::App) {
    let client = common::web_client(&app.store).await.client;
    let person = common::person(&app.store).await;
    let settings = common::settings("unused").build().unwrap();
    let login = session::Login::new(person.user.id.clone(), ["pwd"]);
    let an_hour_ago = store::now() - 3600;
    let started = session::start(&app.store, &settings, &login, an_hour_ago)
        .await
        .unwrap();
    let mut browser = common::Browser::new(app.router());
    let pkce = common::pkce();

    browser.set_cookie("identity", started.token.expose());

    let recent_enough = browser
        .get(&common::authorize_url(
            &client.id,
            &pkce.challenge,
            &[("max_age", "7200")],
        ))
        .await;
    let too_old = browser
        .get(&common::authorize_url(
            &client.id,
            &pkce.challenge,
            &[("max_age", "600")],
        ))
        .await;
    let location = too_old.headers()["location"].to_str().unwrap();

    assert!(common::location_query(&recent_enough).contains_key("code"));
    assert!(
        location.starts_with("/login?reauth=1&return_to="),
        "{location}"
    );
    assert!(!common::location_query(&too_old)["return_to"].contains("max_age"));
}

async fn disabled_user_must_sign_in_again(app: common::App) {
    let mut scene = scene(&app).await;

    user::set_disabled(&app.store, &scene.person.user.id, true, store::now())
        .await
        .unwrap();

    let response = ask(&mut scene, &[]).await;
    let silent = ask(&mut scene, &[("prompt", "none")]).await;

    assert!(
        response.headers()["location"]
            .to_str()
            .unwrap()
            .starts_with("/login?")
    );
    assert_refused(&silent, "login_required");
}

async fn endpoint_sends_no_cors_headers(app: common::App) {
    let scene = scene(&app).await;
    let url = common::authorize_url(&scene.client.id, &scene.pkce.challenge, &[]);

    for method in [http::Method::GET, http::Method::OPTIONS] {
        let request = http::Request::builder()
            .method(method)
            .uri(&url)
            .header(http::header::ORIGIN, "https://app.example.com")
            .header("access-control-request-method", "GET")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = common::send(&app.router(), request).await;
        let cors: Vec<&str> = response
            .headers()
            .keys()
            .map(http::HeaderName::as_str)
            .filter(|name| name.starts_with("access-control-"))
            .collect();

        assert_eq!(cors, Vec::<&str>::new());
    }
}

async fn redirect_keeps_the_query_of_the_registered_address(app: common::App) {
    let registered = "https://app.example.com/callback?tenant=a%20b";
    let draft = client::Draft::new("Tenant app", client::Kind::Public)
        .trusted(true)
        .redirect_uri(registered)
        .scope("openid")
        .grant(client::Grant::AuthorizationCode);
    let client = client::create(&app.store, &draft, store::now())
        .await
        .unwrap()
        .client;
    let (mut browser, _) = common::signed_in_browser(&app).await;
    let pkce = common::pkce();
    let url = common::authorize_url(&client.id, &pkce.challenge, &[("redirect_uri", registered)]);
    let response = browser.get(&url).await;
    let location = response.headers()["location"].to_str().unwrap();
    let answer = common::location_query(&response);

    assert!(
        location.starts_with("https://app.example.com/callback?tenant=a%20b&code="),
        "{location}"
    );
    assert_eq!(answer["tenant"], "a b");
    assert_eq!(answer["iss"], "http://localhost:8080");
}
