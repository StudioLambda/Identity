//! Helpers shared by the test targets.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "each test target uses only part of this file, and helpers panic to fail the test"
)]

use std::collections::HashMap;
use std::time::Duration;
use std::time::Instant;

use axum::body::Body;
use axum::http;
use identity::client;
use identity::config;
use identity::key;
use identity::passkey;
use identity::password;
use identity::server;
use identity::session;
use identity::store;
use identity::totp;
use identity::user;
use tower::ServiceExt;

pub mod authenticator;
pub mod cluster;
pub mod contract;

/// How often [`poll`] checks its condition.
const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// A master key for tests, as the hexadecimal text the environment carries.
pub const MASTER_KEY_HEX: &str = "0707070707070707070707070707070707070707070707070707070707070707";

/// Returns a builder with test settings: a loopback issuer and a fixed master key.
pub fn settings(data_dir: impl Into<std::path::PathBuf>) -> config::Builder {
    let builder = config::Settings::builder(data_dir, "http://localhost:8080");

    builder
        .master_key(config::MasterKey::new([7; 32]))
        .password_cost(cheap_password_cost())
        .openapi(true)
}

/// The least work Argon2 accepts, so that a test that signs in takes no time.
pub fn cheap_password_cost() -> password::Cost {
    password::Cost::new(8, 1, 1).unwrap()
}

/// A user of a test, with the password it signs in with.
pub struct Person {
    /// The user as it was created.
    pub user: user::User,

    /// The password of the user.
    pub password: String,
}

/// Creates a user with a unique address and a password, hashed at the cheap cost.
pub async fn person(store: &store::Store) -> Person {
    let password = format!("a password for {}", unique());
    let draft = user::Draft::new(unique_email()).with_name("Ada Lovelace");
    let user = user::create(store, &draft, store::now()).await.unwrap();
    let hash = password::Hasher::new(cheap_password_cost())
        .hash(&password)
        .await
        .unwrap();

    user::set_password_hash(store, &user.id, &hash, store::now())
        .await
        .unwrap();

    Person { user, password }
}

/// The redirect address of the clients the tests register.
pub const REDIRECT_URI: &str = "https://app.example.com/callback";

/// Where the clients the tests register want the browser after a logout.
pub const POST_LOGOUT_URI: &str = "https://app.example.com/signed-out";

/// Registers a confidential web app that may use every scope and the code and refresh
/// grants, and returns it with its secret. It is trusted, so no login stops at the
/// consent page.
pub async fn web_client(store: &store::Store) -> client::Created {
    let draft = identity::oauth::SCOPES
        .iter()
        .fold(
            client::Draft::new("Test app", client::Kind::Confidential),
            |draft, scope| draft.scope(*scope),
        )
        .redirect_uri(REDIRECT_URI)
        .post_logout_redirect_uri(POST_LOGOUT_URI)
        .grant(client::Grant::AuthorizationCode)
        .grant(client::Grant::RefreshToken)
        .trusted(true);

    client::create(store, &draft, store::now()).await.unwrap()
}

/// Registers a public client for devices, which has to ask people for their consent.
pub async fn device_client(store: &store::Store) -> client::Client {
    let draft = client::Draft::new("Command line", client::Kind::Public)
        .scope("openid")
        .scope("email")
        .scope("groups")
        .grant(client::Grant::DeviceCode)
        .grant(client::Grant::RefreshToken);

    client::create(store, &draft, store::now())
        .await
        .unwrap()
        .client
}

/// Asks for the codes of a device, and returns the answer.
pub async fn device_codes(
    router: &axum::Router,
    client_id: &str,
    scope: &str,
) -> serde_json::Value {
    let fields = [("client_id", client_id), ("scope", scope)];
    let response = post_form(router, "/oauth/device", &ClientAuth::Form, &fields).await;

    assert_eq!(response.status(), http::StatusCode::OK);

    json(response).await
}

/// Asks whether somebody has approved a device, and returns the answer or the error.
pub async fn poll_device(
    router: &axum::Router,
    client_id: &str,
    device_code: &str,
) -> serde_json::Value {
    let fields = [
        ("grant_type", client::Grant::DeviceCode.as_str()),
        ("client_id", client_id),
        ("device_code", device_code),
    ];

    json(post_form(router, "/oauth/token", &ClientAuth::Form, &fields).await).await
}

/// Decides about the device with this code in a browser that is signed in.
pub async fn decide_device(
    browser: &mut Browser,
    user_code: &str,
    decision: &str,
) -> http::Response<Body> {
    let page = page_data(&text(browser.get("/device").await).await);
    let fields = [
        ("csrf", page["csrf"].as_str().unwrap()),
        ("user_code", user_code),
        ("decision", decision),
    ];

    browser.post("/device/decide", &fields).await
}

/// Starts a session for a user, as a login with a password does.
pub async fn session_of(store: &store::Store, user_id: &str) -> session::Started {
    session_with(store, user_id, &["pwd"]).await
}

/// Starts a session of a user who signed in with these methods.
pub async fn session_with(
    store: &store::Store,
    user_id: &str,
    methods: &[&str],
) -> session::Started {
    let settings = settings("unused").build().unwrap();
    let login = session::Login::new(user_id.to_owned(), methods.iter().copied());

    session::start(store, &settings, &login, store::now())
        .await
        .unwrap()
}

/// A PKCE verifier and the challenge that goes with it.
pub struct Pkce {
    /// The secret the client keeps until the token request.
    pub verifier: String,

    /// What the client sends with the login request.
    pub challenge: String,
}

/// Makes a new PKCE pair.
pub fn pkce() -> Pkce {
    let verifier = format!("verifier-{}-{}", unique(), "x".repeat(40));
    let challenge = identity::grant::challenge_of(&verifier);

    Pkce {
        verifier,
        challenge,
    }
}

/// Builds the address of a login request of a client, as the client would: the code flow
/// with PKCE, the scope `openid`, and whatever `more` adds or replaces. A value of `""`
/// leaves the parameter out.
pub fn authorize_url(client_id: &str, challenge: &str, more: &[(&str, &str)]) -> String {
    let mut pairs = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "openid"),
        ("state", "af0ifjsldkj"),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ];

    for (name, value) in more {
        pairs.retain(|(existing, _)| existing != name);
        pairs.push((name, value));
    }

    let query = pairs
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| format!("{name}={}", percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&");

    format!("/oauth/authorize?{query}")
}

/// The parameters in the query of a `Location` header.
pub fn location_query(
    response: &http::Response<Body>,
) -> std::collections::BTreeMap<String, String> {
    let location = response.headers()["location"].to_str().unwrap();
    let query = location.split_once('?').map_or("", |(_, query)| query);

    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (name.to_owned(), percent_decode(value)))
        .collect()
}

/// Decodes a form value: `+` is a space, and `%XX` is a byte.
pub fn percent_decode(value: &str) -> String {
    let mut bytes = Vec::new();
    let mut rest = value.as_bytes();

    while let Some((&first, tail)) = rest.split_first() {
        let escaped = (first == b'%' && tail.len() >= 2)
            .then(|| std::str::from_utf8(&tail[..2]).ok())
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());

        if let Some(byte) = escaped {
            bytes.push(byte);
            rest = &tail[2..];
        } else {
            bytes.push(if first == b'+' { b' ' } else { first });
            rest = tail;
        }
    }

    String::from_utf8(bytes).unwrap()
}

/// How a test client proves itself at the token endpoint.
pub enum ClientAuth<'a> {
    /// `client_secret_basic`: the id and the secret in the `Authorization` header.
    Basic(&'a str, &'a str),

    /// Nothing but what the form carries.
    Form,
}

/// Posts a form to a protocol endpoint, as a client does from its backend.
pub async fn post_form(
    router: &axum::Router,
    path: &str,
    auth: &ClientAuth<'_>,
    fields: &[(&str, &str)],
) -> http::Response<Body> {
    use base64::Engine;

    let encoded: Vec<String> = fields
        .iter()
        .map(|(name, value)| format!("{name}={}", percent_encode(value)))
        .collect();
    let mut request = http::Request::post(path).header(
        http::header::CONTENT_TYPE,
        "application/x-www-form-urlencoded",
    );

    if let ClientAuth::Basic(id, secret) = auth {
        let pair = format!("{}:{}", percent_encode(id), percent_encode(secret));
        let value = base64::engine::general_purpose::STANDARD.encode(pair);

        request = request.header(http::header::AUTHORIZATION, format!("Basic {value}"));
    }

    send(router, request.body(Body::from(encoded.join("&"))).unwrap()).await
}

/// Sends a login request with a signed-in browser and returns the code the client gets.
pub async fn code_for(
    browser: &mut Browser,
    client_id: &str,
    challenge: &str,
    more: &[(&str, &str)],
) -> String {
    let response = browser
        .get(&authorize_url(client_id, challenge, more))
        .await;
    let answer = location_query(&response);

    answer
        .get("code")
        .unwrap_or_else(|| panic!("no code: {answer:?}"))
        .clone()
}

/// A login that has reached its code: the client, its secret, the user, and the code.
pub struct Scene {
    /// The client that asked for the login.
    pub client: client::Client,

    /// The secret of the client, or nothing for a public one.
    pub secret: String,

    /// The user who is signed in.
    pub person: Person,

    /// The browser of the user, with its session cookie.
    pub browser: Browser,

    /// The PKCE pair of the login.
    pub pkce: Pkce,

    /// The code the client got back.
    pub code: String,
}

/// Registers a web client, signs a new user in, and brings a login to its code. `more`
/// adds to the login request or replaces parts of it.
pub async fn scene_with(app: &App, more: &[(&str, &str)]) -> Scene {
    let created = web_client(&app.store).await;
    let (mut browser, person) = signed_in_browser(app).await;
    let pkce = pkce();
    let code = code_for(&mut browser, &created.client.id, &pkce.challenge, more).await;

    Scene {
        client: created.client,
        secret: created.secret.unwrap().expose().to_owned(),
        person,
        browser,
        pkce,
        code,
    }
}

/// Sends a token request with the secret of the scene in the header.
pub async fn token_request(
    app: &App,
    scene: &Scene,
    fields: &[(&str, &str)],
) -> http::Response<Body> {
    let auth = ClientAuth::Basic(&scene.client.id, &scene.secret);

    post_form(&app.router(), "/oauth/token", &auth, fields).await
}

/// Trades the code of a scene for tokens and returns the answer as JSON.
pub async fn tokens_of(app: &App, scene: &Scene) -> serde_json::Value {
    let fields = [
        ("grant_type", "authorization_code"),
        ("code", scene.code.as_str()),
        ("redirect_uri", REDIRECT_URI),
        ("code_verifier", scene.pkce.verifier.as_str()),
    ];
    let response = token_request(app, scene, &fields).await;

    assert_eq!(response.status(), http::StatusCode::OK);

    json(response).await
}

/// A caller of the management API: the server, and the access token it calls with.
pub struct Api {
    /// The routes of the server.
    pub router: axum::Router,

    /// The access token.
    pub token: String,
}

impl Api {
    /// Sends a request with the token, and with a JSON body unless it is `Null`.
    pub async fn send(
        &self,
        method: &str,
        path: &str,
        body: serde_json::Value,
    ) -> http::Response<Body> {
        let request = http::Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"))
            .header("authorization", format!("Bearer {}", self.token))
            .header("content-type", "application/json");
        let body = match body {
            serde_json::Value::Null => Body::empty(),
            body => Body::from(body.to_string()),
        };

        send(&self.router, request.body(body).unwrap()).await
    }

    /// Reads a path that has to exist, and returns the JSON.
    pub async fn get(&self, path: &str) -> serde_json::Value {
        let response = self.send("GET", path, serde_json::Value::Null).await;

        assert_eq!(response.status(), http::StatusCode::OK, "GET {path}");

        json(response).await
    }

    /// Sends a request that has to fail, and returns the last part of the type of the
    /// problem and the problem itself.
    pub async fn problem(
        &self,
        method: &str,
        path: &str,
        body: serde_json::Value,
    ) -> (String, serde_json::Value) {
        problem_of(self.send(method, path, body).await).await
    }
}

/// Reads a problem of the management API: the last part of its type, and all of it.
pub async fn problem_of(response: http::Response<Body>) -> (String, serde_json::Value) {
    let status = response.status().as_u16();

    assert_eq!(
        response.headers()["content-type"],
        "application/problem+json"
    );

    let problem = json(response).await;
    let kind = problem["type"].as_str().unwrap();
    let name = kind.strip_prefix("urn:identity:problem:").unwrap();

    assert_eq!(problem["status"], status);

    (name.to_owned(), problem)
}

/// Registers a client that acts for itself and may use the management API.
pub async fn machine(store: &store::Store) -> client::Created {
    let draft = client::Draft::new("Provisioning", client::Kind::Confidential)
        .scope(identity::oauth::MANAGE_SCOPE)
        .scope(identity::oauth::ACCOUNT_SCOPE)
        .grant(client::Grant::ClientCredentials);

    client::create(store, &draft, store::now()).await.unwrap()
}

/// Registers a client that acts for itself, with every scope it may have, and returns it
/// as a caller of the management API.
pub async fn manager(app: &App) -> Api {
    let created = machine(&app.store).await;
    let router = app.router();
    let secret = created.secret.unwrap();
    let auth = ClientAuth::Basic(&created.client.id, secret.expose());
    let fields = [("grant_type", "client_credentials")];
    let response = post_form(&router, "/oauth/token", &auth, &fields).await;
    let token = json(response).await["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    Api { router, token }
}

/// The scopes the management console asks for.
pub const CONSOLE_SCOPE: &str = "openid profile email identity:account identity:manage";

/// Makes a user an administrator.
pub async fn join_admins(app: &App, user_id: &str) {
    user::add_member(&app.store, user::ADMINS, user_id, store::now())
        .await
        .unwrap();
}

/// Brings a login of a new user, through a client like the console, to its code. When
/// `is_admin` the user is an administrator, who signed in with a second factor.
pub async fn console_scene(app: &App, is_admin: bool) -> Scene {
    let methods: &[&str] = if is_admin {
        &["pwd", "otp", "mfa"]
    } else {
        &["pwd"]
    };

    console_scene_with(app, is_admin, methods).await
}

/// Like [`console_scene`], for a user who signed in with these methods.
pub async fn console_scene_with(app: &App, is_admin: bool, methods: &[&str]) -> Scene {
    let draft = CONSOLE_SCOPE
        .split(' ')
        .fold(
            client::Draft::new("Console", client::Kind::Confidential),
            client::Draft::scope,
        )
        .redirect_uri(REDIRECT_URI)
        .grant(client::Grant::AuthorizationCode)
        .grant(client::Grant::RefreshToken)
        .trusted(true);
    let created = client::create(&app.store, &draft, store::now())
        .await
        .unwrap();
    let person = self::person(&app.store).await;
    let mut browser = browser_with(app, &person, methods).await;

    if is_admin {
        join_admins(app, &person.user.id).await;
        // So that the user is never the last one, whom Identity does not let go.
        join_admins(app, &self::person(&app.store).await.user.id).await;
    }

    let pkce = pkce();
    let more = [("scope", CONSOLE_SCOPE)];
    let code = code_for(&mut browser, &created.client.id, &pkce.challenge, &more).await;

    Scene {
        client: created.client,
        secret: created.secret.unwrap().expose().to_owned(),
        person,
        browser,
        pkce,
        code,
    }
}

/// Signs a new user in and returns them as a caller of the management API.
pub async fn signed_in_api(app: &App, is_admin: bool) -> (Api, Scene) {
    let scene = console_scene(app, is_admin).await;

    (api_of(app, &scene).await, scene)
}

/// Returns the user of a scene as a caller of the management API.
pub async fn api_of(app: &App, scene: &Scene) -> Api {
    let tokens = tokens_of(app, scene).await;

    Api {
        router: app.router(),
        token: tokens["access_token"].as_str().unwrap().to_owned(),
    }
}

/// Returns the session of the browser of a scene.
pub async fn session_in(app: &App, browser: &Browser) -> session::Session {
    let settings = settings("unused").build().unwrap();
    let cookie = browser.cookie("identity").unwrap();

    session::find(&app.store, &settings, cookie, store::now())
        .await
        .unwrap()
        .unwrap()
}

/// Decodes the part of a JWT at `index`: 0 is the header, 1 the claims.
pub fn jwt_part(token: &str, index: usize) -> serde_json::Value {
    use base64::Engine;

    let part = token.split('.').nth(index).unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .unwrap();

    serde_json::from_slice(&bytes).unwrap()
}

/// A browser that is signed in as a new user, with that user.
pub async fn signed_in_browser(app: &App) -> (Browser, Person) {
    let person = person(&app.store).await;
    let browser = browser_with(app, &person, &["pwd"]).await;

    (browser, person)
}

/// Returns a browser in which a user signed in with these methods.
async fn browser_with(app: &App, person: &Person, methods: &[&str]) -> Browser {
    let started = session_with(&app.store, &person.user.id, methods).await;
    let mut browser = Browser::new(app.router());

    browser.set_cookie("identity", started.token.expose());

    browser
}

/// A browser of a test: it keeps the cookies it is given and sends them back.
pub struct Browser {
    /// The router the browser talks to.
    router: axum::Router,

    /// The cookies the browser holds, by name.
    cookies: std::collections::BTreeMap<String, String>,
}

impl Browser {
    /// Opens a browser with no cookies on `router`.
    pub fn new(router: axum::Router) -> Self {
        Self {
            router,
            cookies: std::collections::BTreeMap::new(),
        }
    }

    /// Returns the value of a cookie the browser holds.
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(String::as_str)
    }

    /// Sets a cookie, as a test that tampers with one does.
    pub fn set_cookie(&mut self, name: &str, value: &str) {
        self.cookies.insert(name.to_owned(), value.to_owned());
    }

    /// Sends a `GET` request.
    pub async fn get(&mut self, path: &str) -> http::Response<Body> {
        let request = http::Request::get(path);

        self.send(request, Body::empty()).await
    }

    /// Posts a form from one of our own pages: with the `Origin` a browser sends.
    pub async fn post(&mut self, path: &str, fields: &[(&str, &str)]) -> http::Response<Body> {
        self.post_from(path, Some("http://localhost:8080"), fields)
            .await
    }

    /// Posts a form with the given `Origin` header, or with none.
    pub async fn post_from(
        &mut self,
        path: &str,
        origin: Option<&str>,
        fields: &[(&str, &str)],
    ) -> http::Response<Body> {
        let encoded: Vec<String> = fields
            .iter()
            .map(|(name, value)| format!("{name}={}", percent_encode(value)))
            .collect();
        let mut request = http::Request::post(path).header(
            http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        );

        if let Some(origin) = origin {
            request = request.header(http::header::ORIGIN, origin);
        }

        self.send(request, Body::from(encoded.join("&"))).await
    }

    /// Sends a request with the cookies of the browser, and keeps the ones it gets back.
    async fn send(&mut self, request: http::request::Builder, body: Body) -> http::Response<Body> {
        let pairs: Vec<String> = self
            .cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        let request = if pairs.is_empty() {
            request
        } else {
            request.header(http::header::COOKIE, pairs.join("; "))
        };
        let response = send(&self.router, request.body(body).unwrap()).await;

        for header in response.headers().get_all(http::header::SET_COOKIE) {
            let cookie = header.to_str().unwrap();
            let (pair, attributes) = cookie.split_once(';').unwrap_or((cookie, ""));
            let (name, value) = pair.split_once('=').unwrap();

            // A cookie with `Max-Age=0` is one the server takes back.
            if attributes.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }

        response
    }
}

/// Encodes a form value: everything but letters and digits as `%XX`.
pub fn percent_encode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => char::from(byte).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// A user with a password and a confirmed authenticator app.
pub struct Guarded {
    /// The user and the password.
    pub person: Person,

    /// The key of the app, in base 32.
    pub secret: String,

    /// The recovery codes, all unused.
    pub recovery_codes: Vec<String>,
}

/// Creates a [`Guarded`] user. The app was confirmed a while ago, so the code of this moment
/// is still good.
pub async fn guarded(store: &store::Store) -> Guarded {
    guarded_with(store, &settings("unused").build().unwrap()).await
}

/// Creates a [`Guarded`] user on an instance that has these settings.
pub async fn guarded_with(store: &store::Store, settings: &config::Settings) -> Guarded {
    let person = person(store).await;
    let before = store::now() - 600;
    let enrollment = totp::enroll(store, settings, &person.user.id, &person.user.email, before)
        .await
        .unwrap()
        .unwrap();
    let code = totp_code(&enrollment.secret, before);
    let confirmed = totp::confirm(store, settings, &person.user.id, &code, before).await;

    let totp::Confirmation::Confirmed(codes) = confirmed.unwrap() else {
        panic!("the first code was refused");
    };

    Guarded {
        person,
        secret: enrollment.secret.clone(),
        recovery_codes: codes.iter().map(|code| code.expose().to_owned()).collect(),
    }
}

/// Adds a passkey to a user and returns the device that has it.
pub async fn add_passkey(
    store: &store::Store,
    user: &user::User,
    is_synced: bool,
) -> authenticator::Authenticator {
    let settings = settings("unused").build().unwrap();
    let now = store::now();
    let ceremony = passkey::start_registration(store, &settings, user, now)
        .await
        .unwrap();
    let (device, credential) =
        authenticator::Authenticator::register_with(&ceremony.options, is_synced);
    let answer = passkey::Answer::new(ceremony.id, credential);
    let outcome =
        passkey::finish_registration(store, &settings, &user.id, "Phone", answer, now).await;

    assert!(matches!(outcome, Ok(passkey::Registered::Added(_))));

    device
}

/// Returns the code an authenticator app with this key shows at `now`.
pub fn totp_code(secret: &str, now: i64) -> String {
    let key = totp_rs::Secret::try_from_base32(secret).unwrap();
    let totp = totp_rs::Builder::new().with_secret(key).build().unwrap();

    totp.generate(u64::try_from(now).unwrap()).to_string()
}

/// Returns the data the server put into a page, which the script of the pages draws. Its
/// `page` says which one it is.
pub fn page_data(page: &str) -> serde_json::Value {
    let marker = r#"<script id="page" type="application/json">"#;
    let start = page.find(marker).expect("not one of our pages") + marker.len();
    let end = page[start..].find('<').unwrap();

    serde_json::from_str(&page[start..start + end]).unwrap()
}

/// Returns the value of the hidden form field `name` in a page.
pub fn hidden_field(page: &str, name: &str) -> String {
    page_data(page)[name]
        .as_str()
        .unwrap_or_else(|| panic!("no field `{name}`"))
        .to_owned()
}

/// Returns where a page that sends the browser on sends it.
pub fn forward_target(page: &str) -> String {
    assert_eq!(page_data(page)["page"], "forward");

    hidden_field(page, "location")
}

/// What a test of the suite receives: the store the tests share, and routers over it.
///
/// Every test runs at once against the same store, so a test creates rows
/// under names from [`unique`] and never counts or lists what it did not create.
#[derive(Clone)]
pub struct App {
    /// The migrated single-node store of the suite.
    pub store: store::Store,

    /// The signing keys of that store, read once after the first ones were created.
    pub keys: key::Cache,
}

impl App {
    /// Opens a store of its own, for a test that depends on every row there is. The data is
    /// removed when the returned directory is dropped.
    pub async fn private() -> (Self, TempDir) {
        let directory = TempDir::new();
        let store = open_store(directory.path()).await;
        let keys = load_keys(&store).await;

        (Self { store, keys }, directory)
    }

    /// Builds a router with the default test settings.
    pub fn router(&self) -> axum::Router {
        self.router_with(|builder| builder)
    }

    /// Builds a router whose settings `adjust` changed, such as a lifetime of zero.
    pub fn router_with(
        &self,
        adjust: impl FnOnce(config::Builder) -> config::Builder,
    ) -> axum::Router {
        let settings = adjust(settings("unused")).build().unwrap();

        server::router(self.state(settings))
    }

    /// Builds the state of a server over the shared store and its keys.
    pub fn state(&self, settings: config::Settings) -> server::State {
        server::State::new(settings, self.store.clone()).with_keys(self.keys.clone())
    }
}

/// A test of the suite: its name and the function that runs it.
pub struct Case {
    /// The name the test runner prints and filters by: the module and the function.
    pub name: &'static str,

    /// Starts the test. The returned future resolves when it passed, and panics when it failed.
    pub run: fn(App) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>>,
}

/// How many tests of the suite run at once, unless `--test-threads` says otherwise.
///
/// Most of them wait for a disk, a clock or a cluster, so there are more than processors.
const THREADS: usize = 64;

/// Runs the tests against one shared store, with `others` beside them, and returns the
/// exit code.
///
/// The store is opened once in a temporary directory, every test runs in parallel on its
/// own thread, and the store is closed and its directory removed after the last one, whether
/// the tests passed or failed.
pub fn run(cases: Vec<Case>, others: Vec<libtest_mimic::Trial>) -> std::process::ExitCode {
    let mut arguments = libtest_mimic::Arguments::from_args();

    arguments.test_threads.get_or_insert(THREADS);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let directory = TempDir::new();
    let store = runtime.block_on(open_store(directory.path()));
    let keys = runtime.block_on(load_keys(&store));
    let app = App {
        store: store.clone(),
        keys,
    };

    let trials = cases.into_iter().map(|case| {
        let app = app.clone();
        let handle = runtime.handle().clone();

        libtest_mimic::Trial::test(case.name, move || {
            handle.block_on((case.run)(app));

            Ok(())
        })
    });

    // The slow ones come first, so that nothing is left waiting for them at the end.
    let trials = others.into_iter().chain(trials).collect();
    let conclusion = libtest_mimic::run(&arguments, trials);

    runtime.block_on(store.close()).unwrap();
    drop(directory);

    conclusion.exit_code()
}

/// Lists the `async fn(App)` tests of a module of the suite, as the function `cases` that
/// `main.rs` collects.
///
/// ```ignore
/// crate::harness![healthz_answers_ok, unknown_route_answers_not_found];
/// ```
#[macro_export]
macro_rules! harness {
    ($($test:ident),* $(,)?) => {
        /// The tests of this module.
        pub fn cases() -> Vec<$crate::common::Case> {
            vec![$($crate::common::Case {
                name: concat!(module_path!(), "::", stringify!($test)),
                run: |app| Box::pin($test(app)),
            }),*]
        }
    };
}

/// Polls until `$check`, which may wait for something itself, is true. It is a macro because a
/// closure that borrows and waits cannot be sent between threads.
#[macro_export]
macro_rules! wait_until {
    ($what:literal, $check:expr) => {
        let started = std::time::Instant::now();

        while !$check {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(20),
                "gave up waiting for {}",
                $what
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
}

/// Starts making the calls of `deliveries` in the shared store, once. It is never stopped, because
/// it can hold a call of any other test.
pub fn start_sender(app: &App) {
    static STARTED: std::sync::Once = std::sync::Once::new();

    STARTED.call_once(|| send_calls(app));
}

/// Makes the calls of `deliveries` in a store, to servers on this machine.
pub fn send_calls(app: &App) {
    let settings = settings("unused").outbound_network("127.0.0.0/8".parse().unwrap());
    let state = app.state(settings.build().unwrap());

    tokio::spawn(async move { identity::deliver::keep_delivering(&state).await });
}

/// Returns how many calls wait for a receiver.
pub async fn waiting(app: &App, receiver: &str) -> usize {
    let query = "SELECT id FROM deliveries WHERE receiver = ?1";
    let rows = app
        .store
        .client()
        .query_raw(query, hiqlite::params!(receiver.to_owned()))
        .await;

    rows.unwrap().len()
}

/// Waits until nothing waits for a receiver.
pub async fn wait_until_done(app: &App, receiver: &str) {
    wait_until!("the call to be over", waiting(app, receiver).await == 0);
}

/// Makes the next try of the calls to a client due now, as if the wait were over.
pub async fn skip_the_wait(app: &App, receiver: &str) {
    let update = "UPDATE deliveries SET next_try_at = 0 WHERE receiver = ?1 AND tries > 0";

    app.store
        .client()
        .execute(update, hiqlite::params!(receiver.to_owned()))
        .await
        .unwrap();
}

/// Waits until a failed try was written down, so that skipping the wait is not undone.
pub async fn wait_until_noted(app: &App, receiver: &str) {
    // The lease of a try that is under way ends in a minute, and the first wait is shorter.
    let soon = store::now() + 30;

    wait_until!(
        "the failure to be noted",
        due_before(app, receiver, soon).await == 1
    );
}

/// Returns how many calls to a client are tried again before a time.
async fn due_before(app: &App, receiver: &str, end: i64) -> usize {
    let query = "SELECT id FROM deliveries WHERE receiver = ?1 AND next_try_at < ?2 AND tries > 0";
    let parameters = hiqlite::params!(receiver.to_owned(), end);
    let rows = app.store.client().query_raw(query, parameters).await;

    rows.unwrap().len()
}

/// Creates the first signing keys of `store` and returns a cache that holds them.
pub async fn load_keys(store: &store::Store) -> key::Cache {
    let master_key = config::MasterKey::new([7; 32]);
    let keys = key::Cache::new();

    key::ensure(store, &master_key).await.unwrap();
    keys.refresh(store, &master_key).await.unwrap();

    keys
}

/// The networks of this machine, for a server that calls [`listen`].
pub const LOOPBACK: &str = "127.0.0.0/8";

/// Returns a client for calls to other servers that may reach this machine.
pub fn outbound_client() -> identity::outbound::Client {
    let networks = [LOOPBACK.parse().unwrap(), "::1".parse().unwrap()];

    identity::outbound::Client::new(&networks)
}

/// Serves `router` on this machine until the test ends, and returns its address. It plays
/// the part of a server that Identity calls.
pub async fn listen(router: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", free_port()))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();

    tokio::spawn(async move { axum::serve(listener, router).await });

    format!("http://{address}")
}

/// A mail server on this machine that keeps what it takes. It refuses every recipient whose
/// address starts with `refused`.
pub struct MailServer {
    /// Its address, for the settings.
    pub address: String,

    /// The recipient and the text of each message.
    letters: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
}

impl MailServer {
    /// Starts one that runs until the test ends.
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", free_port()))
            .await
            .unwrap();
        let address = format!("smtp://{}", listener.local_addr().unwrap());
        let letters = std::sync::Arc::<std::sync::Mutex<Vec<_>>>::default();
        let taken = letters.clone();

        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(take_mail(stream, taken.clone()));
            }
        });

        Self { address, letters }
    }

    /// Returns the setting that sends through it.
    pub fn setting(&self) -> identity::mail::Server {
        identity::mail::Server::new(&self.address, "Example <id@example.com>").unwrap()
    }

    /// Returns the texts that `to` got so far.
    pub fn letters_to(&self, to: &str) -> Vec<String> {
        let letters = self.letters.lock().unwrap();
        let own = letters.iter().filter(|(recipient, _)| recipient == to);

        own.map(|(_, text)| text.clone()).collect()
    }

    /// Waits for the message number `count` to `to`, and returns it.
    pub async fn letter(&self, to: &str, count: usize) -> String {
        for _ in 0..2_000 {
            if let Some(letter) = self.letters_to(to).get(count - 1) {
                return letter.clone();
            }

            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        panic!("{to} got no message number {count}");
    }
}

/// Returns the path of the link to this deployment in a message, such as `/link/abc`.
pub fn link_in(letter: &str) -> String {
    const ISSUER: &str = "http://localhost:8080";

    let start = letter.find(ISSUER).unwrap() + ISSUER.len();
    let end = letter[start..].find(char::is_whitespace).unwrap();

    letter[start..start + end].to_owned()
}

/// Speaks SMTP with one client.
async fn take_mail(
    stream: tokio::net::TcpStream,
    letters: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
) {
    use tokio::io::AsyncBufReadExt;
    use tokio::io::AsyncWriteExt;

    let (reader, mut writer) = stream.into_split();
    let mut lines = tokio::io::BufReader::new(reader).lines();
    let mut to = String::new();

    writer.write_all(b"220 test\r\n").await.unwrap();

    while let Ok(Some(line)) = lines.next_line().await {
        let recipient = line.strip_prefix("RCPT TO:<");
        let answer = match line.as_str() {
            _ if recipient.is_some_and(|to| to.starts_with("refused")) => "550 nobody here",
            "DATA" => "354 go on",
            _ => "250 fine",
        };

        if let Some(recipient) = recipient {
            to = recipient.split('>').next().unwrap().to_owned();
        }

        // The client can be gone, after a refusal or when the test ended.
        let _ = writer.write_all(format!("{answer}\r\n").as_bytes()).await;

        if line != "DATA" {
            continue;
        }

        let mut text = String::new();

        while let Ok(Some(line)) = lines.next_line().await {
            if line == "." {
                break;
            }

            // A long line is folded, with `=` at the end of each part.
            match line.strip_suffix('=') {
                Some(part) => text.push_str(part),
                None => text.extend([line.as_str(), "\n"]),
            }
        }

        letters.lock().unwrap().push((to.clone(), text));
        let _ = writer.write_all(b"250 taken\r\n").await;
    }
}

/// Returns a loopback port that no other test takes.
///
/// A port the system picks can be handed out again before the store binds it, to any
/// connection of another test. So these come from below the range the system picks from, one
/// after the other, and from a place that differs between processes.
pub fn free_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    const FIRST: u32 = 10_000;
    const AMOUNT: u32 = 22_000;

    let start = std::process::id().wrapping_mul(1_009) % AMOUNT;

    loop {
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let port = u16::try_from(FIRST + (start + serial) % AMOUNT).unwrap();

        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// Gives a single node its two ports, in the file where it keeps them between starts.
pub fn assign_ports(data_dir: &std::path::Path) {
    let path = data_dir.join("store-ports");

    if !path.exists() {
        std::fs::write(path, format!("{} {}\n", free_port(), free_port())).unwrap();
    }
}

/// Opens a migrated single-node store in `data_dir`.
pub async fn open_store(data_dir: &std::path::Path) -> store::Store {
    assign_ports(data_dir);

    let settings = settings(data_dir).build().unwrap();
    let store = store::Store::open(&settings).await.unwrap();

    store.migrate().await.unwrap();

    store
}

/// Sends one request into a router, with no socket, and returns the response.
pub async fn send(router: &axum::Router, request: http::Request<Body>) -> http::Response<Body> {
    router.clone().oneshot(request).await.unwrap()
}

/// Sends `GET path` into a router and returns the response.
pub async fn get(router: &axum::Router, path: &str) -> http::Response<Body> {
    let request = http::Request::get(path).body(Body::empty()).unwrap();

    send(router, request).await
}

/// Reads a whole response body as text.
pub async fn text(response: http::Response<Body>) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();

    String::from_utf8(bytes.to_vec()).unwrap()
}

/// Calls `check` on a short interval until it returns a value, and panics at the deadline.
///
/// Tests wait with this, never with a fixed sleep: it returns as soon as the condition holds.
pub fn poll<T>(what: &str, deadline: Duration, mut check: impl FnMut() -> Option<T>) -> T {
    let started = Instant::now();

    loop {
        if let Some(value) = check() {
            return value;
        }

        assert!(started.elapsed() < deadline, "timed out waiting for {what}");
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// A directory under the system temporary directory that is removed on drop, so a test
/// cleans up when it passes and when it panics.
pub struct TempDir(std::path::PathBuf);

impl TempDir {
    /// Creates a directory whose name no other test or process can pick.
    pub fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("identity-test-{}-{serial}-{}", std::process::id(), unique());
        let path = std::env::temp_dir().join(name);

        std::fs::create_dir_all(&path).unwrap();

        Self(path)
    }

    /// Returns the path of the directory.
    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // A directory that is already gone is the state wanted here.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Returns text that differs on every call and in every process, for names tests own.
///
/// The clock alone is not enough: two threads can read the same instant. So each call
/// also takes the next number of a counter, and the process adds its id.
pub fn unique() -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let count = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    format!("{:x}-{:x}-{count:x}", now.as_nanos(), std::process::id())
}

/// A running `identity` binary that is killed when the test ends, even by a panic.
pub struct Process(pub std::process::Child);

impl Drop for Process {
    fn drop(&mut self) {
        // Both fail when the process already exited, which is the outcome wanted here.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Process {
    /// Starts `identity serve` on a port chosen by the system, with its output captured.
    pub fn start(data_dir: &std::path::Path) -> Self {
        Self::start_with(data_dir, &[])
    }

    /// Starts `identity serve` like [`Process::start`], with more variables set.
    pub fn start_with(data_dir: &std::path::Path, variables: &[(&str, &str)]) -> Self {
        assign_ports(data_dir);

        let child = std::process::Command::new(env!("CARGO_BIN_EXE_identity"))
            .arg("serve")
            .env_clear()
            .env(config::ISSUER, "http://localhost:8080")
            .env(config::MASTER_KEY, MASTER_KEY_HEX)
            .env(config::LISTEN, "127.0.0.1:0")
            .env(config::DATA_DIR, data_dir)
            .envs(variables.iter().copied())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        Self(child)
    }
}

/// Reads the JSON log lines of the process until one carries `message`, and returns it.
pub fn wait_for_log(
    lines: &mut impl Iterator<Item = std::io::Result<String>>,
    message: &str,
) -> serde_json::Value {
    lines
        .map(|line| serde_json::from_str::<serde_json::Value>(&line.unwrap()).unwrap())
        .find(|event| event["message"] == message)
        .unwrap_or_else(|| panic!("the process ended before logging `{message}`"))
}

/// The status line code and the body of a plain HTTP response.
pub struct Answer {
    /// The status code, such as 200.
    pub status: u16,

    /// The body, as text.
    pub body: String,
}

/// Sends `GET path` to a server over a real socket, or returns `None` while it refuses.
///
/// Only tests that start the binary use this. Everything else goes through [`send`].
pub fn http_get(address: &str, path: &str) -> Option<Answer> {
    use std::io::Read;
    use std::io::Write;

    let mut stream = std::net::TcpStream::connect(address).ok()?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
    let mut response = String::new();

    stream.write_all(request.as_bytes()).ok()?;
    stream.read_to_string(&mut response).ok()?;

    let (head, body) = response.split_once("\r\n\r\n")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    let body = body.to_owned();

    Some(Answer { status, body })
}

/// Sends `signal`, such as `TERM` or `KILL`, to a running process.
pub fn signal(process: &Process, signal: &str) {
    let pid = process.0.id().to_string();
    let flag = format!("-{signal}");
    let status = std::process::Command::new("kill")
        .args([&flag, &pid])
        .status()
        .unwrap();

    assert!(status.success());
}

/// Starts the binary on `data_dir` and returns it with the address it listens on.
pub fn start_binary(data_dir: &std::path::Path) -> (Process, String) {
    use std::io::BufRead;

    let mut process = Process::start(data_dir);
    let stdout = process.0.stdout.take().unwrap();
    let mut lines = std::io::BufReader::new(stdout).lines();
    let listening = wait_for_log(&mut lines, "listening");
    let address = listening["address"].as_str().unwrap().to_owned();

    // Keep reading, so the process never blocks on a full pipe.
    std::thread::spawn(move || lines.for_each(drop));

    (process, address)
}

/// A binary that has started, and everything it logged until it was ready.
pub struct Started {
    /// The running process.
    pub process: Process,

    /// The address the process listens on.
    pub address: String,

    /// The log events from the start up to the one that says `ready`.
    pub events: Vec<serde_json::Value>,
}

/// Starts the binary with more variables set, and reads its log until it is ready.
pub fn start_binary_with(data_dir: &std::path::Path, variables: &[(&str, &str)]) -> Started {
    use std::io::BufRead;

    let mut process = Process::start_with(data_dir, variables);
    let stdout = process.0.stdout.take().unwrap();
    let mut lines = std::io::BufReader::new(stdout).lines();
    let mut events = Vec::new();
    let has = |events: &[serde_json::Value], message: &str| {
        events.iter().any(|event| event["message"] == message)
    };

    // The two can come in either order: one is the socket, the other the store.
    while !(has(&events, "listening") && has(&events, "ready")) {
        let line = lines.next().expect("the process ended before it was ready");

        events.push(serde_json::from_str(&line.unwrap()).unwrap());
    }

    let listening = events.iter().find(|event| event["message"] == "listening");
    let address = listening.unwrap()["address"].as_str().unwrap().to_owned();

    // Keep reading, so the process never blocks on a full pipe.
    std::thread::spawn(move || lines.for_each(drop));

    Started {
        process,
        address,
        events,
    }
}

/// Reads a whole response body as JSON.
pub async fn json(response: http::Response<Body>) -> serde_json::Value {
    serde_json::from_str(&text(response).await).unwrap()
}

/// Returns an email address no other test uses.
pub fn unique_email() -> String {
    format!("user-{}@example.com", unique())
}

/// Writes a settings file, and returns the variables of an instance that reads it.
pub fn settings_file(directory: &TempDir, text: &str) -> HashMap<&'static str, String> {
    let path = directory.path().join("identity.toml");

    std::fs::write(&path, text).unwrap();

    HashMap::from([(config::CONFIG, path.to_str().unwrap().to_owned())])
}

/// Returns a client name no other test uses.
pub fn unique_client() -> String {
    format!("client-{}", unique())
}
