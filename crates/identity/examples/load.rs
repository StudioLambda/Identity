//! Measures how much one instance or a cluster can take. `load/run.sh` drives it, and
//! `load/README.md` has the results.
//!
//! - `load seed <tokens>` fills an empty store with a user, a client and that many refresh
//!   tokens, takes a backup, and prints what it made as JSON. It reads the `IDENTITY_*`
//!   variables of the server, which must be stopped. With `LOAD_WEBHOOK` it adds a webhook at that
//!   address, which hears of every event.
//! - `load receive <address>` answers every request with 204, and prints how many there were each
//!   second.
//! - `load run <kind> <connections> <seconds> <token> <address>...` reads that JSON from standard
//!   input and sends one kind of request, `login`, `refresh` or `client`, as fast as the
//!   answers come back. The connections are shared out over the addresses. `token` is the
//!   place of the first refresh token to use, because a run uses up the ones it starts from.
//!
//! The client is a few lines of HTTP on a socket, so that it costs little next to what it
//! measures.

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use identity::client;
use identity::config;
use identity::grant;
use identity::password;
use identity::secret;
use identity::server;
use identity::session;
use identity::store;
use identity::user;
use identity::webhook;
use serde::Deserialize;
use serde::Serialize;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;

/// The error of a tool that only prints it.
type Error = Box<dyn std::error::Error + Send + Sync>;

/// How many users there are to sign in as. Each connection has its own, because logins of one
/// account at the same moment are taken for guesses.
const USERS: usize = 32;

/// The password of every user. The store it goes into is thrown away.
const PASSWORD: &str = "a password for the load test";

/// The host every request names, which is the one of the issuer.
const HOST: &str = "localhost:8080";

/// What [`seed`] made, for the requests that need it.
#[derive(Serialize, Deserialize)]
struct Seeded {
    /// The id of the client.
    client_id: String,

    /// The secret of the client.
    client_secret: String,

    /// Refresh tokens of the user, one for each connection.
    refresh_tokens: Vec<String>,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Error> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    let arguments = arguments.iter().map(String::as_str).collect::<Vec<_>>();

    match arguments[..] {
        ["seed", tokens] => seed(tokens.parse()?).await,
        ["receive", address] => receive(address).await,
        ["run", kind, connections, seconds, token, ref addresses @ ..] if !addresses.is_empty() => {
            let seconds = Duration::from_secs(seconds.parse()?);

            run(kind, connections.parse()?, seconds, token.parse()?, addresses).await
        }
        _ => Err(
            "usage: load seed <tokens> | load receive <address> | load run <kind> <connections> <seconds> <token> <address>..."
                .into(),
        ),
    }
}

/// Returns the address that a connection signs in with.
fn email(connection: usize) -> String {
    format!("load-{}@example.com", connection % USERS)
}

/// Fills the store, takes a backup and prints what was made.
async fn seed(tokens: usize) -> Result<(), Error> {
    let settings = config::Settings::from_env()?;
    let store = store::Store::open(&settings).await?;
    let now = store::now();

    store.migrate().await?;

    let hasher = password::Hasher::new(settings.password_cost.clone());
    let hash = hasher.hash(PASSWORD).await?;

    let mut users = Vec::with_capacity(USERS);

    for index in 0..USERS {
        let user = user::create(&store, &user::Draft::new(email(index)), now).await?;

        user::set_password_hash(&store, &user.id, &hash, now).await?;
        users.push(user);
    }

    let user = users.first().ok_or("there is no user")?;

    let mut draft = client::Draft::new("Load test", client::Kind::Confidential)
        .scope("openid")
        .redirect_uri("https://app.example.com/callback");

    for grant in client::Grant::ALL {
        // Only a trusted client may exchange tokens.
        if grant != client::Grant::TokenExchange {
            draft = draft.grant(grant);
        }
    }

    let created = client::create(&store, &draft, now).await?;
    let login = session::Login::new(user.id.clone(), ["pwd"]);
    let session = session::start(&store, &settings, &login, now)
        .await?
        .session;
    let mut refresh_tokens = Vec::with_capacity(tokens);

    for _ in 0..tokens {
        let token = refresh_token(&store, &settings, &created.client.id, &session, now).await?;

        refresh_tokens.push(token.expose().to_owned());
    }

    let secret = created.secret.ok_or("the client has no secret")?;
    let seeded = Seeded {
        client_id: created.client.id,
        client_secret: secret.expose().to_owned(),
        refresh_tokens,
    };

    if let Ok(address) = std::env::var("LOAD_WEBHOOK") {
        let state = server::State::new(settings, store.clone());

        webhook::create(&state, webhook::Choices::new("Load test", address), now).await?;
    }

    store.client().backup().await?;
    store.close().await?;
    println!("{}", serde_json::to_string(&seeded)?);

    Ok(())
}

/// Takes the calls of a webhook until it is stopped.
async fn receive(address: &str) -> Result<(), Error> {
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = count.clone();
    let router = axum::Router::new().fallback(async move |_: axum::body::Bytes| {
        counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        axum::http::StatusCode::NO_CONTENT
    });
    let listener = tokio::net::TcpListener::bind(address).await?;

    tokio::spawn(async move { axum::serve(listener, router).await });

    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;

        let calls = count.swap(0, std::sync::atomic::Ordering::Relaxed);

        if calls > 0 {
            println!("{calls} calls");
        }
    }
}

/// Issues the first refresh token of a login, the way the token endpoint does.
async fn refresh_token(
    store: &store::Store,
    settings: &config::Settings,
    client_id: &str,
    session: &session::Session,
    now: i64,
) -> Result<secret::Token, Error> {
    let verifier = "a-verifier-of-the-load-test-that-is-long-enough";
    let approval = grant::Approval {
        client_id: client_id.to_owned(),
        user_id: session.user_id.clone(),
        session_id: session.id.clone(),
        redirect_uri: "https://app.example.com/callback".to_owned(),
        scope: "openid".to_owned(),
        nonce: None,
        code_challenge: grant::challenge_of(verifier),
        api_id: None,
    };
    let code = grant::issue_code(store, settings, &approval, now).await?;
    let redeemed = grant::redeem_code(store, code.expose(), client_id, now).await?;

    let grant::Redemption::Redeemed(granted) = redeemed else {
        return Err("the code was not redeemed".into());
    };

    let issued = grant::issue_refresh(store, &granted.origin(), now + 86_400, now).await?;

    issued.ok_or_else(|| "the login ended".into())
}

/// Runs the connections side by side, and prints one line with what they measured.
async fn run(
    kind: &str,
    connections: usize,
    length: Duration,
    token: usize,
    addresses: &[&str],
) -> Result<(), Error> {
    let seeded: Seeded = serde_json::from_reader(std::io::stdin())?;
    let seeded = Arc::new(seeded);
    let start = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();

    for index in 0..connections {
        let address = addresses[index % addresses.len()].to_owned();
        let work = connection(
            kind.to_owned(),
            address,
            token + index,
            seeded.clone(),
            start + length,
        );

        tasks.spawn(work);
    }

    let mut times = Vec::new();

    while let Some(finished) = tasks.join_next().await {
        times.extend(finished??);
    }

    let elapsed = start.elapsed().as_secs_f64();

    times.sort_unstable();

    let at = |share: usize| {
        let index = (times.len() * share / 100).min(times.len().saturating_sub(1));

        times.get(index).map_or(0.0, Duration::as_secs_f64) * 1000.0
    };
    let requests = u32::try_from(times.len())?;

    println!(
        "{kind} connections={connections} requests={requests} per_second={:.0} p50_ms={:.1} p99_ms={:.1}",
        f64::from(requests) / elapsed,
        at(50),
        at(99),
    );

    Ok(())
}

/// Sends requests on one connection until `end`, and returns how long each took. Any
/// answer but the one of a success ends the run, so a result never hides a refusal.
async fn connection(
    kind: String,
    address: String,
    token: usize,
    seeded: Arc<Seeded>,
    end: Instant,
) -> Result<Vec<Duration>, Error> {
    let mut http = Http::connect(&address).await?;
    let credentials = format!(
        "client_id={}&client_secret={}",
        seeded.client_id, seeded.client_secret
    );
    let mut refresh = seeded.refresh_tokens.get(token).cloned();
    let (cookie, csrf) = match kind.as_str() {
        "login" => http.login_form().await?,
        _ => Default::default(),
    };
    let mut times = Vec::new();

    while Instant::now() < end {
        let (path, body) = match (kind.as_str(), &refresh) {
            ("login", _) => {
                let password = PASSWORD.replace(' ', "+");
                let email = email(token);

                (
                    "/login",
                    format!("csrf={csrf}&email={email}&password={password}"),
                )
            }
            ("client", _) => (
                "/oauth/token",
                format!("grant_type=client_credentials&{credentials}"),
            ),
            ("refresh", Some(token)) => (
                "/oauth/token",
                format!("grant_type=refresh_token&refresh_token={token}&{credentials}"),
            ),
            ("refresh", None) => return Err("there are more connections than tokens".into()),
            _ => return Err("the kind is login, refresh or client".into()),
        };
        let started = Instant::now();
        let answer = http.post(path, &cookie, &body).await?;

        times.push(started.elapsed());

        let expected = if kind == "login" { 303 } else { 200 };

        if answer.status != expected {
            return Err(format!("{kind} got {}: {}", answer.status, answer.body).into());
        }

        if kind == "refresh" {
            let tokens: serde_json::Value = serde_json::from_str(&answer.body)?;

            refresh = tokens["refresh_token"].as_str().map(str::to_owned);
        }
    }

    Ok(times)
}

/// One kept-alive connection to an instance.
struct Http {
    /// The socket of the connection.
    stream: tokio::net::TcpStream,
}

/// The parts of an answer the test looks at.
struct Answer {
    /// The status code.
    status: u16,

    /// The headers, as text.
    head: String,

    /// The body, as text.
    body: String,
}

/// Provides the requests of the test.
impl Http {
    /// Connects to an address such as `127.0.0.1:8080`.
    async fn connect(address: &str) -> Result<Self, Error> {
        let stream = tokio::net::TcpStream::connect(address).await?;

        stream.set_nodelay(true)?;

        Ok(Self { stream })
    }

    /// Opens the login page and returns its cookie and the token of its form.
    async fn login_form(&mut self) -> Result<(String, String), Error> {
        let request = format!("GET /login HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
        let answer = self.send(&request).await?;
        let cookie = between(&answer.head, "set-cookie: ", ";").ok_or("no cookie")?;
        let csrf = between(&answer.body, "\"csrf\":\"", "\"").ok_or("no form")?;

        Ok((cookie.to_owned(), csrf.to_owned()))
    }

    /// Posts a form.
    async fn post(&mut self, path: &str, cookie: &str, body: &str) -> Result<Answer, Error> {
        let length = body.len();
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: {HOST}\r\nOrigin: http://{HOST}\r\nCookie: {cookie}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {length}\r\n\r\n{body}"
        );

        self.send(&request).await
    }

    /// Sends a request and reads its whole answer.
    async fn send(&mut self, request: &str) -> Result<Answer, Error> {
        self.stream.write_all(request.as_bytes()).await?;

        let mut bytes = Vec::new();

        loop {
            if self.stream.read_buf(&mut bytes).await? == 0 {
                return Err("the server closed the connection".into());
            }

            if let Some(answer) = parse(&bytes) {
                return Ok(answer);
            }
        }
    }
}

/// Parses an answer, or returns `None` while part of it is missing. Every page and every
/// answer of Identity says its length.
fn parse(bytes: &[u8]) -> Option<Answer> {
    let text = std::str::from_utf8(bytes).ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let length = between(head, "content-length: ", "\r\n").and_then(|length| length.parse().ok());

    if body.len() < length.unwrap_or(0) {
        return None;
    }

    Some(Answer {
        status: head.split(' ').nth(1)?.parse().ok()?,
        head: head.to_owned(),
        body: body.to_owned(),
    })
}

/// Returns what is between two texts, or up to the end when the second is not there.
fn between<'a>(text: &'a str, before: &str, after: &str) -> Option<&'a str> {
    let (_, rest) = text.split_once(before)?;

    Some(rest.split_once(after).map_or(rest, |(found, _)| found))
}
