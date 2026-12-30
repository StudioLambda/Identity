//! Helpers shared by the test targets.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "each test target uses only part of this file, and helpers panic to fail the test"
)]

use std::time::Duration;
use std::time::Instant;

use axum::body::Body;
use axum::http;
use identity::config;
use identity::server;
use identity::store;
use tower::ServiceExt;

/// How often [`poll`] checks its condition.
const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// A master key for tests, as the hexadecimal text the environment carries.
pub const MASTER_KEY_HEX: &str = "0707070707070707070707070707070707070707070707070707070707070707";

/// Returns a builder with test settings: a loopback issuer and a fixed master key.
pub fn settings(data_dir: impl Into<std::path::PathBuf>) -> config::Builder {
    let builder = config::Settings::builder(data_dir, "http://localhost:8080");

    builder.master_key(config::MasterKey::new([7; 32]))
}

/// Opens a migrated single-node store in `data_dir`.
pub async fn open_store(data_dir: &std::path::Path) -> store::Store {
    let settings = settings(data_dir).build().unwrap();
    let store = store::Store::open(&settings).await.unwrap();

    store.migrate().await.unwrap();

    store
}

/// Builds the router of a server with test settings over `store`.
pub fn router(store: &store::Store) -> axum::Router {
    let settings = settings("unused").build().unwrap();

    server::router(server::State::new(settings, store.clone()))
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
pub fn unique() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();

    format!("{:x}", now.as_nanos())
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
        let child = std::process::Command::new(env!("CARGO_BIN_EXE_identity"))
            .arg("serve")
            .env_clear()
            .env(config::ISSUER, "http://localhost:8080")
            .env(config::MASTER_KEY, MASTER_KEY_HEX)
            .env(config::LISTEN, "127.0.0.1:0")
            .env(config::DATA_DIR, data_dir)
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
