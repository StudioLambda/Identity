//! The `identity` binary: its command line, a clean stop on SIGTERM and restarts on its data.

use std::process::Command;
use std::time::Duration;

use identity_client::Client;
use identity_client::users;

use crate::common;

/// The longest a test waits for the binary to start, to be ready or to stop.
const DEADLINE: Duration = Duration::from_secs(20);

/// Waits until the binary at `address` answers 200 on `/readyz`.
fn wait_until_ready(address: &str) {
    common::poll("the binary to be ready", DEADLINE, || {
        let answer = common::http_get(address, "/readyz")?;

        (answer.status == 200).then_some(())
    });
}

#[test]
fn binary_stops_with_exit_code_zero_on_sigterm() {
    let directory = common::TempDir::new();
    let (mut process, address) = common::start_binary(directory.path());

    assert!(address.starts_with("127.0.0.1:"));

    common::signal(&process, "TERM");

    let status = common::poll("the process to exit", DEADLINE, || {
        process.0.try_wait().unwrap()
    });

    assert_eq!(status.code(), Some(0));
}

#[test]
fn binary_is_ready_again_after_a_kill_and_after_a_clean_stop() {
    let directory = common::TempDir::new();

    let (first, address) = common::start_binary(directory.path());
    wait_until_ready(&address);
    common::signal(&first, "KILL");
    drop(first);

    let (mut second, address) = common::start_binary(directory.path());
    wait_until_ready(&address);
    common::signal(&second, "TERM");
    common::poll("the process to exit", DEADLINE, || {
        second.0.try_wait().unwrap()
    });

    let (_third, address) = common::start_binary(directory.path());
    wait_until_ready(&address);
}

#[test]
fn log_never_holds_the_token_of_a_link() {
    let directory = common::TempDir::new();
    let mut process = common::Process::start(directory.path());
    let stdout = process.0.stdout.take().unwrap();
    let mut lines = std::io::BufRead::lines(std::io::BufReader::new(stdout));
    let listening = common::wait_for_log(&mut lines, "listening");
    let address = listening["address"].as_str().unwrap();

    for prefix in ["/link/", "/sign-up/", "/email/"] {
        common::http_get(address, &format!("{prefix}the-secret-of-a-link")).unwrap();

        let request = common::wait_for_log(&mut lines, "request finished");

        assert!(!request.to_string().contains("the-secret"), "{request}");
        assert!(request.to_string().contains(prefix), "{request}");
    }
}

#[test]
fn binary_without_a_command_prints_usage_and_exits_two() {
    for arguments in [&[][..], &["migrate"], &["serve", "extra"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_identity"))
            .args(arguments)
            .output()
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();

        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert!(stderr.starts_with("usage: identity serve"), "{arguments:?}");
    }
}

#[test]
fn binary_with_a_missing_setting_names_it_and_fails() {
    let command = Command::new(env!("CARGO_BIN_EXE_identity"))
        .arg("serve")
        .env_clear()
        .output();
    let output = command.unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stderr.contains(identity::config::ISSUER), "{stderr}");
}

#[test]
fn binary_logs_the_link_of_the_first_administrator_once() {
    let directory = common::TempDir::new();
    let variables = [(identity::config::BOOTSTRAP_EMAIL, "Admin@Example.com")];
    let message = "created the first administrator, who sets a password at this link";
    let created = |events: &[serde_json::Value]| -> Vec<serde_json::Value> {
        let made = events.iter().filter(|event| event["message"] == message);

        made.cloned().collect()
    };

    let first = common::start_binary_with(directory.path(), &variables);
    let logged = created(&first.events);

    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0]["email"], "admin@example.com");

    let link = logged[0]["link"].as_str().unwrap();
    let path = link.strip_prefix("http://localhost:8080").unwrap();
    let page = common::http_get(&first.address, path).unwrap();

    assert!(path.starts_with("/link/"));
    assert_eq!(page.status, 200);
    assert_eq!(
        common::hidden_field(&page.body, "email"),
        "admin@example.com"
    );

    common::signal(&first.process, "KILL");
    drop(first);

    let second = common::start_binary_with(directory.path(), &variables);

    assert_eq!(created(&second.events).len(), 0);
    assert_eq!(common::http_get(&second.address, path).unwrap().status, 200);
}

#[test]
fn binary_limits_the_requests_of_an_address() {
    let directory = common::TempDir::new();
    let variables = [(identity::config::ADDRESS_REQUEST_LIMIT, "2")];
    let started = common::start_binary_with(directory.path(), &variables);

    wait_until_ready(&started.address);

    // Only a real connection has an address, so this is what proves that it is passed on.
    let statuses: Vec<u16> = (0..3)
        .map(|_| common::http_get(&started.address, "/login").unwrap().status)
        .collect();

    assert_eq!(statuses, [200, 200, 429]);
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_gives_a_script_its_first_client() {
    let directory = common::TempDir::new();
    let secret = "a secret of more than 32 characters";
    let variables = [(identity::config::BOOTSTRAP_CLIENT_SECRET, secret)];
    let started = common::start_binary_with(directory.path(), &variables);
    let identity = Client::builder(format!("http://{}", started.address))
        .credentials(identity::bootstrap::CLIENT_ID, secret)
        .build()
        .unwrap();
    let ada = users::Create::new("ada@example.com");
    let ada = identity.users().create(&ada).await.unwrap();

    assert_eq!(identity.users().get(&ada.id).await.unwrap(), ada);
}
