//! The server: its probe route, the command line of the binary and a clean stop on SIGTERM.

use std::io::BufRead;
use std::io::BufReader;
use std::process::Command;
use std::time::Duration;

use axum::http;

mod common;

/// The longest a test waits for the binary to start or to stop.
const DEADLINE: Duration = Duration::from_secs(10);

#[tokio::test]
async fn healthz_answers_ok_through_the_router() {
    let directory = common::TempDir::new();
    let store = common::open_store(directory.path()).await;
    let response = common::get(&common::router(&store), "/healthz").await;

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(common::text(response).await, "ok");
}

#[tokio::test]
async fn unknown_route_answers_not_found() {
    let directory = common::TempDir::new();
    let store = common::open_store(directory.path()).await;
    let response = common::get(&common::router(&store), "/nothing-here").await;

    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
}

#[test]
fn binary_stops_with_exit_code_zero_on_sigterm() {
    let directory = common::TempDir::new();
    let mut process = common::Process::start(directory.path());
    let stdout = process.0.stdout.take().unwrap();
    let mut lines = BufReader::new(stdout).lines();
    let listening = common::wait_for_log(&mut lines, "listening");

    assert!(
        listening["address"]
            .as_str()
            .unwrap()
            .starts_with("127.0.0.1:")
    );

    common::signal(&process, "TERM");

    let status = common::poll("the process to exit", DEADLINE, || {
        process.0.try_wait().unwrap()
    });

    assert_eq!(status.code(), Some(0));
    common::wait_for_log(&mut lines, "stopped");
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
