//! The `identity` binary: its command line, a clean stop on SIGTERM and restarts on its data.

use std::process::Command;
use std::time::Duration;

mod common;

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
