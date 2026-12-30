//! The `identity` binary: a thin wrapper that reads the settings and runs the server.

use std::process::ExitCode;

use identity::config;
use identity::server;

/// What `identity` prints when it is called with anything but its one command.
const USAGE: &str = "usage: identity serve\n\nSettings come from IDENTITY_* environment variables.";

/// The exit code for a command line that is not understood, as shells expect.
const EXIT_USAGE: u8 = 2;

/// Runs the one command, `serve`, and maps its outcome to an exit code.
fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let command = arguments.next();

    if command.as_deref() != Some("serve") || arguments.next().is_some() {
        eprintln!("{USAGE}");

        return ExitCode::from(EXIT_USAGE);
    }

    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => report(error.as_ref()),
    }
}

/// Reads the settings, starts the runtime and serves until a shutdown signal.
fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let settings = config::Settings::from_env()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    server::init_logs();

    runtime.block_on(server::serve(server::State::new(settings)))?;

    Ok(())
}

/// Prints an error and its chain of causes to standard error, and returns failure.
fn report(error: &dyn std::error::Error) -> ExitCode {
    eprintln!("identity: {error}");

    let causes = std::iter::successors(error.source(), |cause| cause.source());

    for cause in causes {
        eprintln!("  caused by: {cause}");
    }

    ExitCode::FAILURE
}
