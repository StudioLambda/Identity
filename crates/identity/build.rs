//! Builds the pages that go in the binary, with `npm run build` in `ui`: the login pages,
//! and the management console with the feature `console`.
//!
//! Cargo runs this again only when a source of the pages changed. With
//! `IDENTITY_PAGES_BUILT` set it builds nothing, for a machine that has the built files and
//! no Node, such as the stage of the `Dockerfile` that compiles Rust.

use std::env;
use std::fs;
use std::path::Path;
use std::process;
use std::time;

/// The npm workspace of the pages, from the folder of this crate, where Cargo runs this.
const UI: &str = "../../ui";

/// The variable that says the pages are built already.
const BUILT: &str = "IDENTITY_PAGES_BUILT";

/// Builds the pages, or fails the build of the crate with what npm said.
fn main() {
    println!("cargo::rerun-if-env-changed={BUILT}");

    if env::var_os(BUILT).is_some() {
        return;
    }

    if let Err(message) = build() {
        println!("cargo::error={message}");
    }
}

/// Installs what the pages need when that changed, and builds each workspace.
fn build() -> Result<(), String> {
    let has_console = env::var_os("CARGO_FEATURE_CONSOLE").is_some();
    let workspaces = if has_console {
        vec!["login", "console"]
    } else {
        vec!["login"]
    };

    println!("cargo::rerun-if-changed={UI}/package-lock.json");

    for workspace in &workspaces {
        for source in ["src", "public", "package.json", "vite.config.ts"] {
            let path = format!("{UI}/{workspace}/{source}");

            // Cargo would take a path that is not there for one that changed.
            if Path::new(&path).exists() {
                println!("cargo::rerun-if-changed={path}");
            }
        }
    }

    if !is_installed() {
        npm(&["ci"])?;
    }

    workspaces
        .iter()
        .try_for_each(|workspace| npm(&["run", "build", "--workspace", workspace]))
}

/// Tells whether the installed packages are at least as new as the lockfile. npm writes a
/// lockfile of its own inside `node_modules` at the end of every install.
fn is_installed() -> bool {
    let installed = modified("node_modules/.package-lock.json");

    installed.is_some() && installed >= modified("package-lock.json")
}

/// Returns when a file of the workspace last changed, or `None` when it is not there.
fn modified(file: &str) -> Option<time::SystemTime> {
    let metadata = fs::metadata(Path::new(UI).join(file));

    metadata.and_then(|metadata| metadata.modified()).ok()
}

/// Runs npm in the workspace.
///
/// # Errors
///
/// Returns what to install when npm is not there, and which command failed otherwise, after
/// what it printed.
fn npm(arguments: &[&str]) -> Result<(), String> {
    let output = process::Command::new("npm")
        .args(arguments)
        .current_dir(UI)
        .output()
        .map_err(|error| {
            format!("the pages need Node 26 and npm, from https://nodejs.org: running npm: {error}")
        })?;

    if output.status.success() {
        return Ok(());
    }

    // Cargo hides what a build script prints, except for its instructions, of one line each.
    let printed = [output.stdout, output.stderr].concat();
    let printed = String::from_utf8_lossy(&printed);

    printed
        .lines()
        .filter(|line| !line.trim().is_empty())
        .for_each(|line| println!("cargo::error={line}"));

    Err(format!("`npm {}` in ui failed", arguments.join(" ")))
}
