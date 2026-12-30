//! The layout of the tests. Cargo builds a program out of every file and folder it finds in
//! `tests`, one after the other, and ignores a module that nobody declared.

#![allow(clippy::unwrap_used, reason = "a helper panics to fail the test")]

use std::path::Path;

/// Returns the names in a folder of `tests`, sorted.
fn names(folder: &str) -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(folder);
    let mut names: Vec<String> = std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();

    names.sort_unstable();

    names
}

#[test]
fn no_file_is_a_test_program_of_its_own() {
    assert_eq!(
        names(""),
        ["common", "ready.rs", "suite", "unit"],
        "a new test file goes in `tests/suite` or `tests/unit`"
    );
}

#[test]
fn every_test_file_is_declared() {
    let programs = [
        ("suite", include_str!("../suite/main.rs")),
        ("unit", include_str!("main.rs")),
    ];

    for (folder, main) in programs {
        for file in names(folder) {
            let module = file.trim_end_matches(".rs");

            assert!(
                module == "main" || main.contains(&format!("\nmod {module};\n")),
                "`tests/{folder}/main.rs` does not declare `{module}`"
            );
        }
    }
}
