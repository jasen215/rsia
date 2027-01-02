#![allow(dead_code, unused_imports)]
//! `rsia --version` / `-V`: one line, exit 0, no side effects.

#![cfg(unix)]

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("spawn rsia")
}

fn version_line() -> String {
    format!("rsia {}\n", env!("CARGO_PKG_VERSION"))
}

fn assert_version(output: Output, args: &[&str]) {
    assert_eq!(output.status.code(), Some(0), "{args:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        version_line(),
        "{args:?}"
    );
    assert!(
        output.stderr.is_empty(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn version_prints_one_line_and_exits_zero() {
    for args in [["--version"], ["-V"]] {
        assert_version(run(&args), &args);
    }
}

#[test]
fn version_is_the_workspace_version() {
    let output = run(&["--version"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut fields = stdout.trim_end_matches('\n').split(' ');
    assert_eq!(fields.next(), Some("rsia"));
    assert_eq!(fields.next(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(fields.next(), None);
    assert_eq!(stdout.matches('\n').count(), 1, "{stdout:?}");
}

#[test]
fn version_short_circuits_later_arguments() {
    for args in [["--version", "extra"], ["--verbose", "--version"]] {
        assert_version(run(&args), &args);
    }
}

#[test]
fn version_before_help_wins() {
    assert_version(run(&["--version", "--help"]), &["--version", "--help"]);
}

#[test]
fn help_before_version_wins() {
    let output = run(&["--help", "--version"]);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Usage:"), "{stdout}");
    assert_ne!(stdout, version_line());
    assert!(output.stderr.is_empty());
}

#[test]
fn version_does_not_propagate_into_a_subcommand() {
    fn assert_unknown(output: Output, args: &[&str]) {
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(text.starts_with("error: "), "{args:?}: {text}");
        assert!(
            text.contains("unexpected argument '--version' found"),
            "{args:?}: {text}"
        );
        assert!(
            text.contains("For more information, try '--help'."),
            "{args:?}: {text}"
        );
    }
    assert_unknown(run(&["status", "--version"]), &["status", "--version"]);
    assert_unknown(
        run(&["ask", "hello", "--version"]),
        &["ask", "hello", "--version"],
    );
}

#[test]
fn version_does_not_create_the_data_root() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let home = temp.path().join("rsia-home");
    let output = Command::new(BIN)
        .arg("--version")
        .env("RSIA_HOME", &home)
        .output()
        .expect("spawn rsia");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&output.stdout), version_line());
    assert!(output.stderr.is_empty());
    assert!(!home.exists(), "--version must not create the data root");
}
