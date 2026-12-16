#![allow(dead_code, unused_imports)]
//! `rsia-daemon --version`: one line on stdout, exit 0, no side effects.

#![cfg(unix)]

use std::process::{Command, Output};

use rsia_daemon::{HELP, VERSION_LINE};

const BIN: &str = env!("CARGO_BIN_EXE_rsia-daemon");

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("spawn rsia-daemon")
}

fn assert_version(output: Output, args: &[&str]) {
    assert_eq!(output.status.code(), Some(0), "{args:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        VERSION_LINE,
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
    assert_version(run(&["--version"]), &["--version"]);
}

#[test]
fn version_short_circuits_a_later_argument() {
    for args in [["--version", "--foreground"], ["--version", "gc"]] {
        assert_version(run(&args), &args);
    }
}

#[test]
fn help_wins_over_version() {
    let output = run(&["--version", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&output.stdout), HELP);
    assert!(output.stderr.is_empty());
}

#[test]
fn version_is_only_recognized_in_first_position() {
    let output = run(&["--foreground", "--version"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unknown argument: --version"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn gc_does_not_accept_version() {
    let output = run(&["gc", "--version"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unknown argument: --version"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn short_version_flag_is_not_supported() {
    let output = run(&["-V"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unknown argument: -V"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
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
        .expect("spawn rsia-daemon");
    assert_version(output, &["--version"]);
    assert!(!home.exists(), "--version must not create the data root");
}
