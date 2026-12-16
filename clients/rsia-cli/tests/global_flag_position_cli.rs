#![allow(dead_code, unused_imports)]
//! Global flags before a subcommand (spec 41.9).
//!
//! Every case exits before touching the daemon: parse errors or the
//! chat command's non-interactive branch.

#![cfg(unix)]

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("spawn rsia")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn an_unknown_leading_flag_is_a_clap_error() {
    let output = run(&["--bogus"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        output.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let text = stderr(&output);
    assert!(text.starts_with("error: "), "{text}");
    assert!(
        text.contains("unexpected argument '--bogus' found"),
        "{text}"
    );
    assert!(
        text.contains("For more information, try '--help'."),
        "{text}"
    );
}

#[test]
fn approvals_still_names_the_permissions_replacement() {
    let output = run(&["approvals", "x"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("unknown command: approvals; use permissions"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_flag_before_approvals_is_a_clap_error() {
    let output = run(&["--verbose", "approvals", "x"]);
    assert_eq!(output.status.code(), Some(2));
    let text = stderr(&output);
    assert!(text.starts_with("error: "), "{text}");
    assert!(
        text.contains("unrecognized subcommand 'approvals'"),
        "{text}"
    );
    assert!(
        text.contains("For more information, try '--help'."),
        "{text}"
    );
}

#[test]
fn a_flag_before_permissions_reaches_the_shared_parser() {
    let output = run(&["--verbose", "permissions", "add", "x"]);
    assert_eq!(output.status.code(), Some(2));
    let text = stderr(&output);
    assert!(text.starts_with("usage: rsia permissions"), "{text}");
    assert!(text.contains("-- <words...>"), "{text}");
}

#[test]
fn an_error_before_help_wins() {
    let output = run(&["--verbose", "chat", "--badflag", "--help"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let text = stderr(&output);
    assert!(text.starts_with("error: "), "{text}");
    assert!(
        text.contains("unexpected argument '--badflag' found"),
        "{text}"
    );
    assert!(
        text.contains("For more information, try '--help'."),
        "{text}"
    );
}

#[test]
fn an_explicit_chat_run_keeps_the_non_interactive_prompt() {
    let output = run(&["chat"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        stderr(&output),
        "non-interactive: use `rsia ask <prompt>`\n"
    );
}

#[test]
fn a_bare_machine_output_run_is_refused_for_tui() {
    let output = run(&["--json"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        stderr(&output),
        "--json, --ndjson, and --plain are not supported for tui\n"
    );
}

#[test]
fn a_flag_before_provider_login_reports_the_flag() {
    let output = run(&["--verbose", "provider", "login", "--secret"]);
    assert_eq!(output.status.code(), Some(2));
    let text = stderr(&output);
    assert!(text.starts_with("error: "), "{text}");
    assert!(
        text.contains("unexpected argument '--secret' found"),
        "{text}"
    );
    assert!(
        text.contains("For more information, try '--help'."),
        "{text}"
    );
}

#[test]
fn the_separator_is_still_rejected() {
    let output = run(&["ask", "--", "x"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(stderr(&output), "unknown argument: --\n");
}
