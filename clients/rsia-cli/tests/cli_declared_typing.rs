#![allow(dead_code, unused_imports)]
//! The declared command model (specs 41.10, 41.13): single-value checks run in
//! clap and print clap's multi-line error; semantic refusals stay one line.

#![cfg(unix)]

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("spawn rsia")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_invalid_value(args: &[&str], flag: &str, reason: &str) {
    let output = run(args);
    assert_eq!(
        output.status.code(),
        Some(2),
        "{args:?}: {}",
        stderr(&output)
    );
    assert!(
        output.stdout.is_empty(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let text = stderr(&output);
    assert!(
        text.starts_with("error: invalid value "),
        "{args:?}: {text}"
    );
    assert!(text.contains(&format!("for '{flag}'")), "{args:?}: {text}");
    assert!(text.contains(reason), "{args:?}: {text}");
    assert!(
        text.contains("For more information, try '--help'."),
        "{args:?}: {text}"
    );
}

#[test]
fn an_invalid_approval_policy_is_clap_direct() {
    assert_invalid_value(
        &["--approval", "bogus", "status"],
        "--approval <ask|deny|allow>",
        "unknown approval policy: bogus; use ask, deny, or allow",
    );
}

#[test]
fn the_permissions_pre_scan_keeps_the_one_line_approval_error() {
    let output = run(&["--approval", "bogus", "permissions", "list"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        stderr(&output),
        "unknown approval policy: bogus; use ask, deny, or allow\n"
    );
}

#[test]
fn an_empty_add_dir_is_clap_direct() {
    for value in [":rw", ":ro"] {
        assert_invalid_value(
            &["ask", "hi", "--add-dir", value],
            "--add-dir <path>",
            "--add-dir needs a non-empty path",
        );
    }
}

#[test]
fn an_invalid_from_seq_is_clap_direct() {
    assert_invalid_value(
        &[
            "session",
            "attach",
            "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
            "--from-seq",
            "0",
        ],
        "--from-seq <n>",
        "--from-seq must be at least 1",
    );
    assert_invalid_value(
        &[
            "session",
            "attach",
            "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
            "--from-seq",
            "abc",
        ],
        "--from-seq <n>",
        "invalid --from-seq: abc",
    );
}

#[test]
fn an_invalid_init_agent_id_is_clap_direct() {
    assert_invalid_value(
        &["init", "--agent-id", "Bad"],
        "--agent-id <id>",
        "invalid agent id: Bad; try \"bad\"",
    );
}

#[test]
fn semantic_refusals_stay_one_line() {
    for (args, text) in [
        (
            &["status", "--ndjson"][..],
            "--ndjson is not supported for this command\n",
        ),
        (
            &["tui", "--json"][..],
            "--json, --ndjson, and --plain are not supported for tui\n",
        ),
        (&["ask"][..], "usage: rsia ask <prompt>\n"),
        (
            &["ask", "hi", "--stream", "--no-stream"][..],
            "--stream and --no-stream cannot be used together\n",
        ),
        (
            &["session", "list", "extra"][..],
            "unknown argument: extra\n",
        ),
        (&["session", "rm"][..], "usage: rsia session rm <id>\n"),
        (
            &["session", "attach"][..],
            "usage: rsia session attach <id> [--from-seq <n>]\n",
        ),
        (
            &["config"][..],
            "usage: rsia config <path|status|validate|apply>\n",
        ),
        (&["skills"][..], "usage: rsia skills list\n"),
        (
            &["init", "--no-secret", "--secret-ref", "keychain:k"][..],
            "--no-secret and --secret-ref cannot be used together\n",
        ),
        (
            &["provider", "list", "extra"][..],
            "unknown argument: extra\n",
        ),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(stderr(&output), text, "{args:?}");
    }
}

#[test]
fn a_repeated_flag_stays_one_line() {
    for (args, text) in [
        (
            &["init", "--force", "--force"][..],
            "--force given more than once\n",
        ),
        (
            &["session", "list", "--all", "--all"][..],
            "--all given more than once\n",
        ),
        (
            &[
                "provider", "default", "alpha", "--model", "a", "--model", "b",
            ][..],
            "--model given more than once\n",
        ),
        (
            &["ask", "hi", "--stream", "--stream"][..],
            "--stream and --no-stream cannot be used together\n",
        ),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(stderr(&output), text, "{args:?}");
    }
}

#[test]
fn the_separator_and_approvals_stay_one_line() {
    for (args, text) in [
        (&["ask", "--", "x"][..], "unknown argument: --\n"),
        (&["--"][..], "unknown argument: --\n"),
        (
            &["approvals", "x"][..],
            "unknown command: approvals; use permissions\n",
        ),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(stderr(&output), text, "{args:?}");
    }
}
