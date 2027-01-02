#![allow(dead_code, unused_imports)]
//! Clap usage errors are printed by clap and exit 2 (spec 41.13).
//!
//! Only semantic refusals (`approvals`, the separator guard, the old
//! `from_tree` converters, and `from_flags`) keep the one-line shape.

#![cfg(unix)]

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("spawn rsia")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_clap_error(args: &[&str], anchors: &[&str]) {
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
    assert!(text.starts_with("error: "), "{args:?}: {text}");
    assert!(
        text.contains("For more information, try '--help'."),
        "{args:?}: {text}"
    );
    for anchor in anchors {
        assert!(
            text.contains(anchor),
            "{args:?}: missing {anchor:?} in {text}"
        );
    }
}

#[test]
fn an_unknown_root_flag_is_clap_direct() {
    assert_clap_error(
        &["--badflag"],
        &["unexpected argument '--badflag' found", "Usage: rsia"],
    );
}

#[test]
fn an_unknown_flag_after_a_subcommand_is_clap_direct() {
    assert_clap_error(
        &["status", "--version"],
        &[
            "unexpected argument '--version' found",
            "Usage: rsia status",
        ],
    );
    assert_clap_error(
        &["ask", "hello", "--version"],
        &["unexpected argument '--version' found", "Usage: rsia ask"],
    );
    assert_clap_error(
        &["provider", "test", "--bogus"],
        &["unexpected argument '--bogus' found"],
    );
    assert_clap_error(
        &["agent", "create", "-scout"],
        &["unexpected argument '-s' found"],
    );
}

#[test]
fn an_error_before_help_is_clap_direct() {
    assert_clap_error(
        &["--badflag", "--help"],
        &["unexpected argument '--badflag' found"],
    );
    assert_clap_error(
        &["--verbose", "chat", "--badflag", "--help"],
        &["unexpected argument '--badflag' found"],
    );
}

#[test]
fn a_missing_flag_value_is_clap_direct() {
    for args in [
        &["init", "--workspace-root"][..],
        &["workspace", "add", "--name"][..],
        &[
            "channel",
            "approve",
            "01JCE7Y8Z6QK4M2N8V3T5B9X1D",
            "--group-tools",
        ][..],
        &["provider", "test", "--model"][..],
    ] {
        assert_clap_error(args, &["a value is required for", "but none was supplied"]);
    }
}

#[test]
fn a_missing_required_provider_word_is_clap_direct() {
    for args in [
        &["provider", "login"][..],
        &["provider", "logout"][..],
        &["provider", "default"][..],
        &["provider", "default", "alpha"][..],
    ] {
        assert_clap_error(
            args,
            &[
                "the following required arguments were not provided",
                "Usage: rsia provider",
            ],
        );
    }
}

#[test]
fn an_extra_provider_token_is_echoed() {
    for args in [
        &["provider", "login", "main", "sk-live-X"][..],
        &["provider", "logout", "main", "sk-live-X"][..],
    ] {
        assert_clap_error(args, &["unexpected argument 'sk-live-X' found"]);
    }
}

#[test]
fn a_missing_or_extra_mcp_server_is_clap_direct() {
    assert_clap_error(
        &["mcp", "login"],
        &[
            "the following required arguments were not provided",
            "<server>",
        ],
    );
    assert_clap_error(
        &["mcp", "login", "github", "extra"],
        &["unexpected argument 'extra' found"],
    );
}

#[test]
fn an_unknown_subcommand_is_clap_direct() {
    for args in [
        &["provider", "bogus"][..],
        &["config", "bogus"][..],
        &["agent", "bogus"][..],
        &["goal", "update"][..],
        &["skills", "show"][..],
        &["session", "bogus"][..],
        &["workspace", "delete", "proj"][..],
    ] {
        let token = args[1];
        let anchor = format!("unrecognized subcommand '{token}'");
        assert_clap_error(args, &[anchor.as_str()]);
    }
}

#[test]
fn a_missing_provider_or_mcp_subcommand_is_clap_direct() {
    assert_clap_error(
        &["provider"],
        &["'rsia provider' requires a subcommand but one was not provided"],
    );
    assert_clap_error(
        &["mcp"],
        &["'rsia mcp' requires a subcommand but one was not provided"],
    );
}

#[test]
fn an_extra_positional_is_clap_direct() {
    for (args, token) in [
        (&["skills", "list", "extra"][..], "extra"),
        (
            &["provider", "default", "alpha", "beta", "--model", "m"][..],
            "beta",
        ),
        (&["workspace", "list", "--all"][..], "--all"),
    ] {
        let anchor = format!("unexpected argument '{token}' found");
        assert_clap_error(args, &[anchor.as_str()]);
    }
}

#[test]
fn a_foreign_subcommand_flag_is_clap_direct() {
    for args in [
        &["ask", "hi", "--workspace-root", "/x"][..],
        &["status", "--workspace-root", "/x"][..],
        &["workspace", "list", "--workspace-root", "/x"][..],
        &["agent", "list", "--workspace-root", "/x"][..],
        &["workspace", "list", "--data-root", "/x"][..],
        &["workspace", "add", "/w/proj", "--workspace-root", "/x"][..],
        &["workspace", "add", "/w/proj", "--marker"][..],
        &["workspace", "remove", "proj", "--bind-workspace", "x"][..],
        &["ask", "hi", "--bind-workspace", "w"][..],
        &["status", "--bind-workspace", "w"][..],
    ] {
        let flag = args
            .iter()
            .find(|word| word.starts_with("--") && **word != "--root")
            .expect("a foreign flag");
        let anchor = format!("unexpected argument '{flag}' found");
        assert_clap_error(args, &[anchor.as_str()]);
    }
}

#[test]
fn help_and_version_stay_clean() {
    for args in [
        &["--help"][..],
        &["--version"][..],
        &["status", "--help"][..],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        assert!(output.stderr.is_empty(), "{args:?}: {}", stderr(&output));
        assert!(!output.stdout.is_empty(), "{args:?}");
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

#[test]
fn a_bare_permissions_error_stays_hand_written() {
    let output = run(&["permissions"]);
    assert_eq!(output.status.code(), Some(2));
    let text = stderr(&output);
    assert!(text.starts_with("usage: rsia permissions"), "{text}");
    assert!(!text.starts_with("error:"), "{text}");
}

#[test]
fn a_flag_prefixed_approvals_is_clap_direct() {
    assert_clap_error(
        &["--verbose", "approvals", "x"],
        &["unrecognized subcommand 'approvals'"],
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
        (
            &[
                "provider", "default", "alpha", "--model", "a", "--model", "b",
            ][..],
            "--model given more than once\n",
        ),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(stderr(&output), text, "{args:?}");
    }
}
