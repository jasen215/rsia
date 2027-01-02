#![allow(dead_code, unused_imports)]
//! Local secret capture behaviour (spec 33 §4).
//!
//! Every test uses the in-memory store: no test touches a real keychain.

use std::path::Path;
use std::process::Output;

#[test]
fn input_validation_rejects_empty_and_oversized_values() {
    use rsia_cli::secret_input::validate_secret_input;
    assert_eq!(validate_secret_input("v\n").unwrap(), "v");
    assert_eq!(validate_secret_input("v\r\n").unwrap(), "v");
    assert!(validate_secret_input("").is_err());
    assert!(validate_secret_input("\n").is_err());
    assert!(validate_secret_input(&"a".repeat(8193)).is_err());
}

#[test]
fn a_captured_env_value_round_trips() {
    // Edition 2024 makes `set_var` unsafe and the workspace denies
    // `unsafe_code`, so the capture runs in a child with an explicit value.
    let dir = tempfile::tempdir().unwrap();
    let captured = dir.path().join("captured");
    let out = run_capture_child(
        "RSIA_CAPTURE_ROUND_TRIP",
        Some("sk-explicit-value"),
        Some(&captured),
    );
    assert_eq!(out.status.code(), Some(0));
    let expected = std::fs::read_to_string(&captured).expect("the child wrote the value");
    assert_eq!(expected, "sk-explicit-value");
}

#[test]
fn from_env_unset_matches_the_failure_envelope_golden() {
    assert!(std::env::var_os("RSIA_P33_GOLDEN_UNSET").is_none());
    let error =
        rsia_cli::commands::provider::capture_from_env("RSIA_P33_GOLDEN_UNSET").unwrap_err();
    assert_eq!(error.exit_code(), 2);
    let actual =
        serde_json::to_string(&rsia_cli::commands::failure_envelope(&error)).expect("json");
    let expected = include_str!("golden/from-env-unset.json");
    assert_eq!(format!("{actual}\n"), expected);
}

/// The variable a parent test uses to tell the child which name to capture.
const CAPTURE_CHILD_ENV: &str = "RSIA_CAPTURE_FROM_ENV_CHILD_VARIABLE";
/// Set for the child to print the captured value, so the round-trip test can
/// read it back without mutating the parent environment.
const CAPTURE_CHILD_PRINT: &str = "RSIA_CAPTURE_FROM_ENV_CHILD_PRINT";
/// Set for the child to write the captured value to this path.
const CAPTURE_CHILD_OUT: &str = "RSIA_CAPTURE_FROM_ENV_CHILD_OUT";

/// Child half of the process tests below. It is a no-op unless a parent test
/// set [`CAPTURE_CHILD_ENV`], because the workspace denies `unsafe_code` and
/// edition 2024 makes `std::env::set_var` unsafe.
#[test]
fn capture_from_env_child() {
    let Ok(variable) = std::env::var(CAPTURE_CHILD_ENV) else {
        return;
    };
    match rsia_cli::commands::provider::capture_from_env(&variable) {
        Ok(value) => {
            if let Some(path) = std::env::var_os(CAPTURE_CHILD_OUT) {
                std::fs::write(path, value.expose()).expect("write the captured value");
            } else if std::env::var_os(CAPTURE_CHILD_PRINT).is_some() {
                print!("{}", value.expose());
            }
            std::process::exit(0);
        }
        Err(error) => {
            assert_eq!(error.exit_code(), 2);
            eprintln!("{error}");
            std::process::exit(2);
        }
    }
}

/// Runs [`capture_from_env_child`] in a child process with `variable` set to
/// `value` (or unset), the only safe way to control the process environment.
fn run_capture_child(variable: &str, value: Option<&str>, out: Option<&Path>) -> Output {
    let mut command = std::process::Command::new(std::env::current_exe().expect("test binary"));
    command
        .arg("provider_secret_cli::capture_from_env_child")
        .arg("--exact")
        .arg("--nocapture")
        .env(CAPTURE_CHILD_ENV, variable)
        .env(CAPTURE_CHILD_PRINT, "1");
    if let Some(path) = out {
        command.env(CAPTURE_CHILD_OUT, path);
    }
    if let Some(value) = value {
        command.env(variable, value);
    }
    command.output().expect("run the capture child")
}

#[test]
fn capture_from_env_drops_one_trailing_line_ending() {
    // A secret captured from the environment is stored with at most one line
    // ending removed. Storing the `\n` verbatim would break every provider that
    // compares tokens exactly.
    let dir = tempfile::tempdir().unwrap();
    for (name, raw) in [
        ("RSIA_CAPTURE_TRAILING", "sk-env-value\n"),
        ("RSIA_CAPTURE_TRAILING_CRLF", "sk-env-value\r\n"),
    ] {
        let captured = dir.path().join(name);
        let out = run_capture_child(name, Some(raw), Some(&captured));
        assert_eq!(out.status.code(), Some(0), "{name}");
        let stored = std::fs::read_to_string(&captured).expect("the child wrote the value");
        assert_eq!(stored, "sk-env-value", "{name}");
    }
}

#[test]
fn capture_from_env_rejects_an_empty_value() {
    let out = run_capture_child("RSIA_CAPTURE_EMPTY", Some(""), None);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("is empty"), "{stderr}");
}

#[test]
fn capture_from_env_rejects_an_oversized_value_without_printing_it() {
    let value = "a".repeat(rsia_provider::secret::MAX_SECRET_BYTES + 1);
    let out = run_capture_child("RSIA_CAPTURE_OVERSIZED", Some(&value), None);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("exceeds"), "{stderr}");
    assert!(!stderr.contains("aaaa"), "the value must not be printed");
}

#[test]
fn capture_from_env_rejects_control_characters_without_printing_them() {
    let out = run_capture_child("RSIA_CAPTURE_CONTROL", Some("abc\u{1}def"), None);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("control characters"), "{stderr}");
    assert!(!stderr.contains("abc"), "the value must not be printed");
}

#[test]
fn capture_from_env_rejects_an_invalid_name() {
    let out = run_capture_child("1BAD", Some("sk-live-abc"), None);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not a valid environment variable name"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("sk-live-abc"),
        "the value must not be printed"
    );
}
