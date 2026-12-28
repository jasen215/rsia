#![allow(dead_code, unused_imports)]
//! Output pipeline window tests (spec 52.3 §3.3).

use rsia_core::tools::output::{
    default_policy, process, process_with_window, sanitize_terminal_text,
};
use rsia_extension::tool::output::*;

const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn facts(capture_truncated: bool, bytes_seen: usize) -> CaptureFacts {
    CaptureFacts {
        bytes_seen,
        bytes_seen_exact: true,
        capture_truncated,
        edge: CaptureEdge::Tail,
        digest: ZERO_DIGEST.into(),
        digest_partial: false,
        digest_scope: DigestScope::CapturedStream,
        selection: None,
    }
}

fn limits(max_bytes: usize) -> OutputLimits {
    OutputLimits {
        max_bytes,
        max_capture_bytes: 2 * 1024 * 1024,
        max_lines: Some(DEFAULT_MAX_LINES),
        retention: Retention::Tail,
        lines: None,
    }
}

fn policy() -> RedactionPolicy {
    default_policy(SourceKind::Terminal, RedactionMode::Mask)
}

fn merged(stdout: &str) -> Vec<u8> {
    format!("\n=== stdout ===\n{stdout}\n=== stderr ===\n").into_bytes()
}

#[test]
fn a_non_truncated_output_has_no_window() {
    let raw = merged("ok");
    let capture = facts(false, raw.len());
    let limits = limits(128);
    let (processed, window) =
        process_with_window(&raw, &capture, &limits, &policy()).expect("the input is valid");
    assert!(!processed.meta.truncated);
    assert_eq!(window, None);
    assert_eq!(
        processed,
        process(&raw, &capture, &limits, &policy()).expect("the input is valid")
    );
}

#[test]
fn a_truncated_output_returns_the_full_sanitized_window_with_headers() {
    let body = "a\n".repeat(300);
    let raw = merged(&body);
    let capture = facts(false, raw.len());
    let (processed, window) =
        process_with_window(&raw, &capture, &limits(128), &policy()).expect("the input is valid");
    assert!(processed.meta.truncated);
    assert!(!processed.meta.capture_truncated);
    assert!(processed.text.starts_with("\n... [truncated "));
    let window = window.expect("a truncated, uncut capture has a window");
    assert!(window.starts_with("\n=== stdout ===\n"));
    assert!(window.contains("\n=== stderr ===\n"));
    assert!(window.contains(&body), "the window holds the full output");
    assert!(!window.contains("[truncated"), "the window has no marker");
    assert_eq!(window, String::from_utf8(raw).expect("valid utf-8"));
}

#[test]
fn a_capture_truncated_output_has_no_window() {
    let raw = merged(&"b\n".repeat(300));
    let capture = facts(true, raw.len() + 4096);
    let (processed, window) =
        process_with_window(&raw, &capture, &limits(128), &policy()).expect("the input is valid");
    assert!(processed.meta.truncated);
    assert!(processed.meta.capture_truncated);
    assert_eq!(window, None);
}

#[test]
fn a_truncated_redacted_secret_is_masked_in_both_views() {
    let secret = "sk-1234567890abcdefghij";
    let stdout = format!("{}\n{secret}\n", "x".repeat(600));
    let raw = merged(&stdout);
    let capture = facts(false, raw.len());
    let (processed, window) =
        process_with_window(&raw, &capture, &limits(128), &policy()).expect("the input is valid");
    let window = window.expect("a window exists");
    assert!(!window.contains(secret));
    assert!(window.contains("***"), "{window}");
    assert!(!processed.text.contains(secret));
    assert!(processed.text.contains("***"), "{}", processed.text);
    assert!(!processed.meta.redactions.is_empty());
}

#[test]
fn a_window_is_sanitized_once_and_carries_no_terminal_controls() {
    let stdout = "\u{1b}[31mred\u{1b}[0m\u{200b}x\n".repeat(80);
    let raw = merged(&stdout);
    let capture = facts(false, raw.len());
    let (processed, window) =
        process_with_window(&raw, &capture, &limits(64), &policy()).expect("the input is valid");
    let window = window.expect("a window exists");
    for text in [&window, &processed.text] {
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains('\u{200b}'));
        assert!(text.contains("red"));
        assert!(text.contains('x'));
    }
    assert_eq!(
        window,
        sanitize_terminal_text(&String::from_utf8(raw).expect("valid utf-8"))
    );
}

#[test]
fn invalid_inputs_return_the_same_error_from_both_functions() {
    let raw = merged("hello");
    let capture = facts(false, raw.len());

    let mut bad_limits = limits(100);
    bad_limits.max_capture_bytes = 50;
    assert_eq!(
        process(&raw, &capture, &bad_limits, &policy()).unwrap_err(),
        ProcessError::LimitInvalid
    );
    assert_eq!(
        process_with_window(&raw, &capture, &bad_limits, &policy()).unwrap_err(),
        ProcessError::LimitInvalid
    );

    let short_capture = facts(false, raw.len() - 1);
    assert_eq!(
        process(&raw, &short_capture, &limits(128), &policy()).unwrap_err(),
        ProcessError::CaptureInconsistent
    );
    assert_eq!(
        process_with_window(&raw, &short_capture, &limits(128), &policy()).unwrap_err(),
        ProcessError::CaptureInconsistent
    );

    let mut bad_policy = policy();
    bad_policy.ruleset = "wrong".into();
    assert_eq!(
        process(&raw, &capture, &limits(128), &bad_policy).unwrap_err(),
        ProcessError::PolicyInvalid
    );
    assert_eq!(
        process_with_window(&raw, &capture, &limits(128), &bad_policy).unwrap_err(),
        ProcessError::PolicyInvalid
    );
}

#[test]
fn an_empty_capture_has_no_window() {
    let capture = facts(false, 0);
    let (processed, window) =
        process_with_window(b"", &capture, &limits(128), &policy()).expect("the input is valid");
    assert_eq!(window, None);
    assert_eq!(
        processed,
        process(b"", &capture, &limits(128), &policy()).expect("the input is valid")
    );
}

#[test]
fn process_and_process_with_window_share_the_same_model_text() {
    for stdout in ["small\n", &"c\n".repeat(300)] {
        let raw = merged(stdout);
        let capture = facts(false, raw.len());
        let limits = limits(128);
        let expected = process(&raw, &capture, &limits, &policy()).expect("the input is valid");
        let (actual, _) =
            process_with_window(&raw, &capture, &limits, &policy()).expect("the input is valid");
        assert_eq!(actual.text, expected.text);
        assert_eq!(actual.meta, expected.meta);
    }
}
