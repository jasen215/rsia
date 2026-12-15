#![allow(dead_code, unused_imports)]
use rsia_core::tools::output::{default_policy, effective_max_bytes, process};
use rsia_extension::tool::output::*;

const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn facts(raw: &[u8]) -> CaptureFacts {
    CaptureFacts {
        bytes_seen: raw.len(),
        bytes_seen_exact: true,
        capture_truncated: false,
        edge: CaptureEdge::Whole,
        digest: ZERO_DIGEST.into(),
        digest_partial: false,
        digest_scope: DigestScope::CapturedStream,
        selection: None,
    }
}

fn limits() -> OutputLimits {
    OutputLimits {
        max_bytes: DEFAULT_MAX_BYTES,
        max_capture_bytes: DEFAULT_MAX_CAPTURE_BYTES,
        max_lines: None,
        retention: Retention::Head,
        lines: None,
    }
}

fn policy() -> RedactionPolicy {
    default_policy(SourceKind::Terminal, RedactionMode::Off)
}

#[test]
fn empty_output_stays_empty_even_with_zero_budget() {
    let mut l = limits();
    l.max_bytes = 0;
    let out = process(b"", &facts(b""), &l, &policy()).unwrap();
    assert_eq!(out.text, "");
    assert!(!out.meta.truncated);
    assert_eq!(out.meta.bytes_marker, 0);
    assert_eq!(out.meta.bytes_seen, 0);
}

#[test]
fn only_the_v2_ruleset_is_accepted() {
    let v2 = default_policy(SourceKind::Terminal, RedactionMode::Mask);
    assert_eq!(v2.ruleset, "rsia.redact.v2");
    assert_eq!(v2.version, "2");
    assert!(v2.allowlist.is_empty());
    assert!(process(b"abc", &facts(b"abc"), &limits(), &v2).is_ok());

    let mut v1 = v2.clone();
    v1.ruleset = "rsia.redact.v1".into();
    assert_eq!(
        process(b"abc", &facts(b"abc"), &limits(), &v1).unwrap_err(),
        ProcessError::PolicyInvalid
    );
}

#[test]
fn small_whole_output_is_unchanged() {
    let raw = b"hello\n";
    let out = process(raw, &facts(raw), &limits(), &policy()).unwrap();
    assert_eq!(out.text, "hello\n");
    assert_eq!(out.meta.bytes_kept, 6);
    assert_eq!(out.meta.bytes_kept_raw, 6);
    assert_eq!(out.meta.bytes_returned, 6);
    assert_eq!(out.meta.bytes_marker, 0);
    assert!(!out.meta.truncated);
    assert_eq!(out.meta.policy_version, "2");
}

#[test]
fn non_utf8_is_lossy_and_accounts_raw_bytes() {
    let raw = &[0xff, b'a'];
    let out = process(raw, &facts(raw), &limits(), &policy()).unwrap();
    assert!(out.meta.lossy);
    assert_eq!(out.text, "\u{fffd}a");
    assert_eq!(out.meta.bytes_kept, 4);
    assert_eq!(out.meta.bytes_kept_raw, 2);
    assert_eq!(out.meta.bytes_omitted, 0);
}

#[test]
fn invalid_limits_and_capture_are_rejected() {
    let raw = b"abc";
    let too_small = OutputLimits {
        max_bytes: 10,
        max_capture_bytes: 9,
        ..limits()
    };
    assert_eq!(
        process(raw, &facts(raw), &too_small, &policy()).unwrap_err(),
        ProcessError::LimitInvalid
    );
    let mut bad = facts(raw);
    bad.bytes_seen = 2;
    assert_eq!(
        process(raw, &bad, &limits(), &policy()).unwrap_err(),
        ProcessError::CaptureInconsistent
    );
    let mut whole = facts(raw);
    whole.bytes_seen = 4;
    assert_eq!(
        process(raw, &whole, &limits(), &policy()).unwrap_err(),
        ProcessError::CaptureInconsistent
    );
    let mut digest = facts(raw);
    digest.digest = "ABC".into();
    assert_eq!(
        process(raw, &digest, &limits(), &policy()).unwrap_err(),
        ProcessError::CaptureInconsistent
    );
}

#[test]
fn head_edge_without_capture_truncation_must_match_raw_len() {
    let raw = b"abc";
    let mut capture = facts(raw);
    capture.edge = CaptureEdge::Head;
    capture.bytes_seen = 4;
    assert_eq!(
        process(raw, &capture, &limits(), &policy()).unwrap_err(),
        ProcessError::CaptureInconsistent
    );
}

#[test]
fn invalid_line_and_ratio_limits_are_rejected() {
    let raw = b"abc";
    let zero_lines = OutputLimits {
        max_lines: Some(0),
        ..limits()
    };
    assert_eq!(
        process(raw, &facts(raw), &zero_lines, &policy()).unwrap_err(),
        ProcessError::LimitInvalid
    );
    let low = OutputLimits {
        retention: Retention::HeadTail { head_ratio_bp: 999 },
        ..limits()
    };
    assert_eq!(
        process(raw, &facts(raw), &low, &policy()).unwrap_err(),
        ProcessError::LimitInvalid
    );
    let high = OutputLimits {
        retention: Retention::HeadTail {
            head_ratio_bp: 9001,
        },
        ..limits()
    };
    assert_eq!(
        process(raw, &facts(raw), &high, &policy()).unwrap_err(),
        ProcessError::LimitInvalid
    );
}

#[test]
fn policy_errors_are_closed_before_output() {
    let raw = b"sk-abcdefghijklmnop";
    let mut unknown = policy();
    unknown.ruleset = "rsia.redact.v9".into();
    assert_eq!(
        process(raw, &facts(raw), &limits(), &unknown).unwrap_err(),
        ProcessError::PolicyInvalid
    );
    let mut allow = policy();
    allow.allowlist = vec!["prefix.nope".into()];
    assert_eq!(
        process(raw, &facts(raw), &limits(), &allow).unwrap_err(),
        ProcessError::PolicyInvalid
    );
}

#[test]
fn whole_file_digest_requires_a_selection() {
    let raw = b"abc";
    let mut capture = facts(raw);
    capture.digest_scope = DigestScope::WholeFile;
    assert_eq!(
        process(raw, &capture, &limits(), &policy()).unwrap_err(),
        ProcessError::CaptureInconsistent
    );
    capture.selection = Some(SelectionFacts {
        start_line: 1,
        end_line: 1,
        total_lines: 1,
        file_bytes: 3,
    });
    assert!(process(raw, &capture, &limits(), &policy()).is_ok());
}

#[test]
fn effective_max_bytes_uses_the_default_and_takes_the_smaller_budget() {
    assert_eq!(effective_max_bytes(0, 1_000_000), DEFAULT_MAX_BYTES);
    assert_eq!(effective_max_bytes(1_024, 1_000_000), 1_024);
    assert_eq!(effective_max_bytes(200_000, 131_072), 131_072);
}
