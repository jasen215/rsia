#![allow(dead_code, unused_imports)]
//! Truncation, line snapping, marker, and accounting acceptance tests (spec 46, Task 4).

use rsia_core::tools::output::{default_policy, process};
use rsia_extension::tool::output::*;

const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const HEAD_TOKEN: &str = "HEAD-MARKER";
const TAIL_TOKEN: &str = "TAIL-MARKER";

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

fn policy() -> RedactionPolicy {
    default_policy(SourceKind::Terminal, RedactionMode::Mask)
}

fn limits(max_bytes: usize, retention: Retention) -> OutputLimits {
    OutputLimits {
        max_bytes,
        max_capture_bytes: 1024 * 1024,
        max_lines: None,
        retention,
        lines: None,
    }
}

fn mixed(size: usize) -> Vec<u8> {
    let mut v = vec![b'x'; size];
    v[..HEAD_TOKEN.len()].copy_from_slice(HEAD_TOKEN.as_bytes());
    v[size - TAIL_TOKEN.len()..].copy_from_slice(TAIL_TOKEN.as_bytes());
    v
}

#[test]
fn head_keeps_the_prefix_and_appends_the_marker() {
    let raw = mixed(8_192);
    let out = process(&raw, &facts(&raw), &limits(512, Retention::Head), &policy()).unwrap();
    assert!(out.meta.bytes_kept <= 512);
    assert!(out.text.starts_with(HEAD_TOKEN));
    assert!(!out.text.contains(TAIL_TOKEN));
    assert!(out.text.contains("[truncated "));
    assert!(out.meta.truncated);
    assert_eq!(out.meta.truncated_by, Some(TruncatedBy::Bytes));
}

#[test]
fn tail_keeps_the_suffix_and_prepends_the_marker() {
    let raw = mixed(8_192);
    let out = process(&raw, &facts(&raw), &limits(512, Retention::Tail), &policy()).unwrap();
    assert!(out.meta.bytes_kept <= 512);
    assert!(out.text.ends_with(TAIL_TOKEN));
    assert!(!out.text.contains(HEAD_TOKEN));
    assert!(out.text.starts_with("\n... [truncated "));
}

#[test]
fn head_tail_keeps_both_ends_within_budget() {
    let raw = mixed(1024 * 1024);
    let out = process(
        &raw,
        &facts(&raw),
        &limits(
            DEFAULT_MAX_BYTES,
            Retention::HeadTail {
                head_ratio_bp: 7_000,
            },
        ),
        &policy(),
    )
    .unwrap();
    assert!(out.meta.bytes_kept <= DEFAULT_MAX_BYTES);
    assert!(out.text.contains(HEAD_TOKEN));
    assert!(out.text.contains(TAIL_TOKEN));
    assert_eq!(out.text.matches("[truncated").count(), 1);
}

#[test]
fn zero_budget_returns_marker_only() {
    let raw = b"abc\ndef\n";
    let out = process(raw, &facts(raw), &limits(0, Retention::Head), &policy()).unwrap();
    assert_eq!(out.meta.bytes_kept, 0);
    assert_eq!(
        out.text,
        "\n... [truncated 8 bytes of 8 total; narrow the request or read a range] ...\n"
    );
    assert!(out.meta.truncated);
}

#[test]
fn tail_with_zero_budget_still_returns_the_marker() {
    let raw = b"abc";
    let out = process(raw, &facts(raw), &limits(0, Retention::Tail), &policy()).unwrap();
    assert_eq!(out.meta.bytes_kept, 0);
    assert!(out.meta.bytes_marker > 0);
    assert!(out.text.starts_with("\n... [truncated "));
}

#[test]
fn line_cap_reports_lines_and_byte_truncation() {
    let raw = b"a\nb\nc\nd\n";
    let mut l = limits(64, Retention::Head);
    l.max_lines = Some(2);
    let out = process(raw, &facts(raw), &l, &policy()).unwrap();
    assert_eq!(
        out.text,
        "a\nb\n\n... [truncated 4 bytes of 8 total; narrow the request or read a range] ...\n"
    );
    assert_eq!(out.meta.truncated_by, Some(TruncatedBy::Lines));
}

#[test]
fn head_tail_degrades_to_head_when_cut_points_overlap() {
    let raw = b"abcdefghij";
    let out = process(
        raw,
        &facts(raw),
        &limits(
            12,
            Retention::HeadTail {
                head_ratio_bp: 5_000,
            },
        ),
        &policy(),
    )
    .unwrap();
    assert!(out.meta.bytes_kept <= 12);
    assert!(out.text.starts_with("abcdef"));
    assert_eq!(out.text.matches("[truncated").count(), 1);
}

#[test]
fn one_line_in_head_tail_degrades_to_head() {
    let raw = b"abcdefghij";
    let mut l = limits(
        4,
        Retention::HeadTail {
            head_ratio_bp: 7_000,
        },
    );
    l.max_lines = Some(1);
    let out = process(raw, &facts(raw), &l, &policy()).unwrap();
    assert!(out.text.starts_with("abcd"));
}

#[test]
fn single_long_line_sets_first_line_partial() {
    let raw = b"abcdefghij";
    let out = process(raw, &facts(raw), &limits(4, Retention::Head), &policy()).unwrap();
    assert!(out.meta.first_line_partial);
    assert!(out.meta.bytes_kept <= 4);
}

#[test]
fn random_bytes_never_panic_and_stay_within_budget() {
    let mut raw = Vec::new();
    let mut state = 0x1234_5678u32;
    for _ in 0..8_192 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        raw.push((state >> 24) as u8);
    }
    let out = process(
        &raw,
        &facts(&raw),
        &limits(
            1_024,
            Retention::HeadTail {
                head_ratio_bp: 7_000,
            },
        ),
        &policy(),
    )
    .unwrap();
    assert!(out.meta.bytes_kept <= 1_024);
    assert!(std::str::from_utf8(out.text.as_bytes()).is_ok());
}

#[test]
fn a_cut_inside_a_sentinel_leaks_neither_side() {
    let secret = "sk-abcdefghijklmnop";
    let raw = format!("A {secret} B{}", "z".repeat(128));
    let mut p = policy();
    p.mode = RedactionMode::Sentinel;
    let mut l = limits(
        24,
        Retention::HeadTail {
            head_ratio_bp: 5_000,
        },
    );
    l.max_lines = None;
    let out = process(raw.as_bytes(), &facts(raw.as_bytes()), &l, &p).unwrap();
    assert!(!out.text.contains(secret));
    assert!(!out.text.contains("redacted:prefix"));
    assert_eq!(out.meta.redactions[0].count, 1);
}

#[test]
fn marker_is_ascii_and_reports_exact_counts() {
    let raw = mixed(1_000);
    let out = process(&raw, &facts(&raw), &limits(100, Retention::Head), &policy()).unwrap();
    assert!(out.text.is_ascii());
    assert!(out.text.contains(&format!(
        "[truncated {} bytes of {} total",
        out.meta.bytes_omitted, out.meta.bytes_seen
    )));
    assert_eq!(out.meta.bytes_returned, out.text.len());
    assert_eq!(
        out.meta.bytes_returned,
        out.meta.bytes_kept + out.meta.bytes_marker
    );
}

#[test]
fn capture_truncation_marks_truncated_and_uses_the_lower_bound_marker() {
    let raw = b"abcde";
    let mut capture = facts(raw);
    capture.edge = CaptureEdge::Head;
    capture.bytes_seen = 9;
    capture.bytes_seen_exact = false;
    capture.capture_truncated = true;
    capture.digest_partial = true;
    let out = process(raw, &capture, &limits(100, Retention::Head), &policy()).unwrap();
    assert!(out.meta.truncated);
    assert_eq!(out.meta.truncated_by, Some(TruncatedBy::Capture));
    assert!(out.text.contains("continues beyond 9 captured bytes"));
    assert!(!out.text.contains("[truncated 4 bytes"));
}

#[test]
fn accounting_is_conserved() {
    for max in [0, 1, 7, 64, 1_024] {
        let raw = mixed(4_096);
        let out = process(
            &raw,
            &facts(&raw),
            &limits(
                max,
                Retention::HeadTail {
                    head_ratio_bp: 7_000,
                },
            ),
            &policy(),
        )
        .unwrap();
        assert_eq!(out.meta.bytes_returned, out.text.len());
        assert_eq!(
            out.meta.bytes_returned,
            out.meta.bytes_kept + out.meta.bytes_marker
        );
        assert_eq!(
            out.meta.bytes_kept_raw + out.meta.bytes_omitted,
            out.meta.bytes_seen
        );
        assert!(out.meta.bytes_kept <= max);
    }
}

#[test]
fn selection_header_precedes_the_body_and_counts_as_marker() {
    let raw = b"beta\ngamma\n";
    let mut capture = facts(raw);
    capture.selection = Some(SelectionFacts {
        start_line: 2,
        end_line: 3,
        total_lines: 9,
        file_bytes: 100,
    });
    let out = process(raw, &capture, &limits(100, Retention::Head), &policy()).unwrap();
    assert_eq!(out.text, "[lines 2-3 of 9]\nbeta\ngamma\n");
    assert_eq!(out.meta.bytes_marker, "[lines 2-3 of 9]\n".len());
    assert_eq!(out.meta.bytes_kept, raw.len());
}

#[test]
fn selection_header_survives_zero_budget() {
    let raw = b"beta\n";
    let mut capture = facts(raw);
    capture.selection = Some(SelectionFacts {
        start_line: 2,
        end_line: 2,
        total_lines: 9,
        file_bytes: 100,
    });
    let out = process(raw, &capture, &limits(0, Retention::Head), &policy()).unwrap();
    assert!(out.text.starts_with("[lines 2-2 of 9]\n"));
    assert_eq!(out.meta.bytes_kept, 0);
    assert!(out.meta.bytes_marker > "[lines 2-2 of 9]\n".len());
}
