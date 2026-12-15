#![allow(dead_code, unused_imports)]
//! Line-aware paging: complete-line pages, markers, and continuation facts (spec 141).

use rsia_core::tools::output::{default_policy, process};
use rsia_extension::tool::output::*;

const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn policy() -> RedactionPolicy {
    default_policy(SourceKind::FileRead, RedactionMode::Mask)
}

fn facts(raw: &[u8], selection: Option<SelectionFacts>) -> CaptureFacts {
    CaptureFacts {
        bytes_seen: raw.len(),
        bytes_seen_exact: true,
        capture_truncated: false,
        edge: CaptureEdge::Whole,
        digest: ZERO_DIGEST.into(),
        digest_partial: false,
        digest_scope: if selection.is_some() {
            DigestScope::WholeFile
        } else {
            DigestScope::CapturedStream
        },
        selection,
    }
}

fn line_limits(max_bytes: usize, total_lines: u32) -> OutputLimits {
    OutputLimits {
        max_bytes,
        max_capture_bytes: 1024 * 1024,
        max_lines: Some(DEFAULT_MAX_LINES),
        retention: Retention::Head,
        lines: Some(LinePaging { total_lines }),
    }
}

fn fixed_lines(count: usize, width: usize) -> Vec<u8> {
    let mut raw = Vec::with_capacity(count * width);
    for _ in 0..count {
        raw.extend(std::iter::repeat_n(b'x', width - 1));
        raw.push(b'\n');
    }
    raw
}

#[test]
fn a_byte_cut_backs_up_to_the_last_newline() {
    let raw = fixed_lines(10, 100);
    let out = process(&raw, &facts(&raw, None), &line_limits(250, 10), &policy()).unwrap();
    assert_eq!(out.meta.bytes_kept, 200);
    assert_eq!(
        &out.text[..200],
        &String::from_utf8(raw[..200].to_vec()).unwrap()[..]
    );
}

#[test]
fn a_cut_exactly_at_a_newline_keeps_the_line() {
    let raw = fixed_lines(10, 100);
    let out = process(&raw, &facts(&raw, None), &line_limits(200, 10), &policy()).unwrap();
    assert_eq!(out.meta.bytes_kept, 200);
}

#[test]
fn a_multibyte_character_never_splits_at_the_cut() {
    let raw = "éé\néé\néé\néé\néé\n".as_bytes().to_vec();
    let out = process(&raw, &facts(&raw, None), &line_limits(7, 5), &policy()).unwrap();
    assert_eq!(out.meta.bytes_kept, 5);
    assert_eq!(&out.text[..5], "éé\n");
}

#[test]
fn lines_kept_counts_complete_lines_from_the_raw_span() {
    let raw = b"a\nb\nc\n";
    let out = process(raw, &facts(raw, None), &line_limits(4, 3), &policy()).unwrap();
    assert_eq!(out.meta.lines_kept, 2);
    assert_eq!(out.meta.next_start_line, Some(3));
}

#[test]
fn a_final_unterminated_line_counts_at_file_end() {
    let raw = b"a\nb\ncc";
    let out = process(raw, &facts(raw, None), &line_limits(100, 3), &policy()).unwrap();
    assert_eq!(out.meta.lines_kept, 3);
    assert_eq!(out.meta.next_start_line, None);
}

#[test]
fn a_trailing_partial_line_is_not_counted() {
    let raw = b"a\nb\ncdefghij";
    let out = process(raw, &facts(raw, None), &line_limits(5, 3), &policy()).unwrap();
    assert_eq!(out.meta.lines_kept, 2);
    assert_eq!(out.meta.next_start_line, Some(3));
}

#[test]
fn a_complete_page_before_eof_reports_the_next_line() {
    let raw = b"a\nb\n";
    let selection = Some(SelectionFacts {
        start_line: 1,
        end_line: 2,
        total_lines: 4,
        file_bytes: 100,
    });
    let out = process(raw, &facts(raw, selection), &line_limits(100, 4), &policy()).unwrap();
    assert!(!out.meta.truncated);
    assert_eq!(out.meta.lines_kept, 2);
    assert_eq!(out.meta.next_start_line, Some(3));
}

#[test]
fn zero_budget_has_no_next_line_and_is_not_a_long_line() {
    let raw = b"a\nb\n";
    let out = process(raw, &facts(raw, None), &line_limits(0, 2), &policy()).unwrap();
    assert!(out.meta.truncated);
    assert_eq!(out.meta.lines_kept, 0);
    assert_eq!(out.meta.next_start_line, None);
    assert!(!out.meta.first_line_partial);
    assert!(!out.text.contains("alone exceeds"));
}

#[test]
fn a_long_first_line_reports_the_skipped_line() {
    let mut raw = vec![b'x'; 80];
    raw.extend_from_slice(b"b\n");
    let out = process(&raw, &facts(&raw, None), &line_limits(10, 2), &policy()).unwrap();
    assert!(out.meta.first_line_partial);
    assert_eq!(out.meta.lines_kept, 0);
    assert_eq!(out.meta.next_start_line, Some(2));
}

#[test]
fn line_paging_requires_head_retention() {
    let raw = b"a\n";
    let mut limits = line_limits(10, 1);
    limits.retention = Retention::Tail;
    assert_eq!(
        process(raw, &facts(raw, None), &limits, &policy()).unwrap_err(),
        ProcessError::LimitInvalid
    );
}

#[test]
fn a_truncated_page_names_the_next_start_line() {
    let raw = fixed_lines(10, 100);
    let out = process(&raw, &facts(&raw, None), &line_limits(250, 10), &policy()).unwrap();
    assert!(
        out.text
            .contains("[truncated 800 bytes of 1000 total; next start_line=3]")
    );
}

#[test]
fn a_truncated_page_without_a_next_line_uses_the_plain_marker() {
    let raw = fixed_lines(2, 100);
    let out = process(&raw, &facts(&raw, None), &line_limits(0, 2), &policy()).unwrap();
    assert!(out.text.contains("narrow the request or read a range"));
    assert!(!out.text.contains("next start_line"));
}

#[test]
fn an_inexact_page_names_the_next_start_line() {
    let raw = fixed_lines(10, 100);
    let mut capture = facts(&raw, None);
    capture.bytes_seen_exact = false;
    capture.digest_partial = true;
    capture.edge = CaptureEdge::Head;
    let out = process(&raw, &capture, &line_limits(250, 10), &policy()).unwrap();
    assert!(out.text.ends_with(
        "\n... [truncated: output continues beyond 1000 captured bytes; next start_line=3] ...\n"
    ));
}

#[test]
fn a_long_line_marker_names_shell_exec_and_the_skip_line() {
    let mut raw = vec![b'x'; 80];
    raw.extend_from_slice(b"b\n");
    let out = process(&raw, &facts(&raw, None), &line_limits(10, 2), &policy()).unwrap();
    assert!(
        out.text
            .contains("line 1 alone exceeds the 10-byte body budget")
    );
    assert!(out.text.contains("use shell_exec for the rest"));
    assert!(out.text.contains("start_line=2 skips it"));
}

#[test]
fn a_long_line_at_eof_omits_the_skip_clause() {
    let raw = vec![b'x'; 80];
    let out = process(&raw, &facts(&raw, None), &line_limits(10, 1), &policy()).unwrap();
    assert!(out.text.contains("use shell_exec for the rest"));
    assert!(!out.text.contains("skips it"));
}

#[test]
fn the_selection_header_reports_the_actual_kept_end() {
    let raw = fixed_lines(2000, 100);
    let selection = Some(SelectionFacts {
        start_line: 1,
        end_line: 2000,
        total_lines: 2500,
        file_bytes: 250_000,
    });
    let out = process(
        &raw,
        &facts(&raw, selection),
        &line_limits(65_536, 2500),
        &policy(),
    )
    .unwrap();
    assert!(out.text.starts_with("[lines 1-655 of 2500]\n"));
}

#[test]
fn the_next_page_footer_appears_only_when_the_page_cap_applies() {
    let raw = b"a\nb\n";
    let selection = Some(SelectionFacts {
        start_line: 1,
        end_line: 2,
        total_lines: 100,
        file_bytes: 200,
    });
    let out = process(
        raw,
        &facts(raw, selection),
        &line_limits(100, 100),
        &policy(),
    )
    .unwrap();
    assert!(!out.text.contains("[next start_line=3]"));

    let raw = fixed_lines(2000, 2);
    let selection = Some(SelectionFacts {
        start_line: 1,
        end_line: 2000,
        total_lines: 3000,
        file_bytes: 6000,
    });
    let out = process(
        &raw,
        &facts(&raw, selection),
        &line_limits(100_000, 3000),
        &policy(),
    )
    .unwrap();
    assert!(out.text.ends_with("\n[next start_line=2001]\n"));
}

#[test]
fn non_line_reads_keep_the_exact_old_markers() {
    let raw = b"abc\ndef\n";
    let mut limits = line_limits(0, 2);
    limits.lines = None;
    let out = process(raw, &facts(raw, None), &limits, &policy()).unwrap();
    assert_eq!(
        out.text,
        "\n... [truncated 8 bytes of 8 total; narrow the request or read a range] ...\n"
    );
    assert_eq!(out.meta.lines_kept, 0);
    assert_eq!(out.meta.next_start_line, None);
}

#[test]
fn line_paging_requires_matching_total_lines() {
    let raw = b"a\n";
    let selection = Some(SelectionFacts {
        start_line: 1,
        end_line: 1,
        total_lines: 9,
        file_bytes: 2,
    });
    assert_eq!(
        process(raw, &facts(raw, selection), &line_limits(10, 1), &policy()).unwrap_err(),
        ProcessError::LimitInvalid
    );
}
