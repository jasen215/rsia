#![allow(dead_code, unused_imports)]
//! Output boundary and sanitization: a tail cut must not invent a replacement
//! character, and control or format characters never reach a model or a
//! terminal.

use rsia_core::tools::output::{default_policy, process};
use rsia_extension::tool::output::{
    CaptureEdge, CaptureFacts, DigestScope, OutputLimits, RedactionMode, Retention, SourceKind,
};

fn facts(bytes_seen: usize, truncated: bool) -> CaptureFacts {
    CaptureFacts {
        bytes_seen,
        bytes_seen_exact: !truncated,
        capture_truncated: truncated,
        edge: CaptureEdge::Tail,
        digest: "0".repeat(64),
        digest_partial: truncated,
        digest_scope: DigestScope::CapturedStream,
        selection: None,
    }
}

fn limits(max_bytes: usize) -> OutputLimits {
    OutputLimits {
        max_bytes,
        max_capture_bytes: 8192,
        max_lines: None,
        retention: Retention::Tail,
        lines: None,
    }
}

fn run(raw: &[u8], bytes_seen: usize, truncated: bool, max_bytes: usize) -> String {
    let policy = default_policy(SourceKind::Terminal, RedactionMode::Sentinel);
    process(
        raw,
        &facts(bytes_seen, truncated),
        &limits(max_bytes),
        &policy,
    )
    .expect("the output is valid")
    .text
}

#[test]
fn a_tail_cut_on_a_multibyte_character_does_not_emit_a_replacement_prefix() {
    let raw = "中文".as_bytes();
    let text = run(&raw[1..], raw.len(), true, 1024);
    assert!(!text.starts_with('\u{fffd}'), "{text:?}");
    assert!(text.ends_with("文"), "{text:?}");
}

#[test]
fn an_ansi_sequence_is_removed_as_one_unit() {
    let raw = b"\x1b[31mred\x1b[0m\n";
    let text = run(raw, raw.len(), false, 1024);
    assert_eq!(text, "red\n");
}

#[test]
fn a_unicode_format_character_is_removed() {
    let raw = "a\u{202e}b\u{fff9}c".as_bytes();
    let text = run(raw, raw.len(), false, 1024);
    assert_eq!(text, "abc");
}

#[test]
fn newline_tab_and_carriage_return_are_kept() {
    let raw = b"a\tb\r\nc";
    let text = run(raw, raw.len(), false, 1024);
    assert_eq!(text, "a\tb\r\nc");
}

#[test]
fn a_truncated_tail_is_byte_bounded() {
    let raw = "x".repeat(4096);
    let text = run(raw.as_bytes(), 5_000, true, 64);
    assert!(text.len() <= 64 + 128, "marker plus body: {}", text.len());
    assert!(text.ends_with('x'));
}

#[test]
fn an_oversized_output_is_not_terminated_by_the_pipeline() {
    let raw = format!("{}\n", "line".repeat(1_000));
    let text = run(raw.as_bytes(), raw.len(), false, 100);
    assert!(!text.is_empty());
}
