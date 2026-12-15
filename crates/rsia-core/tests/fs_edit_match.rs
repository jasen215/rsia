#![allow(dead_code, unused_imports)]
//! BOM- and EOL-aware exact replacement for `fs.edit` (spec 50).

use rsia_core::tools::fs::write::apply_edit;
use rsia_core::tools::fs::{FsError, MAX_EDIT_FILE_BYTES, MAX_WRITE_BYTES, hash_bytes};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Extracts the structured details of an `InvalidParams` failure.
fn invalid_details(error: &FsError) -> serde_json::Value {
    assert!(
        matches!(error, FsError::InvalidParams { .. }),
        "expected InvalidParams, got {error:?}"
    );
    error.details()
}

/// Asserts the digest covers the first 64 bytes of `old` and is well formed.
fn assert_prefix_digest(details: &serde_json::Value, old: &str) {
    let digest = details["old_prefix_sha256"]
        .as_str()
        .expect("old_prefix_sha256 must be a string");
    assert_eq!(digest.len(), 64, "digest must be 64 hex digits");
    assert!(
        digest
            .chars()
            .all(|ch| ch.is_ascii_digit() || ('a'..='f').contains(&ch)),
        "digest must be lowercase hex: {digest}"
    );
    let prefix_end = old.len().min(64);
    assert_eq!(digest, sha256_hex(&old.as_bytes()[..prefix_end]));
}

#[test]
fn a_unique_match_replaces_once() {
    let outcome = apply_edit(b"a\nb\nc\n", "b", "B", false).expect("edit must succeed");
    assert_eq!(outcome.bytes, b"a\nB\nc\n");
    assert_eq!(outcome.matches, 1);
    assert_eq!(outcome.new_hash, hash_bytes(&outcome.bytes));
}

#[test]
fn a_duplicate_match_without_replace_all_is_invalid_params() {
    let error = apply_edit(b"x\nx\n", "x", "y", false).expect_err("must be rejected");
    let details = invalid_details(&error);
    assert_eq!(details["match_count"], 2);
    assert_eq!(details["line"], 1);
    assert_prefix_digest(&details, "x");
}

#[test]
fn replace_all_replaces_non_overlapping_matches() {
    let single = apply_edit(b"aaa", "aa", "b", true).expect("edit must succeed");
    assert_eq!(single.bytes, b"ba");
    assert_eq!(single.matches, 1);

    let double = apply_edit(b"aaaa", "aa", "b", true).expect("edit must succeed");
    assert_eq!(double.bytes, b"bb");
    assert_eq!(double.matches, 2);
}

#[test]
fn an_empty_old_is_invalid_params() {
    let error = apply_edit(b"a\n", "", "b", false).expect_err("must be rejected");
    invalid_details(&error);
}

#[test]
fn old_equal_to_new_is_invalid_params() {
    let error = apply_edit(b"a\n", "a", "a", false).expect_err("must be rejected");
    invalid_details(&error);
}

#[test]
fn a_bom_is_preserved_and_is_not_part_of_the_match() {
    let input = b"\xEF\xBB\xBFa\n";
    let outcome = apply_edit(input, "a", "A", false).expect("edit must succeed");
    assert_eq!(outcome.bytes, b"\xEF\xBB\xBFA\n");
    assert_eq!(outcome.matches, 1);
    assert_eq!(outcome.new_hash, hash_bytes(b"\xEF\xBB\xBFA\n"));
}

#[test]
fn an_lf_old_matches_a_crlf_file_and_the_result_stays_crlf() {
    let outcome = apply_edit(b"a\r\nb\r\n", "a\nb", "x", false).expect("edit must succeed");
    assert_eq!(outcome.bytes, b"x\r\n");
    assert_eq!(outcome.matches, 1);
}

#[test]
fn a_crlf_old_matches_an_lf_file() {
    let outcome = apply_edit(b"a\nb\n", "a\r\nb", "X", false).expect("edit must succeed");
    assert_eq!(outcome.bytes, b"X\n");
    assert_eq!(outcome.matches, 1);
}

#[test]
fn mixed_line_endings_require_an_exact_match() {
    let exact = apply_edit(b"a\r\nb\nc\n", "b\n", "B", false).expect("exact match must succeed");
    assert_eq!(exact.bytes, b"a\r\nBc\n");
    assert_eq!(exact.matches, 1);

    let error = apply_edit(b"a\r\nb\nc\n", "a\nb", "x", false).expect_err("must not convert");
    let details = invalid_details(&error);
    assert_eq!(details["match_count"], 0);
    assert_prefix_digest(&details, "a\nb");
}

#[test]
fn new_is_converted_to_the_file_style() {
    let outcome = apply_edit(b"a\r\nb\r\n", "a\r\n", "x\ny\n", false).expect("edit must succeed");
    assert_eq!(outcome.bytes, b"x\r\ny\r\nb\r\n");
    assert_eq!(outcome.matches, 1);
}

#[test]
fn zero_matches_report_the_nearest_line_and_a_prefix_digest() {
    let old = "betz";
    let error = apply_edit(b"alpha\nbeta\ngamma\n", old, "x", false).expect_err("must be rejected");
    let details = invalid_details(&error);
    assert_eq!(details["match_count"], 0);
    let line = details["line"].as_u64().expect("line must be a number");
    assert!(line >= 1);
    assert_eq!(line, 2);
    assert_prefix_digest(&details, old);
    let rendered = details.to_string();
    assert!(!rendered.contains(old), "details must not echo the body");
}

#[test]
fn replace_all_with_zero_matches_is_invalid_params() {
    let old = "betz";
    let error = apply_edit(b"alpha\nbeta\ngamma\n", old, "x", true).expect_err("must be rejected");
    let details = invalid_details(&error);
    assert_eq!(details["match_count"], 0);
    assert_prefix_digest(&details, old);
}

#[test]
fn invalid_utf8_is_invalid_params() {
    let error = apply_edit(b"a\xFFb", "a", "c", false).expect_err("must be rejected");
    invalid_details(&error);
}

#[test]
fn a_result_over_the_edit_ceiling_is_invalid_params() {
    // Nine eight-megabyte insertions exceed the 64 MiB edit ceiling.
    let input = "a".repeat(9);
    let new = "x".repeat(MAX_WRITE_BYTES);
    let error = apply_edit(input.as_bytes(), "a", &new, true).expect_err("must be rejected");
    let details = invalid_details(&error);
    assert_eq!(details["max_bytes"], MAX_EDIT_FILE_BYTES);
}

#[test]
fn a_new_over_the_write_ceiling_is_invalid_params() {
    let new = "x".repeat(MAX_WRITE_BYTES + 1);
    let error = apply_edit(b"a", "a", &new, false).expect_err("must be rejected");
    let details = invalid_details(&error);
    assert_eq!(details["max_bytes"], MAX_WRITE_BYTES);
}

#[test]
fn untouched_lines_keep_their_original_bytes() {
    let input = b"a\r\nb\r\nc";
    let outcome = apply_edit(input, "b", "B", false).expect("edit must succeed");
    assert_eq!(outcome.bytes, b"a\r\nB\r\nc");
    assert_eq!(&outcome.bytes[..3], b"a\r\n");
    assert_eq!(&outcome.bytes[4..], b"\r\nc");
}
