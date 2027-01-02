#![allow(dead_code, unused_imports)]
//! Bounded capture tests (spec 52 rules 16-17).

use crate::support;

use rsia_core::tools::shell::{
    CapturedStream, STDERR_HEADER, STDOUT_HEADER, StreamCapture, merge_captures, sha256_hex,
};
use rsia_extension::tool::output::{CaptureEdge, DigestScope};

fn stream(
    tail: &[u8],
    total: u64,
    truncated: bool,
    digest_partial: bool,
) -> rsia_core::tools::shell::CapturedStream {
    rsia_core::tools::shell::CapturedStream {
        tail: tail.to_vec(),
        total,
        sha256: sha256_hex(tail),
        truncated,
        bytes_seen_exact: true,
        digest_partial,
    }
}

#[test]
fn a_stream_under_the_cap_is_kept_whole_and_hashed() {
    let mut capture = StreamCapture::new(8);
    capture.push(b"abc");
    let stream = capture.finish();
    assert_eq!(stream.tail, b"abc");
    assert_eq!(stream.total, 3);
    assert!(!stream.truncated);
    assert_eq!(
        stream.sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn an_over_cap_stream_keeps_only_the_tail_but_counts_and_hashes_everything() {
    let mut capture = StreamCapture::new(3);
    capture.push(b"abcdef");
    let stream = capture.finish();
    assert_eq!(stream.tail, b"def");
    assert_eq!(stream.total, 6);
    assert!(stream.truncated);
    assert_eq!(stream.sha256, sha256_hex(b"abcdef"));
}

#[test]
fn pushes_can_split_a_character_and_still_hash_the_exact_bytes() {
    let mut capture = StreamCapture::new(16);
    capture.push(&[0xe4]);
    capture.push(&[0xb8, 0xad]);
    assert_eq!(capture.finish().sha256, sha256_hex("中".as_bytes()));
}

#[test]
fn merging_adds_fixed_headers_and_exact_counts() {
    let merged = merge_captures(
        stream(b"out", 3, false, false),
        stream(b"err", 3, false, false),
    );
    assert_eq!(merged.raw, b"\n=== stdout ===\nout\n=== stderr ===\nerr");
    assert_eq!(
        merged.facts.bytes_seen,
        3 + 3 + STDOUT_HEADER.len() + STDERR_HEADER.len()
    );
    assert_eq!(merged.facts.edge, CaptureEdge::Tail);
    assert_eq!(merged.facts.digest_scope, DigestScope::CapturedStream);
    assert!(!merged.facts.capture_truncated);
    assert!(merged.facts.bytes_seen_exact);
}

#[test]
fn truncation_in_either_stream_sets_the_flag() {
    let merged = merge_captures(stream(b"x", 10, true, false), stream(b"y", 1, false, false));
    assert!(merged.facts.capture_truncated);
}

#[test]
fn the_digest_covers_both_full_stream_hashes_in_fixed_order() {
    let out = stream(b"out", 3, false, false);
    let err = stream(b"err", 3, false, false);
    let expected = sha256_hex(
        format!("{STDOUT_HEADER}{}{STDERR_HEADER}{}", out.sha256, err.sha256).as_bytes(),
    );
    assert_eq!(merge_captures(out, err).facts.digest, expected);
}

#[test]
fn merged_bytes_seen_is_never_smaller_than_the_raw_window() {
    let merged = merge_captures(
        stream(&[b'a'; 10], 10, true, false),
        stream(&[b'b'; 10], 10, true, false),
    );
    assert!(merged.facts.bytes_seen >= merged.raw.len());
}

#[test]
fn a_zero_cap_keeps_nothing_but_still_counts_and_hashes() {
    let mut capture = StreamCapture::new(0);
    capture.push(b"abc");
    let stream = capture.finish();
    assert!(stream.tail.is_empty());
    assert_eq!(stream.total, 3);
    assert!(stream.truncated);
    assert_eq!(stream.sha256, sha256_hex(b"abc"));
}

#[test]
fn one_chunk_larger_than_the_cap_keeps_only_its_tail() {
    let mut capture = StreamCapture::new(4);
    capture.push(b"0123456789");
    let stream = capture.finish();
    assert_eq!(stream.tail, b"6789");
    assert_eq!(stream.total, 10);
    assert!(stream.truncated);
}

#[test]
fn chunk_split_does_not_change_the_tail_or_digest() {
    let bytes = b"0123456789abcdefghij";
    let mut one = StreamCapture::new(8);
    one.push(bytes);
    let mut many = StreamCapture::new(8);
    for chunk in bytes.chunks(3) {
        many.push(chunk);
    }
    assert_eq!(one.finish(), many.finish());
}

#[test]
fn a_chunk_exactly_at_the_cap_is_not_truncated() {
    let mut capture = StreamCapture::new(8);
    capture.push(b"abcdefgh");
    let stream = capture.finish();
    assert_eq!(stream.tail, b"abcdefgh");
    assert_eq!(stream.total, 8);
    assert!(!stream.truncated);
}

#[test]
fn the_flag_does_not_depend_on_how_the_stream_is_chunked() {
    let bytes = b"abcdefgh";
    let mut one = StreamCapture::new(8);
    one.push(bytes);
    let mut many = StreamCapture::new(8);
    for chunk in bytes.chunks(3) {
        many.push(chunk);
    }
    let one = one.finish();
    let many = many.finish();
    assert!(!one.truncated);
    assert!(!many.truncated);
    assert_eq!(one, many);
}

#[test]
fn a_cap_sized_chunk_after_a_partial_tail_still_truncates() {
    let mut capture = StreamCapture::new(4);
    capture.push(b"ab");
    capture.push(b"cdef");
    let stream = capture.finish();
    assert_eq!(stream.tail, b"cdef");
    assert!(stream.truncated);
}

#[test]
fn an_unobserved_stream_is_not_an_exact_zero() {
    let stream = CapturedStream::unobserved();
    assert!(stream.tail.is_empty());
    assert_eq!(stream.total, 0);
    assert!(!stream.bytes_seen_exact);
    assert!(stream.digest_partial);
    assert!(!stream.truncated);
    assert_eq!(stream.sha256, sha256_hex(b""));
}

#[test]
fn exact_counts_keep_the_window_and_mark_the_digest_partial() {
    let stream = CapturedStream::from_total(b"hi".to_vec(), 10).unwrap();
    assert_eq!(stream.tail, b"hi");
    assert_eq!(stream.total, 10);
    assert!(stream.truncated);
    assert!(stream.bytes_seen_exact);
    assert!(stream.digest_partial);
    assert_eq!(stream.sha256, sha256_hex(b"hi"));
}

#[test]
fn a_count_smaller_than_the_window_has_no_stream() {
    assert!(CapturedStream::from_total(b"hi".to_vec(), 1).is_none());
}

#[test]
fn an_empty_window_with_a_nonzero_count_is_truncated() {
    let stream = CapturedStream::from_total(Vec::new(), 10).unwrap();
    assert!(stream.tail.is_empty());
    assert_eq!(stream.total, 10);
    assert!(stream.truncated);
}

#[test]
fn exact_zero_bytes_is_not_truncated() {
    let stream = CapturedStream::from_total(Vec::new(), 0).unwrap();
    assert!(!stream.truncated);
    assert!(stream.bytes_seen_exact);
    assert!(stream.digest_partial);
}

#[test]
fn a_window_only_digest_stays_partial_with_exact_counts() {
    // Both shapes are producible by `from_total`: a window shorter than the
    // count, and an empty window with a zero count.
    let merged = merge_captures(stream(b"hi", 10, true, true), stream(b"", 0, false, true));
    assert!(merged.facts.bytes_seen_exact);
    assert!(merged.facts.digest_partial);
    assert!(merged.facts.capture_truncated);
}

#[test]
fn a_full_stream_digest_is_not_partial() {
    let merged = merge_captures(
        stream(b"out", 3, false, false),
        stream(b"err", 3, false, false),
    );
    assert!(!merged.facts.digest_partial);
}
