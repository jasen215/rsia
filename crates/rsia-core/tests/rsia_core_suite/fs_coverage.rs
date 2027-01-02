#![allow(dead_code, unused_imports)]
use rsia_core::tools::fs::{CoverageInput, ReadCoverage, ReadRecord, merge_coverage};
use rsia_protocol::{SessionId, Timestamp, WorkspaceId};

const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn record(coverage: ReadCoverage) -> ReadRecord {
    ReadRecord {
        session_id: SessionId::new(),
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        canonical_path: "/ws/a.txt".into(),
        content_hash: HASH_A.into(),
        coverage,
        read_at: Timestamp::from_millis(1),
    }
}

fn coverage(ranges: &[(u32, u32)], total_lines: u32, complete: bool) -> ReadCoverage {
    ReadCoverage {
        version: 1,
        ranges: ranges.to_vec(),
        total_lines,
        file_bytes: 100,
        complete,
        redacted: false,
        lossy: false,
    }
}

fn input<'a>(
    hash: &'a str,
    contribution: Option<(u32, u32)>,
    qualifying: bool,
    contributes: bool,
) -> CoverageInput<'a> {
    CoverageInput {
        content_hash: hash,
        total_lines: 10,
        file_bytes: 100,
        contribution,
        contributes,
        qualifying,
        whole: contribution == Some((1, 10)),
        redacted: false,
        lossy: false,
        binary: false,
    }
}

#[test]
fn adjacent_and_overlapping_ranges_merge() {
    let previous = record(coverage(&[(4, 6)], 10, false));
    let out = merge_coverage(Some(&previous), &input(HASH_A, Some((1, 4)), true, true));
    assert_eq!(out.ranges, vec![(1, 6)]);
    assert!(!out.complete);
}

#[test]
fn paging_through_every_line_completes_coverage() {
    let previous = record(coverage(&[(1, 5)], 10, false));
    let out = merge_coverage(Some(&previous), &input(HASH_A, Some((6, 10)), true, true));
    assert_eq!(out.ranges, vec![(1, 10)]);
    assert!(out.complete);
}

#[test]
fn a_new_hash_replaces_the_old_ranges() {
    let previous = record(coverage(&[(1, 10)], 10, true));
    let out = merge_coverage(Some(&previous), &input(HASH_B, Some((2, 3)), true, true));
    assert_eq!(out.ranges, vec![(2, 3)]);
    assert!(!out.complete);
}

#[test]
fn a_hash_mismatch_resets_both_flags() {
    let mut previous_coverage = coverage(&[(1, 4), (6, 10)], 10, false);
    previous_coverage.redacted = true;
    previous_coverage.lossy = true;
    let previous = record(previous_coverage);
    let out = merge_coverage(Some(&previous), &input(HASH_B, Some((2, 3)), true, true));
    assert_eq!(out.ranges, vec![(2, 3)]);
    assert!(!out.redacted);
    assert!(!out.lossy);
}

#[test]
fn a_gap_in_the_middle_is_not_complete() {
    let previous = record(coverage(&[(1, 4), (6, 10)], 10, false));
    let out = merge_coverage(Some(&previous), &input(HASH_A, None, false, true));
    assert_eq!(out.ranges, vec![(1, 4), (6, 10)]);
    assert!(!out.complete);
}

#[test]
fn a_non_qualifying_read_still_contributes_its_range() {
    let previous = record(coverage(&[(1, 5)], 10, false));
    let out = merge_coverage(Some(&previous), &input(HASH_A, Some((6, 10)), false, true));
    assert_eq!(out.ranges, vec![(1, 10)]);
    assert!(out.complete);
}

#[test]
fn a_non_contributing_read_adds_no_range() {
    let previous = record(coverage(&[(1, 5)], 10, false));
    let read = input(HASH_A, Some((6, 10)), false, false);
    let out = merge_coverage(Some(&previous), &read);
    assert_eq!(out.ranges, vec![(1, 5)]);
    assert!(!out.complete);
}

#[test]
fn a_redacted_read_sets_the_flag_and_revokes_the_baseline() {
    let previous = record(coverage(&[(1, 10)], 10, true));
    // A redacted read never contributes, matching `persist_text`.
    let mut read = input(HASH_A, None, false, false);
    read.redacted = true;
    let out = merge_coverage(Some(&previous), &read);
    assert!(out.redacted);
    assert_eq!(out.ranges, vec![(1, 10)]);
    assert!(out.complete);
}

#[test]
fn a_complete_page_never_clears_the_flags_without_qualifying() {
    let mut previous_coverage = coverage(&[(1, 5)], 10, false);
    previous_coverage.redacted = true;
    previous_coverage.lossy = true;
    let previous = record(previous_coverage);
    // The page completes the ranges but is not qualifying and not whole.
    let read = input(HASH_A, Some((6, 10)), false, true);
    let out = merge_coverage(Some(&previous), &read);
    assert!(out.complete);
    assert!(out.redacted);
    assert!(out.lossy);
}

#[test]
fn a_complete_unredacted_read_clears_both_flags() {
    let mut previous_coverage = coverage(&[], 10, false);
    previous_coverage.redacted = true;
    previous_coverage.lossy = true;
    let previous = record(previous_coverage);
    let out = merge_coverage(Some(&previous), &input(HASH_A, Some((1, 10)), true, true));
    assert_eq!(out.ranges, vec![(1, 10)]);
    assert!(out.complete);
    assert!(!out.redacted);
    assert!(!out.lossy);
}

#[test]
fn a_partial_unredacted_read_changes_neither_flag() {
    let mut previous_coverage = coverage(&[(1, 2)], 10, false);
    previous_coverage.redacted = true;
    let previous = record(previous_coverage);
    let out = merge_coverage(Some(&previous), &input(HASH_A, Some((3, 3)), true, true));
    assert!(out.redacted);
    assert!(!out.lossy);
}

#[test]
fn an_empty_file_is_complete_with_no_ranges() {
    let mut read = input(HASH_A, None, true, true);
    read.total_lines = 0;
    let out = merge_coverage(None, &read);
    assert!(out.ranges.is_empty());
    assert!(out.complete);
}

#[test]
fn a_binary_read_records_no_ranges_and_no_completeness() {
    let previous = record(coverage(&[(1, 10)], 10, true));
    let mut read = input(HASH_A, None, false, true);
    read.binary = true;
    let out = merge_coverage(Some(&previous), &read);
    assert!(out.ranges.is_empty());
    assert!(!out.complete);
    assert!(!out.redacted);
}

#[test]
fn coverage_json_is_the_v1_object() {
    let out = coverage(&[(1, 200)], 200, true);
    let json = serde_json::to_string(&out).unwrap();
    assert_eq!(
        json,
        r#"{"v":1,"ranges":[[1,200]],"total_lines":200,"file_bytes":100,"complete":true,"redacted":false,"lossy":false}"#
    );
}
