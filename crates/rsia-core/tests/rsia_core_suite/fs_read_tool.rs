#![allow(dead_code, unused_imports)]
//! `fs.read` execution and its `file_reads` side effect (spec 49 §3).

use crate::support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rsia_core::tools::fs::{ReadRecord, ReadRecordStore, ReadStoreError, execute_fs_read};
use rsia_extension::tool::output::TruncatedBy;
use rsia_extension::{CancelToken, Limits};
use rsia_protocol::{SessionId, Timestamp, ToolCallId, WorkspaceId};
use support::fs::{MemoryStore, call, canonical, config, config_with, ctx};

/// A store whose upserts can be switched to fail, recording deletions.
#[derive(Default)]
struct FailingStore {
    rows: MemoryStore,
    fail: AtomicBool,
    deletes: AtomicUsize,
}

impl ReadRecordStore for FailingStore {
    fn get(&self, session: SessionId, path: &str) -> Result<Option<ReadRecord>, ReadStoreError> {
        self.rows.get(session, path)
    }

    fn upsert(&self, record: &ReadRecord) -> Result<(), ReadStoreError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(ReadStoreError::Backend {
                detail: "upsert failed".into(),
            });
        }
        self.rows.upsert(record)
    }

    fn delete(&self, session: SessionId, path: &str) -> Result<(), ReadStoreError> {
        self.deletes.fetch_add(1, Ordering::SeqCst);
        self.rows.delete(session, path)
    }

    fn delete_others(
        &self,
        workspace: WorkspaceId,
        path: &str,
        keep: SessionId,
    ) -> Result<Vec<SessionId>, ReadStoreError> {
        self.rows.delete_others(workspace, path, keep)
    }
}

#[test]
fn a_read_writes_the_v1_record_and_returns_processed_text() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"alpha\nbeta\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store.clone());
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    assert!(!out.is_error);
    let meta = out.output_meta.unwrap();
    assert!(!meta.truncated);
    let row = store
        .get(cfg.session_id, &canonical(tmp.path(), "a.txt"))
        .unwrap()
        .unwrap();
    assert_eq!(row.coverage.version, 1);
    assert!(row.coverage.complete);
    assert_eq!(row.coverage.ranges, vec![(1, 2)]);
    assert_eq!(row.read_at, Timestamp::from_millis(42));
}

#[test]
fn a_range_read_emits_the_selection_header_and_records_the_range() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"1\n2\n3\n4\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store.clone());
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let mut args = call("a.txt");
    args.start_line = Some(2);
    args.end_line = Some(3);
    let out = execute_fs_read(&cfg, ToolCallId::new(), &args, &ctx(&limits, &cancel)).unwrap();
    assert!(out.output.starts_with("[lines 2-3 of 4]\n2\n3\n"));
    let row = store
        .get(cfg.session_id, &canonical(tmp.path(), "a.txt"))
        .unwrap()
        .unwrap();
    assert_eq!(row.coverage.ranges, vec![(2, 3)]);
    assert!(!row.coverage.complete);
}

#[test]
fn paging_through_all_lines_completes_the_record() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"1\n2\n3\n4\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store.clone());
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let mut first = call("a.txt");
    first.start_line = Some(1);
    first.end_line = Some(2);
    execute_fs_read(&cfg, ToolCallId::new(), &first, &ctx(&limits, &cancel)).unwrap();
    let mut second = call("a.txt");
    second.start_line = Some(3);
    second.end_line = Some(4);
    execute_fs_read(&cfg, ToolCallId::new(), &second, &ctx(&limits, &cancel)).unwrap();
    let row = store
        .get(cfg.session_id, &canonical(tmp.path(), "a.txt"))
        .unwrap()
        .unwrap();
    assert_eq!(row.coverage.ranges, vec![(1, 4)]);
    assert!(row.coverage.complete);
}

#[test]
fn a_rewritten_file_replaces_the_previous_coverage() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"a\nb\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store.clone());
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let first = store
        .get(cfg.session_id, &canonical(tmp.path(), "a.txt"))
        .unwrap()
        .unwrap();

    std::fs::write(tmp.path().join("a.txt"), b"c\nd\ne\n").unwrap();
    execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let second = store
        .get(cfg.session_id, &canonical(tmp.path(), "a.txt"))
        .unwrap()
        .unwrap();
    assert_ne!(first.content_hash, second.content_hash);
    assert_eq!(second.coverage.ranges, vec![(1, 3)]);
    assert!(second.coverage.complete);
}

#[test]
fn a_redacted_read_sets_the_flag_and_does_not_contribute() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"sk-abcdefghijklmnop\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store.clone());
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let row = store
        .get(cfg.session_id, &canonical(tmp.path(), "a.txt"))
        .unwrap()
        .unwrap();
    assert!(row.coverage.redacted);
    assert!(row.coverage.ranges.is_empty());
    assert!(!row.coverage.complete);
}

#[test]
fn a_lossy_read_sets_the_flag_and_does_not_contribute() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"ok\n\xff\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store.clone());
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    assert!(out.output_meta.unwrap().lossy);
    let row = store
        .get(cfg.session_id, &canonical(tmp.path(), "a.txt"))
        .unwrap()
        .unwrap();
    assert!(row.coverage.lossy);
    assert!(row.coverage.ranges.is_empty());
    assert!(!row.coverage.complete);
}

#[test]
fn an_allowlisted_full_read_restores_the_baseline() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"sk-abcdefghijklmnop\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let mut cfg = config(tmp.path(), store.clone());
    cfg.redaction.allowlist = vec!["prefix.openai".into()];
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let row = store
        .get(cfg.session_id, &canonical(tmp.path(), "a.txt"))
        .unwrap()
        .unwrap();
    assert!(!row.coverage.redacted);
    assert!(row.coverage.complete);
}

#[test]
fn a_binary_read_records_no_ranges_and_returns_no_body() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.png"), b"\x89PNG\r\n\x1a\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store.clone());
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.png"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    assert!(
        out.output
            .starts_with("Binary file: a.png\nSize: 8 bytes\nType: image/png\nSHA-256: ")
    );
    assert!(out.output_meta.is_none());
    let row = store
        .get(cfg.session_id, &canonical(tmp.path(), "a.png"))
        .unwrap()
        .unwrap();
    assert!(row.coverage.ranges.is_empty());
    assert!(!row.coverage.complete);
}

#[test]
fn a_long_range_is_clamped_to_one_page() {
    let tmp = tempfile::tempdir().unwrap();
    // 3000 lines of 9 digits plus LF: 30000 bytes.
    let raw: Vec<u8> = (0..3000)
        .flat_map(|i| format!("{i:09}\n").into_bytes())
        .collect();
    std::fs::write(tmp.path().join("a.txt"), raw).unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let mut args = call("a.txt");
    args.start_line = Some(1);
    args.end_line = Some(5000);
    let out = execute_fs_read(&cfg, ToolCallId::new(), &args, &ctx(&limits, &cancel)).unwrap();
    let meta = out.output_meta.unwrap();
    assert_eq!(meta.lines_kept, 2000);
    assert_eq!(meta.next_start_line, Some(2001));
    assert!(out.output.starts_with("[lines 1-2000 of 3000]\n"));
}

#[test]
fn a_no_args_read_of_a_long_file_pages_without_a_range() {
    let tmp = tempfile::tempdir().unwrap();
    let raw: Vec<u8> = (0..3000)
        .flat_map(|i| format!("{i:09}\n").into_bytes())
        .collect();
    std::fs::write(tmp.path().join("a.txt"), raw).unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let meta = out.output_meta.unwrap();
    let selection = meta.selection.expect("a long file reports its window");
    assert_eq!(selection.start_line, 1);
    assert_eq!(selection.end_line, 2000);
    assert_eq!(selection.total_lines, 3000);
    assert_eq!(meta.lines_kept, 2000);
    assert_eq!(meta.next_start_line, Some(2001));
    assert!(out.output.starts_with("[lines 1-2000 of 3000]\n"));
}

/// The bytes of `count` numbered lines, each `width` bytes including its LF.
fn numbered(count: usize, width: usize) -> Vec<u8> {
    let mut raw = Vec::with_capacity(count * width);
    for i in 0..count {
        let body = format!("{i:0width$}", width = width - 1);
        raw.extend_from_slice(body.as_bytes());
        raw.push(b'\n');
    }
    raw
}

fn write_numbered(path: &std::path::Path, count: usize, width: usize) {
    std::fs::write(path, numbered(count, width)).unwrap();
}

#[test]
fn a_byte_truncated_page_contributes_its_complete_lines() {
    let tmp = tempfile::tempdir().unwrap();
    write_numbered(&tmp.path().join("big.txt"), 2500, 100);
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store.clone());
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("big.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let row = store
        .get(cfg.session_id, &canonical(tmp.path(), "big.txt"))
        .unwrap()
        .unwrap();
    assert_eq!(row.coverage.ranges, vec![(1, 655)]);
    assert!(!row.coverage.complete);
}

#[test]
fn paging_through_complete_lines_completes_the_record() {
    let tmp = tempfile::tempdir().unwrap();
    write_numbered(&tmp.path().join("big.txt"), 2500, 100);
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store.clone());
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let expected = [(1, 655), (1, 1310), (1, 1965), (1, 2500)];
    let mut start = None;
    for (index, merged) in expected.iter().enumerate() {
        let mut args = call("big.txt");
        args.start_line = start;
        let out = execute_fs_read(&cfg, ToolCallId::new(), &args, &ctx(&limits, &cancel)).unwrap();
        let meta = out.output_meta.unwrap();
        start = meta.next_start_line;
        let row = store
            .get(cfg.session_id, &canonical(tmp.path(), "big.txt"))
            .unwrap()
            .unwrap();
        assert_eq!(row.coverage.ranges, vec![*merged], "page {index}");
    }
    assert!(start.is_none());
    let row = store
        .get(cfg.session_id, &canonical(tmp.path(), "big.txt"))
        .unwrap()
        .unwrap();
    assert!(row.coverage.complete);
}

#[test]
fn an_empty_file_read_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("empty.txt"), b"").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("empty.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    assert!(!out.is_error);
    assert_eq!(out.output, "");
    let meta = out.output_meta.unwrap();
    assert_eq!(meta.lines_kept, 0);
    assert_eq!(meta.next_start_line, None);
    assert!(!meta.truncated);
}

#[test]
fn an_empty_file_with_a_range_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("empty.txt"), b"").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let mut args = call("empty.txt");
    args.start_line = Some(1);
    let out = execute_fs_read(&cfg, ToolCallId::new(), &args, &ctx(&limits, &cancel)).unwrap();
    assert!(out.is_error);
    assert!(out.output.contains(r#""code":"invalid_params""#));
}

#[test]
fn a_failed_upsert_deletes_the_stale_row_and_still_returns_content() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"alpha\n").unwrap();
    let store = Arc::new(FailingStore::default());
    let cfg = config_with(tmp.path(), store.clone());
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let path = canonical(tmp.path(), "a.txt");
    execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    assert!(store.get(cfg.session_id, &path).unwrap().is_some());

    // A rewrite would replace the baseline, but the upsert now fails.
    std::fs::write(tmp.path().join("a.txt"), b"alpha\nbeta\n").unwrap();
    store.fail.store(true, Ordering::SeqCst);
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    assert!(!out.is_error);
    assert!(out.output.contains("beta"), "{}", out.output);
    assert!(store.get(cfg.session_id, &path).unwrap().is_none());
    assert_eq!(store.deletes.load(Ordering::SeqCst), 1);
}

#[test]
fn a_directory_read_is_invalid_params_not_not_found() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"alpha\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store.clone());
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let root = tmp.path().to_string_lossy().into_owned();
    for path in [".", root.as_str()] {
        let out =
            execute_fs_read(&cfg, ToolCallId::new(), &call(path), &ctx(&limits, &cancel)).unwrap();
        assert!(out.is_error, "{path}");
        assert!(
            out.output.contains(r#""code":"invalid_params""#),
            "{path}: {}",
            out.output
        );
        assert!(!out.output.contains(r#""code":"not_found""#), "{path}");
    }
}

#[test]
fn ac18_two_pages_cover_a_3000_line_file() {
    let tmp = tempfile::tempdir().unwrap();
    let raw: Vec<u8> = (0..3000)
        .flat_map(|i| format!("{i:09}\n").into_bytes())
        .collect();
    std::fs::write(tmp.path().join("a.txt"), raw).unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();

    let first = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let meta = first.output_meta.unwrap();
    assert_eq!(meta.lines_kept, 2000);
    assert_eq!(meta.next_start_line, Some(2001));
    assert!(!meta.truncated);
    assert!(first.output.starts_with("[lines 1-2000 of 3000]\n"));
    assert!(first.output.ends_with("\n[next start_line=2001]\n"));

    let mut second_args = call("a.txt");
    second_args.start_line = Some(2001);
    let second = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &second_args,
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let meta = second.output_meta.unwrap();
    assert_eq!(meta.lines_kept, 1000);
    assert_eq!(meta.next_start_line, None);
    assert!(second.output.starts_with("[lines 2001-3000 of 3000]\n"));
    assert!(!second.output.contains("[next start_line="));
}

#[test]
fn ac19_bytes_win_over_lines_and_keep_only_complete_lines() {
    let tmp = tempfile::tempdir().unwrap();
    // 2500 lines x 100 bytes = 250000 bytes.
    let raw = numbered(2500, 100);
    write_numbered(&tmp.path().join("a.txt"), 2500, 100);
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let meta = out.output_meta.unwrap();
    assert_eq!(meta.bytes_kept, 65_500);
    assert_eq!(meta.lines_kept, 655);
    assert_eq!(meta.next_start_line, Some(656));
    assert_eq!(meta.truncated_by, Some(TruncatedBy::Bytes));
    assert!(out.output.starts_with("[lines 1-655 of 2500]\n"));
    assert!(out.output.contains("of 200000 total; next start_line=656"));
    let header = "[lines 1-655 of 2500]\n".len();
    assert_eq!(
        &out.output.as_bytes()[header..header + 65_500],
        &raw[..65_500]
    );
}

#[test]
fn ac20_paging_without_gaps_or_overlap_completes_coverage() {
    let tmp = tempfile::tempdir().unwrap();
    // 2500 lines x 100 bytes: each byte-limited page holds 655 complete lines.
    let raw = numbered(2500, 100);
    write_numbered(&tmp.path().join("big.txt"), 2500, 100);
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store.clone());
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();

    // Each page contributes one contiguous interval; the store merges adjacent
    // intervals, so the visible ranges grow from line 1.
    let expected = [
        (1u32, 655u32, vec![(1u32, 655u32)]),
        (656, 1310, vec![(1, 1310)]),
        (1311, 1965, vec![(1, 1965)]),
        (1966, 2500, vec![(1, 2500)]),
    ];
    let mut start = None;
    for (index, (first, last, merged)) in expected.iter().enumerate() {
        let mut args = call("big.txt");
        args.start_line = start;
        let out = execute_fs_read(&cfg, ToolCallId::new(), &args, &ctx(&limits, &cancel)).unwrap();
        let meta = out.output_meta.unwrap();
        let kept = last - first + 1;
        assert_eq!(meta.lines_kept, kept, "page {index}");
        assert_eq!(meta.next_start_line, (*last < 2500).then_some(last + 1));

        let header = format!("[lines {first}-{last} of 2500]\n");
        assert!(out.output.starts_with(&header), "page {index}");
        let body_start = header.len();
        let body_end = body_start + kept as usize * 100;
        let raw_start = (*first as usize - 1) * 100;
        let raw_end = *last as usize * 100;
        assert_eq!(
            &out.output.as_bytes()[body_start..body_end],
            &raw[raw_start..raw_end],
            "page {index}"
        );
        assert_eq!(out.output.as_bytes()[body_end - 1], b'\n', "page {index}");

        let row = store
            .get(cfg.session_id, &canonical(tmp.path(), "big.txt"))
            .unwrap()
            .unwrap();
        assert_eq!(row.coverage.ranges, *merged, "page {index}");
        assert_eq!(row.coverage.complete, index == expected.len() - 1);
        start = meta.next_start_line;
    }
    assert_eq!(start, None);
}

#[test]
fn ac23_whole_file_reads_page_and_stop_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let raw: Vec<u8> = (0..2000)
        .flat_map(|_| {
            let mut line = vec![b'x'; 39];
            line.push(b'\n');
            line
        })
        .collect();
    std::fs::write(tmp.path().join("big.txt"), raw).unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("big.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let meta = out.output_meta.unwrap();
    assert!(!out.output.starts_with("[lines "));
    assert_eq!(meta.lines_kept, 1638);
    assert_eq!(meta.next_start_line, Some(1639));
    assert!(meta.truncated);

    std::fs::write(
        tmp.path().join("small.txt"),
        (0..100)
            .flat_map(|i| format!("{i:09}\n").into_bytes())
            .collect::<Vec<u8>>(),
    )
    .unwrap();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("small.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let meta = out.output_meta.unwrap();
    assert_eq!(meta.lines_kept, 100);
    assert_eq!(meta.next_start_line, None);
    assert!(!meta.truncated);
    assert!(!out.output.contains("[truncated"));
}

#[test]
fn ac28_a_short_explicit_range_gets_no_footer_but_reports_next() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("a.txt"),
        (0..100)
            .flat_map(|i| format!("{i:09}\n").into_bytes())
            .collect::<Vec<u8>>(),
    )
    .unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let mut args = call("a.txt");
    args.start_line = Some(1);
    args.end_line = Some(10);
    let out = execute_fs_read(&cfg, ToolCallId::new(), &args, &ctx(&limits, &cancel)).unwrap();
    let meta = out.output_meta.unwrap();
    assert_eq!(meta.lines_kept, 10);
    assert_eq!(meta.next_start_line, Some(11));
    assert!(out.output.starts_with("[lines 1-10 of 100]\n"));
    assert!(!out.output.contains("[next start_line=11]"));
}

#[test]
fn the_last_line_page_has_no_next_line() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"1\n2\n3\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let mut args = call("a.txt");
    args.start_line = Some(3);
    let out = execute_fs_read(&cfg, ToolCallId::new(), &args, &ctx(&limits, &cancel)).unwrap();
    let meta = out.output_meta.unwrap();
    assert_eq!(meta.lines_kept, 1);
    assert_eq!(meta.next_start_line, None);
    assert!(out.output.starts_with("[lines 3-3 of 3]\n"));
    assert!(!out.output.contains("[next start_line="));
}

#[test]
fn ac21_a_long_first_line_names_shell_exec_and_the_skip_line() {
    let tmp = tempfile::tempdir().unwrap();
    // An 80 KiB first line, then the one-byte second line `b`.
    // 80 x 1024 = 81920 bytes of `x`, plus its LF and `b\n`: the 65536-byte
    // body budget is spent inside line 1, so no complete line is kept.
    let mut raw = vec![b'x'; 80 * 1024];
    raw.extend_from_slice(b"\nb\n");
    std::fs::write(tmp.path().join("a.txt"), raw).unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let meta = out.output_meta.unwrap();
    assert!(meta.first_line_partial);
    assert_eq!(meta.lines_kept, 0);
    assert_eq!(meta.next_start_line, Some(2));
    assert!(
        out.output.contains(
            "\n... [line 1 alone exceeds the 65536-byte body budget; \
             use shell_exec for the rest; start_line=2 skips it] ...\n"
        ),
        "the omission marker is fixed text"
    );
    assert!(
        out.output
            .contains("line 1 alone exceeds the 65536-byte body budget")
    );
    assert!(out.output.contains("use shell_exec for the rest"));
    assert!(out.output.contains("start_line=2 skips it"));

    let mut second = call("a.txt");
    second.start_line = Some(2);
    let out = execute_fs_read(&cfg, ToolCallId::new(), &second, &ctx(&limits, &cancel)).unwrap();
    assert!(out.output.starts_with("[lines 2-2 of 2]\n"));
    assert_eq!(out.output_meta.unwrap().next_start_line, None);
}

#[test]
fn ac22_capture_is_fixed_at_256_kib_and_the_page_reports_the_window_total() {
    let tmp = tempfile::tempdir().unwrap();
    // 1000 lines x (299 bytes + LF) = 300000 bytes. The 256 KiB capture stops
    // at 262144, and the 65536-byte body holds 218 x 300 = 65400 bytes.
    let raw: Vec<u8> = (0..1000)
        .flat_map(|_| {
            let mut line = vec![b'x'; 299];
            line.push(b'\n');
            line
        })
        .collect();
    assert_eq!(raw.len(), 300_000);
    std::fs::write(tmp.path().join("a.txt"), raw).unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let meta = out.output_meta.unwrap();
    assert!(meta.capture_truncated);
    assert_eq!(meta.bytes_seen, 300_000);
    assert!(meta.bytes_seen_exact);
    assert_eq!(meta.bytes_kept, 65_400);
    assert_eq!(meta.lines_kept, 218);
    assert_eq!(meta.next_start_line, Some(219));
    assert!(out.output.contains("of 300000 total; next start_line=219"));
}

#[test]
fn ac25_binary_reads_summarize_without_a_range_and_reject_with_one() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.png"), b"\x89PNG\r\n\x1a\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.png"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    assert!(out.output.starts_with("Binary file: a.png\n"));
    assert!(out.output_meta.is_none());
    for field in 0..2 {
        let mut args = call("a.png");
        if field == 0 {
            args.start_line = Some(1)
        } else {
            args.end_line = Some(1)
        }
        let out = execute_fs_read(&cfg, ToolCallId::new(), &args, &ctx(&limits, &cancel)).unwrap();
        assert!(out.is_error);
        assert!(out.output.contains(r#""code":"invalid_params""#));
    }
}

#[test]
fn ac27_zero_body_budget_returns_a_plain_marker() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"a\nb\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 0);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let meta = out.output_meta.unwrap();
    assert!(meta.truncated);
    assert_eq!(meta.bytes_kept, 0);
    assert_eq!(meta.lines_kept, 0);
    assert_eq!(meta.next_start_line, None);
    assert!(out.output.starts_with("\n... [truncated "));
    assert!(!out.output.contains("alone exceeds"));
}

#[test]
fn a_start_line_past_the_end_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"1\n2\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let mut args = call("a.txt");
    args.start_line = Some(9);
    let out = execute_fs_read(&cfg, ToolCallId::new(), &args, &ctx(&limits, &cancel)).unwrap();
    assert!(out.is_error);
    assert!(out.output.contains(r#""total_lines":2"#));
}

#[test]
fn ac29_a_pem_block_does_not_pull_the_next_page_inside_the_block() {
    let tmp = tempfile::tempdir().unwrap();
    let mut raw = b"-----BEGIN RSA PRIVATE KEY-----\n".to_vec();
    // 1 header + 998 body + 1 footer = 1000 block lines, then 2000 tail
    // lines: 3000 lines total, so page 1 keeps the block plus 1000 tail lines.
    for _ in 0..998 {
        raw.extend_from_slice(b"QUJD\n");
    }
    raw.extend_from_slice(b"-----END RSA PRIVATE KEY-----\n");
    for i in 1001..=3000 {
        raw.extend_from_slice(format!("tail {i}\n").as_bytes());
    }
    std::fs::write(tmp.path().join("a.txt"), &raw).unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let first = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let meta = first.output_meta.unwrap();
    assert!(!meta.redactions.is_empty());
    assert_eq!(meta.lines_kept, 2000);
    assert_eq!(meta.next_start_line, Some(2001));
    assert!(!first.output.contains("QUJD"));
    assert!(!first.output.contains("PRIVATE KEY"));

    let mut second = call("a.txt");
    second.start_line = Some(2001);
    let out = execute_fs_read(&cfg, ToolCallId::new(), &second, &ctx(&limits, &cancel)).unwrap();
    let second_meta = out.output_meta.clone().unwrap();
    assert!(!out.is_error);
    assert_eq!(second_meta.lines_kept, 1000);
    assert_eq!(second_meta.next_start_line, None);
    assert!(out.output.starts_with("[lines 2001-3000 of 3000]\n"));
    assert!(!out.output.contains("QUJD"));
    assert!(!out.output.contains("PRIVATE KEY"));
}

#[test]
fn ac30_lossy_paging_advances_without_skipping_and_never_completes() {
    let tmp = tempfile::tempdir().unwrap();
    let mut raw = b"\xffbcd\n".to_vec();
    // 3000 lines x 5 bytes = 15000 bytes. Line 1 still ends after its LF, so
    // page 1 keeps 2000 complete lines and page 2 keeps the remaining 1000.
    for _ in 1..3000 {
        raw.extend_from_slice(b"abcd\n");
    }
    std::fs::write(tmp.path().join("a.txt"), &raw).unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store.clone());
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let first = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let meta = first.output_meta.unwrap();
    assert!(meta.lossy);
    assert_eq!(meta.lines_kept, 2000);
    assert_eq!(meta.next_start_line, Some(2001));
    let row = store
        .get(cfg.session_id, &canonical(tmp.path(), "a.txt"))
        .unwrap()
        .unwrap();
    assert!(row.coverage.ranges.is_empty());

    let mut second = call("a.txt");
    second.start_line = Some(2001);
    let second = execute_fs_read(&cfg, ToolCallId::new(), &second, &ctx(&limits, &cancel)).unwrap();
    assert!(!second.is_error);
    assert_eq!(second.output_meta.as_ref().unwrap().lines_kept, 1000);
    assert!(second.output.starts_with("[lines 2001-3000 of 3000]\n"));
    let row = store
        .get(cfg.session_id, &canonical(tmp.path(), "a.txt"))
        .unwrap()
        .unwrap();
    // page 2's window decodes cleanly, so it contributes (2001, 3000).
    assert_eq!(row.coverage.ranges, vec![(2001, 3000)]);
    assert!(!row.coverage.complete);
}

#[test]
fn ac31_crlf_pages_end_after_the_newline_and_keep_the_carriage_return() {
    let tmp = tempfile::tempdir().unwrap();
    let raw: Vec<u8> = (0..2500)
        .flat_map(|_| {
            // 2500 lines x (98 x's + CRLF) = 2500 x 100 = 250000 bytes;
            // 655 x 100 = 65500 fits the 65536-byte body budget.
            let mut line = vec![b'x'; 98];
            line.extend_from_slice(b"\r\n");
            line
        })
        .collect();
    std::fs::write(tmp.path().join("a.txt"), raw).unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("a.txt"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    let meta = out.output_meta.unwrap();
    assert_eq!(meta.bytes_kept, 65_500);
    assert_eq!(meta.lines_kept, 655);
    assert_eq!(meta.next_start_line, Some(656));
    assert_eq!(meta.truncated_by, Some(TruncatedBy::Bytes));
    assert!(out.output.starts_with("[lines 1-655 of 2500]\n"));
    let header = "[lines 1-655 of 2500]\n".len();
    assert!(out.output[header..header + 65_500].ends_with("\r\n"));
}

#[test]
fn a_dot_env_read_keeps_the_key_and_masks_the_value() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join(".env"), b"DB_PASSWORD=hunter2\nPORT=8080\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call(".env"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    assert!(!out.is_error);
    assert!(
        out.output
            .contains("DB_PASSWORD=[[redacted:assign.credential]]"),
        "{}",
        out.output
    );
    assert!(!out.output.contains("hunter2"));
    assert!(
        out.output.contains("PORT=8080"),
        "a non-credential key stays readable: {}",
        out.output
    );
    let meta = out.output_meta.unwrap();
    assert_eq!(meta.policy_version, "2");
    assert_eq!(meta.redactions.len(), 1);
    assert_eq!(meta.redactions[0].rule_id, "assign.credential");
}

#[test]
fn a_dot_env_example_read_is_byte_identical() {
    let tmp = tempfile::tempdir().unwrap();
    let body = b"DB_PASSWORD=change-me\nOPENAI_API_KEY=replace-me\n";
    std::fs::write(tmp.path().join(".env.example"), body).unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call(".env.example"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    assert_eq!(out.output.as_bytes(), body);
    assert!(out.output_meta.unwrap().redactions.is_empty());
}

#[test]
fn a_source_file_read_never_touches_measurement_assignments() {
    let tmp = tempfile::tempdir().unwrap();
    let body = b"max_tokens = 4096\nlet token_budget: usize = 8192;\n";
    std::fs::write(tmp.path().join("config.py"), body).unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(tmp.path(), store);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let out = execute_fs_read(
        &cfg,
        ToolCallId::new(),
        &call("config.py"),
        &ctx(&limits, &cancel),
    )
    .unwrap();
    assert_eq!(out.output.as_bytes(), body, "{}", out.output);
    assert!(out.output_meta.unwrap().redactions.is_empty());
}
