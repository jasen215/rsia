#![allow(dead_code, unused_imports)]
use crate::support;

use std::fs;
use std::path::{Path, PathBuf};

use rsia_core::{EventStore, StorageError};
use rsia_storage::SegmentPolicy;
use support::events::{reset, session, store, store_with_policy};
use support::temp_dir;

fn session_dir(root: &Path) -> PathBuf {
    root.join(session().to_string())
}

#[test]
fn replay_each_visits_every_event_once_in_order() {
    let dir = temp_dir();
    let store = store(dir.path());
    for seq in 1..=3 {
        store.append(reset(seq)).unwrap();
    }
    let mut seqs = Vec::new();
    store
        .replay_each(session(), |event| seqs.push(event.seq))
        .unwrap();
    assert_eq!(seqs, vec![1, 2, 3]);
}

#[test]
fn replay_each_reports_a_torn_tail_after_prior_events() {
    use std::io::Write;

    let dir = temp_dir();
    let store = store(dir.path());
    store.append(reset(1)).unwrap();
    let path = session_dir(dir.path()).join("events-000001.jsonl");
    let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(b"{").unwrap();
    let mut seqs = Vec::new();
    let error = store
        .replay_each(session(), |event| seqs.push(event.seq))
        .unwrap_err();
    assert!(matches!(error, StorageError::TornTail { .. }));
    assert_eq!(seqs, vec![1]);
}

#[test]
fn reads_in_order_and_honours_limit() {
    let dir = temp_dir();
    let store = store(dir.path());
    for seq in 1..=5 {
        store.append(reset(seq)).unwrap();
    }
    assert_eq!(
        store
            .read_page(session(), 1, 2)
            .unwrap()
            .events
            .iter()
            .map(|event| event.seq)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(
        store
            .read_from(session(), 3, 2)
            .unwrap()
            .iter()
            .map(|event| event.seq)
            .collect::<Vec<_>>(),
        vec![3, 4]
    );
    assert!(store.read_page(session(), 9, 10).unwrap().events.is_empty());
    assert!(store.read_page(session(), 1, 0).unwrap().events.is_empty());
}

#[test]
fn reading_a_session_without_a_log_is_empty() {
    let dir = temp_dir();
    let store = store(dir.path());
    let page = store.read_page(session(), 1, 10).unwrap();
    assert!(page.events.is_empty());
    assert!(!page.torn_tail);
    assert_eq!(page.skipped_unknown, 0);
}

#[test]
fn unknown_variants_are_counted_not_returned() {
    let dir = temp_dir();
    let store = store(dir.path());
    store.append(reset(1)).unwrap();
    store.append(reset(2)).unwrap();
    let path = session_dir(dir.path()).join("events-000001.jsonl");
    let unknown = format!(
        r#"{{"id":"01JCE7Y8Z6QK4M2N8V3T5B9X1F","session_id":"{}","seq":3,"event":{{"future.variant":{{"x":1}}}},"created_at":1}}"#,
        session()
    );
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(unknown.as_bytes());
    bytes.push(b'\n');
    fs::write(&path, bytes).unwrap();
    store.append(reset(4)).unwrap();

    let page = store.read_page(session(), 1, 10).unwrap();
    assert_eq!(
        page.events
            .iter()
            .map(|event| event.seq)
            .collect::<Vec<_>>(),
        vec![1, 2, 4]
    );
    assert_eq!(page.skipped_unknown, 1);
    assert!(!page.torn_tail);
    assert_eq!(store.read_from(session(), 1, 10).unwrap().len(), 3);
}

#[test]
fn a_torn_tail_is_flagged_and_prior_events_are_returned() {
    let dir = temp_dir();
    let store = store(dir.path());
    store.append(reset(1)).unwrap();
    store.append(reset(2)).unwrap();
    let path = session_dir(dir.path()).join("events-000001.jsonl");
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(b"{\"id\":\"01JCE7Y8Z6QK4M2N8V3T5B9X1F\"");
    fs::write(&path, bytes).unwrap();

    let page = store.read_page(session(), 1, 10).unwrap();
    assert_eq!(page.events.len(), 2);
    assert!(page.torn_tail);
    assert_eq!(store.read_from(session(), 1, 10).unwrap().len(), 2);
}

#[test]
fn a_corrupt_complete_line_is_an_error() {
    let dir = temp_dir();
    let store = store(dir.path());
    store.append(reset(1)).unwrap();
    let path = session_dir(dir.path()).join("events-000001.jsonl");
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(b"{\"garbage\":true}\n");
    fs::write(&path, bytes).unwrap();

    let error = store.read_page(session(), 1, 10).unwrap_err();
    assert_eq!(error, StorageError::CorruptLine { path, line: 2 });
}

#[test]
fn cross_segment_read_is_continuous() {
    let dir = temp_dir();
    let policy = SegmentPolicy {
        max_events: 3,
        max_bytes: 32 * 1024 * 1024,
    };
    let store = store_with_policy(dir.path(), policy);
    for seq in 1..=7 {
        store.append(reset(seq)).unwrap();
    }
    assert_eq!(
        fs::read_dir(session_dir(dir.path()))
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".jsonl")
            })
            .count(),
        3
    );
    let page = store.read_page(session(), 2, 10).unwrap();
    assert_eq!(
        page.events
            .iter()
            .map(|event| event.seq)
            .collect::<Vec<_>>(),
        vec![2, 3, 4, 5, 6, 7]
    );
    assert!(!page.torn_tail);
}
