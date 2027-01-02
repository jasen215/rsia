#![allow(dead_code, unused_imports)]
use crate::support;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rsia_core::{EventStore, StorageError};
use rsia_protocol::{Event, EventId};
use rsia_storage::{EventIndex, LogLocation, SegmentPolicy};
use support::events::{reset, session, store, store_with_policy};
use support::temp_dir;

#[derive(Debug, Default)]
struct Recording {
    seen: Mutex<Vec<(EventId, u64, PathBuf, u64)>>,
}

impl EventIndex for Recording {
    fn index_event(&self, event: &Event, location: &LogLocation) -> Result<(), StorageError> {
        self.seen.lock().unwrap().push((
            event.id,
            event.seq,
            location.path.clone(),
            location.offset,
        ));
        Ok(())
    }
}

#[derive(Debug)]
struct Failing;

impl EventIndex for Failing {
    fn index_event(&self, _event: &Event, _location: &LogLocation) -> Result<(), StorageError> {
        Err(StorageError::Database {
            detail: "boom".into(),
        })
    }
}

#[test]
fn the_hook_receives_each_event_with_its_line_offset() {
    let dir = temp_dir();
    let recording = Arc::new(Recording::default());
    let store = store(dir.path()).with_index(recording.clone());
    let first = reset(1);
    let second = reset(2);
    store.append(first.clone()).unwrap();
    store.append(second.clone()).unwrap();
    let seen = recording.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0, first.id);
    assert_eq!(seen[0].3, 0);
    assert!(
        seen[0]
            .2
            .ends_with(format!("{}/events-000001.jsonl", session()))
    );
    let first_line = format!("{}\n", serde_json::to_string(&first).unwrap());
    assert_eq!(seen[1].3, first_line.len() as u64);
    assert_eq!(seen[1].2, seen[0].2);
}

#[test]
fn an_index_failure_does_not_fail_the_append() {
    let dir = temp_dir();
    let store = store(dir.path()).with_index(Arc::new(Failing));
    assert_eq!(store.append(reset(1)).unwrap(), 1);
    assert_eq!(store.read_from(session(), 1, 10).unwrap().len(), 1);
}

#[test]
fn offsets_reset_at_each_segment_boundary() {
    let dir = temp_dir();
    let store = store_with_policy(
        dir.path(),
        SegmentPolicy {
            max_events: 2,
            max_bytes: 32 * 1024 * 1024,
        },
    );
    for seq in 1..=5 {
        store.append(reset(seq)).unwrap();
    }

    let page = store.replay_page(session(), 1, 20_000).unwrap();
    assert_eq!(page.entries.len(), 5);
    assert_eq!(page.torn_path, None);

    // Segment 1 holds seq 1 and 2: the last line sits at a non-zero offset.
    let segment_one_last = &page.entries[1];
    assert_eq!(segment_one_last.event.seq, 2);
    assert!(
        segment_one_last
            .location
            .path
            .ends_with("events-000001.jsonl")
    );
    assert!(segment_one_last.location.offset > 0);

    // Every later segment starts a fresh file at offset 0.
    let segment_two_first = &page.entries[2];
    assert_eq!(segment_two_first.event.seq, 3);
    assert!(
        segment_two_first
            .location
            .path
            .ends_with("events-000002.jsonl")
    );
    assert_eq!(segment_two_first.location.offset, 0);

    let segment_three_first = &page.entries[4];
    assert_eq!(segment_three_first.event.seq, 5);
    assert!(
        segment_three_first
            .location
            .path
            .ends_with("events-000003.jsonl")
    );
    assert_eq!(segment_three_first.location.offset, 0);
}
