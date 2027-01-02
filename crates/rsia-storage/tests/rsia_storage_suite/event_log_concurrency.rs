#![allow(dead_code, unused_imports)]
use crate::support;

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rsia_core::{EventStore, StorageError};
use support::events::{reset, session, store};
use support::temp_dir;

/// Append the next seq, converging through the store's own gap report.
fn append_next(store: &rsia_storage::JsonlEventStore, next: &AtomicU64) -> u64 {
    loop {
        let seq = next.load(Ordering::SeqCst);
        match store.append(reset(seq)) {
            Ok(seq) => {
                next.fetch_max(seq + 1, Ordering::SeqCst);
                return seq;
            }
            Err(StorageError::EventLogGap { last_seq, .. }) => {
                next.fetch_max(last_seq + 1, Ordering::SeqCst);
            }
            Err(error) => panic!("unexpected append error: {error}"),
        }
    }
}

#[test]
fn two_threads_append_five_hundred_events_each_without_duplicates() {
    let dir = temp_dir();
    let store = Arc::new(store(dir.path()));
    let next = Arc::new(AtomicU64::new(1));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let store = Arc::clone(&store);
            let next = Arc::clone(&next);
            std::thread::spawn(move || {
                for _ in 0..500 {
                    append_next(&store, &next);
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    let page = store.read_page(session(), 1, 1_000).unwrap();
    assert_eq!(page.events.len(), 1_000);
    let seqs: HashSet<u64> = page.events.iter().map(|event| event.seq).collect();
    assert_eq!(seqs.len(), 1_000);
    assert_eq!(seqs.iter().min(), Some(&1));
    assert_eq!(seqs.iter().max(), Some(&1_000));
}

#[test]
fn a_second_store_instance_continues_the_sequence() {
    let dir = temp_dir();
    let first = store(dir.path());
    first.append(reset(1)).unwrap();
    first.append(reset(2)).unwrap();
    let second = store(dir.path());
    assert_eq!(second.append(reset(3)).unwrap(), 3);
    assert_eq!(first.append(reset(4)).unwrap(), 4);
    assert_eq!(second.read_from(session(), 1, 10).unwrap().len(), 4);
}
