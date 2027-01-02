#![allow(dead_code, unused_imports)]
//! The process-wide session event writer serializes one session's appends while
//! leaving different sessions independent (spec 38 §3, p44).
//!
//! Every append in the daemon goes through one `SessionEventWriter`. A session
//! log has exactly one writer, so the `seq` it mints is contiguous even when
//! callers append from many threads; two sessions share the map but never the
//! per-session lock, so one session's slow fsync does not stall another.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rsia_core::tools::fs::FileChangeSink;
use rsia_core::turn::SystemClock;
use rsia_core::{EventStore, StorageError};
use rsia_daemon::{DaemonFileChangeSink, DaemonLog, SessionEventWriter};
use rsia_protocol::{Event, SessionEvent, SessionHeader, SessionId, Timestamp};
use rsia_storage::JsonlEventStore;
use rsia_testkit::TempDataDir;

/// How many appended events one session must hold.
const APPENDS: usize = 100;

fn test_header(session: SessionId) -> SessionHeader {
    SessionHeader {
        id: session,
        format_version: 1,
        created_at: Timestamp::from_millis(1),
        cwd: None,
        parent_session_id: None,
        delegation_depth: 0,
        origin: "test".into(),
        agent_id: None,
        workspace_id: None,
        workspace_generation: None,
        preset_id: None,
        preset_generation: None,
        security_profile: None,
    }
}

/// Every event in `session`'s log, in order.
fn read_all(store: &dyn EventStore, session: SessionId) -> Vec<Event> {
    let mut events = Vec::new();
    let mut from = 0;
    loop {
        let page = store.read_from(session, from, 4096).expect("the log reads");
        if page.is_empty() {
            return events;
        }
        from = page
            .last()
            .map_or(from, |event| event.seq.saturating_add(1));
        events.extend(page);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_appends_keep_one_session_contiguous() {
    let temp = TempDataDir::new("rsia-events-");
    let store: Arc<dyn EventStore> = Arc::new(JsonlEventStore::open(temp.root().join("sessions")));
    let writer = Arc::new(SessionEventWriter::new(
        store.clone(),
        Arc::new(SystemClock),
    ));
    let session = SessionId::new();
    let handles: Vec<_> = (0..APPENDS)
        .map(|_| {
            let writer = Arc::clone(&writer);
            tokio::task::spawn_blocking(move || {
                writer.append(session, None, SessionEvent::Header(test_header(session)))
            })
        })
        .collect();
    for handle in handles {
        handle.await.unwrap().unwrap();
    }
    let seqs: Vec<u64> = read_all(store.as_ref(), session)
        .iter()
        .map(|e| e.seq)
        .collect();
    assert_eq!(seqs, (1..=APPENDS as u64).collect::<Vec<_>>());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_appends_keep_two_sessions_separate() {
    let temp = TempDataDir::new("rsia-events-");
    let store: Arc<dyn EventStore> = Arc::new(JsonlEventStore::open(temp.root().join("sessions")));
    let writer = Arc::new(SessionEventWriter::new(
        store.clone(),
        Arc::new(SystemClock),
    ));
    let sessions = [SessionId::new(), SessionId::new()];
    let handles: Vec<_> = sessions
        .iter()
        .flat_map(|&session| {
            let writer = Arc::clone(&writer);
            (0..APPENDS / 2).map(move |_| {
                let writer = Arc::clone(&writer);
                tokio::task::spawn_blocking(move || {
                    writer.append(session, None, SessionEvent::Header(test_header(session)))
                })
            })
        })
        .collect();
    for handle in handles {
        handle.await.unwrap().unwrap();
    }
    for session in sessions {
        let seqs: Vec<u64> = read_all(store.as_ref(), session)
            .iter()
            .map(|e| e.seq)
            .collect();
        // Each session starts at 1 and is contiguous on its own.
        assert_eq!(seqs, (1..=APPENDS as u64 / 2).collect::<Vec<_>>());
    }
}

/// An event store that fails its first append and delegates every later one.
///
/// It pins the writer's rule that the counter advances only after the store
/// accepted the event: the failed attempt must not consume a sequence.
struct FailFirstStore {
    inner: Arc<dyn EventStore>,
    failed: AtomicBool,
}

impl EventStore for FailFirstStore {
    fn append(&self, event: Event) -> Result<u64, StorageError> {
        if !self.failed.swap(true, Ordering::AcqRel) {
            return Err(StorageError::StorageFull {
                path: PathBuf::from("/tmp/rsia-events-fail-first"),
            });
        }
        self.inner.append(event)
    }

    fn read_from(
        &self,
        session: SessionId,
        seq: u64,
        limit: usize,
    ) -> Result<Vec<Event>, StorageError> {
        self.inner.read_from(session, seq, limit)
    }
}

#[test]
fn a_failed_append_leaves_the_seq_reusable() {
    let temp = TempDataDir::new("rsia-events-");
    let inner: Arc<dyn EventStore> = Arc::new(JsonlEventStore::open(temp.root().join("sessions")));
    let store: Arc<dyn EventStore> = Arc::new(FailFirstStore {
        inner: Arc::clone(&inner),
        failed: AtomicBool::new(false),
    });
    let writer = SessionEventWriter::new(store, Arc::new(SystemClock));
    let session = SessionId::new();

    writer
        .append(session, None, SessionEvent::Header(test_header(session)))
        .expect_err("the first append fails and writes nothing");
    let appended = writer
        .append(session, None, SessionEvent::Header(test_header(session)))
        .expect("the second append succeeds");

    assert_eq!(appended.seq, 1, "the failed append did not consume a seq");
    let events = read_all(inner.as_ref(), session);
    assert_eq!(events.len(), 1, "only the successful append is durable");
    assert_eq!(events[0].seq, 1);
}

#[test]
fn a_file_change_appends_one_missing_context_event_to_the_invalidated_session() {
    let temp = TempDataDir::new("rsia-events-");
    let store: Arc<dyn EventStore> = Arc::new(JsonlEventStore::open(temp.root().join("sessions")));
    let writer = Arc::new(SessionEventWriter::new(
        store.clone(),
        Arc::new(SystemClock),
    ));
    let log = Arc::new(DaemonLog::open(&temp.root().join("logs")).expect("the daemon log opens"));
    let sink = DaemonFileChangeSink::new(Arc::clone(&writer), log);
    let session_b = SessionId::new();

    sink.file_changed(session_b, "/work/a.txt")
        .expect("the file change is recorded");

    let events = read_all(store.as_ref(), session_b);
    assert_eq!(events.len(), 1, "one sink call appends exactly one event");
    assert!(
        matches!(&events[0].event, SessionEvent::FileChanged { path, .. } if path == "/work/a.txt"),
        "the event carries the canonical path: {:?}",
        events[0].event
    );
    assert_eq!(
        events[0].turn_context_id, None,
        "file.changed is not part of a turn context"
    );

    let first_id = match &events[0].event {
        SessionEvent::FileChanged { event_id, .. } => *event_id,
        other => panic!("expected file.changed, got {other:?}"),
    };
    sink.file_changed(session_b, "/work/a.txt")
        .expect("the second file change is recorded");
    let events = read_all(store.as_ref(), session_b);
    let seqs: Vec<u64> = events.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, [1, 2]);
    let second_id = match &events[1].event {
        SessionEvent::FileChanged { event_id, .. } => *event_id,
        other => panic!("expected file.changed, got {other:?}"),
    };
    assert_ne!(
        first_id, second_id,
        "every file.changed mints a fresh event id"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_change_shares_the_seq_lock_with_parallel_appends() {
    let temp = TempDataDir::new("rsia-events-");
    let store: Arc<dyn EventStore> = Arc::new(JsonlEventStore::open(temp.root().join("sessions")));
    let writer = Arc::new(SessionEventWriter::new(
        store.clone(),
        Arc::new(SystemClock),
    ));
    let log = Arc::new(DaemonLog::open(&temp.root().join("logs")).expect("the daemon log opens"));
    let sink = Arc::new(DaemonFileChangeSink::new(Arc::clone(&writer), log));
    let sessions = [SessionId::new(), SessionId::new()];

    let mut appends = Vec::new();
    let mut sink_calls = Vec::new();
    for session in sessions {
        for _ in 0..APPENDS / 2 {
            let writer = Arc::clone(&writer);
            appends.push(tokio::task::spawn_blocking(move || {
                writer.append(session, None, SessionEvent::Header(test_header(session)))
            }));
        }
        let sink = Arc::clone(&sink);
        sink_calls.push(tokio::task::spawn_blocking(move || {
            sink.file_changed(session, "/work/a.txt")
        }));
    }
    for handle in appends {
        handle.await.unwrap().unwrap();
    }
    for handle in sink_calls {
        handle.await.unwrap().unwrap();
    }

    let expected: Vec<u64> = (1..=APPENDS as u64 / 2 + 1).collect();
    for session in sessions {
        let seqs: Vec<u64> = read_all(store.as_ref(), session)
            .iter()
            .map(|e| e.seq)
            .collect();
        assert_eq!(
            seqs, expected,
            "the sink append and the parallel header appends share one contiguous log"
        );
    }
}
