#![allow(dead_code, unused_imports)]
//! Offline garbage collection for content-addressed blobs.
//!
//! The reference set is read from everything that can name a blob: session
//! events, turn-context payload manifests, and snapshot manifests. A file whose
//! name is not a blob reference is never a sweep target.

use rsia_core::context::blob_of;
use rsia_protocol::{
    ContentBlock, Event, EventId, MessageId, MessageRole, MessageSource, SessionEvent,
    SessionHeader, SessionId, SessionMessage, Timestamp,
};
use rsia_storage::JsonlEventStore;
use rsia_storage::blob::{BlobStore, GcReport, collect_referenced_blobs, sweep_blobs};
use rsia_storage::paths::{DataPaths, Overrides, Platform, PlatformEnv, resolve_with};

fn paths() -> (tempfile::TempDir, DataPaths) {
    let temp = tempfile::tempdir().unwrap();
    let overrides = Overrides {
        root: Some(temp.path().to_path_buf()),
        socket: None,
    };
    let env = PlatformEnv {
        platform: Platform::Unix,
        home: None,
        local_app_data: None,
        rsia_home: None,
    };
    (temp, resolve_with(&overrides, &env).unwrap())
}

fn header(session: SessionId) -> SessionHeader {
    SessionHeader {
        id: session,
        format_version: 2,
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

fn append(store: &JsonlEventStore, session: SessionId, seq: u64, event: SessionEvent) {
    let event = Event::new(
        EventId::new(),
        session,
        seq,
        event,
        None,
        None,
        Timestamp::from_millis(seq as i64),
    )
    .expect("the test event validates");
    store.append(event).expect("the test event appends");
}

fn seeded_session(paths: &DataPaths, blob: &rsia_protocol::BlobRef) -> SessionId {
    let session = SessionId::new();
    let store = JsonlEventStore::open(paths.sessions.clone());
    append(&store, session, 1, SessionEvent::Header(header(session)));
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::File {
            name: "notes.txt".into(),
            mime: "text/plain".into(),
            blob: blob.clone(),
        }],
        MessageSource {
            producer: "test".into(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(2),
    )
    .expect("the message is valid");
    append(&store, session, 2, SessionEvent::Message(message));
    session
}

fn counts(report: &GcReport) -> (usize, usize) {
    (report.removed, report.kept)
}

#[test]
fn gc_keeps_blobs_referenced_by_events() {
    let (_temp, paths) = paths();
    let store = BlobStore::new(paths.clone());
    let referenced = store.put(b"referenced").unwrap();
    let unused_a = store.put(b"unused a").unwrap();
    let unused_b = store.put(b"unused b").unwrap();
    seeded_session(&paths, &referenced);

    let refs = collect_referenced_blobs(&paths).expect("references are collected");
    assert!(refs.contains(&referenced));
    let report = sweep_blobs(&paths, &refs, false).expect("the sweep runs");
    assert_eq!(counts(&report), (2, 1));
    assert_eq!(report.bytes_freed, 8 + 8);
    assert!(store.get(&referenced).is_ok());
    assert!(store.get(&unused_a).is_err());
    assert!(store.get(&unused_b).is_err());
}

#[test]
fn gc_keeps_blobs_referenced_by_turn_context_payloads() {
    let (_temp, paths) = paths();
    let store = BlobStore::new(paths.clone());
    let payload = store.put(b"payload").unwrap();
    let unused = store.put(b"unused").unwrap();
    let session = SessionId::new();
    let dir = paths
        .sessions
        .join(session.to_string())
        .join("turn_contexts");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("x.json"),
        serde_json::json!({"blob": payload.as_str()}).to_string(),
    )
    .unwrap();

    let refs = collect_referenced_blobs(&paths).expect("references are collected");
    assert!(refs.contains(&payload));
    let report = sweep_blobs(&paths, &refs, false).expect("the sweep runs");
    assert_eq!(counts(&report), (1, 1));
    assert!(store.get(&payload).is_ok());
    assert!(store.get(&unused).is_err());
}

#[test]
fn gc_keeps_blobs_referenced_by_snapshot_manifests() {
    let (_temp, paths) = paths();
    let store = BlobStore::new(paths.clone());
    let snapshot = store.put(b"snapshot").unwrap();
    let unused = store.put(b"unused").unwrap();
    let dir = paths.snapshots.join("agent-a");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::json!({"entries": [snapshot.as_str()]}).to_string(),
    )
    .unwrap();

    let refs = collect_referenced_blobs(&paths).expect("references are collected");
    assert!(refs.contains(&snapshot));
    let report = sweep_blobs(&paths, &refs, false).expect("the sweep runs");
    assert_eq!(counts(&report), (1, 1));
    assert!(store.get(&snapshot).is_ok());
    assert!(store.get(&unused).is_err());
}

#[test]
fn gc_dry_run_deletes_nothing() {
    let (_temp, paths) = paths();
    let store = BlobStore::new(paths.clone());
    let unused = store.put(b"unused").unwrap();

    let refs = collect_referenced_blobs(&paths).expect("references are collected");
    let report = sweep_blobs(&paths, &refs, true).expect("the dry run reports");
    assert!(report.removed > 0);
    assert!(report.dry_run);
    assert!(store.get(&unused).is_ok());
}

#[test]
fn gc_ignores_non_hash_files() {
    let (_temp, paths) = paths();
    let store = BlobStore::new(paths.clone());
    let unused = store.put(b"unused").unwrap();
    let bucket = paths.blobs.join(&unused.as_str()[..2]);
    std::fs::write(bucket.join("not-a-hash"), b"x").unwrap();

    let refs = collect_referenced_blobs(&paths).expect("references are collected");
    let report = sweep_blobs(&paths, &refs, false).expect("the sweep runs");
    assert_eq!(counts(&report), (1, 0));
    assert!(bucket.join("not-a-hash").exists());
}

#[test]
fn a_reference_inside_a_plain_string_is_found() {
    let blob = blob_of(b"text");
    let mut out = std::collections::BTreeSet::new();
    rsia_storage::blob::collect_blob_refs(
        &serde_json::json!({"note": blob.as_str(), "n": 1}),
        &mut out,
    );
    assert!(out.contains(&blob));
}
