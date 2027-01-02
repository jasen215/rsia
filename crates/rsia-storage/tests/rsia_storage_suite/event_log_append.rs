#![allow(dead_code, unused_imports)]
use crate::support;

use std::fs;
use std::path::{Path, PathBuf};

use rsia_core::{EventStore, StorageError};
use rsia_protocol::{Event, EventId, SessionEvent, Timestamp, TurnEndReason, TurnId};
use support::events::{reset, session, store};
use support::temp_dir;

const GOLDEN: &str = include_str!("golden/events-000001.jsonl");

fn session_dir(root: &Path) -> PathBuf {
    root.join(session().to_string())
}

#[test]
fn golden_log_bytes_match_the_fixture() {
    let dir = temp_dir();
    let store = store(dir.path());
    let events = [
        Event::new(
            EventId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").unwrap(),
            session(),
            1,
            SessionEvent::Reset {
                reason: "seed".into(),
            },
            None,
            None,
            Timestamp::from_millis(1_793_232_000_000),
        )
        .unwrap(),
        Event::new(
            EventId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1D").unwrap(),
            session(),
            2,
            SessionEvent::TurnEnd {
                turn_id: TurnId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E").unwrap(),
                reason: TurnEndReason::Completed,
                output_message_id: None,
                finish_reason: None,
                usage: None,
                error_code: None,
                abort_cause: None,
            },
            None,
            None,
            Timestamp::from_millis(1_793_232_000_001),
        )
        .unwrap(),
    ];
    for event in events {
        store.append(event).unwrap();
    }
    let written = fs::read_to_string(session_dir(dir.path()).join("events-000001.jsonl")).unwrap();
    assert_eq!(written, GOLDEN);
}

#[test]
fn append_returns_the_event_seq_and_rejects_a_gap() {
    let dir = temp_dir();
    let store = store(dir.path());
    assert_eq!(store.append(reset(1)).unwrap(), 1);
    assert_eq!(store.append(reset(2)).unwrap(), 2);
    let before = fs::read(session_dir(dir.path()).join("events-000001.jsonl")).unwrap();
    let error = store.append(reset(4)).unwrap_err();
    assert_eq!(
        error,
        StorageError::EventLogGap {
            last_seq: 2,
            seq: 4
        }
    );
    let after = fs::read(session_dir(dir.path()).join("events-000001.jsonl")).unwrap();
    assert_eq!(before, after);
    assert_eq!(store.append(reset(3)).unwrap(), 3);
}

#[test]
fn an_unknown_variant_advances_last_seq() {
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

    let fresh = support::events::store(dir.path());
    assert_eq!(fresh.append(reset(4)).unwrap(), 4);
}

#[test]
fn an_empty_trailing_segment_inherits_last_seq() {
    let dir = temp_dir();
    let policy = rsia_storage::SegmentPolicy {
        max_events: 1,
        max_bytes: 32 * 1024 * 1024,
    };
    let store = support::events::store_with_policy(dir.path(), policy);
    store.append(reset(1)).unwrap();
    let path = session_dir(dir.path()).join("events-000002.jsonl");
    fs::write(&path, b"").unwrap();
    let fresh = support::events::store_with_policy(dir.path(), policy);
    assert_eq!(fresh.append(reset(2)).unwrap(), 2);
    assert!(!fs::read(&path).unwrap().is_empty());
}

#[cfg(unix)]
fn running_as_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|stdout| stdout.trim().parse::<u32>().ok())
        == Some(0)
}

#[test]
#[cfg(unix)]
fn a_read_only_segment_leaves_the_file_unchanged() {
    use std::os::unix::fs::PermissionsExt;

    // A privileged process ignores the file mode; nothing to observe.
    if running_as_root() {
        return;
    }

    let dir = temp_dir();
    let store = store(dir.path());
    store.append(reset(1)).unwrap();
    let path = session_dir(dir.path()).join("events-000001.jsonl");
    let before = fs::read(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    let error = store.append(reset(2)).unwrap_err();
    assert!(
        matches!(error, StorageError::PermissionDenied { .. }),
        "{error}"
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn the_trait_append_forwards_to_the_store() {
    let dir = temp_dir();
    let store = store(dir.path());
    assert_eq!(EventStore::append(&store, reset(1)).unwrap(), 1);
    assert_eq!(
        EventStore::read_from(&store, session(), 1, 10)
            .unwrap()
            .len(),
        1
    );
}
