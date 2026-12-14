//! Unit tests for [`super`]; kept out of `segment.rs` for the module cap.

use std::fs;
use std::io::Write;
use std::path::Path;

use rsia_protocol::SessionId;

use super::*;

const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
const EVENT: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1C";

fn line(seq: u64) -> String {
    format!(
        r#"{{"id":"{EVENT}","session_id":"{SESSION}","seq":{seq},"event":{{"reset":{{"reason":"x"}}}},"created_at":1}}"#
    )
}

#[test]
fn segment_names_are_six_digit_numbered_and_strict() {
    assert_eq!(parse_segment_number("events-000001.jsonl"), Some(1));
    assert_eq!(
        parse_segment_number("events-1000000.jsonl"),
        Some(1_000_000)
    );
    for name in [
        "events-1.jsonl",
        "events-000001.json",
        "events.jsonl",
        "xevents-000001.jsonl",
        "events-000001.jsonl.bak",
    ] {
        assert_eq!(parse_segment_number(name), None, "{name}");
    }
}

#[test]
fn discovery_sorts_segments_and_ignores_other_files() {
    let dir = tempfile::tempdir().unwrap();
    let layout = SessionLayout {
        root: dir.path(),
        session: SessionId::parse(SESSION).unwrap(),
    };
    layout.ensure().unwrap();
    for name in [
        "events-000010.jsonl",
        "events-000002.jsonl",
        "events.lock",
        "notes.txt",
        "events-abc.jsonl",
    ] {
        fs::write(layout.dir().join(name), b"").unwrap();
    }
    assert_eq!(layout.discover().unwrap(), vec![2, 10]);
}

#[test]
fn scan_reports_count_bytes_last_seq_and_torn_tail() {
    let dir = tempfile::tempdir().unwrap();
    let layout = SessionLayout {
        root: dir.path(),
        session: SessionId::parse(SESSION).unwrap(),
    };
    layout.ensure().unwrap();
    let path = layout.segment(1);
    let mut file = fs::File::create(&path).unwrap();
    write!(file, "{}\n{}\n{{\"id\":\"partial", line(1), line(2)).unwrap();
    let scanned = layout.scan(1).unwrap();
    assert_eq!(
        (scanned.events, scanned.last_seq, scanned.torn),
        (2, 2, true)
    );
    assert_eq!(scanned.bytes, fs::metadata(&path).unwrap().len());
}

#[test]
fn switching_respects_both_thresholds() {
    let policy = SegmentPolicy {
        max_events: 3,
        max_bytes: 1024,
    };
    assert!(!should_switch(policy, 2, 10, 10));
    assert!(should_switch(policy, 3, 10, 10));
    let policy = SegmentPolicy {
        max_events: 100,
        max_bytes: 20,
    };
    assert!(should_switch(policy, 1, 10, 11));
    assert!(!should_switch(policy, 1, 10, 10));
    assert!(!should_switch(policy, 0, 0, 1_000));
}

#[test]
fn io_errors_map_to_the_storage_variants() {
    use std::io::{Error, ErrorKind};
    assert!(matches!(
        io_error(Path::new("x"), Error::from(ErrorKind::StorageFull)),
        StorageError::StorageFull { .. }
    ));
    assert!(matches!(
        io_error(Path::new("x"), Error::from(ErrorKind::PermissionDenied)),
        StorageError::PermissionDenied { .. }
    ));
    assert!(matches!(
        io_error(Path::new("x"), Error::from(ErrorKind::Other)),
        StorageError::Io { .. }
    ));
}

#[test]
fn the_default_policy_pins_the_production_thresholds() {
    let default = SegmentPolicy::default();
    assert_eq!(default.max_events, 8_192);
    assert_eq!(default.max_bytes, 32 * 1024 * 1024);
    assert_eq!(SEGMENT_MAX_EVENTS, 8_192);
    assert_eq!(SEGMENT_MAX_BYTES, 32 * 1024 * 1024);

    // `open` performs no I/O and uses the default policy (spec 20). The temp
    // path keeps the test side-effect free if that ever stops being true.
    let dir = tempfile::tempdir().unwrap();
    let store = crate::event_log::JsonlEventStore::open(dir.path().join("unused"));
    assert_eq!(store.policy, default);
}

#[test]
fn ensure_creates_private_directories_once() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("sessions");
    let layout = SessionLayout {
        root: &root,
        session: SessionId::parse(SESSION).unwrap(),
    };
    layout.ensure().unwrap();
    layout.ensure().unwrap();
    assert!(layout.dir().is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(layout.dir()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
