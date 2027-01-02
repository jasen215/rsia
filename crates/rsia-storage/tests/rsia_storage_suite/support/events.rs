//! Builders shared by the event log tests.

use std::path::Path;

use rsia_protocol::{Event, EventId, SessionEvent, SessionId, Timestamp};
use rsia_storage::{JsonlEventStore, SegmentPolicy};

pub const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";

pub fn session() -> SessionId {
    SessionId::parse(SESSION).unwrap()
}

pub fn reset(seq: u64) -> Event {
    Event::new(
        EventId::new(),
        session(),
        seq,
        SessionEvent::Reset {
            reason: "test".into(),
        },
        None,
        None,
        Timestamp::from_millis(1_793_232_000_000 + seq as i64),
    )
    .unwrap()
}

pub fn store(root: &Path) -> JsonlEventStore {
    JsonlEventStore::open(root)
}

pub fn store_with_policy(root: &Path, policy: SegmentPolicy) -> JsonlEventStore {
    JsonlEventStore::open_with_policy(root, policy)
}

/// Append `seq_range` as complete event lines to `events-<number>.jsonl`.
///
/// The session directory must already exist: the first real append creates
/// it with production permissions. A missing segment is created `0600` on
/// Unix, matching the production segment mode; existing segment permissions
/// are left alone.
pub fn seed_segment(root: &Path, number: u32, seq_range: std::ops::RangeInclusive<u64>) {
    use std::io::Write as _;

    let path = root
        .join(session().to_string())
        .join(format!("events-{number:06}.jsonl"));
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = std::io::BufWriter::new(options.open(&path).expect("open segment to seed"));
    for seq in seq_range {
        let line = serde_json::to_string(&reset(seq)).expect("serialize seeded event");
        writeln!(file, "{line}").expect("write seeded event");
    }
    file.flush().expect("flush seeded segment");
    file.get_ref().sync_all().expect("sync seeded segment");
}
