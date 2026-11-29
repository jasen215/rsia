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
