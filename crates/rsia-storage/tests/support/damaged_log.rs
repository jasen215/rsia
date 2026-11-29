//! Log damage helpers for the import tests: corruption and torn tails.

use std::path::PathBuf;

use rsia_protocol::SessionId;
use rsia_storage::JsonlEventStore;

fn segment_path(store: &JsonlEventStore, id: SessionId) -> PathBuf {
    store
        .sessions_root()
        .join(id.to_string())
        .join("events-000001.jsonl")
}

/// Replace a session's first segment with a line that is not an event.
pub fn corrupt_log(store: &JsonlEventStore, id: SessionId) {
    std::fs::write(segment_path(store, id), b"not a json event\n").expect("corrupt log");
}

/// Append an incomplete final line, as an interrupted write would.
pub fn append_torn_line(store: &JsonlEventStore, id: SessionId, line: &str) {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(segment_path(store, id))
        .expect("open segment");
    file.write_all(line.as_bytes()).expect("torn line");
}
