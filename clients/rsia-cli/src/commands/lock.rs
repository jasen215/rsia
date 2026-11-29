//! Read the daemon lock record without acquiring it (spec 41).

use std::path::Path;

/// The daemon's pid and version, when the lock record is readable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockView {
    /// The daemon process id, when present and an unsigned integer.
    pub pid: Option<u32>,
    /// The daemon version, when present and a string.
    pub version: Option<String>,
}

/// Read `<root>/daemon.lock` as a JSON record.
///
/// A missing, unreadable, corrupt, or truncated record gives both fields
/// `None`; extra fields are ignored. The lock is never acquired, modified, or
/// deleted.
#[must_use]
pub fn read_lock(root: &Path) -> LockView {
    let text = match std::fs::read_to_string(root.join("daemon.lock")) {
        Ok(text) => text,
        Err(_) => {
            return LockView::default();
        }
    };
    let value: serde_json::Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(_) => {
            return LockView::default();
        }
    };
    let object = match value {
        serde_json::Value::Object(object) => object,
        _ => {
            return LockView::default();
        }
    };
    let pid = object
        .get("pid")
        .and_then(serde_json::Value::as_u64)
        .and_then(|pid| u32::try_from(pid).ok());
    let version = object
        .get("version")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    LockView { pid, version }
}
