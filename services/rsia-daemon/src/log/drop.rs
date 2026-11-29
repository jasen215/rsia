//! Per-key aggregation for dropped notifications.
//!
//! A dropped frame is a lost notification, not an error. Logging one line per
//! frame during a streaming storm buries every other line, so drops are
//! counted per `(kind, conn, session, method)` and emitted at most once per
//! second, plus once when the sender ends.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rsia_protocol::SessionId;

use crate::log::{DaemonLog, LogScope};
use crate::sync::lock;

/// One second between emission windows for the same key.
const DROP_WINDOW: Duration = Duration::from_secs(1);

/// Which family of notification was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DropKind {
    /// An approval notification.
    Approval,
}

/// One aggregation key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct DropKey {
    pub(crate) kind: DropKind,
    pub(crate) conn: Option<u64>,
    pub(crate) session: Option<SessionId>,
    pub(crate) method: String,
}

impl DropKey {
    /// An approval notification dropped for `session`.
    pub(crate) fn approval(conn: u64, session: SessionId, method: &str) -> Self {
        Self {
            kind: DropKind::Approval,
            conn: Some(conn),
            session: Some(session),
            method: method.to_owned(),
        }
    }

    fn scope(&self) -> LogScope {
        LogScope {
            conn: self.conn,
            session: self.session,
            turn: None,
        }
    }

    fn text(&self, count: u64) -> String {
        format!("{} method={} count={count}", self.kind.label(), self.method)
    }
}

impl DropKind {
    fn label(self) -> &'static str {
        match self {
            Self::Approval => "approval notification dropped",
        }
    }
}

struct Entry {
    count: u64,
    window_start: Instant,
}

/// The counters shared by one notifier or sender.
#[derive(Default)]
pub(crate) struct DropCounter {
    entries: Mutex<HashMap<DropKey, Entry>>,
}

impl DropCounter {
    /// An empty counter.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Count one drop and emit a line when its window has elapsed.
    pub(crate) fn record(&self, log: &DaemonLog, key: DropKey) {
        let ready = {
            let mut entries = lock(&self.entries);
            if let Some(entry) = entries.get_mut(&key) {
                entry.count += 1;
                if entry.window_start.elapsed() < DROP_WINDOW {
                    None
                } else {
                    let count = entry.count;
                    entry.count = 0;
                    entry.window_start = Instant::now();
                    Some(count)
                }
            } else {
                entries.insert(
                    key.clone(),
                    Entry {
                        count: 1,
                        window_start: Instant::now(),
                    },
                );
                None
            }
        };
        if let Some(count) = ready {
            emit(log, &key, count);
        }
    }

    /// Emit every count and forget it.
    pub(crate) fn flush_all(&self, log: &DaemonLog) {
        let drained = {
            let mut entries = lock(&self.entries);
            std::mem::take(&mut *entries)
        };
        for (key, entry) in drained {
            if entry.count > 0 {
                emit(log, &key, entry.count);
            }
        }
    }
}

fn emit(log: &DaemonLog, key: &DropKey, count: u64) {
    log.scoped(key.scope()).warn(&key.text(count));
}
