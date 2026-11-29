//! The daemon's file-change sink (spec 50 §4.1).
//!
//! When a write invalidates another session's read record, the commit path
//! calls [`FileChangeSink::file_changed`] for that session. The sink appends one
//! [`SessionEvent::FileChanged`] through the process-wide
//! [`SessionEventWriter`], so the cross-session notice takes the same
//! per-session `seq` lock as that session's turns instead of opening a second
//! append path.
//!
//! The sink never decides which session was invalidated: the commit path picks
//! the session and calls the sink once per invalidated log. A failed append is
//! recorded in the daemon log and returned as [`SinkError`]; the write itself
//! already succeeded, so callers only downgrade `baseline_updated`.

use std::sync::Arc;

use rsia_core::tools::fs::{FileChangeSink, SinkError};
use rsia_protocol::{FileChangeId, SessionEvent, SessionId};

use crate::log::DaemonLog;
use crate::session_events::SessionEventWriter;

/// Appends `file.changed` to an invalidated session through the shared writer.
pub struct DaemonFileChangeSink {
    writer: Arc<SessionEventWriter>,
    log: Arc<DaemonLog>,
}

impl DaemonFileChangeSink {
    /// A sink that appends through `writer` and reports failures to `log`.
    #[must_use]
    pub fn new(writer: Arc<SessionEventWriter>, log: Arc<DaemonLog>) -> Self {
        Self { writer, log }
    }
}

impl FileChangeSink for DaemonFileChangeSink {
    fn file_changed(&self, session: SessionId, canonical_path: &str) -> Result<(), SinkError> {
        self.writer
            .append(
                session,
                None,
                SessionEvent::FileChanged {
                    event_id: FileChangeId::new(),
                    path: canonical_path.to_owned(),
                },
            )
            .map(|_| ())
            .map_err(|error| {
                self.log.line(&format!(
                    "file.changed append for {session} failed: {error}"
                ));
                SinkError {
                    detail: error.to_string(),
                }
            })
    }
}
