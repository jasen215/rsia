//! Delivery of resident-session completion notices (spec 52.7 §3 rules 3, 6
//! and 7).
//!
//! A session that ended while its owner had no open turn notifies when the
//! owner is idle: the notice is appended as a `kernel:shell.session` `Message`
//! with [`ContextForm::Notice`], which the next turn sees as context without
//! needing a model reply. Claiming is final per session, so a terminal session
//! notifies at most once.

use std::sync::Arc;

use rsia_core::tools::shell::session::{
    SESSION_NOTICE_FORM, SESSION_NOTICE_PRODUCER, SessionNotice, SessionRegistry,
    render_session_notice,
};
use rsia_core::turn::{Clock, IdSource};
use rsia_protocol::{
    ContentBlock, MessageRole, MessageSource, SessionEvent, SessionId, SessionMessage,
};
use tokio::task::JoinHandle;

use crate::log::DaemonLog;
use crate::session_events::SessionEventWriter;
use crate::turn_context::TurnGate;

/// Appends completion notices to the owner Session's log (spec 52.7 §3 rule
/// 6).
pub struct DaemonSessionNotices {
    registry: Arc<SessionRegistry>,
    writer: Arc<SessionEventWriter>,
    ids: Arc<dyn IdSource>,
    clock: Arc<dyn Clock>,
    gate: Arc<TurnGate>,
    log: Arc<DaemonLog>,
}

impl DaemonSessionNotices {
    /// Wires the notice path over the shared registry, log writer, and turn
    /// gate.
    #[must_use]
    pub fn new(
        registry: Arc<SessionRegistry>,
        writer: Arc<SessionEventWriter>,
        ids: Arc<dyn IdSource>,
        clock: Arc<dyn Clock>,
        gate: Arc<TurnGate>,
        log: Arc<DaemonLog>,
    ) -> Self {
        Self {
            registry,
            writer,
            ids,
            clock,
            gate,
            log,
        }
    }

    /// Spawns the idle-delivery task: it delivers notices when a resident
    /// session ends while its owner has no open turn (spec 52.7 §3 rule 6).
    #[must_use]
    pub fn run(self: &Arc<Self>) -> JoinHandle<()> {
        let notices = Arc::clone(self);
        tokio::spawn(async move {
            let mut version = notices.registry.subscribe_notices();
            loop {
                version.borrow_and_update();
                if version.changed().await.is_err() {
                    return;
                }
                notices.deliver_idle();
            }
        })
    }

    /// Delivers every owner's pending notices whose turn gate is free (spec
    /// 52.7 §3 rule 6). An owner with an open turn is skipped; its turn's
    /// settlement flushes its notices instead.
    pub fn deliver_idle(&self) {
        for owner in self.registry.owners_with_pending_notices() {
            self.deliver_if_idle(owner);
        }
    }

    /// Flushes the ending turn's owner after the turn released its gate lease
    /// (spec 52.7 §3 rule 6). Reads made by that turn already observed its
    /// sessions, so they are suppressed here.
    pub fn flush_after_turn(&self, owner: SessionId) {
        self.deliver_if_idle(owner);
    }

    /// Claims and appends one owner's due notices when its gate is free; an
    /// open turn defers them to that turn's settlement.
    fn deliver_if_idle(&self, owner: SessionId) {
        let Ok(lease) = self.gate.begin(owner) else {
            return;
        };
        for notice in self.registry.claim_due_notices_for(&owner) {
            self.append(&owner, &notice);
        }
        drop(lease);
    }

    /// Appends one notice event; a storage failure is logged and dropped,
    /// never retried (spec 52.7 §3 rule 7).
    fn append(&self, owner: &SessionId, notice: &SessionNotice) {
        let text = render_session_notice(notice);
        let message = match SessionMessage::new(
            self.ids.message_id(),
            MessageRole::User,
            vec![ContentBlock::Text { text }],
            MessageSource {
                producer: SESSION_NOTICE_PRODUCER.to_owned(),
                form: Some(SESSION_NOTICE_FORM),
            },
            None,
            false,
            self.clock.now(),
        ) {
            Ok(message) => message,
            Err(error) => {
                self.log.warn(&format!(
                    "session.notice_failed owner={owner} session_id={} error={error}",
                    notice.session_id
                ));
                return;
            }
        };
        if let Err(error) = self
            .writer
            .append(*owner, None, SessionEvent::Message(message))
        {
            self.log.warn(&format!(
                "session.notice_failed owner={owner} session_id={} error={error}",
                notice.session_id
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use rsia_core::tools::output::default_policy;
    use rsia_core::tools::shell::session::{
        SessionLimits, SessionRegistry, SessionStatus, TerminationReason,
    };
    use rsia_core::turn::{SystemClock, UlidIdSource};
    use rsia_core::{EventStore, StorageError};
    use rsia_extension::tool::output::{RedactionMode, SourceKind};
    use rsia_protocol::Event;

    use super::*;

    struct FailingStore;

    impl EventStore for FailingStore {
        fn append(&self, _event: Event) -> Result<u64, StorageError> {
            Err(StorageError::Io {
                path: PathBuf::from("/dev/null"),
                detail: "disk full".to_owned(),
            })
        }

        fn read_from(
            &self,
            _session: SessionId,
            _seq: u64,
            _limit: usize,
        ) -> Result<Vec<Event>, StorageError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn a_failed_notice_append_is_logged_and_dropped() {
        let temp = tempfile::tempdir().expect("tempdir");
        let log = Arc::new(DaemonLog::open(&temp.path().join("logs")).expect("the log opens"));
        let registry = Arc::new(SessionRegistry::new(
            SessionLimits {
                max_active: 8,
                buffer_bytes: 1_048_576,
            },
            default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
            None,
        ));
        let writer = Arc::new(SessionEventWriter::new(
            Arc::new(FailingStore),
            Arc::new(SystemClock),
        ));
        let notices = DaemonSessionNotices::new(
            registry,
            writer,
            Arc::new(UlidIdSource),
            Arc::new(SystemClock),
            Arc::new(TurnGate::new()),
            Arc::clone(&log),
        );
        let owner = SessionId::new();
        let notice = SessionNotice {
            session_id: "ps-1".to_owned(),
            status: SessionStatus::Terminated {
                reason: TerminationReason::Killed,
            },
            command_summary: "sleep 5".to_owned(),
            tail: String::new(),
            handoff_note: None,
        };
        notices.append(&owner, &notice);
        log.flush();
        let text = std::fs::read_to_string(log.path()).expect("the log reads");
        assert!(
            text.contains(&format!(
                "session.notice_failed owner={owner} session_id=ps-1 error="
            )),
            "{text}"
        );
    }
}
