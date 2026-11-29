//! Structured approval history in the session event stream (spec 45.8 §3.3).
//!
//! Every approval writes a `pending` event and, once decided, exactly one
//! terminal event. The append is best effort: a full disk only produces a
//! warning, never a changed approval outcome.

use rsia_protocol::{ApprovalId, ApprovalStatus, SessionEvent, SessionId};

use crate::log::DaemonLog;
use crate::session_events::SessionEventWriter;

/// The secret-free facts one approval event carries.
pub(crate) struct ApprovalEvent<'a> {
    pub(crate) session: SessionId,
    pub(crate) approval_id: ApprovalId,
    pub(crate) status: ApprovalStatus,
    pub(crate) key: Option<&'a str>,
    pub(crate) host: Option<&'a str>,
    pub(crate) rule_ids: &'a [String],
    pub(crate) reason: Option<&'a str>,
    pub(crate) targets: &'a [String],
}

/// Append one approval event; a failed append is a warn line, never an error.
pub(crate) fn append(writer: &SessionEventWriter, log: &DaemonLog, event: ApprovalEvent<'_>) {
    let ApprovalEvent {
        session,
        approval_id,
        status,
        key,
        host,
        rule_ids,
        reason,
        targets,
    } = event;
    let session_event = SessionEvent::Approval {
        approval_id,
        status,
        key: key.map(str::to_owned),
        host: host.map(str::to_owned),
        rule_ids: rule_ids.to_vec(),
        reason: reason.map(str::to_owned),
        targets: targets.to_vec(),
    };
    if let Err(error) = writer.append(session, None, session_event) {
        log.warn(&format!(
            "approval.event_append_failed session={session} approval={approval_id} error={error}"
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rsia_core::turn::Clock;
    use rsia_core::{EventStore, StorageError};
    use rsia_protocol::{ApprovalId, ApprovalStatus, Event, SessionId, Timestamp};

    use super::{ApprovalEvent, append};
    use crate::log::DaemonLog;
    use crate::session_events::SessionEventWriter;

    #[derive(Default)]
    struct RecordingStore {
        events: Mutex<Vec<Event>>,
    }

    impl RecordingStore {
        fn events(&self) -> Vec<Event> {
            self.events.lock().unwrap().clone()
        }
    }

    impl EventStore for RecordingStore {
        fn append(&self, event: Event) -> Result<u64, StorageError> {
            let seq = event.seq;
            self.events.lock().unwrap().push(event);
            Ok(seq)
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

    struct FailingStore;

    impl EventStore for FailingStore {
        fn append(&self, _event: Event) -> Result<u64, StorageError> {
            Err(StorageError::StorageFull {
                path: std::path::PathBuf::from("/tmp/rsia-approval-history"),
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

    struct FixedClock;

    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_millis(1)
        }
    }

    fn pending(session: SessionId, approval_id: ApprovalId) -> ApprovalEvent<'static> {
        ApprovalEvent {
            session,
            approval_id,
            status: ApprovalStatus::Pending,
            key: None,
            host: None,
            rule_ids: &[],
            reason: None,
            targets: &[],
        }
    }

    #[test]
    fn a_failed_append_warns_and_returns() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        let writer = SessionEventWriter::new(Arc::new(FailingStore), Arc::new(FixedClock));
        let session = SessionId::new();
        let approval_id = ApprovalId::new();

        append(&writer, &log, pending(session, approval_id));
        log.flush();

        let text = std::fs::read_to_string(log.path()).unwrap();
        assert!(text.contains("approval.event_append_failed"), "{text}");
        assert!(text.contains(&approval_id.to_string()), "{text}");
    }

    #[test]
    fn an_approval_event_carries_every_field() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        let store = Arc::new(RecordingStore::default());
        let writer = SessionEventWriter::new(store.clone(), Arc::new(FixedClock));
        let session = SessionId::new();
        let approval_id = ApprovalId::new();
        let rule_ids = vec!["shell.risk.shell_operator".to_owned()];
        let targets = vec!["/outside".to_owned()];

        append(
            &writer,
            &log,
            ApprovalEvent {
                session,
                approval_id,
                status: ApprovalStatus::Denied,
                key: Some("ab"),
                host: Some("example.com"),
                rule_ids: &rule_ids,
                reason: Some("timeout"),
                targets: &targets,
            },
        );

        let events = store.events();
        assert_eq!(events.len(), 1);
        let rsia_protocol::SessionEvent::Approval {
            approval_id: recorded_id,
            status,
            key,
            host,
            rule_ids: recorded_rules,
            reason,
            targets: recorded_targets,
        } = &events[0].event
        else {
            panic!("an approval event");
        };
        assert_eq!(recorded_id, &approval_id);
        assert_eq!(status, &ApprovalStatus::Denied);
        assert_eq!(key.as_deref(), Some("ab"));
        assert_eq!(host.as_deref(), Some("example.com"));
        assert_eq!(recorded_rules, &rule_ids);
        assert_eq!(reason.as_deref(), Some("timeout"));
        assert_eq!(recorded_targets, &targets);
    }
}
