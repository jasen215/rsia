//! Structured approval history in the session event stream (spec 45.8 §3.3).
//!
//! Every approval writes a `pending` event and, once decided, exactly one
//! terminal event. The append is best effort: a full disk only produces a
//! warning, never a changed approval outcome.

use rsia_core::tools::policy::ApprovalSuggestion;
use rsia_protocol::{ApprovalId, ApprovalStatus, SessionEvent, SessionId};

use crate::log::DaemonLog;
use crate::permissions::wire_matcher;
use crate::session_events::SessionEventWriter;

/// The secret-free facts one approval event carries.
pub(crate) struct ApprovalEvent<'a> {
    pub(crate) session: SessionId,
    pub(crate) approval_id: ApprovalId,
    pub(crate) status: ApprovalStatus,
    pub(crate) key: Option<&'a str>,
    pub(crate) host: Option<&'a str>,
    pub(crate) port: Option<u16>,
    pub(crate) rule_ids: &'a [String],
    pub(crate) reason: Option<&'a str>,
    pub(crate) targets: &'a [String],
    pub(crate) suggestions: &'a [ApprovalSuggestion],
}

/// Append one approval event; a failed append is a warn line, never an error.
pub(crate) fn append(writer: &SessionEventWriter, log: &DaemonLog, event: ApprovalEvent<'_>) {
    let ApprovalEvent {
        session,
        approval_id,
        status,
        key,
        host,
        port,
        rule_ids,
        reason,
        targets,
        suggestions,
    } = event;
    // Only a terminal Approved event may carry the offered matchers. The gate
    // already filtered and validated them; pending, Denied, and Expired events
    // stay empty by construction (spec 307 §2.1).
    let suggestions = if status == ApprovalStatus::Approved {
        suggestions
            .iter()
            .map(|suggestion| wire_matcher(&suggestion.matcher))
            .collect()
    } else {
        Vec::new()
    };
    let session_event = SessionEvent::Approval {
        approval_id,
        status,
        key: key.map(str::to_owned),
        host: host.map(str::to_owned),
        port,
        rule_ids: rule_ids.to_vec(),
        reason: reason.map(str::to_owned),
        targets: targets.to_vec(),
        suggestions,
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
    use rsia_protocol::{ApprovalId, ApprovalStatus, Event, SessionEvent, SessionId, Timestamp};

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
            port: None,
            rule_ids: &[],
            reason: None,
            targets: &[],
            suggestions: &[],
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
                port: Some(443),
                rule_ids: &rule_ids,
                reason: Some("timeout"),
                targets: &targets,
                suggestions: &[],
            },
        );

        let events = store.events();
        assert_eq!(events.len(), 1);
        let rsia_protocol::SessionEvent::Approval {
            approval_id: recorded_id,
            status,
            key,
            host,
            port,
            rule_ids: recorded_rules,
            reason,
            targets: recorded_targets,
            suggestions: recorded_suggestions,
        } = &events[0].event
        else {
            panic!("an approval event");
        };
        assert_eq!(recorded_id, &approval_id);
        assert_eq!(status, &ApprovalStatus::Denied);
        assert_eq!(key.as_deref(), Some("ab"));
        assert_eq!(host.as_deref(), Some("example.com"));
        assert_eq!(port, &Some(443));
        assert_eq!(recorded_rules, &rule_ids);
        assert_eq!(reason.as_deref(), Some("timeout"));
        assert_eq!(recorded_targets, &targets);
        assert!(recorded_suggestions.is_empty());
    }

    fn suggestion(argv: &[&str]) -> rsia_core::tools::policy::ApprovalSuggestion {
        use rsia_core::permissions::{PermissionMatcher, PermissionScope};
        let argv: Vec<String> = argv.iter().map(|token| (*token).to_owned()).collect();
        rsia_core::tools::policy::ApprovalSuggestion {
            scope: PermissionScope::Project,
            matcher: PermissionMatcher::CommandPrefix { argv },
            summary: String::new(),
        }
    }

    #[test]
    fn an_approved_event_writes_offered_matchers_and_others_stay_empty() {
        use rsia_core::permissions::{PathAccess, PermissionMatcher, PermissionScope};
        use rsia_protocol::{PathAccess as WireAccess, PermissionMatcherView};
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        let store = Arc::new(RecordingStore::default());
        let writer = SessionEventWriter::new(store.clone(), Arc::new(FixedClock));
        let session = SessionId::new();
        let approval_id = ApprovalId::new();
        let suggestions = vec![
            rsia_core::tools::policy::ApprovalSuggestion {
                scope: PermissionScope::Project,
                matcher: PermissionMatcher::Path {
                    path: std::path::PathBuf::from("/repo/docs"),
                    access: PathAccess::Read,
                },
                summary: String::new(),
            },
            suggestion(&["cargo", "test"]),
        ];

        for status in [
            ApprovalStatus::Pending,
            ApprovalStatus::Denied,
            ApprovalStatus::Expired,
        ] {
            append(
                &writer,
                &log,
                ApprovalEvent {
                    session,
                    approval_id,
                    status,
                    key: None,
                    host: None,
                    port: None,
                    rule_ids: &[],
                    reason: None,
                    targets: &[],
                    suggestions: &suggestions,
                },
            );
        }
        append(
            &writer,
            &log,
            ApprovalEvent {
                session,
                approval_id,
                status: ApprovalStatus::Approved,
                key: None,
                host: None,
                port: None,
                rule_ids: &[],
                reason: None,
                targets: &[],
                suggestions: &suggestions,
            },
        );

        let events = store.events();
        assert_eq!(events.len(), 4);
        for event in &events[..3] {
            let SessionEvent::Approval { suggestions, .. } = &event.event else {
                panic!("an approval event");
            };
            assert!(suggestions.is_empty());
        }
        let SessionEvent::Approval { suggestions, .. } = &events[3].event else {
            panic!("an approval event");
        };
        assert_eq!(
            suggestions,
            &vec![
                PermissionMatcherView::Path {
                    path: "/repo/docs".into(),
                    access: WireAccess::Read,
                },
                PermissionMatcherView::CommandPrefix {
                    argv: vec!["cargo".into(), "test".into()],
                },
            ]
        );
    }

    #[test]
    fn an_approved_event_without_suggestions_stays_empty() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        let store = Arc::new(RecordingStore::default());
        let writer = SessionEventWriter::new(store.clone(), Arc::new(FixedClock));
        append(
            &writer,
            &log,
            ApprovalEvent {
                session: SessionId::new(),
                approval_id: ApprovalId::new(),
                status: ApprovalStatus::Approved,
                key: None,
                host: None,
                port: None,
                rule_ids: &[],
                reason: None,
                targets: &[],
                suggestions: &[],
            },
        );
        let events = store.events();
        let SessionEvent::Approval { suggestions, .. } = &events[0].event else {
            panic!("an approval event");
        };
        assert!(suggestions.is_empty());
    }
}
