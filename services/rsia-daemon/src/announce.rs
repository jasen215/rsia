//! The one event-to-notification mapping (spec 60.8 §3).
//!
//! [`live_notifications`] runs on the daemon's single append path, so the live
//! session stream is contiguous from the attach point to the log tail.
//! [`replay_notification`] is the narrower subset a client can rebuild from the
//! event alone; the attach loop sends only those and declares the holes through
//! `attachment.opened.last_seq`.

use std::sync::{Arc, Weak};

use rsia_protocol::{
    Event, MessageRole, NotificationEnvelope, ProtocolVersion, SessionEvent, SessionMessage,
    TODO_UPDATED_KIND,
};
use serde_json::{Map, Value, json};

use crate::attachment_hub::{AttachmentHub, CLOSED_KIND, OPENED_KIND};
use crate::turn::{turn_finished_payload, turn_started_payload};

/// The sink every committed event is announced to.
///
/// The writer calls this while it still holds the session's append lock, so
/// announcement order equals `seq` order. Implementations must never block or
/// fail the append.
pub trait EventAnnouncer: Send + Sync {
    /// Report one committed event.
    fn announce(&self, event: &Event);
}

/// Announces every event to each member, in order.
///
/// The daemon has one append path but several consumers (the live connection
/// stream and the channel event hub), so startup installs one fan-out rather
/// than letting one consumer replace another.
pub struct FanoutAnnouncer {
    members: Vec<Arc<dyn EventAnnouncer>>,
}

impl FanoutAnnouncer {
    /// A fan-out over `members`, announced in the given order.
    #[must_use]
    pub fn new(members: Vec<Arc<dyn EventAnnouncer>>) -> Self {
        Self { members }
    }
}

impl EventAnnouncer for FanoutAnnouncer {
    fn announce(&self, event: &Event) {
        for member in &self.members {
            member.announce(event);
        }
    }
}

/// Sends live session notifications to every attachment of a session.
///
/// The hub is held weakly: the hub owns the writer, the writer owns this
/// announcer, and a strong handle here would close that cycle. Startup keeps
/// the hub alive for the process lifetime, so `upgrade` only fails during
/// teardown.
pub struct ConnectionAnnouncer {
    attachments: Weak<AttachmentHub>,
}

impl ConnectionAnnouncer {
    /// An announcer over the process attachment hub.
    ///
    /// The hub owns the protocol version it stamps notifications with.
    #[must_use]
    pub fn new(attachments: Arc<AttachmentHub>) -> Self {
        Self {
            attachments: Arc::downgrade(&attachments),
        }
    }
}

impl EventAnnouncer for ConnectionAnnouncer {
    fn announce(&self, event: &Event) {
        let Some(attachments) = self.attachments.upgrade() else {
            return;
        };
        attachments.publish(event);
    }
}

/// Every notification the live path sends for one committed event.
///
/// The first envelope always carries the event's own `seq`, so no live hole can
/// appear. Rebuildable events use their dedicated notification; every remaining
/// variant is covered by `event.appended`.
#[must_use]
pub fn live_notifications(event: &Event, version: ProtocolVersion) -> Vec<NotificationEnvelope> {
    if let SessionEvent::Custom { kind, .. } = &event.event
        && (kind == OPENED_KIND || kind == CLOSED_KIND)
    {
        return Vec::new();
    }
    if let SessionEvent::Message(message) = &event.event
        && matches!(message.role, MessageRole::System | MessageRole::Developer)
    {
        return vec![event_appended(event, version)];
    }
    vec![rebuildable_notification(event, version).unwrap_or_else(|| event_appended(event, version))]
}

/// The notifications replay may send for one event.
///
/// Returns `None` for live-only events and for every event whose payload cannot
/// be reconstructed from the event alone; the resulting hole is covered by
/// `attachment.opened.last_seq`.
#[must_use]
pub fn replay_notification(
    event: &Event,
    version: ProtocolVersion,
) -> Option<NotificationEnvelope> {
    rebuildable_notification(event, version)
}

/// The single event-to-notification table shared by the live and replay paths.
fn rebuildable_notification(
    event: &Event,
    version: ProtocolVersion,
) -> Option<NotificationEnvelope> {
    match &event.event {
        SessionEvent::Message(message) => match message.role {
            MessageRole::User | MessageRole::Assistant | MessageRole::Tool => {
                Some(message_created(event, message, version))
            }
            MessageRole::System | MessageRole::Developer => None,
        },
        SessionEvent::TurnStart { turn_id, .. } => Some(session_envelope(
            event,
            version,
            "turn.started",
            turn_started_payload(*turn_id),
        )),
        SessionEvent::TurnEnd {
            turn_id,
            reason,
            output_message_id,
            finish_reason,
            usage,
            error_code,
            abort_cause,
        } => Some(session_envelope(
            event,
            version,
            "turn.finished",
            turn_finished_payload(
                *turn_id,
                *reason,
                usage.as_ref(),
                *output_message_id,
                *finish_reason,
                *error_code,
                *abort_cause,
            ),
        )),
        SessionEvent::Compaction {
            summary,
            tokens_before,
            ..
        } => Some(compaction_created(event, version, summary, *tokens_before)),
        SessionEvent::Custom {
            kind,
            payload,
            display,
        } => {
            if kind == rsia_protocol::SESSION_MODEL_KIND {
                Some(session_envelope(
                    event,
                    version,
                    rsia_protocol::SESSION_MODEL_KIND,
                    payload.clone(),
                ))
            } else if kind == rsia_protocol::SESSION_EFFORT_KIND {
                Some(session_envelope(
                    event,
                    version,
                    rsia_protocol::SESSION_EFFORT_KIND,
                    payload.clone(),
                ))
            } else if kind == TODO_UPDATED_KIND {
                todo_updated(event, version, payload)
            } else if *display {
                Some(notice_appended(event, version, kind, payload))
            } else {
                None
            }
        }
        SessionEvent::Header(_)
        | SessionEvent::ContextBuilt { .. }
        | SessionEvent::Branch { .. }
        | SessionEvent::Reset { .. }
        | SessionEvent::Permission { .. }
        | SessionEvent::Memory { .. }
        | SessionEvent::Approval { .. }
        | SessionEvent::Rewind { .. }
        | SessionEvent::Plan { .. }
        | SessionEvent::Hook { .. }
        | SessionEvent::FileChanged { .. }
        | SessionEvent::AgentMessage { .. } => None,
    }
}

/// The `message.created` payload for one message.
///
/// The role decides which conditional keys are present: `content` for
/// user/assistant, the precomputed `result` view for tool. System and developer
/// messages never carry this notification, but the builder stays total.
#[must_use]
pub fn message_created_payload(message: &SessionMessage) -> Value {
    let mut payload = Map::new();
    payload.insert("message_id".into(), json!(message.id));
    payload.insert("role".into(), json!(message.role));
    match message.role {
        MessageRole::User | MessageRole::Assistant => {
            payload.insert("content".into(), json!(message.content));
            payload.insert("producer".into(), json!(message.source.producer));
            if let Some(form) = message.source.form {
                payload.insert("form".into(), json!(form));
            }
            // `is_error` still travels as the message-level "not a complete
            // product" fact; the assistant bubble no longer renders it as an
            // error line (spec 61.9). The failure itself is the `turn.end`
            // notice.
            if message.is_error {
                payload.insert("is_error".into(), json!(true));
            }
        }
        MessageRole::Tool => {
            if let Some(call_id) = message.tool_call_id {
                payload.insert("tool_call_id".into(), json!(call_id));
            }
            payload.insert("is_error".into(), json!(message.is_error));
            let result = rsia_ui_model::project::tool_result_view(&message.content);
            payload.insert(
                "result".into(),
                serde_json::to_value(result).unwrap_or(Value::Null),
            );
        }
        MessageRole::System | MessageRole::Developer => {}
    }
    Value::Object(payload)
}

fn message_created(
    event: &Event,
    message: &SessionMessage,
    version: ProtocolVersion,
) -> NotificationEnvelope {
    session_envelope(
        event,
        version,
        "message.created",
        message_created_payload(message),
    )
}

fn compaction_created(
    event: &Event,
    version: ProtocolVersion,
    summary: &str,
    tokens_before: u64,
) -> NotificationEnvelope {
    let (summary, _) = rsia_ui_model::project::truncate_bytes(
        summary,
        rsia_ui_model::project::COMPACTION_SUMMARY_MAX_BYTES,
    );
    session_envelope(
        event,
        version,
        "compaction.created",
        json!({"summary": summary, "tokens_before": tokens_before}),
    )
}

fn notice_appended(
    event: &Event,
    version: ProtocolVersion,
    kind: &str,
    payload: &Value,
) -> NotificationEnvelope {
    session_envelope(
        event,
        version,
        "notice.appended",
        json!({
            "kind": kind,
            "text": rsia_ui_model::project::notice_text(kind, payload),
        }),
    )
}

fn todo_updated(
    event: &Event,
    version: ProtocolVersion,
    payload: &Value,
) -> Option<NotificationEnvelope> {
    let version_number = payload.get("version")?.as_u64()?;
    let fingerprint = payload.get("fingerprint")?.as_str()?;
    let item_count = usize::try_from(payload.get("item_count")?.as_u64()?).ok()?;
    Some(session_envelope(
        event,
        version,
        TODO_UPDATED_KIND,
        rsia_protocol::ui_page::todo_notification_payload(
            version_number,
            fingerprint,
            item_count,
            payload.get("todos"),
        ),
    ))
}

fn event_appended(event: &Event, version: ProtocolVersion) -> NotificationEnvelope {
    session_envelope(
        event,
        version,
        "event.appended",
        json!({ "kind": event.event.kind().as_str() }),
    )
}

fn session_envelope(
    event: &Event,
    version: ProtocolVersion,
    method: &str,
    payload: Value,
) -> NotificationEnvelope {
    NotificationEnvelope::session(
        method,
        version.to_string(),
        event.id,
        event.session_id,
        event.seq,
        event.created_at,
        payload,
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use rsia_core::turn::SystemClock;
    use rsia_protocol::{
        ApprovalId, ApprovalStatus, ClientId, Event, EventId, MessageId, ProtocolVersion,
        SessionEvent, SessionId, Timestamp, TurnEndReason, TurnId,
    };

    use super::{
        ConnectionAnnouncer, EventAnnouncer, FanoutAnnouncer, live_notifications,
        replay_notification,
    };
    use crate::attachment_hub::AttachmentHub;
    use crate::connection::NotificationQueue;
    use crate::log::DaemonLog;
    use serde_json::json;

    #[derive(Default)]
    struct Recorder {
        count: AtomicUsize,
        order: Arc<Mutex<Vec<u8>>>,
        id: u8,
    }

    impl EventAnnouncer for Recorder {
        fn announce(&self, _event: &Event) {
            self.count.fetch_add(1, Ordering::SeqCst);
            self.order
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(self.id);
        }
    }

    fn event() -> Event {
        Event {
            id: EventId::new(),
            session_id: SessionId::new(),
            seq: 1,
            event: SessionEvent::TurnEnd {
                turn_id: TurnId::new(),
                reason: TurnEndReason::Cancelled,
                output_message_id: None,
                finish_reason: None,
                usage: None,
                error_code: None,
                abort_cause: None,
            },
            causation_id: None,
            correlation_id: None,
            turn_context_id: None,
            created_at: Timestamp::from_millis(0),
        }
    }

    #[test]
    fn turn_finished_carries_the_event_abort_cause_and_omits_it_when_absent() {
        let version = ProtocolVersion { major: 1, minor: 0 };
        let mut event = event();
        let plain = live_notifications(&event, version);
        assert!(plain[0].payload.get("abort_cause").is_none());

        if let SessionEvent::TurnEnd { abort_cause, .. } = &mut event.event {
            *abort_cause = Some(rsia_protocol::AbortCauseView::Estop);
        }
        let with_cause = live_notifications(&event, version);
        assert_eq!(with_cause[0].payload["abort_cause"], json!("estop"));
    }

    #[test]
    fn an_approval_event_has_no_rebuildable_notification() {
        let mut event = event();
        event.event = SessionEvent::approval(ApprovalId::new(), ApprovalStatus::Pending);
        let version = ProtocolVersion { major: 1, minor: 0 };
        assert!(replay_notification(&event, version).is_none());
    }

    #[test]
    fn fanout_announces_to_every_member_in_order() {
        let order = Arc::new(Mutex::new(Vec::new()));
        let first = Arc::new(Recorder {
            order: Arc::clone(&order),
            id: 1,
            ..Recorder::default()
        });
        let second = Arc::new(Recorder {
            order: Arc::clone(&order),
            id: 2,
            ..Recorder::default()
        });
        let fanout = FanoutAnnouncer::new(vec![first.clone(), second.clone()]);

        fanout.announce(&event());

        assert_eq!(first.count.load(Ordering::SeqCst), 1);
        assert_eq!(second.count.load(Ordering::SeqCst), 1);
        assert_eq!(
            *order
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            vec![1, 2]
        );
    }

    #[test]
    fn attachment_lifecycle_events_have_no_live_notification() {
        let version = ProtocolVersion { major: 1, minor: 0 };
        for kind in ["attachment.opened", "attachment.closed"] {
            let mut event = event();
            event.event = SessionEvent::Custom {
                kind: kind.into(),
                payload: json!({}),
                display: false,
            };
            assert!(live_notifications(&event, version).is_empty(), "{kind}");
        }
    }

    #[tokio::test]
    async fn connection_announcer_delivers_a_committed_event_to_every_attached_queue() {
        let version = ProtocolVersion { major: 1, minor: 0 };
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(DaemonLog::open(dir.path()).unwrap());
        let hub = Arc::new(AttachmentHub::new(version, Arc::new(SystemClock), log));
        let session = SessionId::new();

        let (first_queue, mut first_inbound) = NotificationQueue::channel();
        let (second_queue, mut second_inbound) = NotificationQueue::channel();
        let first = hub.attach(session, 1, ClientId::new(), 1, first_queue, None);
        let second = hub.attach(session, 2, ClientId::new(), 1, second_queue, None);
        hub.finish_replay(first.id, 0);
        hub.finish_replay(second.id, 0);

        // The announcer holds only a weak handle, so the local `Arc` must
        // outlive the call.
        let announcer = ConnectionAnnouncer::new(Arc::clone(&hub));
        let mut committed = event();
        committed.session_id = session;
        committed.seq = 1;
        committed.event = SessionEvent::TurnStart {
            turn_id: TurnId::new(),
            input_message_id: MessageId::new(),
        };
        announcer.announce(&committed);

        for inbound in [&mut first_inbound, &mut second_inbound] {
            let frame = tokio::time::timeout(std::time::Duration::from_secs(1), inbound.recv())
                .await
                .expect("a frame arrives")
                .expect("the queue stays open");
            assert_eq!(frame.method, "turn.started");
        }
    }
}
