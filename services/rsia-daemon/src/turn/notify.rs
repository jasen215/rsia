//! The transient notification port of one turn (spec 38 §3, p24 catalog).
//!
//! The turn loop reports deltas and terminal notices through [`TurnNotifier`].
//! The port never writes an event and never fails the turn: the attachment hub
//! closes a slow or gone attachment, and the client rebuilds from the log with
//! its own `last_seq`, which is why only the already-fsynced `seq` appears on
//! the terminal notices.

use std::sync::{Arc, Mutex};

use rsia_core::turn::{BUDGET_THRESHOLD_CODE, BudgetWarning};
use rsia_protocol::{
    AbortCauseView, ErrorCode, EventId, FinishReasonView, MessageId, NotificationEnvelope,
    ProtocolVersion, SessionId, Timestamp, ToolCallId, TurnEndReason, TurnId, TurnUsage,
};
use serde_json::{Map, Value, json};
use tokio::sync::watch;

use crate::attachment_hub::AttachmentHub;
use crate::sync::lock;

/// The `turn.started` payload.
pub fn turn_started_payload(turn_id: TurnId) -> Value {
    json!({ "turn_id": turn_id })
}

/// The `turn.finished` payload. `usage` is a required catalog key, so it stays
/// present as `null` even when the turn never reached a model call.
pub fn turn_finished_payload(
    turn_id: TurnId,
    reason: TurnEndReason,
    usage: Option<&TurnUsage>,
    output_message_id: Option<MessageId>,
    finish_reason: Option<FinishReasonView>,
    error_code: Option<ErrorCode>,
    abort_cause: Option<AbortCauseView>,
) -> Value {
    let mut payload = Map::new();
    payload.insert("turn_id".into(), json!(turn_id));
    payload.insert("reason".into(), json!(reason));
    payload.insert("usage".into(), json!(usage));
    for (key, value) in [
        (
            "output_message_id",
            output_message_id.map(|value| json!(value)),
        ),
        ("finish_reason", finish_reason.map(|value| json!(value))),
        ("error_code", error_code.map(|value| json!(value))),
        ("abort_cause", abort_cause.map(|value| json!(value))),
    ] {
        if let Some(value) = value {
            payload.insert(key.into(), value);
        }
    }
    Value::Object(payload)
}

/// One coalesced slice of assistant text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaNotice {
    /// The session the message belongs to.
    pub session_id: SessionId,
    /// The open turn.
    pub turn_id: TurnId,
    /// The assistant message being streamed.
    pub message_id: MessageId,
    /// The frame's revision within its message.
    pub revision: u32,
    /// The byte offset of `text` in the visible message.
    pub offset: u64,
    /// The text this frame carries.
    pub text: String,
    /// The instant the frame was created.
    pub created_at: Timestamp,
}

/// The assistant message was persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageCompletedNotice {
    /// The session the message belongs to.
    pub session_id: SessionId,
    /// The turn that produced it.
    pub turn_id: TurnId,
    /// The persisted message.
    pub message_id: MessageId,
    /// The message event's committed sequence.
    pub seq: u64,
    /// The message event's committed instant.
    pub created_at: Timestamp,
    /// What the turn consumed so far.
    pub usage: TurnUsage,
    /// The provider's stop reason, when it carries information.
    pub finish_reason: Option<FinishReasonView>,
    /// The estimated prompt tokens for the model call that produced it.
    pub context_tokens: Option<u64>,
}

/// One Session budget threshold warning. It names a durable `seq` but is not
/// itself an event (`session.warning` is `Derived("usage")`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionWarningNotice {
    /// The Session whose limit was reached.
    pub session_id: SessionId,
    /// The last committed event sequence.
    pub seq: u64,
    /// The instant the warning was decided.
    pub created_at: Timestamp,
    /// The dimension, used amount, limit, and fixed threshold.
    pub warning: BudgetWarning,
}

/// One tool call the model asked for, after the assistant message is durable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallNotice {
    /// The session the call belongs to.
    pub session_id: SessionId,
    /// The open turn.
    pub turn_id: TurnId,
    /// The call being dispatched.
    pub tool_call_id: ToolCallId,
    /// The frozen tool id the call resolved to, or the model's wire name when
    /// the call could not be resolved (an unknown tool, or a skipped batch
    /// that never resolves).
    pub tool_id: String,
    /// The canonical, scrubbed argument preview (at most 512 bytes).
    pub args_preview: String,
    /// The assistant message event's committed sequence.
    pub seq: u64,
    /// The instant the notice was built.
    pub created_at: Timestamp,
}

/// One tool result, after its `role=Tool` message is durable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolResultNotice {
    /// The session the result belongs to.
    pub session_id: SessionId,
    /// The open turn.
    pub turn_id: TurnId,
    /// The call this result answers.
    pub tool_call_id: ToolCallId,
    /// Whether the output describes a tool-level failure.
    pub is_error: bool,
    /// The tool message event's committed sequence.
    pub seq: u64,
    /// The instant the notice was built.
    pub created_at: Timestamp,
}

/// The turn's live-only side channel.
///
/// Committed control frames (`turn.started`, `turn.finished`, `message.created`,
/// `compaction.created`, `notice.appended`, `event.appended`) come from the
/// session writer's announcer, not from here (spec 60.8 §3.1). Only live-only
/// enhancements are reported through this trait. Implementations must not
/// block the turn and must not fail it.
pub trait TurnNotifier: Send + Sync {
    /// Report one coalesced slice of assistant text.
    fn delta(&self, notice: &DeltaNotice);

    /// Report that the assistant message is durable.
    fn message_completed(&self, notice: &MessageCompletedNotice);

    /// Report that a Session budget crossed the warning threshold.
    fn session_warning(&self, notice: &SessionWarningNotice);

    /// Report that one tool call was dispatched.
    fn tool_call(&self, notice: &ToolCallNotice);

    /// Report that one tool result is durable.
    fn tool_result(&self, notice: &ToolResultNotice);
}

/// The draft text accumulated from one turn's deltas.
///
/// `stopped` means the draft can no longer be trusted: a delta arrived with a
/// gap or a replay, so the text stops growing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftSnapshot {
    /// Every accepted delta's text, in order.
    pub text: String,
    /// Whether the draft stopped accepting deltas.
    pub stopped: bool,
}

/// The next byte offset a draft accepts, and whether it is still open.
struct DraftCursor {
    /// The assistant message the current text belongs to.
    message_id: Option<MessageId>,
    len: usize,
    stopped: bool,
}

/// Mirrors one turn's deltas into a watch channel for a streaming draft.
///
/// `delta` is synchronous and does no I/O: a reader observes the latest
/// [`DraftSnapshot`] through the receiver returned by [`Self::new`].
pub struct DraftNotifier {
    session: SessionId,
    turn: TurnId,
    tx: watch::Sender<DraftSnapshot>,
    cursor: Mutex<DraftCursor>,
}

impl DraftNotifier {
    /// A notifier for one turn, and the receiver of its draft snapshots.
    #[must_use]
    pub fn new(session: SessionId, turn: TurnId) -> (Self, watch::Receiver<DraftSnapshot>) {
        let (tx, rx) = watch::channel(DraftSnapshot {
            text: String::new(),
            stopped: false,
        });
        (
            Self {
                session,
                turn,
                tx,
                cursor: Mutex::new(DraftCursor {
                    message_id: None,
                    len: 0,
                    stopped: false,
                }),
            },
            rx,
        )
    }
}

impl TurnNotifier for DraftNotifier {
    fn delta(&self, notice: &DeltaNotice) {
        if notice.session_id != self.session || notice.turn_id != self.turn {
            return;
        }
        let mut cursor = lock(&self.cursor);
        if cursor.stopped {
            return;
        }
        // A turn may produce several assistant messages around tool calls
        // (one per round). The visible answer is the latest message, so a new
        // message id starts the preview over instead of reading its reset
        // offset as a gap.
        if cursor.message_id != Some(notice.message_id) {
            cursor.message_id = Some(notice.message_id);
            cursor.len = 0;
            self.tx.send_modify(|snapshot| snapshot.text.clear());
        }
        if notice.offset != cursor.len as u64 {
            cursor.stopped = true;
            self.tx.send_modify(|snapshot| snapshot.stopped = true);
            return;
        }
        cursor.len += notice.text.len();
        self.tx
            .send_modify(|snapshot| snapshot.text.push_str(&notice.text));
    }

    // The draft only mirrors deltas; the terminal notices are durable events
    // and need no draft representation.
    fn message_completed(&self, _notice: &MessageCompletedNotice) {}

    fn session_warning(&self, _notice: &SessionWarningNotice) {}

    fn tool_call(&self, _notice: &ToolCallNotice) {}

    fn tool_result(&self, _notice: &ToolResultNotice) {}
}

/// Forwards every notice to a primary notifier and, when present, a secondary.
///
/// It exists so the turn loop can keep its single-notifier port while a draft
/// mirror listens alongside the connection.
pub struct TeeNotifier<'a> {
    primary: &'a dyn TurnNotifier,
    secondary: Option<&'a dyn TurnNotifier>,
}

impl<'a> TeeNotifier<'a> {
    /// A notifier that reports every notice to both sides.
    #[must_use]
    pub fn new(primary: &'a dyn TurnNotifier, secondary: Option<&'a dyn TurnNotifier>) -> Self {
        Self { primary, secondary }
    }
}

impl TurnNotifier for TeeNotifier<'_> {
    fn delta(&self, notice: &DeltaNotice) {
        self.primary.delta(notice);
        if let Some(secondary) = self.secondary {
            secondary.delta(notice);
        }
    }

    fn message_completed(&self, notice: &MessageCompletedNotice) {
        self.primary.message_completed(notice);
        if let Some(secondary) = self.secondary {
            secondary.message_completed(notice);
        }
    }

    fn session_warning(&self, notice: &SessionWarningNotice) {
        self.primary.session_warning(notice);
        if let Some(secondary) = self.secondary {
            secondary.session_warning(notice);
        }
    }

    fn tool_call(&self, notice: &ToolCallNotice) {
        self.primary.tool_call(notice);
        if let Some(secondary) = self.secondary {
            secondary.tool_call(notice);
        }
    }

    fn tool_result(&self, notice: &ToolResultNotice) {
        self.primary.tool_result(notice);
        if let Some(secondary) = self.secondary {
            secondary.tool_result(notice);
        }
    }
}

/// The per-turn notifier: every notice to the session's attachment queues.
///
/// Frames are routed to the connections currently attached to the session, not
/// to the connection that started the turn, so a client that reconnects
/// mid-turn keeps receiving them.
pub struct ConnectionNotifier {
    protocol_version: ProtocolVersion,
    attachments: Arc<AttachmentHub>,
    session: SessionId,
}

impl ConnectionNotifier {
    /// A notifier delivering frames to one session's attachments.
    #[must_use]
    pub fn new(
        protocol_version: ProtocolVersion,
        attachments: Arc<AttachmentHub>,
        session: SessionId,
    ) -> Self {
        Self {
            protocol_version,
            attachments,
            session,
        }
    }

    /// Hand one frame to the session's attachments.
    ///
    /// Every notice shares the attachment's bounded queue; the hub closes a
    /// slow or gone attachment itself, so a rejected frame needs no accounting.
    fn deliver(&self, envelope: NotificationEnvelope) {
        self.attachments.broadcast(self.session, envelope);
    }

    /// The payload keys, in catalog order, skipping absent optional values.
    fn payload(turn_id: TurnId, rest: Vec<(&'static str, Option<Value>)>) -> Value {
        let mut payload = Map::new();
        payload.insert("turn_id".into(), json!(turn_id));
        for (key, value) in rest {
            if let Some(value) = value {
                payload.insert(key.into(), value);
            }
        }
        Value::Object(payload)
    }
}

impl TurnNotifier for ConnectionNotifier {
    fn delta(&self, notice: &DeltaNotice) {
        let payload = Self::payload(
            notice.turn_id,
            vec![
                ("message_id", Some(json!(notice.message_id))),
                ("revision", Some(json!(notice.revision))),
                ("offset", Some(json!(notice.offset))),
                ("text", Some(json!(notice.text))),
            ],
        );
        let envelope = NotificationEnvelope::stream(
            "message.delta",
            self.protocol_version.to_string(),
            EventId::new(),
            notice.session_id,
            notice.turn_id,
            notice.message_id,
            notice.revision,
            notice.created_at,
            payload,
        );
        self.deliver(envelope);
    }

    fn message_completed(&self, notice: &MessageCompletedNotice) {
        let payload = Self::payload(
            notice.turn_id,
            vec![
                ("message_id", Some(json!(notice.message_id))),
                ("usage", Some(json!(notice.usage))),
                (
                    "finish_reason",
                    notice.finish_reason.map(|value| json!(value)),
                ),
                (
                    "context_tokens",
                    notice.context_tokens.map(|value| json!(value)),
                ),
            ],
        );
        let envelope = NotificationEnvelope::session(
            "message.completed",
            self.protocol_version.to_string(),
            EventId::new(),
            notice.session_id,
            notice.seq,
            notice.created_at,
            payload,
        );
        self.deliver(envelope);
    }

    fn session_warning(&self, notice: &SessionWarningNotice) {
        let warning = notice.warning;
        let payload = json!({
            "code": BUDGET_THRESHOLD_CODE,
            "message": format!(
                "session budget {} used {} of {} (threshold {}%)",
                warning.dimension.as_str(),
                warning.used,
                warning.limit,
                warning.threshold_percent
            ),
            "dimension": warning.dimension.as_str(),
            "used": warning.used,
            "limit": warning.limit,
            "threshold_percent": warning.threshold_percent,
        });
        let envelope = NotificationEnvelope::session(
            "session.warning",
            self.protocol_version.to_string(),
            EventId::new(),
            notice.session_id,
            notice.seq,
            notice.created_at,
            payload,
        );
        self.deliver(envelope);
    }

    fn tool_call(&self, notice: &ToolCallNotice) {
        let payload = Self::payload(
            notice.turn_id,
            vec![
                ("tool_call_id", Some(json!(notice.tool_call_id))),
                ("tool_id", Some(json!(notice.tool_id))),
                ("args_preview", Some(json!(notice.args_preview))),
            ],
        );
        let envelope = NotificationEnvelope::session(
            "tool.call",
            self.protocol_version.to_string(),
            EventId::new(),
            notice.session_id,
            notice.seq,
            notice.created_at,
            payload,
        );
        self.deliver(envelope);
    }

    fn tool_result(&self, notice: &ToolResultNotice) {
        let status = if notice.is_error { "error" } else { "ok" };
        let payload = Self::payload(
            notice.turn_id,
            vec![
                ("tool_call_id", Some(json!(notice.tool_call_id))),
                ("status", Some(json!(status))),
            ],
        );
        let envelope = NotificationEnvelope::session(
            "tool.result",
            self.protocol_version.to_string(),
            EventId::new(),
            notice.session_id,
            notice.seq,
            notice.created_at,
            payload,
        );
        self.deliver(envelope);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use rsia_core::EventStore;
    use rsia_core::turn::{BudgetWarning, SessionBudgetDimension, SystemClock};
    use rsia_protocol::{
        ClientId, ErrorCode, MessageId, Notification, ProtocolVersion, SessionEvent, SessionId,
        Timestamp, ToolCallId, TurnEndReason, TurnId,
    };
    use rsia_storage::JsonlEventStore;
    use serde_json::json;
    use tokio::sync::watch;
    use tokio::time::timeout;

    use super::{
        ConnectionNotifier, DeltaNotice, DraftNotifier, DraftSnapshot, SessionWarningNotice,
        TeeNotifier, ToolCallNotice, ToolResultNotice, TurnNotifier, turn_finished_payload,
    };
    use crate::attachment_hub::AttachmentHub;
    use crate::connection::{ATTACHMENT_QUEUE_CAPACITY, NotificationQueue, SendOutcome};
    use crate::log::DaemonLog;
    use crate::session_events::SessionEventWriter;

    #[test]
    fn the_turn_finished_payload_carries_a_stream_failure_code() {
        let payload = turn_finished_payload(
            TurnId::new(),
            TurnEndReason::Failed,
            None,
            None,
            None,
            Some(ErrorCode::ProviderStreamInterrupted),
            None,
        );
        assert_eq!(payload["error_code"], "provider_stream_interrupted");
        assert_eq!(payload["reason"], "failed");
    }

    const VERSION: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

    /// A hub that delivers to one live attachment, plus a notifier over it.
    fn attached_notifier(
        session: SessionId,
        conn: u64,
        outbound: NotificationQueue,
        log: Arc<DaemonLog>,
    ) -> (Arc<AttachmentHub>, ConnectionNotifier) {
        let hub = Arc::new(AttachmentHub::new(VERSION, Arc::new(SystemClock), log));
        let attachment = hub.attach(session, conn, ClientId::new(), 1, outbound, None);
        hub.finish_replay(attachment.id, 0);
        let notifier = ConnectionNotifier::new(VERSION, Arc::clone(&hub), session);
        (hub, notifier)
    }

    #[tokio::test]
    async fn a_session_warning_carries_the_catalog_optional_keys_and_no_turn_id() {
        let session = SessionId::new();
        let (outbound, mut inbound) = NotificationQueue::channel();
        let log = std::env::temp_dir().join(format!(
            "rsia-p59-notify-{}",
            rsia_protocol::SessionId::new()
        ));
        let (_hub, notifier) = attached_notifier(
            session,
            1,
            outbound,
            Arc::new(DaemonLog::open(&log).unwrap()),
        );
        notifier.session_warning(&SessionWarningNotice {
            session_id: session,
            seq: 7,
            created_at: rsia_protocol::Timestamp::from_millis(1),
            warning: BudgetWarning {
                dimension: SessionBudgetDimension::TokensIn,
                used: 80,
                limit: 100,
                threshold_percent: 80,
            },
        });
        let frame = inbound.recv().await.expect("the frame is queued");
        assert_eq!(frame.method, "session.warning");
        let payload = &frame.params["payload"];
        assert_eq!(payload["code"], "budget.threshold");
        assert_eq!(payload["dimension"], "tokens_in");
        assert_eq!(payload["used"], 80);
        assert_eq!(payload["limit"], 100);
        assert_eq!(payload["threshold_percent"], 80);
        assert!(payload.get("turn_id").is_none());
    }

    #[tokio::test]
    async fn a_live_delta_reaches_the_attached_queue() {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(DaemonLog::open(dir.path()).unwrap());
        let session = SessionId::new();
        let (outbound, mut inbound) = NotificationQueue::channel();
        let (_hub, notifier) = attached_notifier(session, 1, outbound, log);

        notifier.delta(&DeltaNotice {
            session_id: session,
            turn_id: TurnId::new(),
            message_id: MessageId::new(),
            revision: 0,
            offset: 0,
            text: "hello".into(),
            created_at: Timestamp::from_millis(1),
        });

        let frame = timeout(Duration::from_secs(2), inbound.recv())
            .await
            .expect("the live delta arrives within two seconds")
            .expect("the queue stays open");
        assert_eq!(frame.method, "message.delta");
        assert_eq!(frame.params["payload"]["text"], json!("hello"));
    }

    #[tokio::test]
    async fn a_full_attachment_queue_closes_it_instead_of_dropping_deltas() {
        let sessions = tempfile::tempdir().unwrap();
        let logs = tempfile::tempdir().unwrap();
        let store = Arc::new(JsonlEventStore::open(sessions.path()));
        let log = Arc::new(DaemonLog::open(logs.path()).unwrap());
        let clock = Arc::new(SystemClock);
        let hub = Arc::new(AttachmentHub::new(VERSION, clock.clone(), Arc::clone(&log)));
        let writer = Arc::new(SessionEventWriter::with_announcer(
            Arc::clone(&store) as Arc<dyn EventStore>,
            clock,
            None,
        ));
        hub.install_writer(writer);

        let session = SessionId::new();
        let (outbound, _inbound) = NotificationQueue::channel();
        let queue = outbound.clone();
        let attachment = hub.attach(session, 7, ClientId::new(), 1, outbound, None);
        for _ in 0..ATTACHMENT_QUEUE_CAPACITY {
            assert_eq!(
                queue.try_send(Notification::new("filler", json!({}))),
                SendOutcome::Sent
            );
        }
        hub.finish_replay(attachment.id, 0);
        let notifier = ConnectionNotifier::new(VERSION, Arc::clone(&hub), session);

        notifier.delta(&DeltaNotice {
            session_id: session,
            turn_id: TurnId::new(),
            message_id: MessageId::new(),
            revision: 0,
            offset: 0,
            text: "hello".into(),
            created_at: Timestamp::from_millis(1),
        });

        assert_eq!(hub.len(session), 0, "the full attachment is detached");
        let events = timeout(Duration::from_secs(2), async {
            loop {
                let events = store.read_from(session, 1, 10).expect("the log reads");
                if !events.is_empty() {
                    return events;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the close event is appended within two seconds");
        let reasons: Vec<&str> = events
            .iter()
            .filter_map(|event| match &event.event {
                SessionEvent::Custom { kind, payload, .. } if kind == "attachment.closed" => {
                    payload["reason"].as_str()
                }
                _ => None,
            })
            .collect();
        assert_eq!(reasons, vec!["slow"]);
    }

    #[tokio::test]
    async fn a_reconnected_attachment_receives_the_rest_of_the_turn() {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(DaemonLog::open(dir.path()).unwrap());
        let session = SessionId::new();
        let turn = TurnId::new();
        let hub = Arc::new(AttachmentHub::new(VERSION, Arc::new(SystemClock), log));
        let (old_outbound, _old_inbound) = NotificationQueue::channel();
        let old = hub.attach(session, 1, ClientId::new(), 1, old_outbound, None);
        hub.finish_replay(old.id, 0);
        let notifier = ConnectionNotifier::new(VERSION, Arc::clone(&hub), session);
        notifier.tool_call(&ToolCallNotice {
            session_id: session,
            turn_id: turn,
            tool_call_id: ToolCallId::new(),
            tool_id: "fs.read".into(),
            args_preview: "{}".into(),
            seq: 2,
            created_at: Timestamp::from_millis(1),
        });

        // The client reconnects mid-turn: its old connection unregisters and
        // its new attachment binds to the same session.
        hub.detach(old.id, 1).expect("the old attachment is live");
        hub.discard(old.id);
        let (new_outbound, mut new_inbound) = NotificationQueue::channel();
        let new = hub.attach(session, 2, ClientId::new(), 1, new_outbound, None);
        hub.finish_replay(new.id, 0);

        notifier.tool_result(&ToolResultNotice {
            session_id: session,
            turn_id: turn,
            tool_call_id: ToolCallId::new(),
            is_error: false,
            seq: 3,
            created_at: Timestamp::from_millis(2),
        });
        notifier.tool_result(&ToolResultNotice {
            session_id: session,
            turn_id: turn,
            tool_call_id: ToolCallId::new(),
            is_error: false,
            seq: 4,
            created_at: Timestamp::from_millis(3),
        });

        let first = new_inbound.recv().await.expect("the new attachment");
        assert_eq!(first.method, "tool.result");
        let last = new_inbound.recv().await.expect("the new attachment");
        assert_eq!(last.method, "tool.result");
    }

    fn draft_turn() -> (
        DraftNotifier,
        watch::Receiver<DraftSnapshot>,
        SessionId,
        TurnId,
    ) {
        let (session, turn) = (SessionId::new(), TurnId::new());
        let (notifier, rx) = DraftNotifier::new(session, turn);
        (notifier, rx, session, turn)
    }

    fn delta(session: SessionId, turn: TurnId, offset: u64, text: &str) -> DeltaNotice {
        DeltaNotice {
            session_id: session,
            turn_id: turn,
            message_id: MessageId::new(),
            revision: 0,
            offset,
            text: text.into(),
            created_at: Timestamp::from_millis(1),
        }
    }

    fn delta_from(
        session: SessionId,
        turn: TurnId,
        message_id: MessageId,
        offset: u64,
        text: &str,
    ) -> DeltaNotice {
        DeltaNotice {
            session_id: session,
            turn_id: turn,
            message_id,
            revision: 0,
            offset,
            text: text.to_string(),
            created_at: Timestamp::from_millis(1),
        }
    }

    #[test]
    fn draft_notifier_appends_contiguous_offsets() {
        let (notifier, rx, session, turn) = draft_turn();
        let message = MessageId::new();
        notifier.delta(&delta_from(session, turn, message, 0, "abc"));
        notifier.delta(&delta_from(session, turn, message, 3, "def"));
        let snapshot = rx.borrow().clone();
        assert_eq!(snapshot.text, "abcdef");
        assert!(!snapshot.stopped);
    }

    #[test]
    fn a_gap_stops_the_draft() {
        let (notifier, rx, session, turn) = draft_turn();
        notifier.delta(&delta(session, turn, 5, "xyz"));
        let snapshot = rx.borrow().clone();
        assert!(snapshot.stopped);
        assert!(snapshot.text.is_empty());
    }

    #[test]
    fn a_replay_below_the_cursor_stops_the_draft() {
        let (notifier, rx, session, turn) = draft_turn();
        let message = MessageId::new();
        notifier.delta(&delta_from(session, turn, message, 0, "abc"));
        notifier.delta(&delta_from(session, turn, message, 0, "abc"));
        assert!(rx.borrow().stopped);
        assert_eq!(rx.borrow().text, "abc");
    }

    #[test]
    fn multibyte_offsets_are_counted_in_bytes() {
        let (notifier, rx, session, turn) = draft_turn();
        let message = MessageId::new();
        notifier.delta(&delta_from(session, turn, message, 0, "你好"));
        notifier.delta(&delta_from(session, turn, message, 6, "世界"));
        assert_eq!(rx.borrow().text, "你好世界");
        assert!(!rx.borrow().stopped);
    }

    #[test]
    fn a_delta_of_another_turn_is_ignored() {
        let (notifier, rx, session, turn) = draft_turn();
        let _ = turn;
        notifier.delta(&delta(session, TurnId::new(), 0, "png"));
        assert!(rx.borrow().text.is_empty());
        assert!(!rx.borrow().stopped);
    }

    #[test]
    fn a_tee_notifier_reaches_both_sides() {
        let (draft, rx, session, turn) = draft_turn();
        let (outbound, mut inbound) = NotificationQueue::channel();
        let log = Arc::new(
            DaemonLog::open(&std::env::temp_dir().join(format!("rsia-tee-{}", SessionId::new())))
                .unwrap(),
        );
        let (_hub, primary) = attached_notifier(session, 1, outbound, log);
        let tee = TeeNotifier::new(&primary, Some(&draft));
        tee.delta(&delta(session, turn, 0, "hi"));
        assert_eq!(rx.borrow().text, "hi");
        assert_eq!(
            inbound
                .try_recv()
                .expect("the primary got the delta")
                .method,
            "message.delta"
        );
    }

    #[test]
    fn a_new_message_id_starts_the_preview_over() {
        let (notifier, rx, session, turn) = draft_turn();
        let first = MessageId::new();
        let second = MessageId::new();
        notifier.delta(&delta_from(session, turn, first, 0, "pre-tool"));
        notifier.delta(&delta_from(session, turn, second, 0, "final answer"));
        assert_eq!(rx.borrow().text, "final answer");
        assert!(!rx.borrow().stopped);
    }
}
