//! The stored log record (spec 66 §3).

use std::time::{SystemTime, UNIX_EPOCH};

use rsia_core::RedactionKind;
use rsia_protocol::{
    Level, LogId, LogRecordInput, LogSource, SessionId, SpanId, Timestamp, TraceId, TurnId,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// One record as written to a daily segment.
///
/// `id` and `ts` are assigned by the daemon before enqueue; `redaction` names
/// the feature 46 rule family that fired, when one did.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogRecord {
    /// The record identity, assigned by the daemon.
    pub id: LogId,
    /// When the daemon accepted the record.
    pub ts: Timestamp,
    /// Severity.
    pub level: Level,
    /// Origin.
    pub source: LogSource,
    /// Stable category such as `client.ui` or `provider.call`.
    pub category: String,
    /// Human-readable text, already capped at write time.
    pub message: String,
    /// Structured detail and convention keys; always a JSON object.
    pub fields: Value,
    /// The session this record belongs to, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// The turn this record belongs to, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<TurnId>,
    /// The trace this record belongs to, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<TraceId>,
    /// The span this record belongs to, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_id: Option<SpanId>,
    /// The feature 46 rule family that matched, when one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redaction: Option<RedactionKind>,
}

impl LogRecord {
    /// A record stamped with the current millisecond.
    #[must_use]
    pub fn new(
        level: Level,
        source: LogSource,
        category: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::at(now(), level, source, category, message)
    }

    /// A record with a caller-supplied timestamp.
    #[must_use]
    pub fn at(
        ts: Timestamp,
        level: Level,
        source: LogSource,
        category: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            id: LogId::new(),
            ts,
            level,
            source,
            category: category.into(),
            message: message.into(),
            fields: Value::Object(Default::default()),
            session_id: None,
            turn_id: None,
            trace_id: None,
            span_id: None,
            redaction: None,
        }
    }

    /// Add one `fields` entry, creating the object when needed.
    #[must_use]
    pub fn field(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        if !self.fields.is_object() {
            self.fields = Value::Object(Default::default());
        }
        if let Value::Object(map) = &mut self.fields {
            map.insert(key.into(), value.into());
        }
        self
    }

    /// Bind the record to a session.
    #[must_use]
    pub fn session(mut self, session: SessionId) -> Self {
        self.session_id = Some(session);
        self
    }

    /// Bind the record to a turn.
    #[must_use]
    pub fn turn(mut self, turn: TurnId) -> Self {
        self.turn_id = Some(turn);
        self
    }

    /// Bind the record to a trace.
    #[must_use]
    pub fn trace(mut self, trace: TraceId) -> Self {
        self.trace_id = Some(trace);
        self
    }

    /// Bind the record to a span.
    #[must_use]
    pub fn span(mut self, span: SpanId) -> Self {
        self.span_id = Some(span);
        self
    }
}

impl From<LogRecordInput> for LogRecord {
    fn from(input: LogRecordInput) -> Self {
        let mut record = Self::new(input.level, input.source, input.category, input.message);
        record.fields = if input.fields.is_null() {
            json!({})
        } else {
            input.fields
        };
        record.session_id = input.session_id;
        record.turn_id = input.turn_id;
        record.trace_id = input.trace_id;
        record.span_id = input.span_id;
        record
    }
}

/// The current Unix time in milliseconds.
pub(crate) fn now() -> Timestamp {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0);
    Timestamp::from_millis(millis)
}
