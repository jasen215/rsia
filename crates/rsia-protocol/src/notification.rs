//! Typed notification metadata and client-side dedup.
//!
//! The wire frame is feature 13's [`Notification`]: `jsonrpc` and `method`
//! stay top-level, while every metadata field travels inside `params` so
//! `params.protocol_version` remains where the envelope contract puts it.
//!
//! Feature 24 makes the envelope scope-aware (feature 15 §3 rule 5): a
//! `session` notification carries `session_id` and `seq`, an `agent`
//! notification carries `agent_id`, and a `daemon` notification carries
//! neither. p38.0 adds a `stream` scope that carries `session_id`,
//! `turn_id`, `message_id`, and `revision` instead of `seq`; it is the only
//! session content that never reaches the event log.

use std::collections::{HashMap, HashSet};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    AgentId, DomainError, ErrorCode, EventId, MessageId, Notification, SessionId, Timestamp, TurnId,
};

/// How many messages one session's stream-dedup window remembers.
pub const MAX_STREAM_MESSAGES_PER_SESSION: usize = 64;

/// Which metadata a notification must carry (feature 15 §3 rule 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationScope {
    /// No `agent_id`, `session_id`, or `seq`.
    Daemon,
    /// Requires `agent_id`.
    Agent,
    /// Requires `session_id` and a positive `seq`.
    Session,
    /// Requires `session_id`, `turn_id`, `message_id`, and `revision`;
    /// forbids `seq` and `agent_id`.
    Stream,
}

/// A typed notification payload (spec 15 §3, revised by spec 24 §3.4).
#[derive(Debug, Clone, PartialEq)]
pub struct NotificationEnvelope {
    pub jsonrpc: String,
    pub method: String,
    pub protocol_version: String,
    pub event_id: EventId,
    pub scope: NotificationScope,
    pub agent_id: Option<AgentId>,
    pub session_id: Option<SessionId>,
    pub seq: Option<u64>,
    pub turn_id: Option<TurnId>,
    pub message_id: Option<MessageId>,
    pub revision: Option<u32>,
    pub created_at: Timestamp,
    pub payload: Value,
}

impl NotificationEnvelope {
    /// A session-scoped envelope. `seq` must be positive when validated.
    #[allow(clippy::too_many_arguments)]
    pub fn session(
        method: impl Into<String>,
        protocol_version: impl Into<String>,
        event_id: EventId,
        session_id: SessionId,
        seq: u64,
        created_at: Timestamp,
        payload: Value,
    ) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            method: method.into(),
            protocol_version: protocol_version.into(),
            event_id,
            scope: NotificationScope::Session,
            agent_id: None,
            session_id: Some(session_id),
            seq: Some(seq),
            turn_id: None,
            message_id: None,
            revision: None,
            created_at,
            payload,
        }
    }

    /// An agent-scoped envelope.
    pub fn agent(
        method: impl Into<String>,
        protocol_version: impl Into<String>,
        event_id: EventId,
        agent_id: AgentId,
        created_at: Timestamp,
        payload: Value,
    ) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            method: method.into(),
            protocol_version: protocol_version.into(),
            event_id,
            scope: NotificationScope::Agent,
            agent_id: Some(agent_id),
            session_id: None,
            seq: None,
            turn_id: None,
            message_id: None,
            revision: None,
            created_at,
            payload,
        }
    }

    /// A daemon-scoped envelope.
    pub fn daemon(
        method: impl Into<String>,
        protocol_version: impl Into<String>,
        event_id: EventId,
        created_at: Timestamp,
        payload: Value,
    ) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            method: method.into(),
            protocol_version: protocol_version.into(),
            event_id,
            scope: NotificationScope::Daemon,
            agent_id: None,
            session_id: None,
            seq: None,
            turn_id: None,
            message_id: None,
            revision: None,
            created_at,
            payload,
        }
    }

    /// A stream-scoped envelope for one delta of one message.
    ///
    /// `event_id` is a fresh ULID for client dedup and log correlation; it is
    /// not a session event id, and a reconnect never replays these frames.
    #[allow(clippy::too_many_arguments)]
    pub fn stream(
        method: impl Into<String>,
        protocol_version: impl Into<String>,
        event_id: EventId,
        session_id: SessionId,
        turn_id: TurnId,
        message_id: MessageId,
        revision: u32,
        created_at: Timestamp,
        payload: Value,
    ) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            method: method.into(),
            protocol_version: protocol_version.into(),
            event_id,
            scope: NotificationScope::Stream,
            agent_id: None,
            session_id: Some(session_id),
            seq: None,
            turn_id: Some(turn_id),
            message_id: Some(message_id),
            revision: Some(revision),
            created_at,
            payload,
        }
    }

    /// The JSON-RPC notification frame carrying this envelope.
    pub fn to_notification(&self) -> Notification {
        let mut params = Map::new();
        params.insert("protocol_version".into(), json!(self.protocol_version));
        params.insert("event_id".into(), json!(self.event_id));
        params.insert("scope".into(), json!(self.scope));
        params.insert("created_at".into(), json!(self.created_at));
        params.insert("payload".into(), self.payload.clone());
        if let Some(agent_id) = &self.agent_id {
            params.insert("agent_id".into(), json!(agent_id));
        }
        if let Some(session_id) = self.session_id {
            params.insert("session_id".into(), json!(session_id));
        }
        if let Some(seq) = self.seq {
            params.insert("seq".into(), json!(seq));
        }
        if let Some(turn_id) = self.turn_id {
            params.insert("turn_id".into(), json!(turn_id));
        }
        if let Some(message_id) = self.message_id {
            params.insert("message_id".into(), json!(message_id));
        }
        if let Some(revision) = self.revision {
            params.insert("revision".into(), json!(revision));
        }
        Notification {
            jsonrpc: self.jsonrpc.clone(),
            method: self.method.clone(),
            params: Value::Object(params),
        }
    }

    /// Read an envelope from a validated notification frame.
    pub fn from_notification(frame: &Notification) -> Result<Self, DomainError> {
        let scope: NotificationScope = required(&frame.params, "scope")?;
        let seq: Option<u64> = optional(&frame.params, "seq")?;
        let envelope = Self {
            jsonrpc: frame.jsonrpc.clone(),
            method: frame.method.clone(),
            protocol_version: required(&frame.params, "protocol_version")?,
            event_id: required(&frame.params, "event_id")?,
            scope,
            agent_id: optional(&frame.params, "agent_id")?,
            session_id: optional(&frame.params, "session_id")?,
            seq,
            turn_id: optional(&frame.params, "turn_id")?,
            message_id: optional(&frame.params, "message_id")?,
            revision: optional(&frame.params, "revision")?,
            created_at: required(&frame.params, "created_at")?,
            payload: required(&frame.params, "payload")?,
        };
        envelope.validate()?;
        Ok(envelope)
    }

    /// Enforce the scope's required metadata.
    pub fn validate(&self) -> Result<(), DomainError> {
        match self.scope {
            NotificationScope::Session => {
                if self.session_id.is_none() {
                    return Err(invalid("session_id"));
                }
                match self.seq {
                    Some(seq) if seq > 0 => {}
                    _ => return Err(invalid("seq")),
                }
            }
            NotificationScope::Agent => {
                if self.agent_id.is_none() {
                    return Err(invalid("agent_id"));
                }
            }
            NotificationScope::Stream => {
                if self.session_id.is_none() {
                    return Err(invalid("session_id"));
                }
                if self.turn_id.is_none() {
                    return Err(invalid("turn_id"));
                }
                if self.message_id.is_none() {
                    return Err(invalid("message_id"));
                }
                if self.revision.is_none() {
                    return Err(invalid("revision"));
                }
                if self.seq.is_some() {
                    return Err(invalid("seq"));
                }
                if self.agent_id.is_some() {
                    return Err(invalid("agent_id"));
                }
            }
            NotificationScope::Daemon => {
                if self.session_id.is_some() {
                    return Err(invalid("session_id"));
                }
                if self.seq.is_some() {
                    return Err(invalid("seq"));
                }
            }
        }
        Ok(())
    }
}

fn required<T: DeserializeOwned>(params: &Value, field: &str) -> Result<T, DomainError> {
    let value = params.get(field).ok_or_else(|| invalid(field))?;
    serde_json::from_value(value.clone()).map_err(|_| invalid(field))
}

fn optional<T: DeserializeOwned>(params: &Value, field: &str) -> Result<Option<T>, DomainError> {
    match params.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => serde_json::from_value(value.clone())
            .map(Some)
            .map_err(|_| invalid(field)),
    }
}

fn invalid(field: &str) -> DomainError {
    DomainError::new(ErrorCode::Validation_, "invalid notification envelope")
        .with_details(json!({ "field": field }))
}

/// What happened to an arriving notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accept {
    /// A new event, in order for its session, or the first one seen.
    Accepted,
    /// This `event_id` was already delivered, or a stream frame repeated a
    /// revision already seen for its message; render nothing.
    Duplicate,
    /// A new event whose `seq` is not above the last one seen for the session.
    OutOfOrder,
}

/// Per-connection event dedup and per-session sequence tracking.
///
/// Stream frames are deduplicated by `(message_id, revision)`, not by `seq`,
/// because they never enter the log. The window is bounded per session so a
/// long-lived connection cannot grow without limit.
#[derive(Debug, Default)]
pub struct NotificationInbox {
    seen: HashSet<EventId>,
    last_seq: HashMap<SessionId, u64>,
    revisions: HashMap<SessionId, RevisionWindow>,
}

#[derive(Debug, Default)]
struct RevisionWindow {
    revisions: HashMap<MessageId, u32>,
    order: std::collections::VecDeque<MessageId>,
}

impl NotificationInbox {
    /// An empty inbox.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an arriving envelope and say whether it should be rendered.
    ///
    /// Only `session` scope advances `last_seq`. `event_id` wins over `seq`:
    /// a duplicate never moves `last_seq`.
    pub fn accept(&mut self, envelope: &NotificationEnvelope) -> Accept {
        if !self.seen.insert(envelope.event_id) {
            return Accept::Duplicate;
        }
        if envelope.scope == NotificationScope::Stream {
            return self.accept_stream(envelope);
        }
        if envelope.scope != NotificationScope::Session {
            return Accept::Accepted;
        }
        let Some(seq) = envelope.seq else {
            return Accept::Accepted;
        };
        let Some(session_id) = envelope.session_id else {
            return Accept::Accepted;
        };
        match self.last_seq.get(&session_id).copied() {
            Some(last) if seq <= last => {
                self.last_seq.insert(session_id, seq);
                Accept::OutOfOrder
            }
            _ => {
                self.last_seq.insert(session_id, seq);
                Accept::Accepted
            }
        }
    }

    /// The highest (or most recent) `seq` seen for a session.
    pub fn last_seq(&self, session_id: SessionId) -> Option<u64> {
        self.last_seq.get(&session_id).copied()
    }

    /// Record a stream frame's revision, dropping a stale or repeated one.
    fn accept_stream(&mut self, envelope: &NotificationEnvelope) -> Accept {
        let (Some(session_id), Some(message_id), Some(revision)) =
            (envelope.session_id, envelope.message_id, envelope.revision)
        else {
            return Accept::Accepted;
        };
        let window = self.revisions.entry(session_id).or_default();
        match window.revisions.get(&message_id) {
            Some(last) if revision <= *last => return Accept::Duplicate,
            Some(_) => {
                window.revisions.insert(message_id, revision);
                return Accept::Accepted;
            }
            None => {}
        }
        window.revisions.insert(message_id, revision);
        window.order.push_back(message_id);
        while window.order.len() > MAX_STREAM_MESSAGES_PER_SESSION {
            if let Some(old) = window.order.pop_front() {
                window.revisions.remove(&old);
            }
        }
        Accept::Accepted
    }
}
