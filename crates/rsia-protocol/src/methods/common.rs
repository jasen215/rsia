//! Shared wire shapes for the method catalog (spec 24 §3.1).

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{AgentId, DomainError, ErrorCode, SessionId};

/// Envelope keys interpreted by the transport layer, never by a method.
pub const RESERVED_PARAMS: &[&str] = &["protocol_version", "idempotency_key"];

/// Active stream cap for one connection (spec 24 §3.6 rule 18).
pub const MAX_ACTIVE_STREAMS_PER_CONNECTION: usize = 8;

/// Active attachment cap for one connection (spec 24 §3.6 rule 18).
pub const MAX_ACTIVE_ATTACHMENTS_PER_CONNECTION: usize = 8;

/// Raw bytes per `blob.put` / `blob.get` chunk (spec 24 §3.6 rule 17).
pub const BLOB_CHUNK_BYTES: usize = 512 * 1024;

/// The shape every "accepted" result has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    pub accepted: bool,
    pub idempotent_replay: bool,
}

/// The only result shape a list method returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Always present on the wire, `null` when there is no next page.
    pub next_cursor: Option<Cursor>,
    pub has_more: bool,
}

/// An opaque pagination cursor. The server issues it; the client must not
/// interpret its content.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Cursor(String);

impl Cursor {
    /// Wrap an opaque token. This performs no interpretation.
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    /// The opaque token.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Cursor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Whether a `turn.start` was started, queued, or replayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Started,
    Queued,
    Replayed,
}

impl Disposition {
    pub const ALL: &'static [Disposition] = &[
        Disposition::Started,
        Disposition::Queued,
        Disposition::Replayed,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Disposition::Started => "started",
            Disposition::Queued => "queued",
            Disposition::Replayed => "replayed",
        }
    }
}

/// A client capability advertised by `client.capabilities` (spec 24 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Approval,
    Rewind,
    Monitor,
    Logs,
    Mcp,
    Wasm,
}

impl Capability {
    pub const ALL: &'static [Capability] = &[
        Capability::Approval,
        Capability::Rewind,
        Capability::Monitor,
        Capability::Logs,
        Capability::Mcp,
        Capability::Wasm,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Capability::Approval => "approval",
            Capability::Rewind => "rewind",
            Capability::Monitor => "monitor",
            Capability::Logs => "logs",
            Capability::Mcp => "mcp",
            Capability::Wasm => "wasm",
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Whether a method may change persistent state (spec 24 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MethodKind {
    Query,
    Command,
}

impl MethodKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            MethodKind::Query => "query",
            MethodKind::Command => "command",
        }
    }
}

/// An opaque handle for a push stream (spec 24 §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StreamId(String);

impl StreamId {
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The result of a push-style method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamHandle {
    pub stream_id: StreamId,
}

/// The scope of an emergency stop.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EstopScope {
    #[serde(rename = "global")]
    Global,
    #[serde(rename = "session_id")]
    Session(SessionId),
    #[serde(rename = "agent_id")]
    Agent(AgentId),
}

/// The answer to an approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Allow,
    Deny,
}

/// The two objects that share the approval channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    Tool,
    Plan,
    /// One sandboxed network connection's release. Carries no tool call ids.
    Network,
    /// A kind this client does not know; keeps the payload renderable.
    #[serde(other)]
    Other,
}

/// One parameter field and whether omission is an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    pub name: &'static str,
    pub required: bool,
}

/// A per-connection slot ledger for streams or attachments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionSlots {
    limit: usize,
    active: usize,
}

impl ConnectionSlots {
    /// A ledger bounded by `limit`.
    pub fn new(limit: usize) -> Self {
        Self { limit, active: 0 }
    }

    /// How many slots are currently held.
    pub fn active(&self) -> usize {
        self.active
    }

    /// Take one slot, or fail with `Conflict_` when full.
    pub fn try_acquire(&mut self) -> Result<(), DomainError> {
        if self.active >= self.limit {
            return Err(
                DomainError::new(ErrorCode::Conflict_, "connection slot limit reached")
                    .with_details(json!({ "limit": self.limit })),
            );
        }
        self.active += 1;
        Ok(())
    }

    /// Release one slot. Returns false when none is held.
    pub fn release(&mut self) -> bool {
        if self.active == 0 {
            return false;
        }
        self.active -= 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SessionId;

    const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";

    fn session() -> SessionId {
        SessionId::parse(SESSION).unwrap()
    }

    #[test]
    fn page_always_serializes_all_three_keys() {
        let page: Page<Ack> = Page {
            items: vec![],
            next_cursor: None,
            has_more: false,
        };
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"items":[],"next_cursor":null,"has_more":false}"#
        );
    }

    #[test]
    fn cursor_is_an_opaque_string() {
        for token in ["", "anything", "{\"tampered\":true}"] {
            let cursor = Cursor::new(token);
            assert_eq!(
                serde_json::to_string(&cursor).unwrap(),
                serde_json::to_string(token).unwrap()
            );
        }
    }

    #[test]
    fn the_ninth_attachment_is_a_conflict() {
        let mut slots = ConnectionSlots::new(MAX_ACTIVE_ATTACHMENTS_PER_CONNECTION);
        for _ in 0..8 {
            slots.try_acquire().unwrap();
        }
        assert_eq!(slots.try_acquire().unwrap_err().code, ErrorCode::Conflict_);
        assert!(slots.release());
        assert_eq!(slots.active(), 7);
        slots.try_acquire().unwrap();
        assert_eq!(slots.active(), 8);
        for _ in 0..8 {
            assert!(slots.release());
        }
        assert!(!slots.release());
    }

    #[test]
    fn estop_scope_and_capabilities_use_the_frozen_names() {
        assert_eq!(
            serde_json::to_string(&EstopScope::Global).unwrap(),
            r#""global""#
        );
        assert_eq!(
            serde_json::to_string(&EstopScope::Session(session())).unwrap(),
            format!(r#"{{"session_id":"{SESSION}"}}"#)
        );
        let names: Vec<&str> = Capability::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            names,
            ["approval", "rewind", "monitor", "logs", "mcp", "wasm"]
        );
    }
}
