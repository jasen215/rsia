//! Structured log record wire types (spec 66 §3).
//!
//! [`LogRecordInput`] is the client-reported shape of one record. The daemon
//! assigns `id` and `ts` when it materializes a storage `LogRecord`, so neither
//! appears here. `fields` carries convention keys such as `agent_id`,
//! `study_id`, `trial_id`, `artifact_id`, `channel_id`, and `client_id`; those
//! never become record columns.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{SessionId, SpanId, TraceId, TurnId};

/// The most records one `log.record` batch may carry.
pub const MAX_LOG_RECORDS_PER_CALL: usize = 256;

/// The most bytes a log category may occupy.
pub const MAX_LOG_CATEGORY_BYTES: usize = 64;

/// The most bytes of a record message kept on disk.
pub const MAX_LOG_MESSAGE_BYTES: usize = 8192;

/// The most bytes of serialized `fields` kept on disk.
pub const MAX_LOG_FIELDS_BYTES: usize = 8192;

/// Severity, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Per-operation diagnostics; not written by default.
    Trace,
    /// Development diagnostics.
    Debug,
    /// Normal lifecycle events.
    Info,
    /// A request continued but lost something.
    Warn,
    /// A request or startup step failed; never dropped by the level filter.
    Error,
}

impl Level {
    /// The lowercase name used on the wire and in filters.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    /// Parse a level name, case-insensitively and ignoring surrounding space.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "trace" => Some(Self::Trace),
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warn" => Some(Self::Warn),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

/// Where a record came from.
///
/// The set is closed. v0.2 produces `Kernel`, `Provider`, `Sandbox`, `Mcp`,
/// and `Client`; `Subject`, `Evaluator`, and `Lab` are reserved for the
/// evaluation and lab stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogSource {
    /// The daemon itself.
    Kernel,
    /// A provider adapter.
    Provider,
    /// A sandbox backend or proxy.
    Sandbox,
    /// An MCP server or client.
    Mcp,
    /// An evaluation subject.
    Subject,
    /// An evaluator.
    Evaluator,
    /// A lab daemon.
    Lab,
    /// A TUI, web, desktop, or other client.
    Client,
}

impl LogSource {
    /// The lowercase name used on the wire and in filters.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Kernel => "kernel",
            Self::Provider => "provider",
            Self::Sandbox => "sandbox",
            Self::Mcp => "mcp",
            Self::Subject => "subject",
            Self::Evaluator => "evaluator",
            Self::Lab => "lab",
            Self::Client => "client",
        }
    }

    /// Parse a source name, case-insensitively and ignoring surrounding space.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "kernel" => Some(Self::Kernel),
            "provider" => Some(Self::Provider),
            "sandbox" => Some(Self::Sandbox),
            "mcp" => Some(Self::Mcp),
            "subject" => Some(Self::Subject),
            "evaluator" => Some(Self::Evaluator),
            "lab" => Some(Self::Lab),
            "client" => Some(Self::Client),
            _ => None,
        }
    }
}

/// One record as reported through `log.record`.
///
/// The daemon assigns the record's id and timestamp, so the input carries only
/// the fields a reporter knows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogRecordInput {
    /// Severity.
    pub level: Level,
    /// Origin.
    pub source: LogSource,
    /// Stable category such as `client.ui` or `provider.call`.
    pub category: String,
    /// Human-readable text; never a raw secret or full tool output.
    pub message: String,
    /// Structured detail and convention keys. A missing value is treated as an
    /// empty object by the daemon.
    #[serde(default, skip_serializing_if = "Value::is_null")]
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
}
