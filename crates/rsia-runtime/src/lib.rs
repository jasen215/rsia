//! The Turn engine: model rounds, tool rounds, budgets, cancellation, and
//! event ordering, with every effect injected through ports.
//!
//! This crate depends only on the contract crates. It never reads a file,
//! opens a database, or names a host type. The daemon builds the ports.

#![doc = include_str!("../README.md")]

pub mod log_scope;
pub mod ports;

mod journal;
mod notify;
pub mod request;
mod retry;
pub mod sink;
mod turn;

pub use ports::{
    AppendedEvent, BlobReader, CompactionOutcome, CompactionRequest, MAX_INPUT_INJECTIONS_PER_TURN,
    NoTurnInputs, ToolAdmission, TurnCompaction, TurnEventSink, TurnInputs, TurnLog,
    TurnNoticeSink, TurnSessionStore, TurnToolExecutor,
};
pub use sink::TurnSink;
pub use turn::completion_usage;
pub use turn::{
    DEFAULT_MAX_PARALLEL_TOOLS, DEFAULT_MAX_TOOL_ROUNDS, DEFAULT_TURN_WALL_TIME_MS,
    MAX_TOOL_ROUNDS_CEILING, READ_PAGE, expand_history, read_pages, tool_rounds_exhausted,
};

use rsia_core::context::turn_context::TurnBuild;
use rsia_core::turn::{AbortCell, Clock, IdSource, Meter, SessionMeter, TurnOutcome};
use rsia_extension::Provider;
use rsia_protocol::{Budget, MessageId};

/// Everything one Turn needs from its caller.
pub struct TurnInput<'a> {
    /// The frozen turn-start build (spec 37).
    pub build: &'a TurnBuild,
    /// The user message this `turn.start` carried.
    pub input_message_id: MessageId,
    /// The turn-level cancel and budget abort source.
    pub abort: &'a AbortCell,
    /// The Agent's Session-level limits. Zero means no limit.
    pub session_budget: Budget,
    /// The most tool batches this turn may execute. Zero means no limit.
    pub max_tool_rounds: u32,
    /// The active provider's retry policy, frozen at turn start.
    pub retry: rsia_core::config::RetryPolicy,
}

/// The injection points, aggregated without a global registry.
pub struct TurnPorts<'a> {
    /// The provider adapter (C4).
    pub provider: &'a dyn Provider,
    /// The frozen tool set and its gate.
    pub tooling: Option<&'a dyn TurnToolExecutor>,
    /// Durable session log append.
    pub events: &'a dyn TurnEventSink,
    /// Transient notifications.
    pub notices: &'a dyn TurnNoticeSink,
    /// Log reads and the `sessions` row write.
    pub session: &'a dyn TurnSessionStore,
    /// Per-turn usage.
    pub meter: &'a dyn Meter,
    /// Session-level usage aggregation.
    pub session_meter: &'a dyn SessionMeter,
    /// The only time source.
    pub clock: &'a dyn Clock,
    /// The only message and event id source.
    pub ids: &'a dyn IdSource,
    /// Diagnostics, already scrubbed by the adapter.
    pub log: &'a dyn TurnLog,
    /// The p65 compaction checkpoints.
    pub compaction: &'a dyn TurnCompaction,
    /// Blob reads for inlining text attachments.
    pub blobs: &'a dyn BlobReader,
    /// The queued user messages a boundary may inject (spec 145).
    pub inputs: &'a dyn TurnInputs,
}

/// Why a turn could not complete.
#[derive(Debug, thiserror::Error)]
pub enum TurnError {
    /// The log could not be read or appended.
    #[error(transparent)]
    Storage(#[from] rsia_core::StorageError),
    /// The caller handed `run_turn` state that does not match its context.
    #[error("{0}")]
    Precondition(&'static str),
}

/// Runs one turn and returns what it closed with.
///
/// # Errors
///
/// Returns [`TurnError::Precondition`] when the log has no matching
/// `turn.start`, and [`TurnError::Storage`] when the log cannot be read or
/// `turn.end` cannot be written. Every other failure closes the turn with a
/// `turn.end` and returns `Ok`.
pub async fn run_turn(
    input: TurnInput<'_>,
    ports: &TurnPorts<'_>,
) -> Result<TurnOutcome, TurnError> {
    let session = input.build.context.session_id();
    let turn_id = input.build.context.turn_id();
    log_scope::scoped_turn(Some(session), Some(turn_id), turn::run_turn(input, ports)).await
}
