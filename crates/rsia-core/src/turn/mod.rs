//! The pure turn kernel (spec 38 §3, §6.1).
//!
//! Everything here is a pure function or an in-memory structure: no runtime,
//! no storage, no concrete provider. The daemon's `run_turn` supplies the
//! effects through the [`Meter`], [`Clock`], and [`IdSource`] seams, so the
//! turn loop can be tested with a fixed clock and fixed identifiers.

mod abort;
mod buffer;
mod continuation;
mod meter;
mod outcome;
mod session_usage;
mod snapshot;

pub use abort::{AbortCause, AbortCell};
pub use buffer::{DeltaBuffer, DeltaFrame, PushOutcome};
pub use continuation::{
    CompletionClass, Continuation, ContinuationCounter, ContinuationPrompt,
    EMPTY_VISIBLE_CONTINUATION, LENGTH_CONTINUATION, MAX_EMPTY_CONTINUATIONS,
    MAX_LENGTH_CONTINUATIONS, classify_completion, visible_chars,
};
pub use meter::{Clock, IdSource, Meter, SystemClock, TurnMeter, UlidIdSource};
pub use outcome::{
    BudgetDimension, DELTA_FLUSH_BYTES, DELTA_FLUSH_MS, DELTA_PENDING_MAX_BYTES,
    MAX_STREAM_OUTPUT_BYTES, SNAPSHOT_CLEAR_TEXT, TurnOutcome, exceeded_dimension,
    finish_reason_mapping, is_retryable_provider_error, output_cap, provider_error_mapping,
    remaining_wall_ms, turn_usage,
};
pub use session_usage::{
    BUDGET_THRESHOLD_CODE, BudgetWarning, SessionBudgetDimension, SessionMeter, SessionUsage,
    TURN_USAGE_SCHEMA, TURN_USAGE_SCHEMA_V1, TurnUsageEnvelope, WARNING_THRESHOLD_PERCENT,
    session_limit_active, threshold_reached,
};
pub use snapshot::{SnapshotDecision, SnapshotPlan, plan_snapshot};
