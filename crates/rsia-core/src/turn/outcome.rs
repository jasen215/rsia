//! Termination attribution and output limits for one turn (spec 38 §3).
//!
//! These are the pure mappings the loop uses to close a turn: how much output
//! one model call may reserve, how much wall time remains, and the exact
//! `turn.end` attribution the spec tables require.

use rsia_extension::{FinishReason, ProviderError, ProviderFailure, Usage};
use rsia_protocol::{
    Budget, ErrorCode, FinishReasonView, MessageId, TurnEndReason, TurnId, TurnUsage,
};

use super::continuation::ContinuationCounter;

/// The delta flush interval in milliseconds.
pub const DELTA_FLUSH_MS: u64 = 50;

/// Unsent text at or above this size flushes a frame.
pub const DELTA_FLUSH_BYTES: usize = 4 * 1024;

/// The unsent-text ceiling; past it the oldest bytes are dropped.
pub const DELTA_PENDING_MAX_BYTES: usize = 1024 * 1024;

/// The full accumulated-output ceiling, and `CallCtx.limits.max_output_bytes`.
pub const MAX_STREAM_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// The body of the snapshot message that retracts earlier snapshots.
pub const SNAPSHOT_CLEAR_TEXT: &str =
    "Current runtime context: none. Earlier snapshots no longer apply.";

/// A budget dimension a turn checkpoint can enforce.
///
/// `TokensOut`, `ToolCalls`, and `WallTimeMs` are checked in that order by
/// [`exceeded_dimension`]; the other budget fields are metered but not turn
/// abort boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDimension {
    TokensOut,
    ToolCalls,
    WallTimeMs,
}

impl BudgetDimension {
    /// The wire-facing name for this dimension.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            BudgetDimension::TokensOut => "tokens_out",
            BudgetDimension::ToolCalls => "tool_calls",
            BudgetDimension::WallTimeMs => "wall_time_ms",
        }
    }
}

/// The first enforced dimension whose explicit limit is at or below its used
/// value.
///
/// A dimension is only enforced when its limit is non-zero; zero means "no
/// limit". Dimensions are checked in the order `tokens_out`, `tool_calls`,
/// `wall_time_ms`, so the earliest hit wins. The comparison is inclusive:
/// `used == limit` is exceeded.
#[must_use]
pub fn exceeded_dimension(limits: &Budget, used: &Budget) -> Option<BudgetDimension> {
    if limits.tokens_out != 0 && used.tokens_out >= limits.tokens_out {
        return Some(BudgetDimension::TokensOut);
    }
    if limits.tool_calls != 0 && used.tool_calls >= limits.tool_calls {
        return Some(BudgetDimension::ToolCalls);
    }
    if limits.wall_time_ms != 0 && used.wall_time_ms >= limits.wall_time_ms {
        return Some(BudgetDimension::WallTimeMs);
    }
    None
}

/// Everything one closed turn reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnOutcome {
    /// The turn this outcome closes.
    pub turn_id: TurnId,
    /// Why the turn ended.
    pub reason: TurnEndReason,
    /// The persisted assistant message, when one was written.
    pub output_message_id: Option<MessageId>,
    /// The provider's stop reason, when it carries information.
    pub finish_reason: Option<FinishReasonView>,
    /// What the turn consumed.
    pub usage: TurnUsage,
    /// The failure class, when the turn failed.
    pub error_code: Option<ErrorCode>,
}

/// The output budget one model call may reserve (spec 38 rule 13).
///
/// The smaller of the remaining turn budget and the model's own limit. A zero
/// result ends the turn as `BudgetExceeded` without calling the provider.
#[must_use]
pub fn output_cap(
    limit_tokens_out: u64,
    used_tokens_out: u64,
    model_max_output_tokens: u32,
) -> u64 {
    limit_tokens_out
        .saturating_sub(used_tokens_out)
        .min(u64::from(model_max_output_tokens))
}

/// The remaining wall-clock budget in milliseconds, saturating at zero.
#[must_use]
pub fn remaining_wall_ms(limit_ms: u64, used_ms: u64) -> u64 {
    limit_ms.saturating_sub(used_ms)
}

/// Projects a provider `Usage` into the turn-wide accounting shape.
///
/// Only `tokens_in` and `tokens_out` are billable here; the cache counters
/// refine `tokens_in` and are never added to it a second time.
#[must_use]
pub fn turn_usage(provider: Usage, estimated: bool) -> TurnUsage {
    TurnUsage {
        budget: Budget {
            tokens_in: provider.input_tokens,
            tokens_out: provider.output_tokens,
            ..Budget::default()
        },
        cache_read_tokens: provider.cache_read_tokens,
        cache_write_tokens: provider.cache_write_tokens,
        reasoning_tokens: provider.reasoning_tokens,
        attempts: 1,
        estimated,
    }
}

/// Maps a provider finish reason to `turn.end` attribution (rule 15).
///
/// `Length` is no longer a successful finish (spec 38.1): the turn loop first
/// tries the same-turn continuation, and only an exhausted budget reaches the
/// failure code here. The mapping is defensive for a caller that never runs the
/// continuation loop. `ToolCalls` is a provider contract violation because the
/// turn loop consumes a tool-bearing completion before this mapping.
#[must_use]
pub fn finish_reason_mapping(
    reason: FinishReason,
) -> (TurnEndReason, Option<FinishReasonView>, Option<ErrorCode>) {
    match reason {
        FinishReason::Stop => (TurnEndReason::Completed, None, None),
        FinishReason::Length => (
            TurnEndReason::Failed,
            None,
            Some(ContinuationCounter::Length.failure_code()),
        ),
        FinishReason::ToolCalls => (TurnEndReason::Failed, None, Some(ErrorCode::InternalError)),
        FinishReason::Cancelled => (TurnEndReason::Cancelled, None, None),
    }
}

/// Maps a provider failure to `turn.end` attribution (p38.0 §3.3 rule 4).
#[must_use]
pub fn provider_error_mapping(error: &ProviderError) -> (TurnEndReason, Option<ErrorCode>) {
    match error {
        ProviderError::Aborted => (TurnEndReason::Cancelled, None),
        _ => (TurnEndReason::Failed, error.error_code()),
    }
}

/// Whether a provider failure is transient and eligible for in-turn backoff.
/// Authentication, quota, policy, decoding, overflow and cancellation stay terminal.
#[must_use]
pub fn is_retryable_provider_error(error: &ProviderError) -> bool {
    matches!(
        error,
        ProviderError::StreamInterrupted
            | ProviderError::StreamError
            | ProviderError::ProviderTimeout
            | ProviderError::ProviderUnavailable
            | ProviderError::Classified {
                failure: ProviderFailure::Connect
                    | ProviderFailure::RateLimited
                    | ProviderFailure::ServerError
                    | ProviderFailure::Timeout,
                ..
            }
    )
}
