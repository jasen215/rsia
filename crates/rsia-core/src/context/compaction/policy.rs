//! Compaction policy, thresholds, and result types (spec 65 §3).
//!
//! The policy is pure configuration plus two ratio derivations. It never
//! reserves headroom of its own: the single capacity base is p35 rule 14's
//! effective total, exposed on [`BuiltContext`](crate::context::BuiltContext),
//! or the configured total when the model window is unknown.

use thiserror::Error;

use rsia_protocol::{Event, EventId, SessionEvent};

/// Which summarizer produces the compaction summary (spec 65 rule 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummarizerKind {
    /// One model call, with a rule-summary fallback.
    Model,
    /// Deterministic assembly from the recent messages, tool names, and paths.
    Rule,
}

/// What started a compaction attempt (spec 65 rule 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// The estimate reached the policy threshold.
    Threshold,
    /// An explicit user request.
    Manual,
    /// The provider reported a context overflow.
    Overflow,
}

impl Trigger {
    /// The wire name recorded in the `compaction.call` audit event.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Threshold => "threshold",
            Self::Manual => "manual",
            Self::Overflow => "overflow",
        }
    }
}

/// Where in the turn a compaction may run (spec 65 rule 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerPoint {
    /// The turn boundary, before the next model request.
    TurnBoundary,
    /// A tool-step boundary, after the results were persisted.
    ToolStep,
}

/// The compaction policy (spec 65 §3).
///
/// All thresholds are ratios of the p35 effective total; p65 defines no second
/// output reservation or headroom.
///
/// Invariant: both `trigger_ratio` and `target_ratio` are finite and within
/// `0.0..=1.0`. A policy outside that domain is rejected by
/// [`CompactionPolicy::trigger_threshold`] and
/// [`CompactionPolicy::target_tokens`] with
/// [`CompactionError::ConfigInvalid`], so a NaN or negative ratio can never
/// produce a spurious `Ok(0)` threshold.
#[derive(Debug, Clone, PartialEq)]
pub struct CompactionPolicy {
    /// Compact when the estimate reaches this fraction of the capacity base.
    pub trigger_ratio: f32,
    /// The post-compaction target as a fraction of the capacity base.
    pub target_ratio: f32,
    /// The model context window, from the same source as p35 rule 14.
    pub context_window: Option<u64>,
    /// The minimum recent content to keep, in tokens.
    pub keep_recent_tokens: u64,
    /// The minimum number of recent messages to keep.
    pub min_keep_messages: usize,
    /// Savings below this are treated as no gain.
    pub min_savings_tokens: u64,
    /// The maximum compactions per turn.
    pub max_rounds: u8,
    /// Which summarizer to use.
    pub summarizer: SummarizerKind,
    /// The maximum summary length in bytes.
    pub summary_max_bytes: usize,
    /// The maximum summary length in tokens.
    pub summary_max_tokens: u64,
    /// The per-tool-result excerpt cap in the summary input, in characters.
    pub tool_result_excerpt_chars: usize,
    /// The model attempts before falling back to the rule summary.
    pub max_summary_attempts: u8,
}

impl Default for CompactionPolicy {
    fn default() -> Self {
        Self {
            trigger_ratio: 0.80,
            target_ratio: 0.55,
            context_window: None,
            keep_recent_tokens: 8192,
            min_keep_messages: 6,
            min_savings_tokens: 2048,
            max_rounds: 2,
            summarizer: SummarizerKind::Model,
            summary_max_bytes: 8192,
            summary_max_tokens: 2048,
            tool_result_excerpt_chars: 2000,
            max_summary_attempts: 2,
        }
    }
}

impl CompactionPolicy {
    /// The token estimate at which compaction triggers.
    ///
    /// The base is `effective_total` when `context_window` is known and
    /// `config_total` otherwise; the result is
    /// `floor(base × trigger_ratio)`.
    ///
    /// # Errors
    ///
    /// Returns [`CompactionError::ConfigInvalid`] when `trigger_ratio` is not
    /// finite or is outside `0.0..=1.0`, and
    /// [`CompactionError::ContextBudgetTooSmall`] when the base is zero.
    pub fn trigger_threshold(
        &self,
        effective_total: u64,
        config_total: u64,
    ) -> Result<u64, CompactionError> {
        self.scaled(effective_total, config_total, self.trigger_ratio)
    }

    /// The token estimate a compaction should reach.
    ///
    /// The base is `effective_total` when `context_window` is known and
    /// `config_total` otherwise; the result is `floor(base × target_ratio)`.
    ///
    /// # Errors
    ///
    /// Returns [`CompactionError::ConfigInvalid`] when `target_ratio` is not
    /// finite or is outside `0.0..=1.0`, and
    /// [`CompactionError::ContextBudgetTooSmall`] when the base is zero.
    pub fn target_tokens(
        &self,
        effective_total: u64,
        config_total: u64,
    ) -> Result<u64, CompactionError> {
        self.scaled(effective_total, config_total, self.target_ratio)
    }

    /// The summary model's input budget: the main window minus the summary cap.
    ///
    /// Returns `None` when the window cannot hold a non-zero input after
    /// `summary_max_tokens` is set aside.
    #[must_use]
    pub fn summary_input_budget(&self, main_window: u64) -> Option<u64> {
        main_window
            .checked_sub(self.summary_max_tokens)
            .filter(|budget| *budget > 0)
    }

    /// `floor(base × ratio)` with the capacity base chosen by window knowledge.
    ///
    /// # Errors
    ///
    /// Returns [`CompactionError::ConfigInvalid`] when `ratio` is not finite or
    /// is outside `0.0..=1.0`, and
    /// [`CompactionError::ContextBudgetTooSmall`] when the base is zero.
    fn scaled(
        &self,
        effective_total: u64,
        config_total: u64,
        ratio: f32,
    ) -> Result<u64, CompactionError> {
        if !ratio.is_finite() || !(0.0..=1.0).contains(&ratio) {
            return Err(CompactionError::ConfigInvalid);
        }
        let base = if self.context_window.is_some() {
            effective_total
        } else {
            config_total
        };
        if base == 0 {
            return Err(CompactionError::ContextBudgetTooSmall);
        }
        Ok((base as f64 * ratio as f64).floor() as u64)
    }
}

/// The outcome of one committed compaction (spec 65 §3).
#[derive(Debug, Clone, PartialEq)]
pub struct CompactionResult {
    /// The id of the written `Compaction` event itself.
    pub compaction_event_id: EventId,
    /// The summary injected as the `CompactionSummary` segment.
    pub summary: String,
    /// The event ids this compaction shadowed.
    pub shadowed: Vec<EventId>,
    /// The first event left visible after the compacted range.
    pub first_kept: Option<EventId>,
    /// The estimate before compaction.
    pub tokens_before: u64,
    /// The estimate after compaction, including the summary segment.
    pub tokens_after: u64,
    /// Whether the boundary advanced past the previous one.
    pub boundary_moved: bool,
    /// Whether the summary input dropped its oldest content to fit.
    pub input_truncated: bool,
}

/// Why a compaction attempt failed (spec 65 §§3-6).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CompactionError {
    /// The policy or budget configuration is invalid.
    #[error("compaction configuration is invalid")]
    ConfigInvalid,
    /// The context budget has no positive capacity to compare against.
    #[error("the context budget is too small to compact")]
    ContextBudgetTooSmall,
    /// The state changed between selection and commit, or a compaction is in flight.
    #[error("compaction conflicts with a concurrent or intervening change")]
    Conflict,
    /// The per-turn round limit was reached.
    #[error("the per-turn compaction round limit was reached")]
    MaxRounds,
    /// No boundary satisfied the keep rules.
    #[error("no safe compaction boundary exists")]
    NoSafeBoundary,
    /// The compaction would not save enough tokens.
    #[error("the compaction would not save enough tokens")]
    NoGain,
    /// The summary input exceeds what the summary model can accept.
    #[error("the summary input is too large")]
    SummaryInputTooLarge,
    /// The model summary failed validation and must fall back.
    #[error("the summary was rejected: {0}")]
    SummaryRejected(&'static str),
    /// The attempt was cancelled before it committed.
    #[error("the compaction was cancelled")]
    Cancelled,
    /// The summary provider call failed.
    #[error("the summary provider call failed")]
    Provider,
    /// Writing the `Compaction` event failed.
    #[error("writing the compaction event failed")]
    WriteFailed,
}

/// The summary of the last `Compaction` event, if any.
#[must_use]
pub fn latest_summary(events: &[Event]) -> Option<&str> {
    events.iter().rev().find_map(|event| match &event.event {
        SessionEvent::Compaction { summary, .. } => Some(summary.as_str()),
        _ => None,
    })
}
