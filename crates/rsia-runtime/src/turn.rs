//! The turn loop: one model call from `turn.start` to `turn.end` (spec 38 §4).
//!
//! [`run_turn`] verifies the log tail, rebuilds the request from the frozen
//! context, streams deltas through the sink, and closes the turn with exactly
//! one durable `turn.end`. Every write goes through [`Journal`]; the
//! terminal notifications can only follow the durable events they name.
//!
//! Every path after the precondition check closes the turn through
//! [`close_turn`], so the failure table of spec 38 §5 has one implementation:
//! a build failure, a provider error, a cancellation, and a success differ only
//! in the [`Tail`] they hand it.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::journal::Journal;
use crate::notify::{
    DeltaNotice, MessageCompletedNotice, Notifier, ToolCallNotice, ToolResultNotice,
    TurnFinishedNotice,
};
use crate::request;
use crate::sink::TurnSink;
use crate::{
    AppendedEvent, CompactionOutcome, CompactionRequest, ToolAdmission, TurnCompaction, TurnError,
    TurnInput, TurnPorts, TurnSessionStore, TurnToolExecutor,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use rsia_core::StorageError;
use rsia_core::config::{ReasoningEffort, RetryPolicy};
use rsia_core::context::ContextBuildError;
use rsia_core::context::active_todos::active_todos_changed;
use rsia_core::context::attachment::expand_text_attachments;
use rsia_core::context::budget::ContextBudgetError;
use rsia_core::context::budget::{BuiltContext, HistoryPin, HistoryPolicy};
use rsia_core::context::canonical_json;
use rsia_core::context::compaction::CompactionError;
use rsia_core::context::compaction::{Trigger, TriggerPoint, latest_summary};
use rsia_core::context::estimate_tokens;
use rsia_core::context::goal::{GoalAnchor, derive_goal, history_pin};
use rsia_core::context::prefix::{
    PrefixChangeReason, PrefixRequest, PrefixTracker, diagnostic_event, warning_event,
};
use rsia_core::context::render_system;
use rsia_core::context::turn_context::{TurnBuild, TurnContextError, history_entries};
use rsia_core::context::wire::{InlineImages, map_messages};
use rsia_core::surface::project;
use rsia_core::todo::{active_only, project_todos};
use rsia_core::tools::policy::{
    ApprovalNotice, PreApproval, ToolFailure, ToolGateOutcome, ToolInvocation,
};
use rsia_core::turn::{
    AbortCause, AbortCell, BudgetDimension, Clock, CompletionClass, ContinuationCounter,
    ContinuationPrompt, DELTA_FLUSH_BYTES, DELTA_FLUSH_MS, DeltaFrame, IdSource,
    MAX_STREAM_OUTPUT_BYTES, Meter, SNAPSHOT_CLEAR_TEXT, SessionBudgetDimension, SessionMeter,
    SessionUsage, SnapshotDecision, SnapshotPlan, TurnOutcome, classify_completion,
    exceeded_dimension, is_retryable_provider_error, output_cap, plan_snapshot,
    provider_error_mapping, remaining_wall_ms, session_limit_active, turn_usage,
};
use rsia_extension::{
    CallCtx, CancelToken, Completion, CompletionRequest, FinishReason, Limits, Provider,
    ProviderError, SnapshotInput, ToolCall, ToolResult, Usage,
};
use rsia_protocol::attachment::is_text_mime;
use rsia_protocol::{
    AbortCauseView, Budget, ContentBlock, ContextForm, ErrorCode, Event, FinishReasonView,
    MessageId, MessageRole, MessageSource, PROVIDER_RETRY_KIND, ProviderRetryPayload, SessionEvent,
    SessionId, SessionMessage, Timestamp, ToolCallId, TurnEndReason, TurnId, TurnUsage,
};

/// The most admitted calls one concurrent segment runs at once (spec 44.4 §4).
///
/// A conservative start below the reference agents' 10 and 8: this version
/// only admits read-only builtins, so the gain is overlapped IO, and a higher
/// bound has not been measured.
pub const DEFAULT_MAX_PARALLEL_TOOLS: usize = 4;

/// The configured default for tool batches per turn (spec 44.3).
///
/// Zero means no round limit; the daemon resolves the configured value and
/// supplies the default turn wall clock as the fuse.
pub const DEFAULT_MAX_TOOL_ROUNDS: u32 = 0;

/// The largest configurable tool-round limit (spec 44.3 §3.1), shared with
/// `[agents.<id>].max_tool_rounds` validation.
pub use rsia_core::config::MAX_TOOL_ROUNDS_CEILING;

/// The default wall clock for one turn when the agent config omits it
/// (spec 44.3 §3.3): two hours. An explicit zero still means no limit.
pub const DEFAULT_TURN_WALL_TIME_MS: u64 = 7_200_000;

/// Whether `rounds` completed batches have exhausted `limit`.
///
/// Zero means no limit.
#[must_use]
pub const fn tool_rounds_exhausted(rounds: u32, limit: u32) -> bool {
    limit != 0 && rounds >= limit
}

/// How many events one log read asks for.
pub const READ_PAGE: usize = 4096;

/// Reads every event page of one session through the session port.
pub fn read_pages(
    session: &dyn TurnSessionStore,
    session_id: SessionId,
    mut on_page: impl FnMut(&[Event]),
) -> Result<(), StorageError> {
    let mut from = 0;
    loop {
        let page = session.read_from(session_id, from, READ_PAGE)?;
        if page.is_empty() {
            return Ok(());
        }
        on_page(&page);
        from = page
            .last()
            .map_or(from, |event| event.seq.saturating_add(1));
    }
}

/// Re-read the whole log, resync the journal, and clear per-turn compaction
/// state when the read fails. Callers recompute the summary after this.
fn reload_log(
    deps: &Host<'_>,
    session_id: SessionId,
    turn_id: TurnId,
    events: &mut Vec<Event>,
    journal: &mut Journal<'_>,
) -> Result<(), TurnError> {
    events.clear();
    if let Err(error) = read_pages(deps.session, session_id, |page| {
        events.extend_from_slice(page);
    }) {
        deps.compaction.finish_turn(turn_id);
        return Err(TurnError::Storage(error));
    }
    journal.resync(events.last().map_or(1, |event| event.seq.saturating_add(1)));
    Ok(())
}

fn retry_after_ms(error: &ProviderError) -> Option<u64> {
    match error {
        ProviderError::Classified { retry_after_ms, .. } => *retry_after_ms,
        _ => None,
    }
}

#[cfg(test)]
mod retry_tests {
    use super::*;

    #[test]
    fn retry_after_is_read_only_from_classified_errors() {
        for hint in [None, Some(0), Some(120_000)] {
            assert_eq!(
                retry_after_ms(&ProviderError::Classified {
                    failure: rsia_extension::ProviderFailure::RateLimited,
                    retry_after_ms: hint,
                }),
                hint
            );
        }
        for error in [
            ProviderError::Aborted,
            ProviderError::ProviderTimeout,
            ProviderError::ProviderUnavailable,
            ProviderError::StreamInterrupted,
            ProviderError::StreamError,
            ProviderError::ContextOverflow,
            ProviderError::OutputCap,
            ProviderError::DecodeError,
            ProviderError::InternalError,
            ProviderError::ProviderAuthError,
            ProviderError::ProviderCapability,
        ] {
            assert_eq!(retry_after_ms(&error), None);
        }
    }

    #[test]
    fn empty_compaction_ratio_handles_zero_and_overflow() {
        for (tokens, total, due) in [
            (0, 0, false),
            (1, 0, false),
            (49, 100, false),
            (50, 100, true),
            (100, 100, true),
            (31_999, 64_000, false),
            (32_000, 64_000, true),
            (u64::MAX, 0, false),
            (u64::MAX, u64::MAX, true),
            (u64::MAX, 1, true),
        ] {
            assert_eq!(empty_compaction_due(tokens, total), due);
        }
    }

    #[test]
    fn already_attempted_empty_compaction_is_not_due() {
        assert!(!should_compact_empty(true, 64_000, 64_000));
        assert!(should_compact_empty(false, 64_000, 64_000));
        assert!(!should_compact_empty(true, 0, 0));
    }
}

/// A failure while preparing the continuation compaction boundary.
enum ContinuationCompactionError {
    /// The log could not be reloaded; the turn stays open for recovery.
    Storage(TurnError),
    /// The compaction service failed; the caller closes the turn failed.
    Compact(ErrorCode),
}

/// A missing threshold is distinct from a failed compaction attempt.
#[derive(PartialEq)]
enum ContinuationCompactionStatus {
    NotNeeded,
    Failed,
    Compacted,
}

/// Only Length retains the original fatal provider-error behavior. Empty
/// business failures are logged and continue, except for storage failures.
enum ContinuationCompactionPolicy {
    Fatal,
    BestEffort,
}

fn finish_continuation_compaction(
    outcome: Result<CompactionOutcome, CompactionError>,
    build: &TurnBuild,
    deps: &Host<'_>,
    policy: ContinuationCompactionPolicy,
) -> Result<ContinuationCompactionStatus, ContinuationCompactionError> {
    let turn_id = build.context.turn_id();
    match outcome {
        Ok(CompactionOutcome::Written(_) | CompactionOutcome::AlreadyApplied(_)) => {
            build.prefix_tracker.reset();
            Ok(ContinuationCompactionStatus::Compacted)
        }
        Ok(CompactionOutcome::Skipped(CompactionError::WriteFailed))
        | Err(CompactionError::WriteFailed) => Err(ContinuationCompactionError::Compact(
            ErrorCode::InternalError,
        )),
        Ok(CompactionOutcome::Skipped(error)) => {
            deps.log_line(format!(
                "turn.compaction_skipped turn={turn_id} reason={error}"
            ));
            Ok(ContinuationCompactionStatus::Failed)
        }
        Err(error) => {
            deps.log_line(format!(
                "turn.compaction_failed turn={turn_id} error={error}"
            ));
            match policy {
                ContinuationCompactionPolicy::Fatal => Err(ContinuationCompactionError::Compact(
                    ErrorCode::InternalError,
                )),
                ContinuationCompactionPolicy::BestEffort => {
                    Ok(ContinuationCompactionStatus::Failed)
                }
            }
        }
    }
}

const EMPTY_COMPACTION_RATIO_NUMERATOR: u64 = 1;
const EMPTY_COMPACTION_RATIO_DENOMINATOR: u64 = 2;

fn empty_compaction_due(tokens_estimated: u64, effective_total: u64) -> bool {
    effective_total > 0
        && tokens_estimated.saturating_mul(EMPTY_COMPACTION_RATIO_DENOMINATOR)
            >= effective_total.saturating_mul(EMPTY_COMPACTION_RATIO_NUMERATOR)
}

fn should_compact_empty(
    compaction_attempted: bool,
    tokens_estimated: u64,
    effective_total: u64,
) -> bool {
    !compaction_attempted && empty_compaction_due(tokens_estimated, effective_total)
}

fn continuation_compaction_request<'a>(
    prepared: &PreparedCall,
    tokens_before: u64,
    build: &'a TurnBuild,
    events: &'a [Event],
    cap: u64,
    goal: Option<&GoalAnchor>,
) -> CompactionRequest<'a> {
    CompactionRequest {
        build,
        events,
        trigger: Trigger::Threshold,
        trigger_point: TriggerPoint::TurnBoundary,
        tokens_before,
        effective_total: prepared.builder.effective_total as u64,
        output_cap: u32::try_from(cap).unwrap_or(u32::MAX),
        goal: goal.cloned(),
        pin_goal_seq: goal.and_then(|anchor| anchor.pin_goal_seq),
    }
}

/// Empty completions have no durable completed tokens. Business compaction
/// failures are best-effort, but storage failures still close the turn.
#[expect(
    clippy::too_many_arguments,
    reason = "the compaction seam needs the log, cursor, build, and budget together"
)]
async fn maybe_compact_empty(
    prepared: &PreparedCall,
    compaction_attempted: bool,
    build: &TurnBuild,
    deps: &Host<'_>,
    events: &mut Vec<Event>,
    journal: &mut Journal<'_>,
    cap: u64,
    goal: Option<&GoalAnchor>,
) -> Result<ContinuationCompactionStatus, ContinuationCompactionError> {
    let turn_id = build.context.turn_id();
    if !should_compact_empty(
        compaction_attempted,
        prepared.builder.tokens_estimated as u64,
        prepared.builder.effective_total as u64,
    ) {
        return Ok(ContinuationCompactionStatus::NotNeeded);
    }
    reload_log(deps, build.context.session_id(), turn_id, events, journal)
        .map_err(ContinuationCompactionError::Storage)?;
    finish_continuation_compaction(
        deps.compaction
            .compact(
                continuation_compaction_request(
                    prepared,
                    prepared.builder.tokens_estimated as u64,
                    build,
                    events,
                    cap,
                    goal,
                ),
                deps.events,
            )
            .await,
        build,
        deps,
        ContinuationCompactionPolicy::BestEffort,
    )
}

/// Compacts at the continuation boundary when the truncated answer pushed the
/// context past the threshold (spec 38.1 §3.6).
///
/// The completed message is already durable. `events` is reloaded only after
/// the threshold check passes, so a continuation that does not compact pays no
/// extra full-log read; `prepare_next_round` remains the journal resync after a
/// compaction writes. A compaction failure is fatal for the turn, unlike the
/// log-and-continue overflow checkpoint, because the spec requires
/// `failed + internal_error` before the next call.
#[expect(
    clippy::too_many_arguments,
    reason = "the compaction seam needs the log, cursor, build, and budget together"
)]
async fn maybe_compact_continuation(
    prepared: &PreparedCall,
    completed_tokens: u64,
    build: &TurnBuild,
    deps: &Host<'_>,
    events: &mut Vec<Event>,
    journal: &mut Journal<'_>,
    cap: u64,
    goal: Option<&GoalAnchor>,
) -> Result<ContinuationCompactionStatus, ContinuationCompactionError> {
    let turn_id = build.context.turn_id();
    let effective_total = prepared.builder.effective_total as u64;
    // `prepared` is the call that just finished; `completed_tokens` is the full
    // assistant message (including hidden reasoning) added after it.
    let tokens_before = (prepared.builder.tokens_estimated as u64).saturating_add(completed_tokens);
    let threshold = match deps.compaction.threshold(effective_total) {
        Ok(Some(threshold)) => threshold,
        Ok(None) => return Ok(ContinuationCompactionStatus::NotNeeded),
        Err(error) => {
            deps.log_line(format!(
                "turn.compaction_skipped turn={turn_id} reason={error}"
            ));
            return Ok(ContinuationCompactionStatus::Failed);
        }
    };
    if tokens_before < threshold {
        return Ok(ContinuationCompactionStatus::NotNeeded);
    }
    reload_log(deps, build.context.session_id(), turn_id, events, journal)
        .map_err(ContinuationCompactionError::Storage)?;
    finish_continuation_compaction(
        deps.compaction
            .compact(
                continuation_compaction_request(prepared, tokens_before, build, events, cap, goal),
                deps.events,
            )
            .await,
        build,
        deps,
        ContinuationCompactionPolicy::Fatal,
    )
}

/// The last assistant message this turn wrote, for the terminal tail.
///
/// A tool round appends an assistant message before dispatching its calls. If
/// the turn later closes with no assistant message of its own, `turn.end`
/// still points at that last one. The mutex is uncontended: one turn loop owns
/// the value.
#[derive(Debug, Default)]
pub struct TurnProgress {
    last_assistant: Mutex<Option<MessageId>>,
    last_context_tokens: Mutex<Option<u64>>,
    continuations_length: AtomicU8,
    continuations_empty: AtomicU8,
    visible_chars: AtomicU64,
}

impl TurnProgress {
    /// A turn that has not produced an assistant message yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the assistant message the latest round appended.
    pub fn set_last_assistant(&self, message_id: MessageId) {
        *self
            .last_assistant
            .lock()
            .expect("no thread panics while holding the turn progress mutex") = Some(message_id);
    }

    /// The assistant message the latest round appended, when there is one.
    #[must_use]
    pub fn last_assistant(&self) -> Option<MessageId> {
        *self
            .last_assistant
            .lock()
            .expect("no thread panics while holding the turn progress mutex")
    }

    /// Records the estimated prompt tokens for the latest model call.
    pub fn set_last_context_tokens(&self, tokens: u64) {
        *self
            .last_context_tokens
            .lock()
            .expect("no thread panics while holding the turn progress mutex") = Some(tokens);
    }

    /// The latest model call's estimated prompt tokens, when there was one.
    #[must_use]
    pub fn last_context_tokens(&self) -> Option<u64> {
        *self
            .last_context_tokens
            .lock()
            .expect("no thread panics while holding the turn progress mutex")
    }

    /// How many continuations of `counter` this turn spent.
    #[must_use]
    pub fn continuation_attempts(&self, counter: ContinuationCounter) -> u8 {
        match counter {
            ContinuationCounter::Length => self.continuations_length.load(Ordering::Acquire),
            ContinuationCounter::Empty => self.continuations_empty.load(Ordering::Acquire),
        }
    }

    /// Records that the turn spent one continuation of `counter`.
    pub fn note_continuation(&self, counter: ContinuationCounter) {
        let field = match counter {
            ContinuationCounter::Length => &self.continuations_length,
            ContinuationCounter::Empty => &self.continuations_empty,
        };
        // `try_update` needs Rust 1.95, above the workspace MSRV; the older
        // `fetch_update` is deprecated in 1.99. Keep the explicit CAS loop.
        let mut spent = field.load(Ordering::Acquire);
        loop {
            let next = spent.saturating_add(1);
            if next == spent {
                return;
            }
            match field.compare_exchange_weak(spent, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return,
                Err(observed) => spent = observed,
            }
        }
    }

    /// Records the visible characters of the latest completion.
    pub fn set_visible_chars(&self, chars: usize) {
        self.visible_chars
            .store(u64::try_from(chars).unwrap_or(u64::MAX), Ordering::Release);
    }

    /// The visible characters of the latest completion.
    #[must_use]
    pub fn visible_chars(&self) -> u64 {
        self.visible_chars.load(Ordering::Acquire)
    }
}

/// The ports one turn uses, named by the engine's original field names.
pub struct Host<'a> {
    /// Log reads and the `sessions` row write.
    pub session: &'a dyn TurnSessionStore,
    /// Durable event append.
    pub events: &'a dyn crate::TurnEventSink,
    /// Per-turn usage accumulation.
    pub meter: &'a dyn Meter,
    /// Session-level usage across turns.
    pub session_meter: &'a dyn SessionMeter,
    /// The Agent's Session-level limits; zero means no limit.
    pub session_budget: Budget,
    /// The frozen retry policy borrowed from the turn input.
    pub retry: &'a RetryPolicy,
    /// The provider adapter.
    pub provider: &'a dyn Provider,
    /// The transient notification port.
    pub notifier: Notifier<'a>,
    /// The turn's abort cell: the single cause-and-token source.
    pub abort: &'a AbortCell,
    /// The turn's only time source.
    pub clock: &'a dyn Clock,
    /// The turn's only message-identifier source.
    pub ids: &'a dyn IdSource,
    /// The process diagnostics.
    pub log: &'a dyn crate::TurnLog,
    /// The p65 compaction checkpoints.
    pub compaction: &'a dyn TurnCompaction,
    /// The frozen tool set and its gate.
    pub tooling: Option<&'a dyn TurnToolExecutor>,
    /// What the turn has produced so far across its rounds.
    pub progress: &'a TurnProgress,
    /// Blob reads for inlining text attachments in the history.
    pub blobs: &'a dyn crate::BlobReader,
    /// The queued user messages a boundary may inject.
    pub inputs: &'a dyn crate::TurnInputs,
}

impl Host<'_> {
    /// Log one line after the turn's registered secrets are removed.
    fn log_line(&self, text: impl std::fmt::Display) {
        self.log.line(&text.to_string());
    }
}

/// Why preparing the next model round failed.
enum RoundError {
    /// The log could not be re-read; the caller propagates it from `run_turn`.
    Storage(TurnError),
    /// The next call could not be built; the turn closes `failed` with this code.
    Build(ErrorCode),
}

/// Appends every queued user message in submission order.
///
/// The caller has already checked that the queue is non-empty. A failed append
/// leaves the messages before it durable and returns the failing message and
/// everything after it to the queue (spec 145 §5), so the turn closes `failed`
/// without losing input that was never written.
fn append_input_messages(
    journal: &mut Journal<'_>,
    deps: &Host<'_>,
    turn_id: TurnId,
    messages: Vec<SessionMessage>,
) -> Result<(), ErrorCode> {
    let mut pending = messages.into_iter();
    while let Some(message) = pending.next() {
        // The append consumes the event, so keep a copy of the message only
        // when the write can fail. At most eight messages cross a boundary.
        let retry = message.clone();
        if let Err(error) = journal.append(SessionEvent::Message(message)) {
            let mut unappended = vec![retry];
            unappended.extend(pending);
            deps.inputs.restore(unappended);
            deps.log_line(format!(
                "turn.append_failed stage=message turn={turn_id} error={error}"
            ));
            return Err(storage_error_code(&error));
        }
    }
    Ok(())
}

/// Persists one assistant message and sends its `message_completed` notice.
///
/// The usage is re-read from the meter, so the caller records the completing
/// call first. `finish_reason` is `None` for a message that opens a tool batch.
fn append_completed_assistant(
    journal: &mut Journal<'_>,
    deps: &Host<'_>,
    session_id: SessionId,
    turn_id: TurnId,
    message: SessionMessage,
    finish_reason: Option<FinishReasonView>,
    context_tokens: Option<u64>,
) -> Result<AppendedEvent, ErrorCode> {
    let message_id = message.id;
    let event = journal
        .append(SessionEvent::Message(message))
        .map_err(|error| {
            deps.log_line(format!(
                "turn.append_failed stage=assistant turn={turn_id} error={error}"
            ));
            storage_error_code(&error)
        })?;
    deps.progress.set_last_assistant(message_id);
    deps.notifier.message_completed(&MessageCompletedNotice {
        session_id,
        turn_id,
        message_id,
        seq: event.seq,
        created_at: event.created_at,
        usage: deps.meter.usage(turn_id),
        finish_reason,
        context_tokens,
    });
    Ok(event)
}

/// Recomputes the output cap, advances the model-call index, and rebuilds the
/// next call from the log both injection boundaries just extended.
#[allow(clippy::too_many_arguments)] // The round-advance state is a set of distinct frozen inputs.
fn prepare_next_round(
    journal: &mut Journal<'_>,
    deps: &Host<'_>,
    session_id: SessionId,
    turn_id: TurnId,
    build: &TurnBuild,
    events: &mut Vec<Event>,
    summary: &mut Option<String>,
    round: &mut u32,
    cap: &mut u64,
    limits: &Budget,
    snapshot_flags: SnapshotFlags,
    truncated_total_prior: u64,
    compacted_this_turn: bool,
    goal_pin: Option<&HistoryPin>,
) -> Result<PreparedCall, RoundError> {
    // The cap is recomputed from the meter: a later round must never request
    // more than the remaining `tokens_out` budget allows.
    let current = deps.meter.usage(turn_id);
    *cap = turn_output_cap(
        limits,
        current.budget.tokens_out,
        build.context.model_max_output_tokens(),
    );
    if deps.session_budget.tokens_out != 0 {
        let view = deps.session_meter.usage(session_id).plus_turn(&current);
        *cap = view.output_cap(&deps.session_budget, *cap);
    }
    *round = round.saturating_add(1);
    reload_log(deps, session_id, turn_id, events, journal).map_err(RoundError::Storage)?;
    refresh_active_todos(build, events);
    refresh_goal_round(build, events);
    *summary = latest_summary(events).map(str::to_owned);
    let next_assistant = deps.ids.message_id();
    let next_snapshot = deps.ids.message_id();
    let mut prepared = prepare_call(
        build,
        deps,
        events,
        summary.as_deref(),
        SnapshotState::from_flags(snapshot_flags, next_assistant, next_snapshot),
        truncated_total_prior,
        *cap,
        compacted_this_turn,
        goal_pin,
    )
    .map_err(|error| RoundError::Build(prepare_error_code(&error)))?;
    prepared.model_call_index = *round;
    Ok(prepared)
}

pub(crate) async fn run_turn(
    input: TurnInput<'_>,
    ports: &TurnPorts<'_>,
) -> Result<TurnOutcome, TurnError> {
    let build = input.build;
    let input_message_id = input.input_message_id;
    let max_tool_rounds = input.max_tool_rounds;
    let progress = TurnProgress::new();
    let deps = Host {
        session: ports.session,
        events: ports.events,
        meter: ports.meter,
        session_meter: ports.session_meter,
        session_budget: input.session_budget,
        retry: &input.retry,
        provider: ports.provider,
        notifier: Notifier::new(ports.notices),
        abort: input.abort,
        clock: ports.clock,
        ids: ports.ids,
        log: ports.log,
        compaction: ports.compaction,
        tooling: ports.tooling,
        progress: &progress,
        blobs: ports.blobs,
        inputs: ports.inputs,
    };
    let deps = &deps;
    let session_id = build.context.session_id();
    let turn_id = build.context.turn_id();
    let turn_context_id = build.context.id();

    let mut events = Vec::new();
    read_pages(deps.session, session_id, |page| {
        events.extend_from_slice(page)
    })?;

    // Only the log tail may open this turn. Requiring the final event to be the
    // matching `turn.start` also rejects a second `run_turn` for the same turn:
    // the first run leaves its `turn.end` as the tail.
    let tail_opens_turn = events.last().is_some_and(|event| {
        event.turn_context_id == Some(turn_context_id)
            && matches!(
                &event.event,
                SessionEvent::TurnStart {
                    turn_id: started,
                    input_message_id: input,
                } if *started == turn_id && *input == input_message_id
            )
    });
    let already_ended = events.iter().any(|event| {
        matches!(
            &event.event,
            SessionEvent::TurnEnd { turn_id: ended, .. } if *ended == turn_id
        )
    });
    if !tail_opens_turn || already_ended {
        return Err(TurnError::Precondition(
            "the log tail does not open this turn",
        ));
    }

    let goal = derive_goal(&events);
    let goal_pin = goal
        .as_ref()
        .and_then(|anchor| anchor.pin_goal_seq.map(|_| history_pin(anchor)));
    refresh_active_todos(build, &events);
    refresh_goal_round(build, &events);

    // The precondition read above already established the tail, so the journal
    // resumes from it instead of scanning the whole session a second time.
    let next_seq = events.last().map_or(1, |event| event.seq.saturating_add(1));
    let mut journal = Journal::resume_after(deps.events, session_id, turn_context_id, next_seq);

    let limits = build.context.budget_limits();
    let retry_started = Instant::now();
    for dimension in SessionBudgetDimension::ALL {
        if !dimension.alertable() && dimension.limit(&deps.session_budget) != 0 {
            deps.log_line(format!(
                "session.budget_unsupported dimension={} session={session_id}",
                dimension.as_str(),
            ));
        }
    }
    let consumed = deps.meter.usage(turn_id);
    let session_usage = session_checkpoint(deps, session_id, journal.last_seq(), &consumed);

    // Checkpoint a: enforce the budget before the expensive candidate render.
    // A cause ranked above the budget (Estop, Shutdown) keeps its own tail;
    // otherwise the budget hit is raised and the turn closes before the
    // provider. A zero limit means "no turn-level limit", so it never trips
    // here (see `exceeded_dimension`).
    if let Some(dimension) = budget_hit(deps, &limits, &consumed, &session_usage) {
        return close_budget_checkpoint(
            &mut journal,
            deps,
            session_id,
            turn_id,
            BudgetClose {
                checkpoint: "a",
                dimension,
                cap: None,
                remaining_wall: None,
                interrupted: Assistant::None,
                exceeded: Assistant::None,
                finish_reason: None,
            },
        );
    }

    // The output cap feeds the budgeted build; the remaining wall clock is
    // recomputed at checkpoint b right before the call.
    let mut cap = session_usage.output_cap(
        &deps.session_budget,
        turn_output_cap(
            &limits,
            consumed.budget.tokens_out,
            build.context.model_max_output_tokens(),
        ),
    );

    // The turn-start build mints its own ids; each later round mints a fresh
    // pair, so a rebuild after a compaction never reuses an id the client saw
    // from an earlier round.
    let snapshot_id = deps.ids.message_id();
    let assistant_id = deps.ids.message_id();
    let mut summary = latest_summary(&events).map(str::to_owned);
    // The truncation counter is monotone across the turn (p35 rule 14): each
    // committed build carries the previous committed value forward, never the
    // turn-start snapshot. The first build is not committed, so it keeps the
    // turn-start value until a call is written.
    let mut truncated_total_prior = build.built.truncated_total;
    // Set when the turn-start boundary compaction rebuilt `prepared`, so the
    // carried snapshot flags start where that rebuild left off.
    let mut boundary_compacted = false;
    // A successful compaction in this turn disables emergency trimming for
    // every later call (spec 35.1 §4.1 step 5a).
    let mut compacted_this_turn = false;
    let mut prepared = match prepare_call(
        build,
        deps,
        &events,
        summary.as_deref(),
        SnapshotState::first(assistant_id, snapshot_id),
        truncated_total_prior,
        cap,
        compacted_this_turn,
        goal_pin.as_ref(),
    ) {
        Ok(prepared) => prepared,
        Err(error) => {
            return close_failed(
                &mut journal,
                deps,
                session_id,
                turn_id,
                prepare_error_code(&error),
            );
        }
    };

    // The pre-call boundary is the only place a compaction may start: the
    // provider stream has not begun, so the summary call cannot interleave with
    // a model call of the same turn.
    //
    // The base is the p35 effective total, never the configured total: when
    // the model window leaves less room than the config, the configured
    // threshold is unreachable and compaction would never fire.
    let effective_total = prepared.builder.effective_total as u64;
    let threshold = match deps.compaction.threshold(effective_total) {
        Ok(threshold) => threshold,
        Err(error) => {
            deps.log_line(format!(
                "turn.compaction_skipped turn={turn_id} reason={error}"
            ));
            None
        }
    };
    if threshold.is_some_and(|threshold| prepared.builder.tokens_estimated as u64 >= threshold) {
        let compaction = deps
            .compaction
            .compact(
                CompactionRequest {
                    build,
                    events: &events,
                    trigger: Trigger::Threshold,
                    trigger_point: TriggerPoint::TurnBoundary,
                    tokens_before: prepared.builder.tokens_estimated as u64,
                    effective_total: prepared.builder.effective_total as u64,
                    output_cap: u32::try_from(cap).unwrap_or(u32::MAX),
                    goal: goal.clone(),
                    pin_goal_seq: goal.as_ref().and_then(|anchor| anchor.pin_goal_seq),
                },
                deps.events,
            )
            .await;
        match compaction {
            Ok(CompactionOutcome::Written(_) | CompactionOutcome::AlreadyApplied(_)) => {
                // The first build was made from the pre-compaction log, so it
                // is discarded. Re-read, recompute the surface and summary, and
                // prepare the call that is actually committed.
                build.prefix_tracker.reset();
                reload_log(deps, session_id, turn_id, &mut events, &mut journal)?;
                refresh_goal_round(build, &events);
                summary = latest_summary(&events).map(str::to_owned);
                prepared = match prepare_call(
                    build,
                    deps,
                    &events,
                    summary.as_deref(),
                    SnapshotState::after_compaction(assistant_id, snapshot_id),
                    truncated_total_prior,
                    cap,
                    true,
                    goal_pin.as_ref(),
                ) {
                    Ok(prepared) => {
                        boundary_compacted = true;
                        compacted_this_turn = true;
                        prepared
                    }
                    Err(error) => {
                        return close_failed(
                            &mut journal,
                            deps,
                            session_id,
                            turn_id,
                            prepare_error_code(&error),
                        );
                    }
                };
            }
            Ok(CompactionOutcome::Skipped(error)) | Err(error) => {
                deps.log_line(format!(
                    "turn.compaction_skipped turn={turn_id} reason={error}"
                ));
            }
        }
    }

    let token = deps.abort.token();
    // At most one overflow compaction and retry per turn. The retry rebuilds
    // the call from the compacted log and runs the provider exactly once more;
    // any second overflow falls through to the failure mapping.
    let mut retried = false;
    // `round` is the next `ContextBuilt.model_call_index`. It starts at zero
    // and advances on every committed build, including an overflow retry, so
    // the indexes a client observes are strictly increasing and never repeat.
    let mut round: u32 = 0;
    // The snapshot flags describe what this turn already wrote, not what the
    // next build intends; a later round must see them (spec 44.1 §4.4 rule 3).
    let mut snapshot_flags = if boundary_compacted {
        SnapshotFlags::after_compaction()
    } else {
        SnapshotFlags::first()
    };
    let mut tool_rounds: u32 = 0;
    let mut empty_compaction_attempted = compacted_this_turn;
    // The prompt a continuation owes the next call. It is consumed by the call
    // that carries it, so an overflow retry rebuilds and re-injects it, and a
    // boundary that reads queued user input after it sees the input last.
    let mut pending_prompt: Option<ContinuationPrompt> = None;
    'round: loop {
        let mut call_retries = 0_u32;
        let (completion, sink, assistant_id, estimated_input_tokens, call_wall_ms) = 'call: loop {
            if let Some(prompt) = pending_prompt
                && let Err(code) = inject_continuation(&mut prepared, deps, prompt)
            {
                return close_failed(&mut journal, deps, session_id, turn_id, code);
            }
            if let Err(error) = commit_context_events(&mut journal, deps, turn_id, &prepared) {
                let (stage, error) = match error {
                    CommitError::Context(error) => ("context_built", error),
                    CommitError::Snapshot(error) => ("snapshot", error),
                };
                deps.log_line(format!(
                    "turn.append_failed stage={stage} turn={turn_id} error={error}"
                ));
                return close_turn(
                    &mut journal,
                    deps,
                    session_id,
                    turn_id,
                    Tail {
                        reason: TurnEndReason::Failed,
                        error_code: Some(storage_error_code(&error)),
                        finish_reason: None,
                        assistant: Assistant::None,
                    },
                );
            }
            snapshot_flags.note_committed(prepared.snapshot_decision);
            // The committed build is the new monotone floor for any later call.
            truncated_total_prior = prepared.builder.truncated_total;
            let assistant_id = prepared.assistant_id;
            let estimated_input_tokens = prepared.estimated_input_tokens;
            deps.progress
                .set_last_context_tokens(estimated_input_tokens);
            let mut model_request = prepared.model_request.clone();

            // Pre-call checkpoint: a cause raised before the provider future is
            // built closes the turn without calling the provider.
            if let Some((reason, error_code)) = abort_tail(deps.abort) {
                let sink = TurnSink::new(token.clone());
                if reason != TurnEndReason::BudgetExceeded {
                    record_interrupted_usage(
                        deps,
                        turn_id,
                        interrupted_usage(&sink, estimated_input_tokens, 0),
                    );
                }
                return close_interrupted(
                    &mut journal,
                    deps,
                    session_id,
                    turn_id,
                    &sink,
                    assistant_id,
                    (reason, error_code),
                );
            }

            // Checkpoint b: re-read the meter and recompute the call bounds right
            // before the provider future is built. The budget can only have grown
            // since checkpoint a (v1 makes no tool calls), but the recomputation
            // keeps the ordering a budget hit beats a user cancellation while an
            // Estop/Shutdown still beats the budget.
            let consumed = deps.meter.usage(turn_id);
            let session_usage = session_checkpoint(deps, session_id, journal.last_seq(), &consumed);
            let remaining_wall =
                turn_remaining_wall_ms(limits.wall_time_ms, consumed.budget.wall_time_ms).min(
                    turn_remaining_wall_ms(
                        deps.session_budget.wall_time_ms,
                        session_usage.budget.wall_time_ms,
                    ),
                );
            let call_cap = session_usage.output_cap(
                &deps.session_budget,
                turn_output_cap(
                    &limits,
                    consumed.budget.tokens_out,
                    build.context.model_max_output_tokens(),
                ),
            );
            let budget_hit = budget_hit(deps, &limits, &consumed, &session_usage);
            if budget_hit.is_some() || call_cap == 0 || remaining_wall == 0 {
                // A nonzero `tokens_out` at or below the meter reports
                // `tokens_out` above; a zero cap here is only the defensive
                // fallback, so it is logged as `cap` rather than mislabelled.
                let dimension = budget_hit.unwrap_or(if call_cap == 0 { "cap" } else { "wall" });
                return close_budget_checkpoint(
                    &mut journal,
                    deps,
                    session_id,
                    turn_id,
                    BudgetClose {
                        checkpoint: "b",
                        dimension,
                        cap: Some(call_cap),
                        remaining_wall: Some(remaining_wall),
                        interrupted: Assistant::None,
                        exceeded: Assistant::None,
                        finish_reason: None,
                    },
                );
            }

            model_request.max_output_tokens = model_request.max_output_tokens.min(call_cap);
            let (termination, sink, call_wall_ms, retry) = stream_completion(
                deps,
                session_id,
                turn_id,
                assistant_id,
                model_request,
                remaining_wall,
                &token,
            )
            .await;

            if let Some(summary) = retry {
                append_provider_retry(
                    &mut journal,
                    deps,
                    turn_id,
                    summary.attempts,
                    crate::retry::notice_message(&summary),
                );
            }

            let after_attempts = deps.meter.usage(turn_id);
            let call_wall_ms = call_wall_ms.saturating_sub(
                after_attempts
                    .budget
                    .wall_time_ms
                    .saturating_sub(consumed.budget.wall_time_ms),
            );
            match termination {
                Termination::Completed(Ok(completion)) => {
                    // Calibration is a diagnostic of a call the provider
                    // actually completed. Errors, cancellation, and an overflow
                    // retry carry no trustworthy prompt total for this route,
                    // so only a completed, non-cancelled stream records one.
                    if !matches!(completion.finish_reason, FinishReason::Cancelled) {
                        build.model_calibration.record_success(
                            completion.usage.prompt_tokens_total(),
                            estimated_input_tokens,
                        );
                    }
                    break 'call (
                        completion,
                        sink,
                        assistant_id,
                        estimated_input_tokens,
                        call_wall_ms,
                    );
                }
                Termination::Completed(Err(error)) => {
                    let already_metered = after_attempts.attempts > consumed.attempts;
                    let mut usage = interrupted_usage(&sink, estimated_input_tokens, call_wall_ms);
                    if already_metered {
                        usage.budget.tokens_in = 0;
                        usage.budget.wall_time_ms = 0;
                        if usage.budget.tokens_out > 0 {
                            record_interrupted_usage(deps, turn_id, usage);
                        }
                    } else if deps.abort.cause() != Some(AbortCause::BudgetExceeded)
                        && !deps.provider.meters_failed_attempts()
                    {
                        usage.attempts = 1;
                        record_interrupted_usage(deps, turn_id, usage);
                    }
                    let usage = deps.meter.usage(turn_id);
                    let view = session_checkpoint(deps, session_id, journal.last_seq(), &usage);
                    if view.exceeded(&deps.session_budget).is_some() {
                        deps.abort.raise(AbortCause::BudgetExceeded);
                    }
                    // A raised cause wins over the provider error: the cause
                    // carries the ranked attribution.
                    if let Some((reason, error_code)) = abort_tail(deps.abort) {
                        return close_interrupted(
                            &mut journal,
                            deps,
                            session_id,
                            turn_id,
                            &sink,
                            assistant_id,
                            (reason, error_code),
                        );
                    }
                    // Only an unclaimed `ContextOverflow` may compact. HTTP 413
                    // and every other provider error bypass this branch.
                    if matches!(error, ProviderError::ContextOverflow)
                        && !retried
                        && deps.compaction.claim_overflow(turn_id)
                    {
                        let outcome = deps
                            .compaction
                            .compact(
                                CompactionRequest {
                                    build,
                                    events: &events,
                                    trigger: Trigger::Overflow,
                                    trigger_point: TriggerPoint::TurnBoundary,
                                    tokens_before: prepared.builder.tokens_estimated as u64,
                                    effective_total: prepared.builder.effective_total as u64,
                                    output_cap: u32::try_from(cap).unwrap_or(u32::MAX),
                                    goal: goal.clone(),
                                    pin_goal_seq: goal
                                        .as_ref()
                                        .and_then(|anchor| anchor.pin_goal_seq),
                                },
                                deps.events,
                            )
                            .await;
                        let moved = match &outcome {
                            Ok(CompactionOutcome::Written(result))
                            | Ok(CompactionOutcome::AlreadyApplied(result)) => {
                                result.boundary_moved && result.tokens_after < result.tokens_before
                            }
                            Ok(CompactionOutcome::Skipped(_)) | Err(_) => false,
                        };
                        if moved {
                            // The overflowing build was made from the pre-compaction
                            // log, so it is discarded. Re-read, recompute the
                            // surface and summary, and prepare the call that is
                            // actually committed as model call 1.
                            build.prefix_tracker.reset();
                            reload_log(deps, session_id, turn_id, &mut events, &mut journal)?;
                            refresh_goal_round(build, &events);
                            summary = latest_summary(&events).map(str::to_owned);
                            let current = deps.meter.usage(turn_id);
                            cap = turn_output_cap(
                                &limits,
                                current.budget.tokens_out,
                                build.context.model_max_output_tokens(),
                            );
                            if deps.session_budget.tokens_out != 0 {
                                let view = deps.session_meter.usage(session_id).plus_turn(&current);
                                cap = view.output_cap(&deps.session_budget, cap);
                            }
                            prepared = match prepare_call(
                                build,
                                deps,
                                &events,
                                summary.as_deref(),
                                SnapshotState::after_overflow_retry(
                                    assistant_id,
                                    deps.ids.message_id(),
                                ),
                                truncated_total_prior,
                                cap,
                                true,
                                goal_pin.as_ref(),
                            ) {
                                Ok(mut prepared) => {
                                    // The overflowing attempt already committed its
                                    // own index, so the retry takes the next one.
                                    round = round.saturating_add(1);
                                    prepared.model_call_index = round;
                                    prepared
                                }
                                Err(error) => {
                                    return close_failed(
                                        &mut journal,
                                        deps,
                                        session_id,
                                        turn_id,
                                        prepare_error_code(&error),
                                    );
                                }
                            };
                            snapshot_flags = SnapshotFlags::after_overflow_retry();
                            retried = true;
                            compacted_this_turn = true;
                            deps.log_line(format!("turn.compaction_retry turn={turn_id}"));
                            continue 'call;
                        }
                        deps.log_line(format!(
                            "turn.overflow_compaction_no_retry turn={turn_id} outcome={outcome:?}"
                        ));
                    }
                    // Layer 2A retries only a failed call with no visible output.
                    // The budget belongs to this round, not to overflow retries or
                    // tool batches; Provider's own retries remain a separate layer.
                    if !sink.visible_text().is_empty()
                        || !is_retryable_provider_error(&error)
                        || call_retries >= deps.retry.max_retries
                    {
                        if let Some((reason, error_code)) = abort_tail(deps.abort) {
                            return close_interrupted(
                                &mut journal,
                                deps,
                                session_id,
                                turn_id,
                                &sink,
                                assistant_id,
                                (reason, error_code),
                            );
                        }
                        let (reason, error_code) = provider_error_mapping(&error);
                        return close_interrupted(
                            &mut journal,
                            deps,
                            session_id,
                            turn_id,
                            &sink,
                            assistant_id,
                            (reason, error_code),
                        );
                    }
                    let policy = &deps.retry;
                    let hint = retry_after_ms(&error);
                    let delay_ms = match hint {
                        Some(hint) if hint > policy.max_retry_after_ms => {
                            let (reason, error_code) = provider_error_mapping(&error);
                            return close_interrupted(
                                &mut journal,
                                deps,
                                session_id,
                                turn_id,
                                &sink,
                                assistant_id,
                                (reason, error_code),
                            );
                        }
                        Some(hint) => hint,
                        None => policy
                            .backoff_delay(call_retries, RetryPolicy::jitter_unit())
                            .as_millis()
                            .min(u128::from(u64::MAX)) as u64,
                    };
                    let turn_remaining = turn_remaining_wall_ms(
                        limits.wall_time_ms,
                        retry_started
                            .elapsed()
                            .as_millis()
                            .min(u128::from(u64::MAX)) as u64,
                    );
                    let session_remaining = turn_remaining_wall_ms(
                        deps.session_budget.wall_time_ms,
                        view.budget.wall_time_ms,
                    );
                    let remaining_wall = turn_remaining.min(session_remaining);
                    if delay_ms >= remaining_wall {
                        return close_budget_checkpoint(
                            &mut journal,
                            deps,
                            session_id,
                            turn_id,
                            BudgetClose {
                                checkpoint: "b",
                                dimension: "wall",
                                cap: None,
                                remaining_wall: Some(remaining_wall),
                                interrupted: Assistant::None,
                                exceeded: Assistant::None,
                                finish_reason: None,
                            },
                        );
                    }
                    if let Some((reason, error_code)) = abort_tail(deps.abort) {
                        return close_interrupted(
                            &mut journal,
                            deps,
                            session_id,
                            turn_id,
                            &sink,
                            assistant_id,
                            (reason, error_code),
                        );
                    }
                    call_retries = call_retries.saturating_add(1);
                    let code = error.error_code().unwrap_or(ErrorCode::InternalError);
                    let code = code.as_str();
                    append_provider_retry(
                        &mut journal,
                        deps,
                        turn_id,
                        call_retries,
                        format!(
                            "provider failed transiently ({code}); retrying ({call_retries}/{}) in {delay_ms}ms",
                            policy.max_retries
                        ),
                    );
                    deps.log_line(format!(
                        "turn.provider_retry turn={turn_id} attempt={call_retries} max_attempts={} delay_ms={delay_ms} code={code}",
                        policy.max_retries
                    ));
                    tokio::select! {
                        () = token.cancelled() => {}
                        () = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                    }
                    if let Some((reason, error_code)) = abort_tail(deps.abort) {
                        return close_interrupted(
                            &mut journal,
                            deps,
                            session_id,
                            turn_id,
                            &sink,
                            assistant_id,
                            (reason, error_code),
                        );
                    }
                    round = round.saturating_add(1);
                    prepared.model_call_index = round;
                    prepared.snapshot_message = None;
                    prepared.snapshot_decision = SnapshotDecision::None;
                    continue 'call;
                }
                Termination::Cancelled => {
                    if deps.abort.cause() != Some(AbortCause::BudgetExceeded) {
                        let mut usage =
                            interrupted_usage(&sink, estimated_input_tokens, call_wall_ms);
                        usage.attempts = 1;
                        record_interrupted_usage(deps, turn_id, usage);
                    }
                    let usage = deps.meter.usage(turn_id);
                    let view = session_checkpoint(deps, session_id, journal.last_seq(), &usage);
                    if view.exceeded(&deps.session_budget).is_some() {
                        deps.abort.raise(AbortCause::BudgetExceeded);
                    }
                    let tail = abort_tail(deps.abort).unwrap_or((TurnEndReason::Cancelled, None));
                    return close_interrupted(
                        &mut journal,
                        deps,
                        session_id,
                        turn_id,
                        &sink,
                        assistant_id,
                        tail,
                    );
                }
            }
        };
        let usage = completion_usage(&completion, estimated_input_tokens, call_wall_ms);
        deps.meter.record(turn_id, &usage);
        let usage = deps.meter.usage(turn_id);
        let session_usage = session_checkpoint(deps, session_id, journal.last_seq(), &usage);
        let session_hit = session_usage.exceeded(&deps.session_budget);
        let has_tool_calls = completion
            .message
            .content
            .iter()
            .any(|block| matches!(block, ContentBlock::ToolCall { .. }));
        // A complete tool-call message needs paired results before closing.
        // Other replies may close at d immediately, including a cancelled reply.
        if let Some(dimension) = session_hit
            && (!has_tool_calls
                || sink.truncated()
                || completion.message.id != assistant_id
                || matches!(completion.finish_reason, FinishReason::Cancelled)
                || deps.tooling.is_none())
        {
            let partial = partial_tail(&sink, assistant_id, deps.clock.now(), deps, turn_id);
            let exceeded = if !has_tool_calls
                && !sink.truncated()
                && completion.message.id == assistant_id
                && !matches!(completion.finish_reason, FinishReason::Cancelled)
            {
                Assistant::Full(completion.message)
            } else {
                partial_tail(&sink, assistant_id, deps.clock.now(), deps, turn_id)
            };
            return close_budget_checkpoint(
                &mut journal,
                deps,
                session_id,
                turn_id,
                BudgetClose {
                    checkpoint: "d",
                    dimension: dimension.as_str(),
                    cap: None,
                    remaining_wall: None,
                    interrupted: partial,
                    exceeded,
                    finish_reason: matches!(completion.finish_reason, FinishReason::Length)
                        .then_some(FinishReasonView::Length),
                },
            );
        }

        // The call that just returned consumed whatever prompt it carried.
        pending_prompt = None;

        // Every successful completion must carry the id the kernel pre-generated,
        // because the deltas already streamed under it (spec 38 v1.1 ③). A
        // provider that invents an id is a contract violation on any finish
        // reason, including `ToolCalls`.
        if completion.message.id != assistant_id {
            return close_turn(
                &mut journal,
                deps,
                session_id,
                turn_id,
                Tail {
                    reason: TurnEndReason::Failed,
                    error_code: Some(ErrorCode::InternalError),
                    finish_reason: None,
                    assistant: partial_tail(&sink, assistant_id, deps.clock.now(), deps, turn_id),
                },
            );
        }

        // The visible character count drives both the empty-answer classifier
        // (spec 38.1 §3.2) and the `turn.end` diagnostic, so it is computed for
        // every completed call before any branch consumes the message.
        let completed_text = request::message_text(&completion.message);
        let completed_visible_chars = rsia_core::turn::visible_chars(&completed_text);
        deps.progress.set_visible_chars(completed_visible_chars);

        // A completion that carries tool calls opens a batch on the round loop.
        // `Stop`/`Length` may not execute a call: the stream ended, so every call
        // gets a placeholder and the turn continues with the next model round.
        let tool_bearing =
            has_tool_calls && !matches!(completion.finish_reason, FinishReason::Cancelled);
        // The accumulator stopped at the output ceiling, so the completed message
        // is not a complete set of calls. The partial tail persists only the text
        // that arrived, which keeps every call out of the log (p32 rule 24).
        if tool_bearing && sink.truncated() {
            return close_turn(
                &mut journal,
                deps,
                session_id,
                turn_id,
                Tail {
                    reason: TurnEndReason::Failed,
                    error_code: Some(ErrorCode::InternalError),
                    finish_reason: None,
                    assistant: partial_tail(&sink, assistant_id, deps.clock.now(), deps, turn_id),
                },
            );
        }
        if tool_bearing {
            let Some(tooling) = deps.tooling else {
                // The v1 contract: no tooling bundle means the turn cannot dispatch
                // the calls. The assembled message is still the truthful record, so
                // it is persisted with the error flag.
                let mut message = completion.message;
                message.is_error = true;
                return close_turn(
                    &mut journal,
                    deps,
                    session_id,
                    turn_id,
                    Tail {
                        reason: TurnEndReason::Failed,
                        error_code: Some(ErrorCode::InternalError),
                        finish_reason: None,
                        assistant: Assistant::Full(message),
                    },
                );
            };

            let calls = pending_calls(&completion.message);
            // The assistant message must be durable before any call executes;
            // `tool.call` then names a message the client can already read.
            let assistant_event = match append_completed_assistant(
                &mut journal,
                deps,
                session_id,
                turn_id,
                completion.message,
                None,
                Some(estimated_input_tokens),
            ) {
                Ok(event) => event,
                Err(code) => return close_failed(&mut journal, deps, session_id, turn_id, code),
            };

            let execute = matches!(completion.finish_reason, FinishReason::ToolCalls);
            let batch = if execute || session_hit.is_some() {
                if let Some(dimension) = session_hit {
                    deps.log_line(format!(
                        "turn.budget_exceeded checkpoint=d dimension={} turn={turn_id}",
                        dimension.as_str(),
                    ));
                    deps.abort.raise(AbortCause::BudgetExceeded);
                }
                run_tool_batch(
                    &mut journal,
                    deps,
                    build.context.as_ref(),
                    tooling,
                    assistant_event.seq,
                    &calls,
                    DEFAULT_MAX_PARALLEL_TOOLS,
                )
                .await
            } else {
                skip_tool_batch(
                    &mut journal,
                    deps,
                    session_id,
                    turn_id,
                    assistant_event.seq,
                    &calls,
                )
            };
            if let Err(error) = batch {
                let code = batch_error_code(&error);
                deps.log_line(format!(
                    "turn.append_failed stage=tool turn={turn_id} error={error}"
                ));
                return close_failed(&mut journal, deps, session_id, turn_id, code);
            }
            // Checkpoint d, re-read after the batch: a delegation's committed
            // child turns only join the parent fold once the child ends, so the
            // post-batch view is the first one that can see them.
            let usage = deps.meter.usage(turn_id);
            let view = session_checkpoint(deps, session_id, journal.last_seq(), &usage);
            if let Some(dimension) = view.exceeded(&deps.session_budget) {
                deps.abort.raise(AbortCause::BudgetExceeded);
                deps.log_line(format!(
                    "turn.budget_exceeded checkpoint=d dimension={} turn={turn_id}",
                    dimension.as_str(),
                ));
            }
            tool_rounds = tool_rounds.saturating_add(1);

            // A cause raised during the batch closes with what the assistant
            // message already recorded; every call in the batch has its result.
            if let Some((reason, error_code)) = abort_tail(deps.abort) {
                return close_turn(
                    &mut journal,
                    deps,
                    session_id,
                    turn_id,
                    Tail {
                        reason,
                        error_code,
                        finish_reason: None,
                        assistant: Assistant::None,
                    },
                );
            }
            if tool_rounds_exhausted(tool_rounds, max_tool_rounds) {
                deps.abort.raise(AbortCause::BudgetExceeded);
                deps.log_line(format!(
                    "turn.budget_exceeded dimension=tool_rounds limit={max_tool_rounds} rounds={tool_rounds} turn={turn_id}"
                ));
                return close_turn(
                    &mut journal,
                    deps,
                    session_id,
                    turn_id,
                    Tail {
                        reason: TurnEndReason::BudgetExceeded,
                        error_code: Some(ErrorCode::BudgetExceeded),
                        finish_reason: None,
                        assistant: Assistant::None,
                    },
                );
            }

            // Boundary A (spec 145 §3.4): after the batch's results are durable
            // and before the next call is built, every message queued since the
            // last boundary joins the log in submission order. Injection never
            // advances `tool_rounds`: it adds input, not a tool batch.
            let pending = deps.inputs.take_pending();
            if !pending.is_empty()
                && let Err(code) = append_input_messages(&mut journal, deps, turn_id, pending)
            {
                return close_failed(&mut journal, deps, session_id, turn_id, code);
            }

            // Rebuild the surface, history, and request from the log the batch
            // and any injection just extended. A previous round's build is
            // never reused.
            prepared = match prepare_next_round(
                &mut journal,
                deps,
                session_id,
                turn_id,
                build,
                &mut events,
                &mut summary,
                &mut round,
                &mut cap,
                &limits,
                snapshot_flags,
                truncated_total_prior,
                compacted_this_turn,
                goal_pin.as_ref(),
            ) {
                Ok(next) => next,
                Err(RoundError::Storage(error)) => return Err(error),
                Err(RoundError::Build(code)) => {
                    return close_failed(&mut journal, deps, session_id, turn_id, code);
                }
            };
            continue 'round;
        }

        match completion.finish_reason {
            // A `ToolCalls` completion with no block, or a non-tool failure, keeps
            // the v1 contract: the assembled message is persisted with the error
            // flag and the turn closes failed.
            FinishReason::ToolCalls => {
                let mut message = completion.message;
                message.is_error = true;
                return close_turn(
                    &mut journal,
                    deps,
                    session_id,
                    turn_id,
                    Tail {
                        reason: TurnEndReason::Failed,
                        error_code: Some(ErrorCode::InternalError),
                        finish_reason: None,
                        assistant: Assistant::Full(message),
                    },
                );
            }
            FinishReason::Cancelled => {
                return close_turn(
                    &mut journal,
                    deps,
                    session_id,
                    turn_id,
                    Tail {
                        reason: TurnEndReason::Cancelled,
                        error_code: None,
                        finish_reason: None,
                        assistant: partial_tail(
                            &sink,
                            assistant_id,
                            deps.clock.now(),
                            deps,
                            turn_id,
                        ),
                    },
                );
            }
            FinishReason::Stop | FinishReason::Length => {}
        }

        // Boundary B (spec 145 §3.4): the model stopped without a tool batch and
        // a message arrived while the call ran. The answer is persisted first so
        // it can never be lost, then the queue joins it, and the turn runs one
        // more model round instead of closing. A truncation, an abort, or any
        // non-`Stop` finish keeps the closing path below.
        if matches!(completion.finish_reason, FinishReason::Stop)
            && !sink.truncated()
            && abort_tail(deps.abort).is_none()
        {
            let pending = deps.inputs.take_pending();
            if !pending.is_empty() {
                if completed_visible_chars > 0
                    && let Err(code) = append_completed_assistant(
                        &mut journal,
                        deps,
                        session_id,
                        turn_id,
                        completion.message,
                        // The guard above matched `Stop`, whose mapping is `None`.
                        None,
                        Some(estimated_input_tokens),
                    )
                {
                    // The answer is not durable, so the queue must not be
                    // consumed into a failed turn (spec 145 §5).
                    deps.inputs.restore(pending);
                    return close_failed(&mut journal, deps, session_id, turn_id, code);
                }
                if let Err(code) = append_input_messages(&mut journal, deps, turn_id, pending) {
                    return close_failed(&mut journal, deps, session_id, turn_id, code);
                }
                prepared = match prepare_next_round(
                    &mut journal,
                    deps,
                    session_id,
                    turn_id,
                    build,
                    &mut events,
                    &mut summary,
                    &mut round,
                    &mut cap,
                    &limits,
                    snapshot_flags,
                    truncated_total_prior,
                    compacted_this_turn,
                    goal_pin.as_ref(),
                ) {
                    Ok(next) => next,
                    Err(RoundError::Storage(error)) => return Err(error),
                    Err(RoundError::Build(code)) => {
                        return close_failed(&mut journal, deps, session_id, turn_id, code);
                    }
                };
                continue 'round;
            }
        }

        // The accumulator stopped at the output ceiling, so the persisted message
        // would silently lose text (p32 rule 24).
        if sink.truncated() {
            return close_turn(
                &mut journal,
                deps,
                session_id,
                turn_id,
                Tail {
                    reason: TurnEndReason::Failed,
                    error_code: Some(ErrorCode::InternalError),
                    finish_reason: None,
                    assistant: partial_tail(&sink, assistant_id, deps.clock.now(), deps, turn_id),
                },
            );
        }

        let visible = sink.visible_text();
        if visible != completed_text {
            deps.log_line(format!(
                "turn.stream_mismatch visible={} completion={} first_diff={}",
                visible.len(),
                completed_text.len(),
                request::first_difference(&visible, &completed_text)
            ));
        }

        // Checkpoint d: after the completion usage is metered, re-check the budget.
        // The message is already generated, so a budget hit keeps it; an
        // Estop/Shutdown still beats the budget but closes with the partial text.
        if let Some(dimension) = budget_hit(deps, &limits, &usage, &session_usage) {
            return close_budget_checkpoint(
                &mut journal,
                deps,
                session_id,
                turn_id,
                BudgetClose {
                    checkpoint: "d",
                    dimension,
                    cap: None,
                    remaining_wall: None,
                    interrupted: partial_tail(&sink, assistant_id, deps.clock.now(), deps, turn_id),
                    exceeded: Assistant::Full(completion.message),
                    // A truncated answer that also hits the budget keeps the
                    // client's "this text was cut" signal; 38.1 only changes
                    // how the success path classifies `Length`.
                    finish_reason: matches!(completion.finish_reason, FinishReason::Length)
                        .then_some(FinishReasonView::Length),
                },
            );
        }

        // A cause raised after the provider completed still closes the turn before
        // the success path: no `turn.end` exists yet, so first writer wins.
        if let Some((reason, error_code)) = abort_tail(deps.abort) {
            return close_interrupted(
                &mut journal,
                deps,
                session_id,
                turn_id,
                &sink,
                assistant_id,
                (reason, error_code),
            );
        }

        // A `Length` completion is only a success when the classifier says so;
        // a reported output at the model cap cannot improve on a second call,
        // so it fails instead of continuing (spec 38.1 §3.2).
        // `Usage::default()` is the existing "provider did not report usage"
        // sentinel; an all-zero report takes the same fallback.
        let output_tokens =
            (completion.usage != Usage::default()).then_some(completion.usage.output_tokens);
        let model_cap = u64::from(build.context.model_max_output_tokens());
        let class = classify_completion(
            completion.finish_reason,
            // Tool-bearing and cancelled completions returned above; this
            // path is always a non-tool answer.
            false,
            completed_visible_chars,
            output_tokens,
            model_cap,
        );
        // The message being persisted opens a truncated round when its finish
        // reason is `Length`; an empty `Stop` round has no truncation to report.
        let round_finish = matches!(completion.finish_reason, FinishReason::Length)
            .then_some(FinishReasonView::Length);

        return match class {
            CompletionClass::Complete => close_turn(
                &mut journal,
                deps,
                session_id,
                turn_id,
                Tail {
                    reason: TurnEndReason::Completed,
                    error_code: None,
                    finish_reason: None,
                    assistant: Assistant::Full(completion.message),
                },
            ),
            CompletionClass::FailIncomplete => close_turn(
                &mut journal,
                deps,
                session_id,
                turn_id,
                Tail {
                    reason: TurnEndReason::Failed,
                    error_code: Some(ContinuationCounter::Length.failure_code()),
                    finish_reason: None,
                    assistant: Assistant::Full(completion.message),
                },
            ),
            CompletionClass::Continue(continuation) => {
                // Length continuations share the tool-round cap; Empty has
                // its own limit. The Length cap precedes its own exhaustion
                // so an exhausted cap reports `budget_exceeded`, never the
                // provider code.
                let is_empty = matches!(continuation.counter, ContinuationCounter::Empty);
                if !is_empty {
                    tool_rounds = tool_rounds.saturating_add(1);
                    if tool_rounds_exhausted(tool_rounds, max_tool_rounds) {
                        deps.abort.raise(AbortCause::BudgetExceeded);
                        deps.log_line(format!(
                            "turn.budget_exceeded dimension=tool_rounds limit={max_tool_rounds} rounds={tool_rounds} turn={turn_id}"
                        ));
                        return close_turn(
                            &mut journal,
                            deps,
                            session_id,
                            turn_id,
                            Tail {
                                reason: TurnEndReason::BudgetExceeded,
                                error_code: Some(ErrorCode::BudgetExceeded),
                                finish_reason: None,
                                assistant: Assistant::Full(completion.message),
                            },
                        );
                    }
                }
                if deps.progress.continuation_attempts(continuation.counter)
                    >= continuation.counter.limit()
                {
                    return close_turn(
                        &mut journal,
                        deps,
                        session_id,
                        turn_id,
                        Tail {
                            reason: TurnEndReason::Failed,
                            error_code: Some(continuation.counter.failure_code()),
                            finish_reason: None,
                            assistant: if is_empty {
                                Assistant::None
                            } else {
                                Assistant::Full(completion.message)
                            },
                        },
                    );
                }
                // Empty replies have no durable completed tokens; Length
                // still charges the serialized partial answer's estimate.
                let completed_tokens = if is_empty {
                    0
                } else {
                    serde_json::to_string(&completion.message).map_or(u64::MAX, |json| {
                        u64::try_from(estimate_tokens(&json)).unwrap_or(u64::MAX)
                    })
                };
                if !is_empty
                    && let Err(code) = append_completed_assistant(
                        &mut journal,
                        deps,
                        session_id,
                        turn_id,
                        completion.message,
                        round_finish,
                        Some(estimated_input_tokens),
                    )
                {
                    return close_failed(&mut journal, deps, session_id, turn_id, code);
                }
                let compaction = if is_empty {
                    maybe_compact_empty(
                        &prepared,
                        empty_compaction_attempted,
                        build,
                        deps,
                        &mut events,
                        &mut journal,
                        cap,
                        goal.as_ref(),
                    )
                    .await
                } else {
                    maybe_compact_continuation(
                        &prepared,
                        completed_tokens,
                        build,
                        deps,
                        &mut events,
                        &mut journal,
                        cap,
                        goal.as_ref(),
                    )
                    .await
                };
                let status = match compaction {
                    Ok(status) => status,
                    Err(ContinuationCompactionError::Storage(error)) => return Err(error),
                    Err(ContinuationCompactionError::Compact(code)) => {
                        return close_failed(&mut journal, deps, session_id, turn_id, code);
                    }
                };
                if is_empty && status != ContinuationCompactionStatus::NotNeeded {
                    empty_compaction_attempted = true;
                }
                let compacted = status == ContinuationCompactionStatus::Compacted;
                if compacted {
                    snapshot_flags = SnapshotFlags::after_compaction();
                    compacted_this_turn = true;
                }
                deps.progress.note_continuation(continuation.counter);
                prepared = match prepare_next_round(
                    &mut journal,
                    deps,
                    session_id,
                    turn_id,
                    build,
                    &mut events,
                    &mut summary,
                    &mut round,
                    &mut cap,
                    &limits,
                    snapshot_flags,
                    truncated_total_prior,
                    compacted_this_turn,
                    goal_pin.as_ref(),
                ) {
                    Ok(next) => next,
                    Err(RoundError::Storage(error)) => return Err(error),
                    Err(RoundError::Build(code)) => {
                        return close_failed(&mut journal, deps, session_id, turn_id, code);
                    }
                };
                pending_prompt = Some(continuation.prompt);
                continue 'round;
            }
            // A tool-bearing or cancelled completion returned above; reaching
            // this arm means the classifier and the loop disagree.
            CompletionClass::ToolRound | CompletionClass::Cancelled => {
                return close_failed(
                    &mut journal,
                    deps,
                    session_id,
                    turn_id,
                    ErrorCode::InternalError,
                );
            }
        };
    }
}

/// One tool call the completion asked for, before its name is resolved.
struct PendingCall {
    id: ToolCallId,
    name: String,
    args: serde_json::Value,
}

/// Every tool call block a completion carries, in model order.
fn pending_calls(message: &SessionMessage) -> Vec<PendingCall> {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::ToolCall { id, name, args } => Some(PendingCall {
                id: *id,
                name: name.clone(),
                args: args.clone(),
            }),
            _ => None,
        })
        .collect()
}

/// The skip/execute placeholder in the same shape a gate failure uses.
fn placeholder(call_id: ToolCallId, code: &str, reason: &str) -> ToolResult {
    let error = serde_json::json!({
        "error": {
            "code": code,
            "message": code,
            "details": { "reason": reason },
        }
    });
    ToolResult::new(call_id, error.to_string(), true)
}

/// The `role=Tool` message one result persists.
fn tool_message(
    id: MessageId,
    call_id: ToolCallId,
    output: &str,
    is_error: bool,
    at: Timestamp,
) -> Result<SessionMessage, TurnError> {
    SessionMessage::new(
        id,
        MessageRole::Tool,
        vec![ContentBlock::Text {
            text: output.to_owned(),
        }],
        MessageSource {
            producer: "kernel:tool".to_owned(),
            form: None,
        },
        Some(call_id),
        is_error,
        at,
    )
    .map_err(|_| TurnError::Precondition("the tool message is not valid"))
}

/// Why a batch could not write one of its messages.
enum BatchError {
    /// The event log rejected a tool message.
    Append(StorageError),
    /// A generated tool message failed validation.
    Invalid,
}

impl std::fmt::Display for BatchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Append(error) => write!(formatter, "{error}"),
            Self::Invalid => formatter.write_str("invalid tool message"),
        }
    }
}

/// Map a batch write failure to the catalog code `turn.end` carries.
fn batch_error_code(error: &BatchError) -> ErrorCode {
    match error {
        BatchError::Append(error) => storage_error_code(error),
        BatchError::Invalid => ErrorCode::InternalError,
    }
}

/// Appends one tool result's message and sends its `tool.result` notice.
fn write_tool_result(
    journal: &mut Journal<'_>,
    deps: &Host<'_>,
    session_id: SessionId,
    turn_id: TurnId,
    result: ToolResult,
) -> Result<(), BatchError> {
    let message = tool_message(
        deps.ids.message_id(),
        result.tool_call_id,
        &result.output,
        result.is_error,
        deps.clock.now(),
    )
    .map_err(|_| BatchError::Invalid)?;
    let event = journal
        .append(SessionEvent::Message(message))
        .map_err(BatchError::Append)?;
    deps.notifier.tool_result(&ToolResultNotice {
        session_id,
        turn_id,
        tool_call_id: result.tool_call_id,
        is_error: result.is_error,
        seq: event.seq,
        created_at: event.created_at,
    });
    Ok(())
}

/// Runs one tool batch in model order.
///
/// The assistant message is already durable. Every call gets one `tool.call`
/// before it runs and one `role=Tool` message plus `tool.result` after it,
/// including unknown tools, invalid arguments, gate refusals, and leftover
/// calls. A maximal *consecutive* run of calls the tooling admits runs in a
/// bounded rolling pool: each call is admitted, announced, and dispatched in
/// model order as a slot frees, and its outcome is committed in model order
/// once every earlier call settled (spec 44.4 §4.1-§4.3). A call the tooling
/// refuses to admit is an exclusive barrier: the segment converges, then the
/// call runs serially, so a side effect that precedes a delegation is durable
/// before the child starts.
async fn run_tool_batch(
    journal: &mut Journal<'_>,
    deps: &Host<'_>,
    context: &rsia_core::context::turn_context::TurnContext,
    tooling: &dyn TurnToolExecutor,
    assistant_seq: u64,
    calls: &[PendingCall],
    max_parallel: usize,
) -> Result<(), BatchError> {
    let turn_id = tooling.turn_id();
    let session_id = tooling.session_id();
    let mut batch = BatchWriter {
        journal,
        deps,
        tooling,
        session_id,
        turn_id,
        assistant_seq,
    };
    let mut index = 0;
    while index < calls.len() {
        let segment_start = index;
        // A cancellation or estop raised during the batch leaves no call
        // unpaired: the rest are placeholders the model can still read.
        if deps.abort.cause().is_some() {
            batch.placeholders(
                calls,
                index,
                deps.abort.cause() == Some(AbortCause::BudgetExceeded),
            )?;
            return Ok(());
        }
        // One concurrent segment starting at `index`. Admission, the
        // `tool.call` notice, and the dispatch happen in one synchronous
        // iteration per slot; the segment ends at the first barrier call, a
        // stop signal, or the end of the batch, so a barrier is admitted
        // exactly once and then runs on the serial path below.
        let mut terminal: Option<bool> = None;
        // A `Serial` admission stops the segment but keeps its frozen
        // pre-approval: the serial path below runs it through
        // `invoke_admitted`, so the gate is never evaluated twice (spec 52.8
        // §3 rule 7).
        let mut serial_pre: Option<PreApproval> = None;
        // A `Refused` admission stops the segment too and keeps the refusal:
        // the serial path pairs it as it stands, so the pre-approval that
        // refused the call runs once (spec 52.8 §3 rule 7).
        let mut serial_refused: Option<ToolFailure> = None;
        drive_concurrent_pool(
            max_parallel,
            || {
                if deps.abort.cause().is_some() {
                    return None;
                }
                let pending = calls.get(index)?;
                let tool_id = tooling.resolve(&pending.name).ok()?;
                let call = ToolCall::new(pending.id, tool_id, pending.args.clone());
                if tooling.validate(&call).is_err() {
                    return None;
                }
                let invocation =
                    tool_invocation(tooling, context, deps, call.clone(), assistant_seq);
                let pre = match tooling.admit(&invocation, deps.abort) {
                    ToolAdmission::Concurrent(pre) => pre,
                    ToolAdmission::Serial(pre) => {
                        deps.log_line(format!(
                            "tool.admission_barrier reason={} tool={} turn={turn_id}",
                            pre.overlap.as_str(),
                            call.tool_id.as_str(),
                        ));
                        serial_pre = Some(pre);
                        return None;
                    }
                    ToolAdmission::Refused(failure) => {
                        serial_refused = Some(failure);
                        return None;
                    }
                    ToolAdmission::Barrier => return None,
                };
                announce_tool_call(
                    deps,
                    session_id,
                    turn_id,
                    assistant_seq,
                    pending,
                    call.tool_id.as_str(),
                );
                index += 1;
                // The job runs the invocation admission froze the decision
                // on, so execution never sees a later clock or anchor.
                let job =
                    async move { tooling.invoke_admitted(&invocation, &pre, deps.abort).await };
                Some((call, job))
            },
            |call, outcome| {
                // `Some(true)` is the budget stop, `Some(false)` a cancel. Once
                // one lands, executed siblings keep their real result.
                let cancelled =
                    terminal.map_or_else(|| deps.abort.cause().is_some(), |budget| !budget);
                if terminal.is_some() {
                    let _ = batch.settle(&call, outcome, cancelled)?;
                } else if !batch.settle(&call, outcome, cancelled)? {
                    terminal = Some(true);
                } else if cancelled {
                    terminal = Some(false);
                }
                Ok(())
            },
            budget_refused,
        )
        .await?;
        if let Some(budget) = terminal {
            batch.placeholders(calls, index, budget)?;
            if budget {
                deps.abort.raise(AbortCause::BudgetExceeded);
                deps.log_line(format!(
                    "turn.budget_exceeded dimension=tool_calls turn={turn_id}"
                ));
            }
            return Ok(());
        }
        let pre = serial_pre.take();
        let refused = serial_refused.take();
        let barrier_admitted = pre.is_some() || refused.is_some();
        // A stop that landed while the segment ran leaves the rest of the
        // batch to the loop's abort check, which pairs every call left.
        // A barrier admission taken for the call at `index` is dropped here:
        // the stop path pairs it as a placeholder, and the audit line the
        // admission wrote (`allowed` or `Blocked`) stays as the record of that
        // decision (spec 52.8 §3 rule 7).
        if deps.abort.cause().is_some() {
            continue;
        }
        // The segment that just converged, so the log shows a barrier's
        // admission moment relative to the calls before it (spec 52.8 AC-7).
        let converged = index - segment_start;
        if converged > 0 || barrier_admitted {
            deps.log_line(format!(
                "tool.segment_converged turn={turn_id} calls={converged}"
            ));
        }
        // The call at `index` is a barrier or a leftover, and the serial path
        // pairs it. Checkpoint c is the dispatch gate's own `charge_tool_call`:
        // it re-reads both the turn and the Session limits before each dispatch
        // and refuses without charging (spec 59.1 §4.3 rule 3, AC-8). A segment
        // that took the last call leaves nothing for the serial path.
        let Some(pending) = calls.get(index) else {
            break;
        };
        let Ok(tool_id) = tooling.resolve(&pending.name) else {
            batch.announce(pending, &pending.name);
            tooling.audit_unresolved(&pending.name, "error");
            batch.write(placeholder(pending.id, "tool_not_found", "tool_not_found"))?;
            index += 1;
            continue;
        };
        let call = ToolCall::new(pending.id, tool_id, pending.args.clone());
        batch.announce(pending, call.tool_id.as_str());
        if tooling.validate(&call).is_err() {
            let result = placeholder(call.id, "invalid_params", "invalid_params");
            tooling.audit_call(&call, "error");
            batch.write(result)?;
            index += 1;
            continue;
        }
        let invocation = tool_invocation(tooling, context, deps, call.clone(), assistant_seq);
        let outcome = match (pre, refused) {
            (Some(pre), _) => tooling.invoke_admitted(&invocation, &pre, deps.abort).await,
            (None, Some(failure)) => ToolGateOutcome::Failed(failure),
            (None, None) => tooling.invoke(&invocation, deps.abort).await,
        };
        index += 1;
        let cancelled = deps.abort.cause().is_some();
        if !batch.settle(&call, outcome, cancelled)? {
            batch.placeholders(calls, index, true)?;
            deps.abort.raise(AbortCause::BudgetExceeded);
            deps.log_line(format!(
                "turn.budget_exceeded dimension=tool_calls turn={turn_id}"
            ));
            return Ok(());
        }
        // A cancel or estop that landed after the call resolved still pairs
        // every remaining call before the loop closes with the abort tail.
        if cancelled {
            batch.placeholders(calls, index, false)?;
            return Ok(());
        }
    }
    Ok(())
}

/// Drives one concurrent segment through a bounded rolling pool (spec 44.4
/// §4.3).
///
/// `next` admits and dispatches the next call in model order, or returns
/// `None` when the segment stops filling (a barrier call, a call that does
/// not resolve or validate, a stop signal, or the end of the batch). `commit`
/// receives every outcome in model order as soon as every earlier call
/// settled, so the durable order never follows the completion order. `stops`
/// inspects each completion out of order, so a budget refusal ends refills
/// immediately (§4.4). At most `max_parallel` calls are in flight; a freed
/// slot refills from `next`.
async fn drive_concurrent_pool<K, T, Fut, N, C, S>(
    max_parallel: usize,
    mut next: N,
    mut commit: C,
    stops: S,
) -> Result<(), BatchError>
where
    N: FnMut() -> Option<(K, Fut)>,
    Fut: Future<Output = T>,
    C: FnMut(K, T) -> Result<(), BatchError>,
    S: Fn(&T) -> bool,
{
    let capacity = max_parallel.max(1);
    let mut in_flight = FuturesUnordered::new();
    let mut ready: BTreeMap<usize, (K, T)> = BTreeMap::new();
    let mut admitted = 0usize;
    let mut committed = 0usize;
    let mut filling = true;
    loop {
        while filling && in_flight.len() < capacity {
            match next() {
                Some((key, future)) => {
                    let slot = admitted;
                    admitted += 1;
                    in_flight.push(async move { (slot, key, future.await) });
                }
                None => filling = false,
            }
        }
        let Some((slot, key, outcome)) = in_flight.next().await else {
            break;
        };
        if stops(&outcome) {
            filling = false;
        }
        ready.insert(slot, (key, outcome));
        while let Some((key, outcome)) = ready.remove(&committed) {
            commit(key, outcome)?;
            committed += 1;
        }
    }
    Ok(())
}

/// The batch's one announcement and result path.
struct BatchWriter<'a, 'j, 'h> {
    journal: &'a mut Journal<'j>,
    deps: &'a Host<'h>,
    tooling: &'a dyn TurnToolExecutor,
    session_id: SessionId,
    turn_id: TurnId,
    assistant_seq: u64,
}

impl BatchWriter<'_, '_, '_> {
    fn announce(&self, pending: &PendingCall, tool_id: &str) {
        announce_tool_call(
            self.deps,
            self.session_id,
            self.turn_id,
            self.assistant_seq,
            pending,
            tool_id,
        );
    }

    fn write(&mut self, result: ToolResult) -> Result<(), BatchError> {
        write_tool_result(
            self.journal,
            self.deps,
            self.session_id,
            self.turn_id,
            result,
        )
    }

    /// Writes one settled call; `false` means the Turn must close
    /// `budget_exceeded` and the placeholder is already durable.
    fn settle(
        &mut self,
        call: &ToolCall,
        outcome: ToolGateOutcome,
        cancelled: bool,
    ) -> Result<bool, BatchError> {
        let word = audit_word(&outcome);
        // The dispatch-budget charge and a pre-approval wall exhaustion both
        // close the Turn `budget_exceeded`; `turn.end` cannot carry a
        // dimension, so the placeholder names the frozen `tool_calls` reason.
        if budget_refused(&outcome) {
            self.tooling.audit_call(call, word);
            self.write(leftover(call.id, true))?;
            return Ok(false);
        }
        let result = match outcome {
            ToolGateOutcome::Executed(result) => result,
            ToolGateOutcome::Aborted(_) => leftover(call.id, false),
            // The approval wait was withdrawn by a cancel or estop, so the
            // call never executed; the model sees the cancellation shape.
            ToolGateOutcome::Failed(_) if cancelled => leftover(call.id, false),
            ToolGateOutcome::Failed(failure) => failure.into_tool_result(call.id),
        };
        // A tool that ran but reported its own failure is an `error`, not an
        // `ok`; the gate already classified its own refusals.
        let word = if word == "ok" && result.is_error {
            "error"
        } else {
            word
        };
        self.tooling.audit_call(call, word);
        self.write(result)?;
        Ok(true)
    }

    /// Pairs every call from `start` on with its placeholder without
    /// executing it.
    fn placeholders(
        &mut self,
        calls: &[PendingCall],
        start: usize,
        budget: bool,
    ) -> Result<(), BatchError> {
        let word = if budget { "denied" } else { "error" };
        for pending in calls.iter().skip(start) {
            self.announce(pending, &pending.name);
            self.tooling.audit_unresolved(&pending.name, word);
            self.write(leftover(pending.id, budget))?;
        }
        Ok(())
    }
}

/// Whether one outcome is the dispatch-budget refusal that closes the Turn.
///
/// Both the pool's refill stop and [`BatchWriter::settle`] read this one
/// predicate, so a refill can never run past a refusal the commit path closes.
fn budget_refused(outcome: &ToolGateOutcome) -> bool {
    matches!(
        outcome,
        ToolGateOutcome::Failed(failure) if failure.code == ErrorCode::BudgetExceeded
    )
}

/// The audit word one gate outcome settles as.
fn audit_word(outcome: &ToolGateOutcome) -> &'static str {
    match outcome {
        ToolGateOutcome::Executed(_) => "ok",
        ToolGateOutcome::Failed(failure)
            if matches!(
                failure.code,
                ErrorCode::Forbidden
                    | ErrorCode::PathEscaped
                    | ErrorCode::ApprovalDenied
                    | ErrorCode::CommandBlocked
                    | ErrorCode::EstopActive
                    | ErrorCode::BudgetExceeded
            ) =>
        {
            "denied"
        }
        ToolGateOutcome::Failed(_) | ToolGateOutcome::Aborted(_) => "error",
    }
}

/// One invocation anchored at its batch's assistant message.
fn tool_invocation<'a>(
    tooling: &'a dyn TurnToolExecutor,
    context: &'a rsia_core::context::turn_context::TurnContext,
    deps: &Host<'_>,
    call: ToolCall,
    assistant_seq: u64,
) -> ToolInvocation<'a> {
    let spec = tooling.spec_for(&call.tool_id);
    ToolInvocation {
        call,
        spec,
        policy: tooling.policy(),
        turn_limits: tooling.turn_limits(),
        request_limits: None,
        ctx: context,
        notice: ApprovalNotice {
            session_id: tooling.approval_root(),
            seq: tooling.approval_anchor().unwrap_or(assistant_seq),
            created_at: deps.clock.now(),
        },
    }
}

/// The placeholder one unpaired call receives.
fn leftover(id: ToolCallId, budget: bool) -> ToolResult {
    if budget {
        placeholder(id, "budget_exceeded", "tool_calls")
    } else {
        placeholder(id, "cancelled", "cancelled")
    }
}

/// Sends the `tool.call` notice for one pending call.
fn announce_tool_call(
    deps: &Host<'_>,
    session_id: SessionId,
    turn_id: TurnId,
    assistant_seq: u64,
    pending: &PendingCall,
    tool_id: &str,
) {
    deps.notifier.tool_call(&ToolCallNotice {
        session_id,
        turn_id,
        tool_call_id: pending.id,
        tool_id: tool_id.to_owned(),
        args_preview: canonical_json(&pending.args),
        seq: assistant_seq,
        created_at: deps.clock.now(),
    });
}

/// Writes one placeholder result per call without executing any of them.
fn skip_tool_batch(
    journal: &mut Journal<'_>,
    deps: &Host<'_>,
    session_id: SessionId,
    turn_id: TurnId,
    assistant_seq: u64,
    calls: &[PendingCall],
) -> Result<(), BatchError> {
    for pending in calls {
        announce_tool_call(
            deps,
            session_id,
            turn_id,
            assistant_seq,
            pending,
            &pending.name,
        );
        write_tool_result(
            journal,
            deps,
            session_id,
            turn_id,
            placeholder(pending.id, "tool_failed", "truncated_tool_call"),
        )?;
    }
    Ok(())
}

/// The snapshot state one pre-call build decides from.
///
/// The four flags are the [`SnapshotPlan`] inputs the turn can observe; the two
/// identifiers are minted by the caller so a rebuild never changes them.
struct SnapshotState {
    appended_content: bool,
    appended_clear: bool,
    compaction_changed: bool,
    appended_after_compaction: bool,
    appended_dynamic: bool,
    assistant_id: MessageId,
    snapshot_id: MessageId,
}

/// The four [`SnapshotPlan`] flags, carried across a turn's model rounds.
///
/// A round appends its snapshot before the next round rebuilds the call, so the
/// flags describe what this turn already wrote, not what the previous round's
/// build intended. They never reset between rounds (spec 44.1 §4.4 rule 3).
#[derive(Debug, Clone, Copy, Default)]
struct SnapshotFlags {
    appended_content: bool,
    appended_clear: bool,
    compaction_changed: bool,
    appended_after_compaction: bool,
    appended_dynamic: bool,
}

impl SnapshotFlags {
    /// The state of a turn's first call, before anything is appended.
    fn first() -> Self {
        Self::default()
    }

    /// The state after a boundary compaction changed the summary.
    fn after_compaction() -> Self {
        Self {
            compaction_changed: true,
            ..Self::default()
        }
    }

    /// The state of an overflow retry after the first attempt was committed.
    fn after_overflow_retry() -> Self {
        Self {
            appended_content: true,
            compaction_changed: true,
            ..Self::default()
        }
    }

    /// Records the snapshot the committed call appended, when it appended one.
    fn note_committed(&mut self, decision: SnapshotDecision) {
        match decision {
            SnapshotDecision::AppendClear => self.appended_clear = true,
            SnapshotDecision::AppendContent { dynamic } => {
                self.appended_content = true;
                if self.compaction_changed {
                    self.appended_after_compaction = true;
                }
                if dynamic {
                    self.appended_dynamic = true;
                }
            }
            SnapshotDecision::None => {}
        }
    }
}

impl SnapshotState {
    /// The state of a turn's first call, before anything is appended.
    fn first(assistant_id: MessageId, snapshot_id: MessageId) -> Self {
        Self::from_flags(SnapshotFlags::first(), assistant_id, snapshot_id)
    }

    /// The state of the call rebuilt after a compaction changed the summary.
    fn after_compaction(assistant_id: MessageId, snapshot_id: MessageId) -> Self {
        Self::from_flags(SnapshotFlags::after_compaction(), assistant_id, snapshot_id)
    }

    /// The state of an overflow retry after the first attempt was committed.
    ///
    /// The overflowing call already appended a snapshot, so `appended_content`
    /// is true. p38 rule 12 allows one extra content snapshot after a
    /// `Compaction`, and the retry's new body needs its own identifier: a
    /// second message may never reuse the id the first snapshot took.
    fn after_overflow_retry(assistant_id: MessageId, snapshot_id: MessageId) -> Self {
        Self::from_flags(
            SnapshotFlags::after_overflow_retry(),
            assistant_id,
            snapshot_id,
        )
    }

    /// The state a later round rebuilds from the carried flags.
    fn from_flags(flags: SnapshotFlags, assistant_id: MessageId, snapshot_id: MessageId) -> Self {
        Self {
            appended_content: flags.appended_content,
            appended_clear: flags.appended_clear,
            compaction_changed: flags.compaction_changed,
            appended_after_compaction: flags.appended_after_compaction,
            appended_dynamic: flags.appended_dynamic,
            assistant_id,
            snapshot_id,
        }
    }
}

/// One model call's fully assembled request, before anything is written.
struct PreparedCall {
    /// The budgeted context the request was assembled from.
    builder: BuiltContext,
    /// The exact request the provider will receive.
    model_request: CompletionRequest,
    /// The request's input estimate, billed when the provider reports no usage.
    estimated_input_tokens: u64,
    /// The snapshot message this call appends, if any.
    snapshot_message: Option<SessionMessage>,
    /// The decision that produced the snapshot message.
    snapshot_decision: SnapshotDecision,
    /// The id the completion must carry.
    assistant_id: MessageId,
    /// The id of the snapshot message, when one was appended.
    snapshot_id: MessageId,
    /// The zero-based index of this model call within the turn.
    model_call_index: u32,
    /// Whether continuation guidance was already assembled into this request.
    /// A rebuilt `PreparedCall` starts `false` on purpose, so an overflow retry
    /// rebuilds and re-injects the prompt instead of losing it.
    continuation_injected: bool,
    /// The outbound prefix payload, observed only when the call is committed.
    prefix: Option<PrefixCall>,
}

struct PrefixCall {
    tracker: std::sync::Arc<PrefixTracker>,
    route: String,
    system_prompt_hash: String,
    tool_policy_hash: String,
    wire_messages: Vec<serde_json::Value>,
    history_wire_messages: Vec<serde_json::Value>,
    first_seq: u64,
    last_seq: u64,
    history_entry_count: usize,
    explicit_reason: PrefixChangeReason,
}

/// Why a pre-call build failed.
///
/// A projection failure and a message-validation failure carry no catalog code
/// of their own; they map to the internal error the turn already reported.
#[derive(Debug)]
enum PrepareError {
    /// Candidate assembly failed; the frozen prompt cannot be rendered.
    Config,
    /// The frozen context could not produce a budgeted call.
    Context(TurnContextError),
    /// A surface message has no log event to take its sequence from.
    History,
    /// The event log could not be projected.
    Project,
    /// A generated snapshot message was rejected.
    SnapshotMessage,
    /// The system message was rejected.
    SystemMessage,
}

/// Replaces the turn's live active todo projection from the event log.
fn refresh_active_todos(build: &TurnBuild, events: &[Event]) {
    let todos = active_only(&project_todos(events));
    match build.active_todos.lock() {
        Ok(mut current) => *current = todos,
        Err(poisoned) => *poisoned.into_inner() = todos,
    }
}

/// Replaces the turn's live goal-round continuation from the event log.
fn refresh_goal_round(build: &TurnBuild, events: &[Event]) {
    let content = if build.goal.enabled {
        rsia_core::goal::project_goal(events).and_then(|goal| {
            rsia_core::context::goal_round::render_goal_round(
                &goal,
                build.goal.blocked_after_rounds,
                build.context.context_budget().goal_round,
            )
        })
    } else {
        None
    };
    match build.goal_round.lock() {
        Ok(mut current) => *current = content,
        Err(poisoned) => *poisoned.into_inner() = content,
    }
}

/// Reads every image blob the outbound set references into data URLs when the
/// turn froze `vision`; an empty map keeps the wire at today's placeholders
/// (spec 70.2 §4 rule 1). A missing or unreadable blob simply leaves that
/// block to degrade to its placeholder in the wire mapping.
fn inline_images(
    messages: &[rsia_protocol::SessionMessage],
    build: &TurnBuild,
    deps: &Host<'_>,
) -> InlineImages {
    if !build.effective_capabilities().vision {
        return InlineImages::new();
    }
    let mut images = InlineImages::new();
    for message in messages {
        // Only user images ever render as `image_url` parts; an assistant or
        // tool image keeps its placeholder, so its blob is never read
        // (spec 70.2 §3 rule 2).
        if message.role != rsia_protocol::MessageRole::User {
            continue;
        }
        for block in &message.content {
            let rsia_protocol::ContentBlock::Image { mime, blob } = block else {
                continue;
            };
            if images.contains_key(blob) {
                continue;
            }
            if let Some(bytes) = deps.blobs.read(blob) {
                images.insert(
                    blob.clone(),
                    format!("data:{mime};base64,{}", BASE64.encode(bytes)),
                );
            }
        }
    }
    images
}

/// Renders, projects, budgets, and assembles one model call.
///
/// This is the whole pre-call pipeline. It is pure with respect to the log: the
/// snapshot decision and both message identifiers are inputs, so a caller can
/// discard the result and rebuild after a compaction without writing anything.
/// Inline readable text attachments while preserving each history entry's seq.
pub fn expand_history(
    entries: Vec<rsia_core::context::HistoryEntry>,
    blobs: &dyn crate::BlobReader,
) -> Vec<rsia_core::context::HistoryEntry> {
    let has_text_file = entries.iter().any(|entry| {
        entry.message.content.iter().any(|block| {
            matches!(block, rsia_protocol::ContentBlock::File { mime, .. } if is_text_mime(mime))
        })
    });
    if !has_text_file {
        return entries;
    }
    let messages: Vec<rsia_protocol::SessionMessage> =
        entries.iter().map(|entry| entry.message.clone()).collect();
    let expanded = expand_text_attachments(&messages, &mut |blob| blobs.read(blob));
    entries
        .into_iter()
        .zip(expanded)
        .map(|(entry, message)| rsia_core::context::HistoryEntry {
            seq: entry.seq,
            message,
        })
        .collect()
}

#[allow(clippy::too_many_arguments)] // The pre-call pipeline takes distinct frozen inputs, not an interchangeable bag.
fn prepare_call(
    build: &TurnBuild,
    deps: &Host<'_>,
    events: &[Event],
    summary: Option<&str>,
    snapshot: SnapshotState,
    truncated_total_prior: u64,
    cap: u64,
    compacted_this_turn: bool,
    history_pin: Option<&HistoryPin>,
) -> Result<PreparedCall, PrepareError> {
    let candidates = build
        .render_candidates_with_summary(summary)
        .map_err(|_| PrepareError::Config)?;
    let surface = project(events).map_err(|_| PrepareError::Project)?;
    let history = history_entries(events, &surface).map_err(|_| PrepareError::History)?;
    let history = expand_history(history, deps.blobs);

    let last_effective = request::last_snapshot_text(&surface);
    let active_todos_changed =
        active_todos_changed(&candidates.snapshot, last_effective.as_deref());
    let decision = plan_snapshot(&SnapshotPlan {
        candidate: candidates.snapshot.clone(),
        last_effective,
        appended_content: snapshot.appended_content,
        appended_clear: snapshot.appended_clear,
        compaction_changed: snapshot.compaction_changed,
        appended_after_compaction: snapshot.appended_after_compaction,
        active_todos_changed,
        appended_dynamic: snapshot.appended_dynamic,
    });
    let snapshot_text = match decision {
        SnapshotDecision::AppendContent { .. } => Some(candidates.snapshot.clone()),
        SnapshotDecision::AppendClear => Some(SNAPSHOT_CLEAR_TEXT.to_owned()),
        SnapshotDecision::None => None,
    };
    let snapshot_message = match &snapshot_text {
        Some(text) => Some(
            request::snapshot_message(snapshot.snapshot_id, text, deps.clock.now())
                .map_err(|_| PrepareError::SnapshotMessage)?,
        ),
        None => None,
    };
    let snapshot_input = match &snapshot_text {
        Some(text) => SnapshotInput::Candidate {
            text: text.clone(),
            message_id: snapshot.snapshot_id,
        },
        None => SnapshotInput::MaterializedInHistory,
    };

    let call = |policy| {
        build.build_model_call_with_pin(
            candidates.clone(),
            &history,
            snapshot_input.clone(),
            u32::try_from(cap).unwrap_or(u32::MAX),
            truncated_total_prior,
            policy,
            history_pin,
        )
    };
    let (builder, emergency_trimmed) = if compacted_this_turn {
        (
            call(HistoryPolicy::AppendOnly).map_err(PrepareError::Context)?,
            false,
        )
    } else {
        match call(HistoryPolicy::AppendOnly) {
            Ok(built) if built.needs_emergency_trim() => (
                call(HistoryPolicy::EmergencyTrim).map_err(PrepareError::Context)?,
                true,
            ),
            Ok(built) => (built, false),
            Err(TurnContextError::ContextBudget(error)) if error.is_history_overflow() => (
                call(HistoryPolicy::EmergencyTrim).map_err(PrepareError::Context)?,
                true,
            ),
            Err(other) => return Err(PrepareError::Context(other)),
        }
    };
    if builder.truncated.iter().any(|record| {
        record.kind == rsia_extension::SegmentKind::ActiveTodos
            && record.reason == rsia_core::context::TruncationReason::ChannelBudget
    }) {
        deps.log_line(format!(
            "turn.active_todos_dropped turn={}",
            build.context.turn_id()
        ));
    }

    // The sent `System` bytes come from the budgeted build, never from the
    // pre-budget candidate.
    let system = request::system_message(
        deps.ids.message_id(),
        &render_system(&builder.segments),
        deps.clock.now(),
    )
    .map_err(|_| PrepareError::SystemMessage)?;
    let model_request = request::completion_request(request::RequestParts {
        model: build.context.model(),
        system,
        outbound_history: builder.outbound_history.clone(),
        appended_snapshot: snapshot_message.clone(),
        tools: build.frozen.tools.clone(),
        cap,
        assistant_id: snapshot.assistant_id,
        reasoning_effort: build
            .context
            .reasoning_effort()
            .map(ReasoningEffort::as_str),
    });
    let images = inline_images(&model_request.messages, build, deps);
    // The two wire snapshots are built before the map moves into the request,
    // so a multi-megabyte image is encoded once instead of cloned per call
    // (spec 70.2 §3 rule 3).
    let wire_messages = map_messages(&model_request.messages, build.wire_format, &images);
    let history_wire_messages = map_messages(&builder.outbound_history, build.wire_format, &images);
    let model_request = model_request.with_images(images);
    let estimated_input_tokens =
        request::request_token_estimate(&model_request.messages, &model_request.tools);

    let kept = builder
        .truncated
        .iter()
        .rev()
        .find_map(|record| {
            (record.kind == rsia_extension::SegmentKind::History).then_some(record.kept_seqs)
        })
        .flatten();
    let prefix = (!history.is_empty()).then(|| PrefixCall {
        tracker: std::sync::Arc::clone(&build.prefix_tracker),
        route: build.prefix_route.clone(),
        system_prompt_hash: build.context.system_prompt_hash().as_str().to_owned(),
        tool_policy_hash: build.context.tool_policy_hash().as_str().to_owned(),
        wire_messages,
        history_wire_messages,
        first_seq: kept.map_or_else(
            || history.first().map_or(0, |entry| entry.seq),
            |range| range.first,
        ),
        last_seq: kept.map_or_else(
            || history.last().map_or(0, |entry| entry.seq),
            |range| range.last,
        ),
        history_entry_count: builder.outbound_history.len(),
        explicit_reason: if emergency_trimmed {
            PrefixChangeReason::Emergency
        } else {
            PrefixChangeReason::Unknown
        },
    });

    Ok(PreparedCall {
        builder,
        model_request,
        estimated_input_tokens,
        snapshot_message,
        snapshot_decision: decision,
        assistant_id: snapshot.assistant_id,
        snapshot_id: snapshot.snapshot_id,
        model_call_index: 0,
        continuation_injected: false,
        prefix,
    })
}

/// Appends the continuation prompt to the request, once.
///
/// The prompt is a synthetic message: it never reaches the journal, so it never
/// reaches `session_messages`, the search index, or a replay (spec 38.1 §3.4).
/// The id and timestamp are minted here, not persisted.
fn inject_continuation(
    prepared: &mut PreparedCall,
    deps: &Host<'_>,
    prompt: ContinuationPrompt,
) -> Result<(), ErrorCode> {
    if prepared.continuation_injected {
        return Ok(());
    }
    let merged = prepared
        .model_request
        .messages
        .last_mut()
        .is_some_and(|message| merge_continuation_text(message, prompt.text()));
    if !merged {
        let message =
            request::continuation_message(deps.ids.message_id(), prompt.text(), deps.clock.now())
                .map_err(|_| ErrorCode::InternalError)?;
        prepared.model_request.messages.push(message);
    }
    // Only the newly added guidance is charged. In particular, merging into a
    // User containing images must not serialize or estimate the whole message.
    let added_text = if merged {
        format!("\n\n{}", prompt.text())
    } else {
        prompt.text().to_owned()
    };
    prepared.estimated_input_tokens = prepared
        .estimated_input_tokens
        .saturating_add(u64::try_from(estimate_tokens(&added_text)).unwrap_or(u64::MAX));
    prepared.continuation_injected = true;
    Ok(())
}

fn merge_continuation_text(message: &mut SessionMessage, prompt: &str) -> bool {
    if message.role != MessageRole::User || message.source.form == Some(ContextForm::Snapshot) {
        return false;
    }
    let Some(text) = message
        .content
        .iter_mut()
        .rev()
        .find_map(|block| match block {
            ContentBlock::Text { text } => Some(text),
            _ => None,
        })
    else {
        return false;
    };
    text.push_str("\n\n");
    text.push_str(prompt);
    true
}

/// The stage whose append failed while committing a prepared call.
enum CommitError {
    /// The `context.built` append failed; nothing of the call is durable.
    Context(StorageError),
    /// The snapshot message append failed; `context.built` is durable.
    Snapshot(StorageError),
}

/// Commits one prepared call's context events, in the fixed order.
///
/// `context.built` is written first, so the snapshot message it accounts for
/// can never exist without the build record. The first attempt of a turn is
/// never passed here: only the call that is actually sent is committed.
fn commit_context_events(
    journal: &mut Journal<'_>,
    deps: &Host<'_>,
    turn_id: TurnId,
    prepared: &PreparedCall,
) -> Result<(), CommitError> {
    let observation = prepared.prefix.as_ref().map(|prefix| {
        prefix.tracker.observe(PrefixRequest {
            route: &prefix.route,
            system_prompt_hash: &prefix.system_prompt_hash,
            tool_policy_hash: &prefix.tool_policy_hash,
            wire_messages: &prefix.wire_messages,
            history_wire_messages: &prefix.history_wire_messages,
            first_seq: prefix.first_seq,
            last_seq: prefix.last_seq,
            history_entry_count: prefix.history_entry_count,
            now_ms: deps.clock.now().as_millis().try_into().unwrap_or(0),
            explicit_reason: prefix.explicit_reason,
        })
    });
    let prefix_event = observation.as_ref().and_then(diagnostic_event);
    let warning_event = observation.as_ref().and_then(warning_event);
    let prefix = observation.as_ref().map(|observation| &observation.history);

    journal
        .append(
            prepared
                .builder
                .to_event_with_prefix(turn_id, prepared.model_call_index, prefix),
        )
        .map_err(CommitError::Context)?;
    if let Some(message) = &prepared.snapshot_message {
        debug_assert_eq!(
            message.id, prepared.snapshot_id,
            "the snapshot message carries the pre-generated id"
        );
        // `prepare_call` assembles the request before this append, so the
        // message's timestamp is re-read here: the persisted message must never
        // precede the `context.built` it follows under an advancing clock.
        let mut message = message.clone();
        message.created_at = deps.clock.now();
        journal
            .append(SessionEvent::Message(message))
            .map_err(CommitError::Snapshot)?;
    }
    if let Some(event) = prefix_event
        && journal.append(event).is_err()
    {
        deps.log_line("context.prefix_changed append failed".to_string());
    }
    if let Some(event) = warning_event
        && journal.append(event).is_err()
    {
        deps.log_line("context.prefix_changed_warning append failed".to_string());
    }
    Ok(())
}

/// Map a pre-call build failure to the catalog code `turn.end` carries.
fn prepare_error_code(error: &PrepareError) -> ErrorCode {
    match error {
        PrepareError::Config => ErrorCode::ConfigInvalid,
        PrepareError::Context(error) => build_error_code(error),
        PrepareError::History => ErrorCode::InternalError,
        PrepareError::Project | PrepareError::SnapshotMessage | PrepareError::SystemMessage => {
            ErrorCode::InternalError
        }
    }
}

/// How the drain loop stopped.
#[allow(clippy::large_enum_variant)] // The provider Completion is the only terminal value and is consumed immediately.
enum Termination {
    /// The provider returned a result.
    Completed(Result<Completion, ProviderError>),
    /// The turn was cancelled; the provider future was dropped.
    Cancelled,
}

/// Writes one model call's retry summary, logging a failed append.
fn append_provider_retry(
    journal: &mut Journal<'_>,
    deps: &Host<'_>,
    turn_id: TurnId,
    attempts: u32,
    message: String,
) {
    let payload = ProviderRetryPayload { attempts, message };
    let payload = match serde_json::to_value(payload) {
        Ok(value) => value,
        Err(error) => {
            deps.log_line(format!(
                "provider.retry serialize failed turn={turn_id} error={error}"
            ));
            return;
        }
    };
    let event = SessionEvent::Custom {
        kind: PROVIDER_RETRY_KIND.into(),
        payload,
        display: true,
    };
    if let Err(error) = journal.append(event) {
        deps.log_line(format!(
            "provider.retry append failed turn={turn_id} error={error}"
        ));
    }
}

/// Runs one provider attempt and drains its stream into the sink.
///
/// Every attempt owns its sink, so a retry never inherits the fragments of the
/// call that overflowed. The wall time is measured around the await so the
/// checkpoint-d budget check can bill it against the wall limit.
async fn stream_completion(
    deps: &Host<'_>,
    session_id: SessionId,
    turn_id: TurnId,
    assistant_id: MessageId,
    model_request: CompletionRequest,
    remaining_wall: u64,
    token: &CancelToken,
) -> (
    Termination,
    TurnSink,
    u64,
    Option<crate::retry::RetrySummary>,
) {
    let retries = crate::retry::RetryAccumulator::new();
    let sink = TurnSink::new(token.clone());
    let call_limits = Limits::new(remaining_wall, MAX_STREAM_OUTPUT_BYTES);
    let call_ctx =
        CallCtx::new(Some(turn_id), None, &call_limits, token).with_retry_recorder(&retries);
    let call_started = deps.clock.now();
    // The pinned future borrows the sink, so it is confined to this block and
    // dropped before the sink is returned.
    let termination = {
        let provider_call = deps.provider.complete(model_request, &sink, &call_ctx);
        tokio::pin!(provider_call);

        let mut ticker = tokio::time::interval(Duration::from_millis(DELTA_FLUSH_MS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let emit = |frame: DeltaFrame| {
            deps.notifier.delta(&DeltaNotice {
                session_id,
                turn_id,
                message_id: assistant_id,
                revision: frame.revision,
                offset: frame.offset,
                text: frame.text,
                created_at: deps.clock.now(),
            });
        };

        let termination = loop {
            tokio::select! {
                result = &mut provider_call => break Termination::Completed(result),
                () = token.cancelled() => {
                    // Dropping the provider future is the cancellation. Closing
                    // the sink first stops any push still in flight; nothing is
                    // framed after the close.
                    sink.close_cancelled();
                    break Termination::Cancelled;
                }
                () = sink.changed() => {
                    if sink.pending_bytes() >= DELTA_FLUSH_BYTES
                        && let Some(frame) = sink.take_frame() {
                            emit(frame);
                        }
                }
                _ = ticker.tick() => {
                    if let Some(frame) = sink.take_frame() {
                        emit(frame);
                    }
                }
            }
        };
        // A frame still pending when the provider returned is always delivered.
        // A cancelled turn frames nothing past the close.
        if matches!(termination, Termination::Completed(_))
            && let Some(frame) = sink.take_frame()
        {
            emit(frame);
        }

        termination
    };
    let call_wall_ms = elapsed_wall_ms(deps.clock.now(), call_started);
    (termination, sink, call_wall_ms, retries.summary())
}

/// The output ceiling for one model call, with a zero limit meaning "no turn
/// limit" (spec 38 rule 13, p59).
///
/// An absent `BudgetOverride` freezes [`Budget::default`], and the metering
/// layer reads its zeros as "no limit". The call is still bounded by the
/// model's own limit; only an explicit non-zero limit can exhaust the turn
/// budget before the provider runs.
fn turn_output_cap(limits: &Budget, used_tokens_out: u64, model_max_output_tokens: u32) -> u64 {
    if limits.tokens_out == 0 {
        u64::from(model_max_output_tokens)
    } else {
        output_cap(limits.tokens_out, used_tokens_out, model_max_output_tokens)
    }
}

/// The remaining wall clock, with a zero limit meaning "no turn-level limit".
///
/// [`u64::MAX`] leaves the provider's own configured timeouts to bound the
/// call, which is what [`Limits`] already does by taking the smaller value.
fn turn_remaining_wall_ms(limit_ms: u64, used_ms: u64) -> u64 {
    if limit_ms == 0 {
        u64::MAX
    } else {
        remaining_wall_ms(limit_ms, used_ms)
    }
}

/// The usage one completion contributes, estimating when unreported.
///
/// Shared by the success path and every tail that closes after the provider
/// returned, so both report the same shape. `wall_ms` is the wall time the
/// call consumed, billed against the turn's wall limit at checkpoint d.
pub fn completion_usage(
    completion: &Completion,
    estimated_input_tokens: u64,
    wall_ms: u64,
) -> TurnUsage {
    let mut usage = if completion.usage == Usage::default() {
        let text = request::message_text(&completion.message);
        TurnUsage {
            budget: Budget {
                tokens_in: estimated_input_tokens,
                tokens_out: u64::try_from(estimate_tokens(&text)).unwrap_or(u64::MAX),
                ..Budget::default()
            },
            cache_read_tokens: None,
            cache_write_tokens: None,
            reasoning_tokens: None,
            attempts: 1,
            estimated: true,
        }
    } else {
        turn_usage(completion.usage, false)
    };
    usage.budget.wall_time_ms = wall_ms;
    usage
}

/// The `turn.end` attribution of the highest-ranked cause, if any.
///
/// `BudgetExceeded` keeps its own reason and error code; every other cause
/// closes as `Cancelled` with no error code. `None` means no cause was raised,
/// so the caller picks its own default.
fn abort_tail(abort: &AbortCell) -> Option<(TurnEndReason, Option<ErrorCode>)> {
    abort.cause().map(|cause| {
        let reason = cause.end_reason();
        let error_code = match cause {
            AbortCause::BudgetExceeded => Some(ErrorCode::BudgetExceeded),
            _ => None,
        };
        (reason, error_code)
    })
}

/// The `turn.end.abort_cause` projection of one closing turn.
///
/// The wire field is written only where the write-side invariant allows it:
/// `completed`, `failed`, and `forked` never carry a trigger, an over-budget
/// close carries only `budget_exceeded`, and a cancelled turn carries one of
/// the three cancellation causes. A cause that does not match its reason is
/// dropped rather than rewritten.
fn abort_cause_field(reason: TurnEndReason, cause: Option<AbortCause>) -> Option<AbortCauseView> {
    match (reason, cause) {
        (TurnEndReason::BudgetExceeded, Some(AbortCause::BudgetExceeded)) => {
            Some(AbortCauseView::BudgetExceeded)
        }
        (TurnEndReason::Cancelled, Some(AbortCause::UserCancel)) => {
            Some(AbortCauseView::UserCancel)
        }
        (TurnEndReason::Cancelled, Some(AbortCause::Estop)) => Some(AbortCauseView::Estop),
        (TurnEndReason::Cancelled, Some(AbortCause::Shutdown)) => Some(AbortCauseView::Shutdown),
        _ => None,
    }
}

/// The estimated usage of a turn that closed without a completion.
///
/// Input tokens come from the request estimate and output tokens from the
/// visible sink text, so a cancelled or errored turn still reports the bytes it
/// actually produced. `estimated` is always true; `wall_ms` is the wall time
/// the call consumed before it was interrupted, billed against the turn's wall
/// limit.
fn interrupted_usage(sink: &TurnSink, estimated_input_tokens: u64, wall_ms: u64) -> TurnUsage {
    let tokens_out = u64::try_from(estimate_tokens(&sink.visible_text())).unwrap_or(u64::MAX);
    TurnUsage {
        budget: Budget {
            tokens_in: estimated_input_tokens,
            tokens_out,
            wall_time_ms: wall_ms,
            ..Budget::default()
        },
        cache_read_tokens: None,
        cache_write_tokens: None,
        reasoning_tokens: None,
        attempts: 0,
        estimated: true,
    }
}

/// Records one interrupted turn's estimated usage.
fn record_interrupted_usage(deps: &Host<'_>, turn_id: TurnId, usage: TurnUsage) {
    deps.meter.record(turn_id, &usage);
}

fn budget_hit(
    deps: &Host<'_>,
    limits: &Budget,
    current: &TurnUsage,
    session: &SessionUsage,
) -> Option<&'static str> {
    exceeded_dimension(limits, &current.budget)
        .map(BudgetDimension::as_str)
        .or_else(|| {
            session
                .exceeded(&deps.session_budget)
                .map(SessionBudgetDimension::as_str)
        })
}

/// Reads committed usage and incorporates the current uncommitted turn once.
fn session_checkpoint(
    deps: &Host<'_>,
    session: SessionId,
    seq: u64,
    current: &TurnUsage,
) -> SessionUsage {
    if !session_limit_active(&deps.session_budget) {
        return SessionUsage::default();
    }
    let view = deps.session_meter.usage(session).plus_turn(current);
    emit_session_warnings(deps, session, seq, &view, deps.clock.now());
    view
}

/// Evaluate the final committed total after `turn.end` is durable.
fn warn_final(deps: &Host<'_>, session: SessionId, seq: u64, created_at: Timestamp) {
    if !session_limit_active(&deps.session_budget) {
        return;
    }
    emit_session_warnings(
        deps,
        session,
        seq,
        &deps.session_meter.usage(session),
        created_at,
    );
}

/// Evaluate every alertable Session dimension and send the ones the tracker
/// allows. The warning names `seq`, the last durable event at the call site.
fn emit_session_warnings(
    deps: &Host<'_>,
    session: SessionId,
    seq: u64,
    usage: &SessionUsage,
    created_at: Timestamp,
) {
    for dimension in SessionBudgetDimension::ALERTABLE {
        let limit = dimension.limit(&deps.session_budget);
        let used = dimension.used(usage);
        deps.notifier
            .session_warning(session, seq, created_at, dimension, used, limit);
    }
}

/// The wall time elapsed between two instants, saturating at zero.
///
/// A clock that reads backwards yields zero rather than a negative duration.
/// `saturating_sub` already bounds the delta at zero, so the cast never wraps.
fn elapsed_wall_ms(now: Timestamp, started: Timestamp) -> u64 {
    now.as_millis().saturating_sub(started.as_millis()) as u64
}

/// The parameterized parts of a budget close: what to log and what each
/// branch writes.
struct BudgetClose {
    /// The checkpoint name in the log.
    checkpoint: &'static str,
    /// The trigger name for the log: a budget dimension at checkpoints a and d,
    /// or `cap`/`wall` at checkpoint b where the output cap or remaining wall
    /// hit zero without an explicit budget hit.
    dimension: &'static str,
    /// The output cap at checkpoint b, logged for diagnosis; absent elsewhere.
    cap: Option<u64>,
    /// The remaining wall clock at checkpoint b, logged for diagnosis; absent
    /// elsewhere.
    remaining_wall: Option<u64>,
    /// The assistant payload an `Estop`/`Shutdown` close writes.
    interrupted: Assistant,
    /// The assistant payload and finish reason a budget close writes.
    exceeded: Assistant,
    finish_reason: Option<FinishReasonView>,
}

/// Closes the turn on a budget hit, respecting cause rank.
///
/// An `Estop` or `Shutdown` cause (rank above budget) keeps its own tail with
/// `interrupted` as the assistant payload; otherwise the budget hit is raised
/// and the turn closes as `BudgetExceeded` with `exceeded` as the assistant
/// payload and `finish_reason`.
fn close_budget_checkpoint(
    journal: &mut Journal<'_>,
    deps: &Host<'_>,
    session_id: SessionId,
    turn_id: TurnId,
    close: BudgetClose,
) -> Result<TurnOutcome, TurnError> {
    let BudgetClose {
        checkpoint,
        dimension,
        cap,
        remaining_wall,
        interrupted,
        exceeded,
        finish_reason,
    } = close;
    match deps.abort.cause() {
        Some(AbortCause::Estop) | Some(AbortCause::Shutdown) => {
            let (reason, error_code) = abort_tail(deps.abort).expect("a cause is set");
            close_turn(
                journal,
                deps,
                session_id,
                turn_id,
                Tail {
                    reason,
                    error_code,
                    finish_reason: None,
                    assistant: interrupted,
                },
            )
        }
        _ => {
            deps.abort.raise(AbortCause::BudgetExceeded);
            let mut line =
                format!("turn.budget_exceeded checkpoint={checkpoint} dimension={dimension}");
            if let Some(cap) = cap {
                line.push_str(&format!(" cap={cap}"));
            }
            if let Some(remaining_wall) = remaining_wall {
                line.push_str(&format!(" remaining_wall={remaining_wall}"));
            }
            deps.log_line(line);
            close_turn(
                journal,
                deps,
                session_id,
                turn_id,
                Tail {
                    reason: TurnEndReason::BudgetExceeded,
                    error_code: Some(ErrorCode::BudgetExceeded),
                    finish_reason,
                    assistant: exceeded,
                },
            )
        }
    }
}

/// The assistant message a tail writes, if any.
enum Assistant {
    /// No assistant message is written.
    None,
    /// The provider's complete message.
    Full(SessionMessage),
    /// What arrived before the failure; `None` when nothing arrived.
    Partial(Option<SessionMessage>),
}

/// Everything that distinguishes one closed turn from another.
struct Tail {
    reason: TurnEndReason,
    error_code: Option<ErrorCode>,
    finish_reason: Option<FinishReasonView>,
    assistant: Assistant,
}

/// The partial-assistant tail of a failed or cancelled turn.
///
/// A rejection is logged and treated as "nothing arrived": the turn still
/// closes, but the diagnostic says the accumulated text was not representable.
fn partial_tail(
    sink: &TurnSink,
    assistant_id: MessageId,
    created_at: Timestamp,
    deps: &Host<'_>,
    turn_id: TurnId,
) -> Assistant {
    match partial_message(sink, assistant_id, created_at) {
        Ok(message) => Assistant::Partial(message),
        Err(error) => {
            deps.log_line(format!(
                "turn.partial_message_invalid turn={turn_id} error={error}"
            ));
            Assistant::Partial(None)
        }
    }
}

/// Maps a failed build to the catalog code `turn.end` attributes it to.
fn build_error_code(error: &TurnContextError) -> ErrorCode {
    match error {
        TurnContextError::ContextBudget(
            ContextBudgetError::ContextBudgetTooSmall(_) | ContextBudgetError::HistoryOverflow(_),
        ) => ErrorCode::ContextBudgetTooSmall,
        TurnContextError::ContextBudget(ContextBudgetError::ConfigInvalid { .. })
        | TurnContextError::ContextBudget(ContextBudgetError::Build(
            ContextBuildError::MissingBasePrompt,
        ))
        | TurnContextError::ContextBuild(ContextBuildError::MissingBasePrompt)
        | TurnContextError::PromptUpdateUnsupported => ErrorCode::ConfigInvalid,
        _ => ErrorCode::InternalError,
    }
}

/// Maps a storage failure to the catalog code `turn.end` attributes it to.
fn storage_error_code(error: &StorageError) -> ErrorCode {
    match error {
        StorageError::StorageFull { .. } => ErrorCode::StorageFull,
        StorageError::EventLogGap { .. } => ErrorCode::EventLogGap,
        _ => ErrorCode::InternalError,
    }
}

/// The assistant message a failure persists from whatever text arrived.
fn partial_message(
    sink: &TurnSink,
    assistant_id: MessageId,
    created_at: Timestamp,
) -> Result<Option<SessionMessage>, TurnError> {
    let reasoning = sink.reasoning_text();
    let visible = sink.visible_text();
    if reasoning.is_empty() && visible.is_empty() {
        return Ok(None);
    }
    let mut content = Vec::with_capacity(2);
    if !reasoning.is_empty() {
        // Capture widens with spec 173 §4.2; no signature streams yet.
        content.push(ContentBlock::Reasoning {
            text: reasoning,
            signature: None,
        });
    }
    if !visible.is_empty() {
        content.push(ContentBlock::Text { text: visible });
    }
    SessionMessage::new(
        assistant_id,
        MessageRole::Assistant,
        content,
        MessageSource {
            producer: "kernel:interrupted".to_owned(),
            form: None,
        },
        None,
        true,
        created_at,
    )
    .map(Some)
    .map_err(|_| TurnError::Precondition("the partial assistant message is not valid"))
}

/// Closes the turn as `failed` with `error_code` and no assistant message.
fn close_failed(
    journal: &mut Journal<'_>,
    deps: &Host<'_>,
    session_id: SessionId,
    turn_id: TurnId,
    error_code: ErrorCode,
) -> Result<TurnOutcome, TurnError> {
    close_turn(
        journal,
        deps,
        session_id,
        turn_id,
        Tail {
            reason: TurnEndReason::Failed,
            error_code: Some(error_code),
            finish_reason: None,
            assistant: Assistant::None,
        },
    )
}

/// Closes an interrupted turn with whatever partial text arrived.
///
/// The caller records the turn's usage first: the estimated usage at the
/// pre-call and provider-error sites, or nothing on the post-success path
/// where the completion usage is already metered. This helper only picks the
/// reason, error code, and partial assistant message.
fn close_interrupted(
    journal: &mut Journal<'_>,
    deps: &Host<'_>,
    session_id: SessionId,
    turn_id: TurnId,
    sink: &TurnSink,
    assistant_id: MessageId,
    tail: (TurnEndReason, Option<ErrorCode>),
) -> Result<TurnOutcome, TurnError> {
    let (reason, error_code) = tail;
    close_turn(
        journal,
        deps,
        session_id,
        turn_id,
        Tail {
            reason,
            error_code,
            finish_reason: None,
            assistant: partial_tail(sink, assistant_id, deps.clock.now(), deps, turn_id),
        },
    )
}

/// Writes the assistant message the tail names, then `turn.end`, the session
/// row, and the terminal notices.
///
/// The order is fixed (spec 38 §4 step 8): the message is durable before the
/// end that points at it, and `turn.end` is durable before any terminal notice.
/// An assistant write that fails is reported as `failed` + the storage code
/// with no `output_message_id`; a `turn.end` write that fails returns
/// [`TurnError::Storage`] and notifies nothing.
fn close_turn(
    journal: &mut Journal<'_>,
    deps: &Host<'_>,
    session_id: SessionId,
    turn_id: TurnId,
    tail: Tail,
) -> Result<TurnOutcome, TurnError> {
    // Every terminal path passes here, so the per-turn round and overflow
    // counters are cleared exactly once whether the turn completed, failed,
    // was cancelled, or hit a budget.
    deps.compaction.finish_turn(turn_id);

    let Tail {
        mut reason,
        mut error_code,
        mut finish_reason,
        assistant,
    } = tail;

    // Only a successful turn has a completion worth announcing; a partial
    // message is written but never completes.
    let mut message_event: Option<(AppendedEvent, MessageId)> = None;
    let mut output_message_id = None;
    match assistant {
        Assistant::None => {
            // A closing round writes no message of its own, so `turn.end`
            // points at the assistant message the last round appended.
            output_message_id = deps.progress.last_assistant();
        }
        Assistant::Full(message) => {
            let id = message.id;
            match journal.append(SessionEvent::Message(message)) {
                Ok(event) => {
                    message_event = Some((event, id));
                    output_message_id = Some(id);
                    deps.progress.set_last_assistant(id);
                }
                Err(error) => {
                    deps.log_line(format!(
                        "turn.append_failed stage=assistant turn={turn_id} error={error}"
                    ));
                    reason = TurnEndReason::Failed;
                    error_code = Some(storage_error_code(&error));
                    finish_reason = None;
                }
            }
        }
        Assistant::Partial(Some(message)) => {
            let id = message.id;
            match journal.append(SessionEvent::Message(message)) {
                Ok(_) => {
                    output_message_id = Some(id);
                    deps.progress.set_last_assistant(id);
                }
                Err(error) => {
                    deps.log_line(format!(
                        "turn.append_failed stage=partial turn={turn_id} error={error}"
                    ));
                    reason = TurnEndReason::Failed;
                    error_code = Some(storage_error_code(&error));
                    finish_reason = None;
                }
            }
        }
        Assistant::Partial(None) => {
            output_message_id = deps.progress.last_assistant();
        }
    }

    let usage = deps.meter.usage(turn_id);
    let abort_cause = abort_cause_field(reason, deps.abort.cause());
    let end_event = journal.append(SessionEvent::TurnEnd {
        turn_id,
        reason,
        output_message_id,
        finish_reason,
        usage: Some(usage.clone()),
        error_code,
        abort_cause,
    })?;
    if let Err(error) =
        deps.session
            .record_turn_end(session_id, turn_id, end_event.seq, end_event.created_at)
    {
        deps.log_line(format!(
            "turn.session_row_failed session={session_id} turn={turn_id} error={error}"
        ));
    }
    if !deps
        .session_meter
        .observe_turn_end(session_id, turn_id, &usage)
    {
        deps.log_line(format!(
            "session_meter.observe_failed session={session_id} turn={turn_id}"
        ));
    }
    warn_final(deps, session_id, end_event.seq, end_event.created_at);
    deps.log_line(format!(
        "turn.end session={session_id} turn={turn_id} reason={} code={} wall_ms={} tool_calls={} out_tokens={} continuations_length={} continuations_empty={} visible_chars={}",
        reason.as_str(),
        error_code.map_or("-", |code| code.as_str()),
        usage.budget.wall_time_ms,
        usage.budget.tool_calls,
        usage.budget.tokens_out,
        deps.progress.continuation_attempts(ContinuationCounter::Length),
        deps.progress.continuation_attempts(ContinuationCounter::Empty),
        deps.progress.visible_chars(),
    ));

    // Only a completed turn announces its message. A failed or over-budget
    // turn keeps the assistant message on the log but sends only
    // `turn.finished` (spec 38 §4 step 8).
    if reason == TurnEndReason::Completed
        && let Some((event, message_id)) = message_event
    {
        deps.notifier.message_completed(&MessageCompletedNotice {
            session_id,
            turn_id,
            message_id,
            seq: event.seq,
            created_at: event.created_at,
            usage: usage.clone(),
            finish_reason,
            context_tokens: deps.progress.last_context_tokens(),
        });
    }
    deps.notifier.turn_finished(&TurnFinishedNotice {
        session_id,
        turn_id,
        seq: end_event.seq,
        created_at: end_event.created_at,
        reason,
        usage: Some(usage.clone()),
        output_message_id,
        finish_reason,
        error_code,
    });

    Ok(TurnOutcome {
        turn_id,
        reason,
        output_message_id,
        finish_reason,
        usage,
        error_code,
    })
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::task::{Context, Poll, Waker};

    use rsia_extension::{CancelToken, DeltaSink};
    use rsia_protocol::{MessageId, Timestamp};

    use super::*;

    /// One pooled job that completes when the test sends its value.
    type TestJob = Pin<Box<dyn Future<Output = usize>>>;

    /// The test's end of the scripted jobs: one sender per job it admits.
    type JobSenders = Vec<Option<tokio::sync::oneshot::Sender<usize>>>;

    /// Polls `future` once with a no-op waker, so a test can observe the pool
    /// between two completions without spawning it.
    fn poll_once<F: Future + ?Sized>(future: Pin<&mut F>) -> Poll<F::Output> {
        let mut cx = Context::from_waker(Waker::noop());
        future.poll(&mut cx)
    }

    /// A controlled source of pooled jobs. Every `next` hands out the next
    /// job's completion channel and counts the admission; the shared counter
    /// stays readable while the pool owns the source.
    struct JobScript {
        receivers: VecDeque<tokio::sync::oneshot::Receiver<usize>>,
        admitted: Rc<Cell<usize>>,
    }

    impl JobScript {
        fn new(count: usize) -> (Self, JobSenders, Rc<Cell<usize>>) {
            let mut senders = Vec::with_capacity(count);
            let mut receivers = VecDeque::with_capacity(count);
            for _ in 0..count {
                let (sender, receiver) = tokio::sync::oneshot::channel();
                senders.push(Some(sender));
                receivers.push_back(receiver);
            }
            let admitted = Rc::new(Cell::new(0usize));
            (
                Self {
                    receivers,
                    admitted: Rc::clone(&admitted),
                },
                senders,
                admitted,
            )
        }

        fn next(&mut self) -> Option<(usize, TestJob)> {
            let receiver = self.receivers.pop_front()?;
            let slot = self.admitted.get();
            self.admitted.set(slot + 1);
            let job: TestJob =
                Box::pin(async move { receiver.await.expect("the test sends the outcome") });
            Some((slot, job))
        }
    }

    /// Completes one pooled job out of order.
    fn complete(senders: &mut JobSenders, index: usize, value: usize) {
        senders[index]
            .take()
            .expect("each sender completes one job")
            .send(value)
            .expect("the pool still holds the receiver");
    }

    /// A source of jobs that complete on their first poll.
    fn ready_jobs(count: usize) -> impl FnMut() -> Option<(usize, TestJob)> {
        let mut next_slot = 0usize;
        move || {
            if next_slot >= count {
                return None;
            }
            let slot = next_slot;
            next_slot += 1;
            let job: TestJob = Box::pin(async move { slot });
            Some((slot, job))
        }
    }

    #[tokio::test]
    async fn two_calls_overlap_and_a_freed_slot_refills_in_model_order() {
        let (mut script, mut senders, admitted) = JobScript::new(3);
        let committed = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&committed);
        let pool = drive_concurrent_pool(
            2,
            || script.next(),
            move |slot, value| {
                sink.borrow_mut().push((slot, value));
                Ok(())
            },
            |_: &usize| false,
        );
        tokio::pin!(pool);

        assert!(poll_once(pool.as_mut()).is_pending());
        assert_eq!(admitted.get(), 2, "the third call waits for a slot");
        assert!(committed.borrow().is_empty());

        complete(&mut senders, 1, 11);
        assert!(poll_once(pool.as_mut()).is_pending());
        assert!(
            committed.borrow().is_empty(),
            "no commit before the prefix is ready"
        );
        assert_eq!(admitted.get(), 3, "the freed slot refills in model order");

        complete(&mut senders, 0, 10);
        assert!(poll_once(pool.as_mut()).is_pending());
        assert_eq!(*committed.borrow(), vec![(0, 10), (1, 11)]);

        complete(&mut senders, 2, 12);
        assert!(matches!(poll_once(pool.as_mut()), Poll::Ready(Ok(()))));
        assert_eq!(*committed.borrow(), vec![(0, 10), (1, 11), (2, 12)]);
    }

    #[tokio::test]
    async fn a_limit_of_one_or_less_runs_every_call_in_model_order() {
        for limit in [1usize, 0] {
            let trace = Rc::new(RefCell::new(Vec::new()));
            let mut next = ready_jobs(3);
            let recorded = Rc::clone(&trace);
            let pool = drive_concurrent_pool(
                limit,
                || {
                    let (slot, job) = next()?;
                    recorded.borrow_mut().push(format!("admit {slot}"));
                    Some((slot, job))
                },
                {
                    let recorded = Rc::clone(&trace);
                    move |slot, value| {
                        recorded.borrow_mut().push(format!("commit {slot}"));
                        assert_eq!(slot, value);
                        Ok(())
                    }
                },
                |_: &usize| false,
            );
            assert!(matches!(pool.await, Ok(())));
            assert_eq!(
                *trace.borrow(),
                [
                    "admit 0", "commit 0", "admit 1", "commit 1", "admit 2", "commit 2"
                ],
                "a bound of {limit} still makes progress one call at a time"
            );
        }
    }

    #[tokio::test]
    async fn out_of_order_completion_commits_in_model_order() {
        let (mut script, mut senders, admitted) = JobScript::new(3);
        let committed = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&committed);
        let pool = drive_concurrent_pool(
            2,
            || script.next(),
            move |slot, value| {
                sink.borrow_mut().push((slot, value));
                Ok(())
            },
            |_: &usize| false,
        );
        tokio::pin!(pool);

        assert!(poll_once(pool.as_mut()).is_pending());
        complete(&mut senders, 1, 11);
        assert!(poll_once(pool.as_mut()).is_pending());
        complete(&mut senders, 2, 12);
        assert!(poll_once(pool.as_mut()).is_pending());
        assert_eq!(admitted.get(), 3);
        assert!(
            committed.borrow().is_empty(),
            "the second and third completions wait for the first"
        );

        complete(&mut senders, 0, 10);
        assert!(matches!(poll_once(pool.as_mut()), Poll::Ready(Ok(()))));
        assert_eq!(*committed.borrow(), vec![(0, 10), (1, 11), (2, 12)]);
    }

    #[tokio::test]
    async fn a_stop_predicate_ends_refill_and_drains_started_calls() {
        let (mut script, mut senders, admitted) = JobScript::new(3);
        let committed = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&committed);
        let pool = drive_concurrent_pool(
            2,
            || script.next(),
            move |slot, value| {
                sink.borrow_mut().push((slot, value));
                Ok(())
            },
            |value: &usize| *value == 99,
        );
        tokio::pin!(pool);

        assert!(poll_once(pool.as_mut()).is_pending());
        assert_eq!(admitted.get(), 2);
        complete(&mut senders, 1, 99);
        assert!(poll_once(pool.as_mut()).is_pending());
        assert_eq!(
            admitted.get(),
            2,
            "a budget refusal stops refilling even before the prefix commits"
        );
        assert!(committed.borrow().is_empty());

        complete(&mut senders, 0, 10);
        assert!(matches!(poll_once(pool.as_mut()), Poll::Ready(Ok(()))));
        assert_eq!(*committed.borrow(), vec![(0, 10), (1, 99)]);
    }

    #[tokio::test]
    async fn a_segment_that_stops_filling_drains_in_model_order() {
        let (mut script, mut senders, admitted) = JobScript::new(2);
        let committed = Rc::new(RefCell::new(Vec::new()));
        let sink = Rc::clone(&committed);
        let pool = drive_concurrent_pool(
            4,
            || script.next(),
            move |slot, value| {
                sink.borrow_mut().push((slot, value));
                Ok(())
            },
            |_: &usize| false,
        );
        tokio::pin!(pool);

        assert!(poll_once(pool.as_mut()).is_pending());
        assert_eq!(admitted.get(), 2, "the exhausted source stops filling");
        complete(&mut senders, 1, 11);
        assert!(poll_once(pool.as_mut()).is_pending());
        assert!(committed.borrow().is_empty());

        complete(&mut senders, 0, 10);
        assert!(matches!(poll_once(pool.as_mut()), Poll::Ready(Ok(()))));
        assert_eq!(*committed.borrow(), vec![(0, 10), (1, 11)]);
    }

    #[test]
    fn an_abort_cause_is_projected_only_where_the_write_side_allows_it() {
        use AbortCause as C;
        use TurnEndReason as R;
        let field = abort_cause_field;
        assert_eq!(field(R::Completed, Some(C::Estop)), None);
        assert_eq!(field(R::Failed, Some(C::UserCancel)), None);
        assert_eq!(field(R::Forked, Some(C::Shutdown)), None);
        assert_eq!(
            field(R::BudgetExceeded, Some(C::BudgetExceeded)),
            Some(AbortCauseView::BudgetExceeded)
        );
        assert_eq!(field(R::BudgetExceeded, None), None);
        assert_eq!(
            field(R::Cancelled, Some(C::UserCancel)),
            Some(AbortCauseView::UserCancel)
        );
        assert_eq!(
            field(R::Cancelled, Some(C::Estop)),
            Some(AbortCauseView::Estop)
        );
        assert_eq!(
            field(R::Cancelled, Some(C::Shutdown)),
            Some(AbortCauseView::Shutdown)
        );
        assert_eq!(field(R::Cancelled, None), None);
        assert_eq!(field(R::Cancelled, Some(C::BudgetExceeded)), None);
    }

    #[test]
    fn a_zero_round_limit_is_unlimited() {
        assert!(!tool_rounds_exhausted(0, 0));
        assert!(!tool_rounds_exhausted(u32::MAX, 0));
    }

    #[test]
    fn a_nonzero_round_limit_stops_at_the_boundary() {
        assert!(!tool_rounds_exhausted(2, 3));
        assert!(tool_rounds_exhausted(3, 3));
        assert!(tool_rounds_exhausted(4, 3));
    }

    #[test]
    fn a_zero_turn_budget_uses_the_model_cap() {
        assert_eq!(turn_output_cap(&Budget::default(), 10_000, 65_536), 65_536);
        assert_eq!(turn_output_cap(&Budget::default(), 10_000, 4_096), 4_096);
    }

    #[test]
    fn a_nonzero_turn_budget_caps_at_the_remaining_budget() {
        let limits = Budget {
            tokens_out: 20_000,
            ..Budget::default()
        };
        assert_eq!(turn_output_cap(&limits, 0, 65_536), 20_000);
        assert_eq!(turn_output_cap(&limits, 20_000, 65_536), 0);
    }

    fn sink() -> TurnSink {
        TurnSink::new(CancelToken::new())
    }

    #[test]
    fn an_empty_sink_has_no_partial_message() {
        let message = partial_message(&sink(), MessageId::new(), Timestamp::from_millis(0))
            .expect("the partial helper does not fail");
        assert!(message.is_none());
    }

    #[test]
    fn a_partial_message_carries_reasoning_first_and_is_marked_interrupted() {
        let sink = sink();
        sink.reasoning("thinking").expect("the sink is open");
        sink.text("answer").expect("the sink is open");

        let message = partial_message(&sink, MessageId::new(), Timestamp::from_millis(7))
            .expect("the partial helper does not fail")
            .expect("text was streamed");

        assert!(message.is_error);
        assert_eq!(message.source.producer, "kernel:interrupted");
        assert_eq!(message.created_at, Timestamp::from_millis(7));
        assert_eq!(
            message.content,
            vec![
                ContentBlock::Reasoning {
                    text: "thinking".into(),
                    signature: None,
                },
                ContentBlock::Text {
                    text: "answer".into()
                },
            ]
        );
    }
}
