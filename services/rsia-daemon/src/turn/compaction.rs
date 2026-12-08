//! The compaction service: single flight, boundary selection, the summary
//! commit, idempotency, and the audit copy (spec 65 §§4-7).
//!
//! A compaction is one durable `Compaction` event. The service re-reads the
//! log after summarization and refuses to write a boundary that no longer
//! matches what it selected, so a `Reset`, `Rewind`, new message, or another
//! compaction cannot be folded behind the caller's back. The summary call
//! itself is one model call in Task 8; this module owns the rule path and the
//! commit protocol both paths share.
//!
//! Every method takes the log and the turn's journal from the caller, so the
//! service owns no session state beyond the in-flight set and the per-turn
//! round counter.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rsia_core::context::budget::HistoryPolicy;
use rsia_core::context::compaction::{
    BoundaryError, CompactionError, CompactionPolicy, CompactionResult, RuleSummaryInput,
    SummarizerKind, SummaryLimits, Trigger, TriggerPoint, assemble_model_summary,
    build_summary_instruction, goal_body, latest_summary, merge_user_messages, redact_summary,
    rule_summary, select_boundary, select_summary_messages, strip_stale_todo_sections,
    summary_hash, validate_summary,
};
use rsia_core::context::estimate_tokens;
use rsia_core::context::goal::{GoalAnchor, substantive_user_texts};
use rsia_core::context::turn_context::{
    TurnBuild, history_entries, todo_write_visible, tool_policy_hash,
};
use rsia_core::surface::{Surface, project};
use rsia_core::todo::{active_only, is_todo_follow_up_producer, project_todos};
use rsia_core::turn::MAX_STREAM_OUTPUT_BYTES;
use rsia_core::turn::{AbortCause, AbortCell};
use rsia_core::turn::{Clock, IdSource, Meter, SessionMeter};
use rsia_extension::{
    CallCtx, Completion, CompletionRequest, DeltaSink, Limits, Provider, SegmentKind, SinkClosed,
    SnapshotInput, ToolCallDelta,
};
use rsia_protocol::{
    Budget, ContentBlock, Event, EventId, MessageRole, MessageSource, PromptRole, SessionEvent,
    SessionId, SessionMessage, TurnId, TurnUsage,
};
use rsia_runtime::{TurnEventSink, TurnLog, TurnSessionStore};

use crate::sync::lock;

use rsia_runtime::{completion_usage, read_pages, request};

/// Everything the compaction service needs from one turn.
pub struct CompactionDeps<'a> {
    /// Log reads.
    pub events: &'a dyn TurnSessionStore,
    /// Durable event append.
    pub sink: &'a dyn TurnEventSink,
    /// Per-turn usage.
    pub meter: &'a dyn Meter,
    /// Session limits and committed usage for a model summary.
    pub session_budget: Option<(Budget, &'a dyn SessionMeter)>,
    /// The provider used for the summary call.
    pub provider: &'a dyn Provider,
    /// The turn's abort cell.
    pub abort: &'a AbortCell,
    /// The turn's time source.
    pub clock: &'a dyn Clock,
    /// The turn's id source.
    pub ids: &'a dyn IdSource,
    /// Diagnostics.
    pub log: &'a dyn TurnLog,
    /// Blob reads for inlining text attachments.
    pub blobs: &'a dyn rsia_runtime::BlobReader,
}

/// The `Custom.kind` of the compaction audit event.
pub const AUDIT_KIND: &str = "compaction.call";

/// The reason recorded when the audit event itself cannot be written.
const AUDIT_FAILED: &str = "compaction.audit_failed";

/// A seam the daemon uses to drop a provider session's continuation cursor,
/// prefix cache, and tool-selection cache after a compaction (spec 65 rule 6).
pub trait ProviderSessionInvalidator: Send + Sync {
    /// Invalidate every cached continuation for `session`.
    fn invalidate(&self, session: SessionId);
}

/// The invalidator used until a provider exposes session cursors.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopInvalidator;

impl ProviderSessionInvalidator for NoopInvalidator {
    fn invalidate(&self, _session: SessionId) {}
}

/// What one `compact` call did.
#[derive(Debug, Clone, PartialEq)]
pub enum CompactionOutcome {
    /// The service wrote a new `Compaction` event.
    Written(CompactionResult),
    /// The requested boundary was already applied; nothing was written.
    AlreadyApplied(CompactionResult),
    /// The attempt was a safe no-op, and the caller should fall back to
    /// truncation.
    Skipped(CompactionError),
}

/// Holds one session's single-flight slot until dropped.
pub struct CompactionFlightGuard<'a> {
    service: &'a CompactionService,
    session: SessionId,
}

impl std::fmt::Debug for CompactionFlightGuard<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CompactionFlightGuard")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl Drop for CompactionFlightGuard<'_> {
    fn drop(&mut self) {
        lock(&self.service.flight).remove(&self.session);
    }
}

/// The compaction service shared by every turn in the process.
///
/// `flight` is the single-flight set, `rounds` the per-turn counter that
/// `max_rounds` bounds, and `overflow` the per-turn mark that an overflow
/// recovery already happened. `finish_turn` clears both per-turn maps.
pub struct CompactionService {
    policy: CompactionPolicy,
    invalidator: Arc<dyn ProviderSessionInvalidator>,
    flight: Mutex<HashSet<SessionId>>,
    rounds: Mutex<HashMap<TurnId, u8>>,
    overflow: Mutex<HashSet<TurnId>>,
}

impl CompactionService {
    /// A service with `policy` and an invalidation seam.
    #[must_use]
    pub fn new(policy: CompactionPolicy, invalidator: Arc<dyn ProviderSessionInvalidator>) -> Self {
        Self {
            policy,
            invalidator,
            flight: Mutex::new(HashSet::new()),
            rounds: Mutex::new(HashMap::new()),
            overflow: Mutex::new(HashSet::new()),
        }
    }

    /// The policy every caller reads, including the trigger threshold.
    #[must_use]
    pub fn policy(&self) -> &CompactionPolicy {
        &self.policy
    }

    /// Clear the per-turn round and overflow state at every terminal path.
    pub fn finish_turn(&self, turn_id: TurnId) {
        lock(&self.rounds).remove(&turn_id);
        lock(&self.overflow).remove(&turn_id);
    }

    /// Claim this turn's single overflow recovery.
    ///
    /// The atomic test-and-set returns `true` for the first caller in a turn
    /// and `false` for every later one, so a second `ContextOverflow` cannot
    /// start another compaction. [`finish_turn`](Self::finish_turn) clears the
    /// mark at every terminal path.
    pub fn claim_overflow(&self, turn_id: TurnId) -> bool {
        lock(&self.overflow).insert(turn_id)
    }

    /// Take the single-flight slot for `session`.
    ///
    /// # Errors
    ///
    /// Returns [`CompactionError::Conflict`] when another compaction for the
    /// same session is in flight. There is no queueing.
    pub fn begin(&self, session: SessionId) -> Result<CompactionFlightGuard<'_>, CompactionError> {
        if lock(&self.flight).insert(session) {
            Ok(CompactionFlightGuard {
                service: self,
                session,
            })
        } else {
            Err(CompactionError::Conflict)
        }
    }

    /// Compact one session at `trigger_point`.
    ///
    /// The caller supplies the pre-compaction estimate and the p35 effective
    /// total, because both come from the budgeted build that triggered this
    /// attempt. The service re-reads the log before committing.
    ///
    /// # Errors
    ///
    /// Returns a [`CompactionError`] when the attempt conflicts with an
    /// intervening change, exceeds the turn's round limit, cannot write the
    /// event, or the configuration/provider fails. A safe no-op returns
    /// [`CompactionOutcome::Skipped`] instead.
    #[allow(clippy::too_many_arguments)]
    pub async fn compact(
        &self,
        deps: &CompactionDeps<'_>,
        build: &TurnBuild,
        trigger: Trigger,
        _trigger_point: TriggerPoint,
        tokens_before: u64,
        effective_total: u64,
        cap: u32,
        goal: Option<&GoalAnchor>,
    ) -> Result<CompactionOutcome, CompactionError> {
        let session = build.context.session_id();
        let turn_id = build.context.turn_id();
        let _flight = self.begin(session)?;
        if let Err(error) = self.ensure_round(turn_id) {
            return Ok(CompactionOutcome::Skipped(error));
        }

        // One retry: the first mismatch re-selects against the new log, the
        // second is a conflict and writes nothing.
        for attempt in 0..2 {
            let events = read_events(deps, session)?;
            let surface = project(&events).map_err(|_| CompactionError::WriteFailed)?;

            // The cut only moves forward, so a fresh selection can never
            // reproduce an applied boundary: the latest compaction is already
            // applied whenever no content-changing event follows it.
            if let Some(existing) = latest_compaction(&events)
                && !has_change_after(&events, existing.seq)
                && let Some(result) = result_from_event(existing)
            {
                return Ok(CompactionOutcome::AlreadyApplied(result));
            }

            // Recompute the estimate from the freshly read log: after a
            // reselect the caller's pre-change estimate is stale.
            let tokens_before = current_tokens(build, &events, &surface, cap, deps.blobs)
                .unwrap_or_else(|| {
                    deps.log.line(&format!(
                        "turn.compaction_tokens_before_unavailable session={session} turn={turn_id}"
                    ));
                    tokens_before
                });

            let snapshot = SelectionSnapshot {
                cut: surface.projected_from_seq,
                last_event_id: events.last().map(|event| event.id),
            };

            let started = Instant::now();
            let selection = match self
                .select(
                    deps,
                    build,
                    &events,
                    &surface,
                    tokens_before,
                    effective_total,
                    cap,
                    goal,
                )
                .await
            {
                Ok(selection) => selection,
                Err(SelectionError::Skipped(error)) => {
                    return Ok(CompactionOutcome::Skipped(error));
                }
                Err(SelectionError::Fatal(error)) => return Err(error),
            };
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

            // Revalidate the state the boundary was selected from.
            let current = read_events(deps, session)?;
            let current_surface = project(&current).map_err(|_| CompactionError::WriteFailed)?;
            if !snapshot.matches(&current, &current_surface) {
                if attempt == 0 {
                    continue;
                }
                return Err(CompactionError::Conflict);
            }

            if let Some(existing) = current
                .iter()
                .rev()
                .find(|event| same_boundary(event, &selection))
                && let Some(result) = result_from_event(existing)
            {
                return Ok(CompactionOutcome::AlreadyApplied(result));
            }

            // The journal was opened before an intervening append could have
            // moved the tail, so continue from the re-read tail.
            deps.sink.resync(
                current
                    .last()
                    .map_or(1, |event| event.seq.saturating_add(1)),
            );

            let appended = deps
                .sink
                .append(SessionEvent::Compaction {
                    summary: selection.summary.clone(),
                    shadowed_event_ids: selection.shadowed.clone(),
                    first_kept_event_id: selection.first_kept,
                    tokens_before,
                    tokens_after: selection.tokens_after,
                })
                .map_err(|_| CompactionError::WriteFailed)?;

            let result = CompactionResult {
                compaction_event_id: appended.event_id,
                summary: selection.summary.clone(),
                shadowed: selection.shadowed.clone(),
                first_kept: selection.first_kept,
                tokens_before,
                tokens_after: selection.tokens_after,
                boundary_moved: selection.boundary_moved,
                input_truncated: selection.input_truncated,
            };
            self.write_audit(
                deps,
                deps.sink,
                build,
                trigger,
                &selection,
                duration_ms,
                appended.event_id,
            );

            self.invalidator.invalidate(session);
            self.record_round(turn_id);
            return Ok(CompactionOutcome::Written(result));
        }
        Err(CompactionError::Conflict)
    }

    /// Select a boundary and produce the summary that will be written.
    #[allow(clippy::too_many_arguments)]
    async fn select(
        &self,
        deps: &CompactionDeps<'_>,
        build: &TurnBuild,
        events: &[Event],
        surface: &Surface,
        tokens_before: u64,
        effective_total: u64,
        cap: u32,
        goal: Option<&GoalAnchor>,
    ) -> Result<Selection, SelectionError> {
        if self.policy.summary_max_tokens > build.context.context_budget().compaction_summary as u64
        {
            return Err(SelectionError::Fatal(CompactionError::ConfigInvalid));
        }
        let trigger_threshold = match self
            .policy
            .trigger_threshold(effective_total, effective_total)
        {
            Ok(threshold) => threshold,
            Err(error @ CompactionError::ContextBudgetTooSmall) => {
                return Err(SelectionError::Skipped(error));
            }
            Err(error) => return Err(SelectionError::Fatal(error)),
        };

        let previous = latest_summary(events)
            .map(strip_stale_todo_sections)
            .filter(|text| !text.is_empty());
        let include_todos = todo_write_visible(&build.frozen.tools);
        // The candidate estimate is the real budgeted build, not the linear
        // hidden-cost arithmetic. The previous summary is the reference for
        // the summary reservation; the final check below uses the actual
        // generated summary.
        let reference_summary = (!previous.as_deref().unwrap_or("").is_empty())
            .then_some(previous.as_deref().unwrap_or(""));
        let summary_reserve_tokens = estimate_tokens(reference_summary.unwrap_or("")) as u64;
        let goal_pin = goal.and_then(|anchor| {
            anchor
                .pin_goal_seq
                .map(|_| rsia_core::context::goal::history_pin(anchor))
        });
        let mut estimate = |shadowed: &[EventId], first_kept: EventId| {
            estimate_after(
                build,
                events,
                shadowed,
                first_kept,
                reference_summary,
                cap,
                goal_pin.as_ref(),
                deps.blobs,
            )
            .map(|(tokens_after, _)| tokens_after)
        };
        // A subagent's first user message is the TaskEnvelope: the task
        // definition the child must keep for its whole run (spec 87.2 §3.2,
        // 87.1 §3.4 rule 13). Pin it so a long task cannot compact away its
        // own objective and acceptance criteria. Events before the current cut
        // are already shadowed, so the pin only ever names a visible event;
        // pinning a hidden one would refuse every future compaction.
        let pinned_prefix = if build.prompt_role() == PromptRole::Subagent {
            events
                .iter()
                .filter(|event| event.seq >= surface.projected_from_seq)
                .find_map(|event| match &event.event {
                    SessionEvent::Message(message) if message.role == MessageRole::User => {
                        Some(event.seq)
                    }
                    _ => None,
                })
        } else {
            None
        };
        let plan = select_boundary(
            events,
            surface,
            &self.policy,
            effective_total,
            tokens_before,
            summary_reserve_tokens,
            pinned_prefix,
            &mut estimate,
        )
        .map_err(|error| SelectionError::Skipped(boundary_error(error)))?;

        let first_kept = plan.first_kept.expect("every selected plan has a cut");
        let folded = folded_messages(events, &plan.shadowed);
        let folded_text = folded_text(&folded);
        let goal_excerpt = goal
            .map(|anchor| anchor.goal_excerpt.clone())
            .unwrap_or_default();
        let current_task = goal
            .filter(|anchor| anchor.current_task_seq != anchor.goal_seq)
            .map(|anchor| anchor.current_task_excerpt.clone());

        let (summary, input_truncated, fallback, attempts, usage) = match self.policy.summarizer {
            SummarizerKind::Model => {
                match self
                    .model_summary(
                        deps,
                        build,
                        &folded,
                        previous.as_deref(),
                        &folded_text,
                        &goal_excerpt,
                        current_task.as_deref(),
                    )
                    .await?
                {
                    ModelSummary::Valid {
                        summary,
                        input_truncated,
                        attempts,
                        usage,
                    } => (summary, input_truncated, false, attempts, usage),
                    ModelSummary::Fallback { attempts, usage } => (
                        self.rule_summary_text(
                            events,
                            &folded,
                            previous.as_deref(),
                            &folded_text,
                            include_todos,
                            &goal_excerpt,
                            current_task.as_deref(),
                        )?,
                        false,
                        true,
                        attempts,
                        usage,
                    ),
                }
            }
            SummarizerKind::Rule => (
                self.rule_summary_text(
                    events,
                    &folded,
                    previous.as_deref(),
                    &folded_text,
                    include_todos,
                    &goal_excerpt,
                    current_task.as_deref(),
                )?,
                false,
                true,
                0,
                None,
            ),
        };

        let Some((tokens_after, survived)) = estimate_after(
            build,
            events,
            &plan.shadowed,
            first_kept,
            Some(&summary),
            cap,
            goal_pin.as_ref(),
            deps.blobs,
        ) else {
            return Err(SelectionError::Skipped(CompactionError::NoSafeBoundary));
        };
        if !survived {
            return Err(SelectionError::Skipped(CompactionError::NoSafeBoundary));
        }
        if tokens_after > trigger_threshold || tokens_after > tokens_before {
            return Err(SelectionError::Skipped(CompactionError::NoGain));
        }
        if tokens_before.saturating_sub(tokens_after) < self.policy.min_savings_tokens {
            return Err(SelectionError::Skipped(CompactionError::NoGain));
        }

        Ok(Selection {
            summary,
            shadowed: plan.shadowed,
            first_kept: Some(first_kept),
            tokens_after,
            boundary_moved: plan.boundary_moved,
            input_truncated,
            fallback,
            attempts,
            usage,
        })
    }

    /// Build and validate the deterministic rule summary.
    ///
    /// [`rule_summary`] already redacts every section body, so the daemon does
    /// not redact the result a second time.
    #[allow(clippy::too_many_arguments)] // The frozen summary inputs are distinct, not interchangeable.
    fn rule_summary_text(
        &self,
        events: &[Event],
        folded: &[SessionMessage],
        previous: Option<&str>,
        folded_text: &str,
        include_todos: bool,
        goal_excerpt: &str,
        current_task: Option<&str>,
    ) -> Result<String, SelectionError> {
        let todos = if include_todos {
            active_only(&project_todos(events))
        } else {
            Vec::new()
        };
        let summary = rule_summary(&RuleSummaryInput {
            messages: folded,
            active_todos: &todos,
            goal_excerpt,
            current_task,
            previous_summary: previous,
            max_bytes: self.policy.summary_max_bytes,
            max_tokens: self.policy.summary_max_tokens,
        });
        validate_summary(&summary, folded_text, &self.summary_limits()).map_err(|reject| {
            SelectionError::Skipped(CompactionError::SummaryRejected(reject_reason(reject)))
        })?;
        Ok(summary)
    }

    /// Ask the model for a summary, retrying invalid answers and falling back to
    /// the rule summary once `max_summary_attempts` calls have been made.
    ///
    /// Cancellation is never an attempt: it propagates so the caller writes no
    /// `Compaction`. Every completed call is metered exactly once here.
    #[allow(clippy::too_many_arguments)] // The frozen summary inputs are distinct, not interchangeable.
    async fn model_summary(
        &self,
        deps: &CompactionDeps<'_>,
        build: &TurnBuild,
        folded: &[SessionMessage],
        previous: Option<&str>,
        folded_text: &str,
        goal_excerpt: &str,
        current_task: Option<&str>,
    ) -> Result<ModelSummary, SelectionError> {
        // A window that cannot hold the summary cap, or an input that still
        // overflows after group dropping, falls back to the rule summary rather
        // than failing the compaction (spec 65 §4b/§5).
        let window = u64::from(build.context.model_context_window());
        let Some(budget) = self.policy.summary_input_budget(window) else {
            return Ok(ModelSummary::Fallback {
                attempts: 0,
                usage: None,
            });
        };
        let Ok(system_text) = build.frozen.system_text(&build.context) else {
            return Ok(ModelSummary::Fallback {
                attempts: 0,
                usage: None,
            });
        };
        let tools_json = serde_json::to_string(&build.frozen.tools).unwrap_or_default();
        let mut instruction =
            build_summary_instruction(false, goal_excerpt, current_task, previous);
        let Some((selected, truncated)) =
            self.summary_messages(folded, &system_text, &instruction, &tools_json, budget)
        else {
            return Ok(ModelSummary::Fallback {
                attempts: 0,
                usage: None,
            });
        };
        let selected = if truncated {
            instruction = build_summary_instruction(true, goal_excerpt, current_task, previous);
            let Some((selected, _)) =
                self.summary_messages(folded, &system_text, &instruction, &tools_json, budget)
            else {
                return Ok(ModelSummary::Fallback {
                    attempts: 0,
                    usage: None,
                });
            };
            selected
        } else {
            selected
        };

        let turn_id = build.context.turn_id();
        let wall_limit = build.context.budget_limits().wall_time_ms;
        let mut attempts = 0u8;
        let mut usage = None;
        while attempts < self.policy.max_summary_attempts {
            // The summary call shares the turn's wall budget; with nothing left,
            // skip the model and write the rule summary.
            let current = deps.meter.usage(turn_id);
            let mut remaining_wall = if wall_limit == 0 {
                u64::MAX
            } else {
                wall_limit.saturating_sub(current.budget.wall_time_ms)
            };
            let mut output_cap = self.policy.summary_max_tokens;
            if let Some((limits, meter)) = deps.session_budget {
                let turn_limits = build.context.budget_limits();
                output_cap = output_cap.min(u64::from(build.context.model_max_output_tokens()));
                if turn_limits.tokens_out != 0 {
                    output_cap = output_cap.min(
                        turn_limits
                            .tokens_out
                            .saturating_sub(current.budget.tokens_out),
                    );
                }
                let view = meter.usage(build.context.session_id()).plus_turn(&current);
                if view.exceeded(&limits).is_some() {
                    deps.abort.raise(AbortCause::BudgetExceeded);
                    return Err(SelectionError::Fatal(CompactionError::Cancelled));
                }
                remaining_wall = remaining_wall.min(view.remaining_wall(&limits));
                output_cap = output_cap.min(view.output_cap(&limits));
            }
            if remaining_wall == 0 || output_cap == 0 {
                return Ok(ModelSummary::Fallback { attempts, usage });
            }
            attempts = attempts.saturating_add(1);
            let result = self
                .summary_call(
                    deps,
                    build,
                    &system_text,
                    &selected,
                    &instruction,
                    Limits::new(remaining_wall, MAX_STREAM_OUTPUT_BYTES),
                    output_cap,
                )
                .await;
            if let Some((limits, meter)) = deps.session_budget {
                let view = meter
                    .usage(build.context.session_id())
                    .plus_turn(&deps.meter.usage(turn_id));
                if view.exceeded(&limits).is_some() {
                    deps.abort.raise(AbortCause::BudgetExceeded);
                    return Err(SelectionError::Fatal(CompactionError::Cancelled));
                }
            }
            match result {
                SummaryCall::Cancelled => {
                    return Err(SelectionError::Fatal(CompactionError::Cancelled));
                }
                SummaryCall::Failed => {}
                SummaryCall::Completed {
                    completion,
                    usage: call_usage,
                } => {
                    usage = Some(call_usage);
                    let text = request::message_text(&completion.message);
                    if let Ok(redacted_model) = redact_summary(&text) {
                        let goal = goal_body(goal_excerpt, current_task);
                        let all_users = merge_user_messages(
                            previous,
                            &substantive_user_texts(folded),
                            self.policy.summary_max_bytes,
                            self.policy.summary_max_tokens,
                        );
                        let summary = assemble_model_summary(&redacted_model, &goal, &all_users);
                        if validate_summary(&summary, folded_text, &self.summary_limits()).is_ok() {
                            return Ok(ModelSummary::Valid {
                                summary,
                                input_truncated: truncated,
                                attempts,
                                usage,
                            });
                        }
                    }
                }
            }
        }
        Ok(ModelSummary::Fallback { attempts, usage })
    }

    /// Selects the folded messages that fit after the fixed request parts.
    fn summary_messages(
        &self,
        folded: &[SessionMessage],
        system_text: &str,
        instruction: &str,
        tools_json: &str,
        budget: u64,
    ) -> Option<(Vec<SessionMessage>, bool)> {
        let overhead = estimate_tokens(system_text) as u64
            + estimate_tokens(instruction) as u64
            + estimate_tokens(tools_json) as u64;
        let message_budget = budget.saturating_sub(overhead);
        let window = select_summary_messages(folded, message_budget)?;
        Some((window.messages, window.input_truncated))
    }

    /// Run one tool-free summary request under the turn's cancellation token.
    #[allow(clippy::too_many_arguments)]
    async fn summary_call(
        &self,
        deps: &CompactionDeps<'_>,
        build: &TurnBuild,
        system_text: &str,
        folded: &[SessionMessage],
        instruction: &str,
        limits: Limits,
        output_cap: u64,
    ) -> SummaryCall {
        let created_at = deps.clock.now();
        let Ok(system) = request::system_message(deps.ids.message_id(), system_text, created_at)
        else {
            return SummaryCall::Failed;
        };
        let Ok(user) = SessionMessage::new(
            deps.ids.message_id(),
            MessageRole::User,
            vec![ContentBlock::Text {
                text: instruction.to_owned(),
            }],
            MessageSource {
                producer: "kernel:compaction".into(),
                form: None,
            },
            None,
            false,
            created_at,
        ) else {
            return SummaryCall::Failed;
        };

        let turn_id = build.context.turn_id();
        if prefix_mismatch(
            system_text,
            build.context.system_prompt_hash().as_str(),
            &build.frozen.tools,
            build.context.tool_policy_hash().as_str(),
        ) {
            deps.log.line(&format!(
                "turn.compaction_summary_prefix_mismatch turn={turn_id}"
            ));
        }

        let mut messages = Vec::with_capacity(folded.len() + 2);
        messages.push(system);
        messages.extend_from_slice(folded);
        messages.push(user);
        let tools = build.frozen.tools.clone();
        let estimated_input_tokens = request::request_token_estimate(&messages, &tools);
        let req = CompletionRequest::new(build.context.model(), messages, tools, output_cap)
            .with_message_id(deps.ids.message_id());
        let token = deps.abort.token();
        let call_ctx = CallCtx::new(Some(build.context.turn_id()), None, &limits, &token);
        let sink = NullSink;
        let before = deps.meter.usage(turn_id);
        let started = Instant::now();
        let call = deps.provider.complete(req, &sink, &call_ctx);
        tokio::pin!(call);
        let result = tokio::select! {
            result = &mut call => result,
            () = token.cancelled() => return SummaryCall::Cancelled,
        };
        let after = deps.meter.usage(turn_id);
        let wall_ms = u64::try_from(started.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_sub(
                after
                    .budget
                    .wall_time_ms
                    .saturating_sub(before.budget.wall_time_ms),
            );
        match result {
            Ok(completion) => {
                let usage = completion_usage(&completion, estimated_input_tokens, wall_ms);
                deps.meter.record(turn_id, &usage);
                SummaryCall::Completed {
                    completion: Box::new(completion),
                    usage,
                }
            }
            Err(error) => {
                if !deps.provider.meters_failed_attempts()
                    && deps.abort.cause() != Some(AbortCause::BudgetExceeded)
                {
                    deps.meter.record(
                        turn_id,
                        &TurnUsage {
                            budget: Budget {
                                tokens_in: estimated_input_tokens,
                                wall_time_ms: wall_ms,
                                ..Budget::default()
                            },
                            attempts: 1,
                            estimated: true,
                            ..TurnUsage::default()
                        },
                    );
                }
                if token.is_cancelled() {
                    return SummaryCall::Cancelled;
                }
                deps.log.line(&format!(
                    "turn.compaction_summary_provider_error turn={turn_id} error={error}"
                ));
                SummaryCall::Failed
            }
        }
    }

    /// The byte and token ceilings a summary must respect.
    fn summary_limits(&self) -> SummaryLimits {
        SummaryLimits {
            max_bytes: self.policy.summary_max_bytes,
            max_tokens: self.policy.summary_max_tokens,
        }
    }

    /// Append the audit copy; its failure is logged and ignored.
    #[allow(clippy::too_many_arguments)]
    fn write_audit(
        &self,
        deps: &CompactionDeps<'_>,
        sink: &dyn TurnEventSink,
        build: &TurnBuild,
        trigger: Trigger,
        selection: &Selection,
        duration_ms: u64,
        compaction_event_id: EventId,
    ) {
        let payload = serde_json::json!({
            "compaction_event_id": compaction_event_id.to_string(),
            "trigger": trigger.as_str(),
            "provider": build.context.provider(),
            "model": build.context.model(),
            "max_tokens": self.policy.summary_max_tokens,
            "usage": selection.usage.as_ref().map_or(serde_json::Value::Null, |usage| {
                serde_json::to_value(usage).unwrap_or(serde_json::Value::Null)
            }),
            "duration_ms": duration_ms,
            "summary_hash": summary_hash(&selection.summary),
            "input_truncated": selection.input_truncated,
            "attempts": selection.attempts,
            "fallback": selection.fallback,
        });
        if sink
            .append(SessionEvent::Custom {
                kind: AUDIT_KIND.into(),
                payload,
                display: false,
            })
            .is_err()
        {
            deps.log.line(&format!(
                "{AUDIT_FAILED} session={} compaction={compaction_event_id}",
                build.context.session_id()
            ));
        }
    }

    fn ensure_round(&self, turn_id: TurnId) -> Result<(), CompactionError> {
        let rounds = lock(&self.rounds);
        if rounds.get(&turn_id).copied().unwrap_or(0) >= self.policy.max_rounds {
            return Err(CompactionError::MaxRounds);
        }
        Ok(())
    }

    fn record_round(&self, turn_id: TurnId) {
        let mut rounds = lock(&self.rounds);
        let count = rounds.entry(turn_id).or_insert(0);
        *count = count.saturating_add(1);
    }
}

/// The boundary and summary a successful selection commits.
struct Selection {
    summary: String,
    shadowed: Vec<EventId>,
    first_kept: Option<EventId>,
    tokens_after: u64,
    boundary_moved: bool,
    input_truncated: bool,
    fallback: bool,
    attempts: u8,
    /// The last completed summary call's usage, copied into the audit event.
    usage: Option<TurnUsage>,
}

/// What the model summary path produced.
enum ModelSummary {
    /// A summary passed redaction and validation.
    Valid {
        summary: String,
        input_truncated: bool,
        attempts: u8,
        usage: Option<TurnUsage>,
    },
    /// Every attempt failed; the caller uses the rule summary.
    Fallback {
        attempts: u8,
        usage: Option<TurnUsage>,
    },
}

/// How one summary call ended.
enum SummaryCall {
    /// The provider returned a completion, already metered.
    Completed {
        completion: Box<Completion>,
        usage: TurnUsage,
    },
    /// The provider failed; the attempt is consumed.
    Failed,
    /// The turn was cancelled; nothing may be written.
    Cancelled,
}

/// A sink that discards every summary delta.
///
/// The summary is never streamed to a client, so the model's output reaches the
/// caller only through the completion body.
struct NullSink;

impl DeltaSink for NullSink {
    fn text(&self, _delta: &str) -> Result<(), SinkClosed> {
        Ok(())
    }

    fn reasoning(&self, _delta: &str) -> Result<(), SinkClosed> {
        Ok(())
    }

    fn tool_call(&self, _delta: &ToolCallDelta) -> Result<(), SinkClosed> {
        Ok(())
    }
}

/// Whether a selection is a safe no-op or a hard failure.
enum SelectionError {
    Skipped(CompactionError),
    Fatal(CompactionError),
}

/// The log facts a boundary was selected from.
struct SelectionSnapshot {
    cut: u64,
    last_event_id: Option<EventId>,
}

impl SelectionSnapshot {
    /// The provider, model, and effective total are frozen in `TurnBuild` and
    /// the caller's arguments, so only the mutable log state is compared.
    fn matches(&self, events: &[Event], surface: &Surface) -> bool {
        self.cut == surface.projected_from_seq
            && self.last_event_id == events.last().map(|event| event.id)
    }
}

/// The current budgeted estimate of the visible surface.
fn current_tokens(
    build: &TurnBuild,
    events: &[Event],
    surface: &Surface,
    cap: u32,
    blobs: &dyn rsia_runtime::BlobReader,
) -> Option<u64> {
    let history = history_entries(events, surface).ok()?;
    let history = rsia_runtime::expand_history(history, blobs);
    let candidates = build
        .render_candidates_with_summary(latest_summary(events))
        .ok()?;
    let built = build
        .build_model_call_with_policy(
            candidates,
            &history,
            SnapshotInput::Inline,
            cap,
            build.built.truncated_total,
            HistoryPolicy::EmergencyTrim,
        )
        .ok()?;
    Some(built.tokens_estimated as u64)
}

/// Build the post-compaction estimate and whether the summary segment survived.
///
/// The probe appends one `Compaction` to a copy of the log, projects it, maps
/// the surface to history, and runs the real budgeted build. The summary
/// segment must survive the budget or the fold would silently lose the
/// content it replaced.
#[allow(clippy::too_many_arguments, reason = "one argument per frozen input")]
fn estimate_after(
    build: &TurnBuild,
    events: &[Event],
    shadowed: &[EventId],
    first_kept: EventId,
    summary: Option<&str>,
    cap: u32,
    history_pin: Option<&rsia_core::context::budget::HistoryPin>,
    blobs: &dyn rsia_runtime::BlobReader,
) -> Option<(u64, bool)> {
    let template = events.last()?;
    let probe = probe_event(template, shadowed, first_kept, summary);
    let mut log = Vec::with_capacity(events.len() + 1);
    log.extend_from_slice(events);
    log.push(probe);

    let surface = project(&log).ok()?;
    let history = history_entries(&log, &surface).ok()?;
    let history = rsia_runtime::expand_history(history, blobs);
    let candidates = build.render_candidates_with_summary(summary).ok()?;
    let built = build
        .build_model_call_with_pin(
            candidates,
            &history,
            SnapshotInput::Inline,
            cap,
            build.built.truncated_total,
            HistoryPolicy::AppendOnly,
            history_pin,
        )
        .ok()?;
    let survived = built
        .segments
        .iter()
        .any(|segment| segment.kind == SegmentKind::CompactionSummary);
    Some((built.tokens_estimated as u64, survived))
}

/// Read the whole session log through the shared paged helper.
///
/// A read failure maps to [`CompactionError::WriteFailed`]: the frozen error
/// set has no storage variant, and the caller treats it as an aborted
/// compaction that falls back to feature 35 truncation.
fn read_events(
    deps: &CompactionDeps<'_>,
    session: SessionId,
) -> Result<Vec<Event>, CompactionError> {
    let mut events = Vec::new();
    read_pages(deps.events, session, |page| events.extend_from_slice(page))
        .map_err(|_| CompactionError::WriteFailed)?;
    Ok(events)
}

/// The messages named by `shadowed`, in log order.
///
/// A kernel follow-up is not part of the user's conversation, so it never
/// reaches the model summary, matching the rule-summary path. The producer is
/// matched by value, never by the `[auto]` text.
fn folded_messages(events: &[Event], shadowed: &[EventId]) -> Vec<SessionMessage> {
    let shadowed: HashSet<EventId> = shadowed.iter().copied().collect();
    events
        .iter()
        .filter(|event| shadowed.contains(&event.id))
        .filter_map(|event| match &event.event {
            SessionEvent::Message(message)
                if !is_todo_follow_up_producer(&message.source.producer) =>
            {
                Some(message.clone())
            }
            _ => None,
        })
        .collect()
}

/// Joins the folded transcript's text blocks for the verbatim check.
fn folded_text(messages: &[SessionMessage]) -> String {
    messages
        .iter()
        .flat_map(|message| message.content.iter())
        .filter_map(|block| match block {
            rsia_protocol::ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The latest `Compaction` event, if any.
fn latest_compaction(events: &[Event]) -> Option<&Event> {
    events
        .iter()
        .rev()
        .find(|event| matches!(event.event, SessionEvent::Compaction { .. }))
}

/// Whether any event that can change the visible surface follows `seq`.
fn has_change_after(events: &[Event], seq: u64) -> bool {
    events.iter().any(|event| {
        event.seq > seq
            && matches!(
                event.event,
                SessionEvent::Message(_)
                    | SessionEvent::Reset { .. }
                    | SessionEvent::Branch { .. }
                    | SessionEvent::Rewind { .. }
            )
    })
}

/// Whether `event` carries the same `(first_kept, shadowed set)` as `selection`.
fn same_boundary(event: &Event, selection: &Selection) -> bool {
    let SessionEvent::Compaction {
        shadowed_event_ids,
        first_kept_event_id,
        ..
    } = &event.event
    else {
        return false;
    };
    *first_kept_event_id == selection.first_kept
        && sorted(shadowed_event_ids) == sorted(&selection.shadowed)
}

/// A sorted copy, so set order never affects the idempotency key.
fn sorted(ids: &[EventId]) -> Vec<EventId> {
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    sorted
}

/// Rebuild the result of an already applied compaction.
fn result_from_event(event: &Event) -> Option<CompactionResult> {
    let SessionEvent::Compaction {
        summary,
        shadowed_event_ids,
        first_kept_event_id,
        tokens_before,
        tokens_after,
    } = &event.event
    else {
        return None;
    };
    Some(CompactionResult {
        compaction_event_id: event.id,
        summary: summary.clone(),
        shadowed: shadowed_event_ids.clone(),
        first_kept: *first_kept_event_id,
        tokens_before: *tokens_before,
        tokens_after: *tokens_after,
        boundary_moved: false,
        input_truncated: false,
    })
}

/// The candidate `Compaction` probe appended during an estimate.
fn probe_event(
    template: &Event,
    shadowed: &[EventId],
    first_kept: EventId,
    summary: Option<&str>,
) -> Event {
    Event::new(
        EventId::new(),
        template.session_id,
        template.seq.saturating_add(1),
        SessionEvent::Compaction {
            summary: summary.unwrap_or_default().to_owned(),
            shadowed_event_ids: shadowed.to_vec(),
            first_kept_event_id: Some(first_kept),
            tokens_before: 0,
            tokens_after: 0,
        },
        None,
        None,
        template.created_at,
    )
    .expect("the probe envelope is valid")
}

/// Map a boundary failure to its safe-no-op error.
fn boundary_error(error: BoundaryError) -> CompactionError {
    match error {
        BoundaryError::NoSafeBoundary => CompactionError::NoSafeBoundary,
        BoundaryError::NoGain => CompactionError::NoGain,
    }
}

/// The stable audit reason for a rejected summary.
fn reject_reason(reject: rsia_core::context::compaction::SummaryReject) -> &'static str {
    use rsia_core::context::compaction::SummaryReject;
    match reject {
        SummaryReject::Empty => "empty",
        SummaryReject::TooLong => "too long",
        SummaryReject::MissingHeading(heading) => heading,
        SummaryReject::EmptySections => "empty sections",
        SummaryReject::Verbatim => "verbatim",
        SummaryReject::Redaction => "redaction",
    }
}

/// Whether the summary request's fixed parts differ from the main request.
fn prefix_mismatch(
    system_text: &str,
    expected_system_hash: &str,
    tools: &[rsia_extension::ToolSpec],
    expected_tool_hash: &str,
) -> bool {
    summary_hash(system_text) != expected_system_hash
        || tool_policy_hash(tools).as_str() != expected_tool_hash
}

#[cfg(test)]
mod tests {
    use rsia_protocol::Timestamp;

    use super::*;
    use rsia_core::todo::TODO_FOLLOW_UP_PRODUCER;

    fn event(summary: &str, first_kept: EventId, shadowed: Vec<EventId>) -> Event {
        Event::new(
            EventId::new(),
            SessionId::new(),
            10,
            SessionEvent::Compaction {
                summary: summary.to_owned(),
                shadowed_event_ids: shadowed,
                first_kept_event_id: Some(first_kept),
                tokens_before: 100,
                tokens_after: 40,
            },
            None,
            None,
            Timestamp::from_millis(1),
        )
        .expect("the test compaction is valid")
    }

    fn selection(summary: &str, first_kept: EventId, shadowed: Vec<EventId>) -> Selection {
        Selection {
            summary: summary.to_owned(),
            shadowed,
            first_kept: Some(first_kept),
            tokens_after: 40,
            boundary_moved: true,
            input_truncated: false,
            fallback: true,
            attempts: 0,
            usage: None,
        }
    }

    #[test]
    fn the_idempotency_key_ignores_the_summary_and_set_order() {
        let first_kept = EventId::new();
        let a = EventId::new();
        let b = EventId::new();
        let existing = event("original summary", first_kept, vec![a, b]);
        let candidate = selection("a different summary", first_kept, vec![b, a]);

        assert!(
            same_boundary(&existing, &candidate),
            "the key is (first_kept, sorted shadowed), never the summary"
        );
        let replayed = result_from_event(&existing).expect("the event is a compaction");
        assert_eq!(
            replayed.summary, "original summary",
            "the replay returns the written summary, not the candidate"
        );
    }

    #[test]
    fn todo_injection_requires_the_frozen_tool_set() {
        let specs = rsia_core::tools::builtin::builtin_tool_specs();
        assert!(todo_write_visible(&specs));
        let without: Vec<_> = specs
            .into_iter()
            .filter(|spec| spec.id.as_str() != rsia_core::tools::todo::TODO_WRITE_ID)
            .collect();
        assert!(!todo_write_visible(&without));
    }

    #[test]
    fn a_different_first_kept_is_a_different_key() {
        let a = EventId::new();
        let existing = event("summary", EventId::new(), vec![a]);
        let candidate = selection("summary", EventId::new(), vec![a]);
        assert!(!same_boundary(&existing, &candidate));
    }

    fn message_event(producer: &str, seq: u64) -> Event {
        let message = SessionMessage::new(
            rsia_protocol::MessageId::new(),
            MessageRole::User,
            vec![ContentBlock::Text {
                text: format!("message {seq}"),
            }],
            MessageSource {
                producer: producer.to_owned(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(1),
        )
        .expect("the test message is valid");
        Event::new(
            EventId::new(),
            SessionId::new(),
            seq,
            SessionEvent::Message(message),
            None,
            None,
            Timestamp::from_millis(1),
        )
        .expect("the test message event is valid")
    }

    #[test]
    fn folded_messages_exclude_the_kernel_follow_up() {
        let user = message_event("client", 1);
        let poke = message_event(TODO_FOLLOW_UP_PRODUCER, 2);
        let events = vec![user, poke];
        let shadowed: Vec<EventId> = events.iter().map(|event| event.id).collect();

        let folded = folded_messages(&events, &shadowed);
        assert_eq!(folded.len(), 1, "the kernel follow-up is not folded");
        assert_eq!(folded[0].source.producer, "client");
    }

    #[test]
    fn a_changed_system_or_tool_table_is_a_prefix_mismatch() {
        let specs = rsia_core::tools::builtin::builtin_tool_specs();
        let system_hash = summary_hash("system");
        let tool_hash = tool_policy_hash(&specs);
        assert!(!prefix_mismatch(
            "system",
            &system_hash,
            &specs,
            tool_hash.as_str()
        ));
        assert!(prefix_mismatch(
            "changed system",
            &system_hash,
            &specs,
            tool_hash.as_str()
        ));
        let without_todo: Vec<_> = specs
            .iter()
            .filter(|spec| spec.id.as_str() != rsia_core::tools::todo::TODO_WRITE_ID)
            .cloned()
            .collect();
        assert!(prefix_mismatch(
            "system",
            &system_hash,
            &without_todo,
            tool_hash.as_str()
        ));
    }
}
