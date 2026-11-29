//! The per-model-call context rebuild (spec 38 rules 10-12).
//!
//! A turn freezes its prompt inputs once ([`super::build_turn_context`]). Every
//! model call then re-renders the candidates from those frozen inputs and hands
//! them plus the current history to the budget builder, so the outbound request
//! is rebuilt from one source instead of being assembled by the kernel.
//!
//! The rebuild never reads disk and never runs the budget twice: rendering and
//! allocation stay separate so the caller can decide whether to append a
//! snapshot message before paying for it.

use std::collections::HashMap;
use std::sync::Arc;

use rsia_extension::{Segment, SegmentKind, SnapshotInput};
use rsia_protocol::{Event, MessageRole, PromptRole, SessionEvent};

use crate::context::budget::{
    BudgetInput, BuiltContext, HistoryEntry, HistoryPin, HistoryPolicy, build_budgeted_context,
};
use crate::context::build::build_with_diagnostics;
use crate::context::canonical::canonical_json;
use crate::context::contributors::{ActiveTodosContributor, GoalRoundContributor};
use crate::context::model_limits::ModelLimitDiagnostics;
use crate::context::records::{DedupRecord, TruncationReason, TruncationRecord, sort_truncations};
use crate::context::render::render_snapshot;
use crate::surface::Surface;

use super::build::Pipeline;
use super::context::{TurnBuild, TurnContextError};

/// The candidates one model call renders before the budget runs.
///
/// `snapshot` is the text the kernel inspects when deciding whether to append
/// a snapshot message; `segments` and `deduped` are the still-unbudgeted inputs
/// to [`TurnBuild::build_model_call`]. `pre_truncated` carries drops that must
/// happen before the budget because they decide the wire text itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedCandidates {
    /// The assembled segments, including the `History` placeholders.
    pub segments: Vec<Segment>,
    /// The rendered `Snapshot` channel, or `""` when it has no content.
    pub snapshot: String,
    /// Same-kind content dedup losers recorded during assembly.
    pub deduped: Vec<DedupRecord>,
    /// Drops applied while rendering, before the budget runs.
    ///
    /// The kernel sends this `snapshot` text verbatim, so a source the renderer
    /// refuses can never reach the wire; [`TurnBuild::build_model_call`] folds
    /// these records into the built context's truncation records.
    pub pre_truncated: Vec<TruncationRecord>,
}

impl TurnBuild {
    /// Renders the `System` and `Snapshot` candidates from the frozen inputs.
    ///
    /// Rendering is pure and does not run the budget, so two calls on one
    /// [`TurnBuild`] return byte-identical text (AC-7). Both this and
    /// [`super::FrozenPrompt::system_text`] run the same pipeline; this one
    /// stops before the budget, so the budgeted request may still shrink an
    /// oversized `AgentInstructions` or `SkillCatalog` segment.
    ///
    /// # Errors
    ///
    /// Returns [`TurnContextError::ContextBuild`] when segment assembly fails.
    pub fn render_candidates(&self) -> Result<RenderedCandidates, TurnContextError> {
        self.render_candidates_with_summary(None)
    }

    /// Renders the candidates with the latest compaction summary injected.
    ///
    /// `compaction_summary` is read from the session log on every model call,
    /// so a compaction written mid-turn reaches the next request without
    /// changing the frozen prompt. `None` renders exactly what
    /// [`Self::render_candidates`] renders: no `CompactionSummary` segment.
    ///
    /// # Errors
    ///
    /// Returns [`TurnContextError::ContextBuild`] when segment assembly fails.
    pub fn render_candidates_with_summary(
        &self,
        compaction_summary: Option<&str>,
    ) -> Result<RenderedCandidates, TurnContextError> {
        let pipeline = Pipeline::for_turn(&self.context, &self.frozen, self.sandbox_facts);
        // The build already dropped an over-slice snapshot, so this render only
        // records the drop: injection and writes read the same `memory_slice`.
        let over_slice = self.memory_over_slice;
        let request = pipeline
            .request()
            .with_memory(Arc::clone(&self.memory))
            .with_user(self.user.clone())
            .with_group_backlog(self.group_backlog.clone());
        let mut contributors = pipeline.contributors(compaction_summary);
        let todos = match self.active_todos.lock() {
            Ok(todos) => todos.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        contributors.push(Box::new(ActiveTodosContributor::new(
            todos,
            self.context.context_budget().active_todos,
        )));
        let goal_round = match self.goal_round.lock() {
            Ok(content) => content.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        contributors.push(Box::new(GoalRoundContributor::new(goal_round)));
        let (segments, diagnostics) = build_with_diagnostics(&request, &contributors)?;
        let pre_truncated = if over_slice {
            vec![TruncationRecord {
                kind: SegmentKind::WorkspaceMemory,
                source: "workspace_memory".to_owned(),
                reason: TruncationReason::ChannelBudget,
                dropped: 1,
                kept_seqs: None,
                bytes_original: None,
            }]
        } else {
            Vec::new()
        };
        Ok(RenderedCandidates {
            snapshot: render_snapshot(&segments),
            segments,
            deduped: diagnostics.deduped,
            pre_truncated,
        })
    }

    /// Builds one model call's budgeted context from the rendered candidates.
    ///
    /// The snapshot mode decides where the snapshot is charged:
    /// `Inline` renders the channel, `MaterializedInHistory` renders nothing,
    /// and `Candidate` charges the trailing message without putting it into
    /// `outbound_history`. `reserved_output_tokens` is the call's output cap
    /// (spec 38 rule 13) and `truncated_total_prior` keeps the session-wide
    /// truncation counter monotonic.
    ///
    /// # Errors
    ///
    /// Returns [`TurnContextError::ContextBudget`] when the window cannot hold
    /// the request.
    pub fn build_model_call(
        &self,
        candidates: RenderedCandidates,
        history: &[HistoryEntry],
        snapshot: SnapshotInput,
        reserved_output_tokens: u32,
        truncated_total_prior: u64,
    ) -> Result<BuiltContext, TurnContextError> {
        self.build_model_call_with_policy(
            candidates,
            history,
            snapshot,
            reserved_output_tokens,
            truncated_total_prior,
            HistoryPolicy::AppendOnly,
        )
    }

    /// Builds one model call with an explicit history policy.
    ///
    /// The ordinary path uses `AppendOnly`; the runtime calls
    /// `EmergencyTrim` only after the complete request reaches the 95%
    /// waterline. Every other caller keeps the append-only default.
    ///
    /// # Errors
    ///
    /// Returns [`TurnContextError::ContextBudget`] when the window cannot hold
    /// the request.
    pub fn build_model_call_with_policy(
        &self,
        candidates: RenderedCandidates,
        history: &[HistoryEntry],
        snapshot: SnapshotInput,
        reserved_output_tokens: u32,
        truncated_total_prior: u64,
        history_policy: HistoryPolicy,
    ) -> Result<BuiltContext, TurnContextError> {
        self.build_model_call_with_pin(
            candidates,
            history,
            snapshot,
            reserved_output_tokens,
            truncated_total_prior,
            history_policy,
            None,
        )
    }

    /// Builds one model call with an explicit history pin.
    ///
    /// A parent passes the branch-goal pin; a subagent passes `None` and the
    /// builder pins its first user message (the TaskEnvelope).
    ///
    /// # Errors
    ///
    /// Returns [`TurnContextError::ContextBudget`] when the window cannot hold
    /// the request.
    #[allow(clippy::too_many_arguments)]
    pub fn build_model_call_with_pin(
        &self,
        candidates: RenderedCandidates,
        history: &[HistoryEntry],
        snapshot: SnapshotInput,
        reserved_output_tokens: u32,
        truncated_total_prior: u64,
        history_policy: HistoryPolicy,
        history_pin: Option<&HistoryPin>,
    ) -> Result<BuiltContext, TurnContextError> {
        let RenderedCandidates {
            segments,
            deduped,
            pre_truncated,
            ..
        } = candidates;
        let pipeline = Pipeline::for_turn(&self.context, &self.frozen, self.sandbox_facts);
        let request = pipeline.request().with_snapshot(snapshot);
        let tool_table_json = serde_json::to_value(&self.frozen.tools)
            .map(|value| canonical_json(&value))
            .expect("a tool spec list is always serializable");
        let limits = self.model_limits();
        let mut pin = history_pin.cloned();
        if pin.is_none() && self.prompt_role() == PromptRole::Subagent {
            pin = history
                .iter()
                .find(|entry| entry.message.role == MessageRole::User)
                .map(|entry| HistoryPin::original(entry.seq, entry.message.clone()));
        }

        let mut built = build_budgeted_context(BudgetInput {
            request: &request,
            segments,
            deduped,
            history,
            history_policy,
            history_pin: pin,
            tool_table_json: &tool_table_json,
            tools: &self.frozen.tools,
            tool_count: self.frozen.tools.len(),
            budget: self.context.context_budget().clone(),
            context_window: limits.context_window,
            call_input_limit: limits.call_input_limit(reserved_output_tokens),
            model_max_output_tokens: limits.model_max_output_tokens,
            reserved_output_tokens,
            system_prompt_hash: self.context.system_prompt_hash().as_str(),
            truncated_total_prior,
        })?;
        if !pre_truncated.is_empty() {
            let added = pre_truncated.len() as u64;
            built.truncated.extend(pre_truncated);
            sort_truncations(&mut built.truncated);
            built.truncated_total += added;
        }
        Ok(
            built.with_model_limit_diagnostics(ModelLimitDiagnostics::new(
                &limits,
                &self.model_calibration.snapshot(),
                self.catalog_status,
                self.effective_capabilities().vision_source,
            )),
        )
    }
}

/// Maps the projected surface back to sequenced history entries.
///
/// The sequence number comes from the message's log event, so a prompt built
/// from the surface names the same `seq` ranges a truncation record cites.
/// `System` messages stay out: v1 sends only the turn's derived `System` prompt
/// (spec 38 rule 11). Order is the surface order.
///
/// # Errors
///
/// Returns [`TurnContextError::MessageSeqMissing`] when a surface message has no
/// `Message` event in `events`.
pub fn history_entries(
    events: &[Event],
    surface: &Surface,
) -> Result<Vec<HistoryEntry>, TurnContextError> {
    let seqs: HashMap<_, _> = events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::Message(message) => Some((message.id, event.seq)),
            _ => None,
        })
        .collect();

    surface
        .messages
        .iter()
        .filter(|message| message.role != MessageRole::System)
        .map(|message| {
            let seq =
                seqs.get(&message.id)
                    .copied()
                    .ok_or(TurnContextError::MessageSeqMissing {
                        message_id: message.id,
                    })?;
            Ok(HistoryEntry {
                seq,
                message: message.clone(),
            })
        })
        .collect()
}
