//! Budget configuration, result types, and the two pure validations
//! (`effective_total` and preset tightening) (spec 35 §3).
//!
//! [`BudgetInput`] is what the builder consumes and [`BuiltContext`] is what it
//! returns; the allocation itself lives in [`super::build`].

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use rsia_extension::{ContextRequest, Segment, SegmentKind, SkillSkip, ToolSpec};
use rsia_protocol::{
    DedupMeta, SegmentMeta, SessionEvent, SessionMessage, SkillSkipMeta,
    TruncationRecord as EventTruncationRecord, TurnId,
};

use crate::context::budget::error::{BudgetShortfall, ContextBudgetError};
use crate::context::model_limits::ModelLimitDiagnostics;
use crate::context::prefix::HistoryPrefix;
use crate::context::records::{DedupRecord, TruncationReason, TruncationRecord};

/// The default `active_todos` cap for rows that predate the field.
const fn default_active_todos() -> usize {
    1024
}

/// The default `goal_round` cap for turn contexts that predate the field.
const fn default_goal_round() -> usize {
    2_048
}

/// The budget cap for the `History` segment: the remainder after everything
/// else, or an explicit fixed token count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetRef {
    /// Give `History` whatever is left after every other channel is placed.
    #[default]
    Remaining,
    /// Cap `History` at an explicit token count.
    Fixed(usize),
}

/// How the History channel is allowed to select entries for one build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryPolicy {
    /// Keep every history entry; an oversized request is an error.
    AppendOnly,
    /// Drop oldest whole groups until the request is under the emergency target.
    EmergencyTrim,
}

/// How a pinned history message is rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinRender {
    /// Reinsert only the original message.
    Original,
    /// Insert the fixed frame, then the original message.
    Framed,
    /// Insert only the fixed frame with the goal excerpt.
    Excerpt,
}

/// One history message the planner must keep across truncation.
///
/// `original` is carried separately from `seq` so the planner can reinsert a
/// goal that compaction already removed from the surface.
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryPin {
    /// The original event sequence the pin represents.
    pub seq: u64,
    /// The original message bytes.
    pub original: SessionMessage,
    /// How to render the pin.
    pub render: PinRender,
    /// The preceding `kernel:pin` frame for `Framed`.
    pub frame: Option<SessionMessage>,
    /// The fixed frame plus excerpt for `Excerpt`.
    pub excerpt: Option<SessionMessage>,
}

impl HistoryPin {
    /// A pin that reinserts only the original message.
    #[must_use]
    pub fn original(seq: u64, original: SessionMessage) -> Self {
        Self {
            seq,
            original,
            render: PinRender::Original,
            frame: None,
            excerpt: None,
        }
    }

    /// A pin that inserts a frame and the original message atomically.
    #[must_use]
    pub fn framed(
        seq: u64,
        original: SessionMessage,
        frame: SessionMessage,
        excerpt: Option<SessionMessage>,
    ) -> Self {
        Self {
            seq,
            original,
            render: PinRender::Framed,
            frame: Some(frame),
            excerpt,
        }
    }

    /// A pin that inserts only the fixed frame and excerpt.
    #[must_use]
    pub fn excerpt(seq: u64, original: SessionMessage, excerpt: SessionMessage) -> Self {
        Self {
            seq,
            original,
            render: PinRender::Excerpt,
            frame: None,
            excerpt: Some(excerpt),
        }
    }
}

/// Per-segment token caps and the total budget (spec 35 §3).
///
/// All fields are token counts except `history`, which is a [`BudgetRef`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ContextBudget {
    /// Safety preamble plus base prompt.
    pub base_prompt: usize,
    /// The agent instruction files.
    pub agent_instructions: usize,
    /// The preset instruction text.
    pub preset_instructions: usize,
    /// The frozen skill catalog.
    pub skill_catalog: usize,
    /// The experience memory.
    pub experience: usize,
    /// The workspace memory.
    pub workspace_memory: usize,
    /// The user memory.
    pub user_memory: usize,
    /// The external knowledge.
    pub external_knowledge: usize,
    /// The runtime context snapshot.
    pub runtime_context: usize,
    /// The active todo snapshot.
    #[serde(default = "default_active_todos")]
    pub active_todos: usize,
    /// The compaction summary; never below `CompactionPolicy::summary_max_tokens`
    /// (default 2048), so an accepted summary is never dropped immediately.
    pub compaction_summary: usize,
    /// The policy context, dropped last in the Snapshot channel.
    pub policy_context: usize,
    /// The goal round snapshot (spec 144).
    #[serde(default = "default_goal_round")]
    pub goal_round: usize,
    /// How the History segment is capped.
    pub history: BudgetRef,
    /// The per-item cap for a single tool result.
    pub tool_result: usize,
    /// The measured tool-table token cost for this turn; incompressible.
    pub tool_table: usize,
    /// The explicit input cap, or `None` to use the model call window.
    ///
    /// `None` derives the effective total from the per-call input limit minus
    /// slack. `Some(n)` is a configured cap that is never expanded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<usize>,
}

impl Default for ContextBudget {
    fn default() -> Self {
        Self {
            base_prompt: 8_000,
            agent_instructions: 8_000,
            preset_instructions: 4_000,
            skill_catalog: 2_000,
            experience: 4_000,
            workspace_memory: 4_000,
            user_memory: 1_000,
            external_knowledge: 4_000,
            runtime_context: 512,
            active_todos: 1024,
            compaction_summary: 2_048,
            policy_context: 1_000,
            goal_round: 2_048,
            history: BudgetRef::Remaining,
            tool_result: 4_000,
            tool_table: 0,
            total: None,
        }
    }
}

impl ContextBudget {
    /// The slack reserved for prompt overhead: `max(1024, window/100)`.
    #[must_use]
    pub fn estimate_slack(model_context_window: u32) -> usize {
        1024usize.max((model_context_window / 100) as usize)
    }

    /// The effective input budget after the call limit and slack.
    ///
    /// A `preset_instructions` above 4000 is rejected as invalid config before
    /// any arithmetic. `call_input_limit` is the per-call input ceiling from
    /// [`crate::context::model_limits::ModelLimits::call_input_limit`]; it
    /// already excludes the output reservation. `model_context_window` is used
    /// only for the slack percentage. An explicit `total` caps the result but
    /// is never rewritten.
    ///
    /// # Errors
    ///
    /// Returns [`ContextBudgetError::ConfigInvalid`] when `preset_instructions`
    /// exceeds 4000, and [`ContextBudgetError::ContextBudgetTooSmall`] when the
    /// per-call input limit does not exceed the slack.
    pub fn effective_total(
        &self,
        model_context_window: u32,
        call_input_limit: u32,
    ) -> Result<usize, ContextBudgetError> {
        if self.preset_instructions > 4_000 {
            return Err(ContextBudgetError::ConfigInvalid {
                field: "preset_instructions",
                value: self.preset_instructions,
            });
        }
        let slack = Self::estimate_slack(model_context_window) as i64;
        let room = i64::from(call_input_limit) - slack;
        let cap = self.total.map_or(room, |total| total as i64);
        let effective = cap.min(room);
        if effective <= 0 {
            return Err(ContextBudgetError::ContextBudgetTooSmall(Self::shortfall(
                call_input_limit,
                slack as usize,
            )));
        }
        Ok(effective as usize)
    }

    /// Builds the "no room for input" shortfall with the call-window arithmetic.
    fn shortfall(call_input_limit: u32, slack: usize) -> BudgetShortfall {
        BudgetShortfall {
            reason: "model input limit has no room after slack",
            needed: slack.saturating_add(1),
            available: call_input_limit as usize,
            tool_count: None,
            tool_table_bytes: None,
        }
    }
}

/// Per-field overrides that may only tighten a budget (spec 35 rule 25).
///
/// Every segment field, `tool_result`, and `total` may be overridden downward.
/// `history` has no override (ruling R5) and `tool_table` is measured per turn,
/// never configured.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextBudgetOverrides {
    /// The total budget override, checked only against `deployment.total`.
    pub total: Option<usize>,
    /// The base prompt override.
    pub base_prompt: Option<usize>,
    /// The agent instructions override.
    pub agent_instructions: Option<usize>,
    /// The preset instructions override.
    pub preset_instructions: Option<usize>,
    /// The skill catalog override.
    pub skill_catalog: Option<usize>,
    /// The experience override.
    pub experience: Option<usize>,
    /// The workspace memory override.
    pub workspace_memory: Option<usize>,
    /// The user memory override.
    pub user_memory: Option<usize>,
    /// The external knowledge override.
    pub external_knowledge: Option<usize>,
    /// The runtime context override.
    pub runtime_context: Option<usize>,
    /// The active todo override.
    pub active_todos: Option<usize>,
    /// The compaction summary override.
    pub compaction_summary: Option<usize>,
    /// The policy context override.
    pub policy_context: Option<usize>,
    /// The goal round override.
    pub goal_round: Option<usize>,
    /// The tool result override.
    pub tool_result: Option<usize>,
}

impl ContextBudgetOverrides {
    /// Applies the overrides to a `deployment` budget, tightening only.
    ///
    /// Starts from `deployment.clone()`. `preset_instructions > 4000` in the
    /// deployment is rejected first, and so is a `goal_round` above
    /// `builtin.goal_round`: the goal-round cap may only tighten. Each
    /// overridden field may not exceed `min(builtin, deployment)` for that
    /// field; `total` is checked only against `deployment.total`.
    ///
    /// # Errors
    ///
    /// Returns [`ContextBudgetError::ConfigInvalid`] for any out-of-range value.
    pub fn apply(
        &self,
        builtin: &ContextBudget,
        deployment: &ContextBudget,
    ) -> Result<ContextBudget, ContextBudgetError> {
        if deployment.preset_instructions > 4_000 {
            return Err(ContextBudgetError::ConfigInvalid {
                field: "preset_instructions",
                value: deployment.preset_instructions,
            });
        }
        if deployment.goal_round > builtin.goal_round {
            return Err(ContextBudgetError::ConfigInvalid {
                field: "goal_round",
                value: deployment.goal_round,
            });
        }

        let mut result = deployment.clone();

        if let Some(value) = self.total {
            if value == 0 {
                return Err(ContextBudgetError::ConfigInvalid {
                    field: "total",
                    value,
                });
            }
            if deployment.total.is_some_and(|cap| value > cap) {
                return Err(ContextBudgetError::ConfigInvalid {
                    field: "total",
                    value,
                });
            }
            result.total = Some(value);
        }

        tighten(
            self.base_prompt,
            builtin.base_prompt,
            deployment.base_prompt,
            "base_prompt",
            &mut result.base_prompt,
        )?;
        tighten(
            self.agent_instructions,
            builtin.agent_instructions,
            deployment.agent_instructions,
            "agent_instructions",
            &mut result.agent_instructions,
        )?;
        tighten(
            self.preset_instructions,
            builtin.preset_instructions,
            deployment.preset_instructions,
            "preset_instructions",
            &mut result.preset_instructions,
        )?;
        tighten(
            self.skill_catalog,
            builtin.skill_catalog,
            deployment.skill_catalog,
            "skill_catalog",
            &mut result.skill_catalog,
        )?;
        tighten(
            self.experience,
            builtin.experience,
            deployment.experience,
            "experience",
            &mut result.experience,
        )?;
        tighten(
            self.workspace_memory,
            builtin.workspace_memory,
            deployment.workspace_memory,
            "workspace_memory",
            &mut result.workspace_memory,
        )?;
        tighten(
            self.user_memory,
            builtin.user_memory,
            deployment.user_memory,
            "user_memory",
            &mut result.user_memory,
        )?;
        tighten(
            self.external_knowledge,
            builtin.external_knowledge,
            deployment.external_knowledge,
            "external_knowledge",
            &mut result.external_knowledge,
        )?;
        tighten(
            self.runtime_context,
            builtin.runtime_context,
            deployment.runtime_context,
            "runtime_context",
            &mut result.runtime_context,
        )?;
        tighten(
            self.active_todos,
            builtin.active_todos,
            deployment.active_todos,
            "active_todos",
            &mut result.active_todos,
        )?;
        tighten(
            self.compaction_summary,
            builtin.compaction_summary,
            deployment.compaction_summary,
            "compaction_summary",
            &mut result.compaction_summary,
        )?;
        tighten(
            self.policy_context,
            builtin.policy_context,
            deployment.policy_context,
            "policy_context",
            &mut result.policy_context,
        )?;
        tighten(
            self.goal_round,
            builtin.goal_round,
            deployment.goal_round,
            "goal_round",
            &mut result.goal_round,
        )?;
        tighten(
            self.tool_result,
            builtin.tool_result,
            deployment.tool_result,
            "tool_result",
            &mut result.tool_result,
        )?;

        Ok(result)
    }
}

/// Tightens one field if overridden, rejecting values above the tighter cap.
fn tighten(
    override_value: Option<usize>,
    builtin: usize,
    deployment: usize,
    field: &'static str,
    out: &mut usize,
) -> Result<(), ContextBudgetError> {
    if let Some(value) = override_value {
        if value > builtin.min(deployment) {
            return Err(ContextBudgetError::ConfigInvalid { field, value });
        }
        *out = value;
    }
    Ok(())
}

/// The final budgeted context produced by the builder (spec 35 §3).
///
/// `segment_tokens` parallels `segments` and records each segment's token
/// estimate; `outbound_history` is the send seam for feature 38.
#[derive(Debug, Clone, PartialEq)]
pub struct BuiltContext {
    /// The segments kept after truncation.
    pub segments: Vec<Segment>,
    /// The per-segment token estimate, parallel to `segments`.
    pub segment_tokens: Vec<u64>,
    /// The total token estimate, including the tool table.
    pub tokens_estimated: usize,
    /// The post-`effective_total` budget total (p35 rule 14), the capacity
    /// base for compaction thresholds (p65).
    pub effective_total: usize,
    /// The measured tool-table token cost.
    pub tool_table_tokens: usize,
    /// What was dropped or shrunk during truncation.
    pub truncated: Vec<TruncationRecord>,
    /// The session-wide cumulative truncation record count.
    pub truncated_total: u64,
    /// Same-kind content dedup losers recorded before truncation.
    pub deduped: Vec<DedupRecord>,
    /// Skills skipped before the budget ran.
    pub skill_skipped: Vec<SkillSkip>,
    /// The SHA-256 of the final three request parts (spec 35 rule 24).
    pub content_hash: String,
    /// The turn context's system prompt hash (feature 37).
    pub system_hash: String,
    /// The SHA-256 of the snapshot the request carries, when it carries one.
    pub snapshot_hash: Option<String>,
    /// The history messages sent outbound (feature 38 send seam).
    pub outbound_history: Vec<SessionMessage>,
    /// The model-limit diagnostics projected into `context.built` (p32.1).
    ///
    /// `None` for builds that never resolved model limits, such as fixtures
    /// and restored contexts predating the frozen limits.
    pub model_limit_diagnostics: Option<ModelLimitDiagnostics>,
}

/// Whether a kept segment was shrunk during truncation.
///
/// For the source-namespace-mismatched kinds, the truncation record's `source`
/// is a file path (`AgentInstructions`), a skill name (`SkillCatalog`), or a seq
/// string (`ToolResults`), never the segment's own `source`. Those segments are
/// reported truncated on any same-kind shrink. Every other kind keeps the exact
/// `(kind, source)` pair match so a same-source different-kind record cannot
/// misreport.
fn segment_truncated(
    segment: &Segment,
    truncated: &[TruncationRecord],
    shrunk: &HashSet<(&str, &str)>,
) -> bool {
    match segment.kind {
        SegmentKind::AgentInstructions | SegmentKind::SkillCatalog => truncated
            .iter()
            .any(|record| record.kind == segment.kind && record.bytes_original.is_some()),
        SegmentKind::ToolResults => truncated.iter().any(|record| {
            record.reason == TruncationReason::ToolResultBudget && record.bytes_original.is_some()
        }),
        _ => shrunk.contains(&(segment.kind.as_str(), segment.source.as_str())),
    }
}

impl BuiltContext {
    /// Whether the complete request reached the 95% emergency waterline.
    #[must_use]
    pub fn needs_emergency_trim(&self) -> bool {
        self.tokens_estimated.saturating_mul(100) >= self.effective_total.saturating_mul(95)
    }

    /// Attaches the model-limit diagnostics `to_event` reports.
    #[must_use]
    pub fn with_model_limit_diagnostics(mut self, diagnostics: ModelLimitDiagnostics) -> Self {
        self.model_limit_diagnostics = Some(diagnostics);
        self
    }

    /// Projects this build report into a `context.built` session event.
    ///
    /// `segments` is zipped with `segment_tokens` (the two lists are parallel by
    /// construction); the core truncation, dedup, and skill-skip records are
    /// copied in their already-sorted order. `model_call_index` is the turn's
    /// model-call counter: 0 for the first call of the turn and one more for
    /// each retry or tool round (p38.0 §3.1 rule 5).
    #[must_use]
    pub fn to_event(&self, turn_id: TurnId, model_call_index: u32) -> SessionEvent {
        self.to_event_with_prefix(turn_id, model_call_index, None)
    }

    /// Projects this build with an explicit outbound prefix.
    ///
    /// The runtime observes the committed request just before the append, so
    /// it can pass the prefix here without cloning the whole build.
    #[must_use]
    pub fn to_event_with_prefix(
        &self,
        turn_id: TurnId,
        model_call_index: u32,
        prefix: Option<&HistoryPrefix>,
    ) -> SessionEvent {
        debug_assert_eq!(self.segments.len(), self.segment_tokens.len());
        let shrunk: HashSet<(&str, &str)> = self
            .truncated
            .iter()
            .filter(|record| record.bytes_original.is_some())
            .map(|record| (record.kind.as_str(), record.source.as_str()))
            .collect();
        let segments = self
            .segments
            .iter()
            .zip(&self.segment_tokens)
            .map(|(segment, &tokens)| SegmentMeta {
                kind: segment.kind.as_str().to_owned(),
                channel: segment.channel.as_str().to_owned(),
                source: segment.source.clone(),
                bytes: segment.content.len() as u64,
                truncated: segment_truncated(segment, &self.truncated, &shrunk),
                tokens: Some(tokens),
            })
            .collect();
        let truncated = self
            .truncated
            .iter()
            .map(|record| EventTruncationRecord {
                kind: record.kind.as_str().to_owned(),
                dropped: record.dropped,
                reason: record.reason.as_str().to_owned(),
                kept_seqs: record.kept_seqs,
                source: Some(record.source.clone()),
                bytes_original: record.bytes_original,
            })
            .collect();
        let deduped = self
            .deduped
            .iter()
            .map(|record| DedupMeta {
                kind: record.kind.as_str().to_owned(),
                kept_source: record.kept_source.clone(),
                dropped_source: record.dropped_source.clone(),
            })
            .collect();
        let skill_skipped = self
            .skill_skipped
            .iter()
            .map(|skip| SkillSkipMeta {
                path: skip.path.clone(),
                reason: skip.reason.as_str().to_owned(),
            })
            .collect();
        let limits = self.model_limit_diagnostics.as_ref();
        SessionEvent::ContextBuilt {
            turn_id,
            model_call_index,
            context_hash: self.content_hash.clone(),
            system_prompt_hash: self.system_hash.clone(),
            snapshot_hash: self.snapshot_hash.clone(),
            tokens_estimated: self.tokens_estimated as u64,
            segments,
            truncated,
            tool_table_tokens: Some(self.tool_table_tokens as u64),
            truncated_total: Some(self.truncated_total),
            deduped,
            skill_skipped,
            model_context_window: limits.map(|d| u64::from(d.model_context_window)),
            model_input_limit: limits.map(|d| u64::from(d.model_input_limit)),
            model_output_reservation: limits.map(|d| u64::from(d.model_output_reservation)),
            model_window_source: limits.map(|d| d.model_window_source.as_str().to_owned()),
            model_input_source: limits.map(|d| d.model_input_source.as_str().to_owned()),
            // The legacy key is exactly the input source (spec 32.1 §3.10).
            model_limit_source: limits.map(|d| d.model_input_source.as_str().to_owned()),
            estimate_ratio: limits.map(|d| d.estimate_ratio),
            estimate_factor: limits.map(|d| d.estimate_factor),
            fallback: limits.map(|d| d.fallback),
            observed_above_window: limits.map(|d| d.observed_above_window),
            catalog_status: limits.map(|d| d.catalog_status.as_str().to_owned()),
            model_capability_vision_source: limits
                .map(|d| d.model_capability_vision_source.as_str().to_owned()),
            history_first_seq: prefix.map(|prefix| prefix.first_seq),
            history_last_seq: prefix.map(|prefix| prefix.last_seq),
            history_entry_count: prefix.map(|prefix| prefix.history_entry_count as u64),
            history_wire_message_count: prefix.map(|prefix| prefix.wire_message_count as u64),
            history_prefix_hash: prefix
                .map(|prefix| crate::surface::hex_lower(&prefix.prefix_hash)),
            prefix_state: prefix.map(|prefix| prefix.state.as_str().to_owned()),
        }
    }
}

/// One history message with its sequence number.
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryEntry {
    /// The message sequence number.
    pub seq: u64,
    /// The message itself.
    pub message: SessionMessage,
}

/// Everything the budget builder needs to produce a [`BuiltContext`].
#[derive(Debug)]
pub struct BudgetInput<'a> {
    /// The originating context request.
    pub request: &'a ContextRequest,
    /// The assembled segments before truncation.
    pub segments: Vec<Segment>,
    /// The dedup records recorded during the build.
    pub deduped: Vec<DedupRecord>,
    /// The history entries available to the History channel.
    pub history: &'a [HistoryEntry],
    /// Whether History may drop older groups.
    pub history_policy: HistoryPolicy,
    /// The history message that must survive truncation, if any.
    ///
    /// A subagent's first user message is its TaskEnvelope; a parent's pin is
    /// the branch goal. The pin carries the original bytes so a compaction
    /// that shadowed the goal cannot hide it from the planner.
    pub history_pin: Option<HistoryPin>,
    /// The serialized tool table JSON.
    pub tool_table_json: &'a str,
    /// The tool specs the table was serialized from, for the canonical hash.
    pub tools: &'a [ToolSpec],
    /// The number of tools in the table.
    pub tool_count: usize,
    /// The configured budget for this turn.
    pub budget: ContextBudget,
    /// The model context window size in tokens.
    pub context_window: u32,
    /// The per-call input ceiling from `ModelLimits::call_input_limit`.
    pub call_input_limit: u32,
    /// The model's maximum output tokens.
    pub model_max_output_tokens: u32,
    /// The output tokens reserved for the response.
    pub reserved_output_tokens: u32,
    /// The system prompt hash (feature 37).
    pub system_prompt_hash: &'a str,
    /// The prior session-wide cumulative truncation count.
    pub truncated_total_prior: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_extension::{BudgetClass, SegmentKind, SkillSkipReason};
    use rsia_protocol::SeqRange;

    use crate::context::records::TruncationReason;

    #[test]
    fn the_event_carries_every_diagnostic() {
        let built = BuiltContext {
            segments: vec![
                Segment::new(
                    SegmentKind::BasePrompt,
                    "b",
                    "base",
                    0,
                    BudgetClass::Fixed,
                    false,
                ),
                Segment::new(
                    SegmentKind::UserMemory,
                    "b",
                    "mem",
                    0,
                    BudgetClass::Fixed,
                    false,
                ),
            ],
            segment_tokens: vec![1, 2],
            tokens_estimated: 5,
            effective_total: 5,
            tool_table_tokens: 2,
            truncated: vec![
                TruncationRecord {
                    kind: SegmentKind::History,
                    source: "surface".into(),
                    reason: TruncationReason::ChannelBudget,
                    dropped: 2,
                    kept_seqs: Some(SeqRange { first: 3, last: 9 }),
                    bytes_original: None,
                },
                TruncationRecord {
                    kind: SegmentKind::BasePrompt,
                    source: "b".into(),
                    reason: TruncationReason::PolicyBudget,
                    dropped: 5,
                    kept_seqs: None,
                    bytes_original: Some(100),
                },
            ],
            truncated_total: 7,
            deduped: vec![DedupRecord {
                kind: SegmentKind::UserMemory,
                kept_source: "a".into(),
                dropped_source: "b".into(),
            }],
            skill_skipped: vec![SkillSkip {
                path: "x".into(),
                reason: SkillSkipReason::Unreadable,
            }],
            content_hash: "c".into(),
            system_hash: "s".into(),
            snapshot_hash: Some("n".into()),
            outbound_history: vec![],
            model_limit_diagnostics: None,
        };
        let event = built.to_event(TurnId::new(), 0);
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["context.built"]["tool_table_tokens"], 2);
        assert_eq!(json["context.built"]["truncated_total"], 7);
        assert_eq!(json["context.built"]["deduped"][0]["kept_source"], "a");
        assert_eq!(json["context.built"]["skill_skipped"][0]["path"], "x");
        assert_eq!(json["context.built"]["segments"][0]["tokens"], 1);

        let drop = &json["context.built"]["truncated"][0];
        assert_eq!(drop["source"], "surface");
        assert_eq!(drop["reason"], "channel_budget");
        assert_eq!(drop["dropped"], 2);
        assert_eq!(drop["kept_seqs"]["first"], 3);
        assert_eq!(drop["kept_seqs"]["last"], 9);

        let shrink = &json["context.built"]["truncated"][1];
        assert_eq!(shrink["source"], "b");
        assert_eq!(shrink["reason"], "policy_budget");
        assert_eq!(shrink["dropped"], 5);
        assert_eq!(shrink["bytes_original"], 100);
        assert_eq!(json["context.built"]["segments"][0]["truncated"], true);
        assert_eq!(json["context.built"]["segments"][1]["truncated"], false);
    }

    #[test]
    fn a_source_namespace_mismatch_still_marks_the_segment_truncated() {
        let built = BuiltContext {
            segments: vec![
                Segment::new(
                    SegmentKind::AgentInstructions,
                    "agent",
                    "kept",
                    0,
                    BudgetClass::Fixed,
                    false,
                ),
                Segment::new(
                    SegmentKind::SkillCatalog,
                    "skills",
                    "kept",
                    0,
                    BudgetClass::Fixed,
                    false,
                ),
                Segment::new(
                    SegmentKind::ToolResults,
                    "surface",
                    "",
                    0,
                    BudgetClass::Fixed,
                    false,
                ),
            ],
            segment_tokens: vec![1, 2, 3],
            tokens_estimated: 6,
            effective_total: 6,
            tool_table_tokens: 0,
            truncated: vec![
                TruncationRecord {
                    kind: SegmentKind::AgentInstructions,
                    source: "/path/AGENTS.md".into(),
                    reason: TruncationReason::InstructionFileBudget,
                    dropped: 0,
                    kept_seqs: None,
                    bytes_original: Some(2000),
                },
                TruncationRecord {
                    kind: SegmentKind::SkillCatalog,
                    source: "alpha".into(),
                    reason: TruncationReason::CatalogBudget,
                    dropped: 0,
                    kept_seqs: None,
                    bytes_original: Some(3000),
                },
                TruncationRecord {
                    kind: SegmentKind::ToolResults,
                    source: "7".into(),
                    reason: TruncationReason::ToolResultBudget,
                    dropped: 0,
                    kept_seqs: None,
                    bytes_original: Some(5000),
                },
            ],
            truncated_total: 3,
            deduped: vec![],
            skill_skipped: vec![],
            content_hash: "c".into(),
            system_hash: "s".into(),
            snapshot_hash: Some("n".into()),
            outbound_history: vec![],
            model_limit_diagnostics: None,
        };
        let event = built.to_event(TurnId::new(), 0);
        let json = serde_json::to_value(&event).unwrap();
        // A file-path source still marks the AgentInstructions placeholder.
        assert_eq!(json["context.built"]["segments"][0]["truncated"], true);
        // A skill-name source still marks the SkillCatalog placeholder.
        assert_eq!(json["context.built"]["segments"][1]["truncated"], true);
        // A seq source still marks the ToolResults placeholder.
        assert_eq!(json["context.built"]["segments"][2]["truncated"], true);
    }

    #[test]
    fn defaults_match_the_spec_table() {
        let b = ContextBudget::default();
        assert_eq!(b.base_prompt, 8_000);
        assert_eq!(b.agent_instructions, 8_000);
        assert_eq!(b.preset_instructions, 4_000);
        assert_eq!(b.skill_catalog, 2_000);
        assert_eq!(b.runtime_context, 512);
        assert_eq!(b.compaction_summary, 2_048);
        assert_eq!(b.policy_context, 1_000);
        assert_eq!(b.tool_result, 4_000);
        assert_eq!(b.history, BudgetRef::Remaining);
        assert_eq!(b.total, None);
    }

    #[test]
    fn effective_total_is_min_of_config_and_window() {
        let b = ContextBudget::default();
        let effective = b.effective_total(8192, 6144).unwrap();
        assert_eq!(effective, 5120); // 8192 - 2048 - max(1024, 81)
        assert_eq!(b.total, None);
        assert_eq!(ContextBudget::estimate_slack(8192), 1024);
        assert_eq!(ContextBudget::estimate_slack(100_000), 1024);
    }

    #[test]
    fn a_window_without_room_is_too_small() {
        let b = ContextBudget::default();
        assert!(matches!(
            b.effective_total(3000, 500),
            Err(ContextBudgetError::ContextBudgetTooSmall(_))
        ));
    }

    #[test]
    fn a_preset_above_four_thousand_tokens_is_invalid_config() {
        let b = ContextBudget {
            preset_instructions: 4001,
            ..ContextBudget::default()
        };
        assert!(matches!(
            b.effective_total(8192, 6144),
            Err(ContextBudgetError::ConfigInvalid {
                field: "preset_instructions",
                ..
            })
        ));
    }

    #[test]
    fn preset_overrides_may_only_tighten() {
        let builtin = ContextBudget::default();
        let mut deployment = builtin.clone();
        deployment.agent_instructions = 6_000;

        let too_wide = ContextBudgetOverrides {
            agent_instructions: Some(10_000),
            ..Default::default()
        };
        assert!(matches!(
            too_wide.apply(&builtin, &deployment),
            Err(ContextBudgetError::ConfigInvalid {
                field: "agent_instructions",
                ..
            })
        ));
        let ok = ContextBudgetOverrides {
            agent_instructions: Some(4_000),
            ..Default::default()
        };
        assert_eq!(
            ok.apply(&builtin, &deployment).unwrap().agent_instructions,
            4_000
        );
        let above_builtin = ContextBudgetOverrides {
            agent_instructions: Some(16_000),
            ..Default::default()
        };
        assert!(
            above_builtin
                .apply(&builtin, &ContextBudget::default())
                .is_err()
        );
        let explicit_total = ContextBudget {
            total: Some(100_000),
            ..ContextBudget::default()
        };
        let above_total = ContextBudgetOverrides {
            total: Some(200_000),
            ..Default::default()
        };
        assert!(above_total.apply(&builtin, &explicit_total).is_err());

        let open_total = ContextBudgetOverrides {
            total: Some(200_000),
            ..Default::default()
        };
        assert!(open_total.apply(&builtin, &builtin).is_ok());
    }

    #[test]
    fn a_deployment_goal_round_above_the_builtin_is_invalid() {
        assert!(
            ContextBudgetOverrides::default()
                .apply(
                    &ContextBudget::default(),
                    &ContextBudget {
                        goal_round: 4096,
                        ..Default::default()
                    },
                )
                .is_err()
        );
    }
}

#[cfg(test)]
mod append_only_budget_default_tests {
    use super::*;

    #[test]
    fn a_default_total_uses_the_whole_call_window() {
        let budget = ContextBudget::default();
        let effective = budget.effective_total(1_000_000, 991_808).unwrap();
        assert_eq!(effective, 981_808);
        assert_eq!(budget.total, None);
    }

    #[test]
    fn an_explicit_total_is_a_cap_and_is_not_rewritten() {
        let budget = ContextBudget {
            total: Some(100_000),
            ..ContextBudget::default()
        };
        assert_eq!(budget.effective_total(1_000_000, 991_808).unwrap(), 100_000);
        assert_eq!(budget.total, Some(100_000));
    }

    #[test]
    fn a_call_limit_without_slack_is_too_small() {
        let budget = ContextBudget::default();
        assert!(matches!(
            budget.effective_total(8192, 1024),
            Err(ContextBudgetError::ContextBudgetTooSmall(_))
        ));
    }
}
