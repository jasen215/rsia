//! Four-step budget allocation, assembly, and hashing (spec 35 §3).
//!
//! `build_budgeted_context` is the budget pipeline's tail. It partitions the
//! already-assembled segments, applies the fixed / System / Snapshot / History
//! allocations in that order, rebuilds the two compressible System segments
//! (`AgentInstructions` and `SkillCatalog`) from the request snapshots, and
//! truncates oversized `PolicyContext` content before assembling the survivors
//! and hashing the three model-visible parts.

use rsia_extension::{BudgetClass, Segment, SegmentKind, SnapshotInput};
use rsia_protocol::{ContentBlock, ContextForm, SeqRange, SessionMessage};

use crate::context::budget::catalog::plan_catalog;
use crate::context::budget::error::{
    APPEND_ONLY_OVERFLOW, BudgetShortfall, CONFIGURED_HISTORY_CAP, ContextBudgetError,
};
use crate::context::budget::history::{HistoryLayout, HistoryPlan, cost_of, plan_history_with};
use crate::context::budget::instructions::plan_instructions;
use crate::context::budget::truncate::truncate_to_tokens;
use crate::context::budget::types::{
    BudgetInput, BudgetRef, BuiltContext, ContextBudget, HistoryEntry, HistoryPin, HistoryPolicy,
    PinRender,
};
use crate::context::canonical::request_content_hash;
use crate::context::cost::{
    MESSAGE_OVERHEAD, snapshot_section_marginal_cost, system_fixed_cost_with_protocol,
    system_segment_cost,
};
use crate::context::error::ContextBuildError;
use crate::context::estimate::estimate_tokens;
use crate::context::records::{
    SNAPSHOT_DROP_ORDER, TruncationReason, TruncationRecord, sort_deduped, sort_truncations,
};
use crate::context::render::{SNAPSHOT_INTRO, render_snapshot, render_system};
use crate::memory::{memory_slice, section_overhead};
use crate::surface::sha256_hex_parts;

/// The fixed cap for the `GroupBacklog` snapshot kind (spec 110.2 §3.3).
///
/// It has no deployment configuration key: the backlog is transient context,
/// so one constant is the whole policy.
pub const GROUP_BACKLOG_TOKEN_CAP: usize = 1_500;

/// Allocates the four budget steps and returns the assembled, hashed context.
///
/// # Errors
///
/// Returns [`ContextBudgetError::Build`] when the base prompt is missing, and
/// [`ContextBudgetError::ContextBudgetTooSmall`] when any mandatory allocation
/// (fixed segments, tool table, the preset, the mandatory history tail, or the
/// policy context) cannot fit within the effective total.
pub fn build_budgeted_context(input: BudgetInput<'_>) -> Result<BuiltContext, ContextBudgetError> {
    let budget = &input.budget;
    let total = budget.effective_total(input.context_window, input.call_input_limit)?;
    if input.reserved_output_tokens > input.model_max_output_tokens {
        return Err(ContextBudgetError::ConfigInvalid {
            field: "reserved_output_tokens",
            value: input.reserved_output_tokens as usize,
        });
    }

    // ---- Fixed ----
    let safety = input
        .segments
        .iter()
        .find(|s| s.kind == SegmentKind::SafetyPreamble)
        .map(|s| s.content.as_str())
        .unwrap_or("");
    let base = input
        .segments
        .iter()
        .find(|s| s.kind == SegmentKind::BasePrompt)
        .map(|s| s.content.as_str())
        .ok_or(ContextBudgetError::Build(
            ContextBuildError::MissingBasePrompt,
        ))?;
    let protocol = input
        .segments
        .iter()
        .find(|s| s.kind == SegmentKind::SubagentProtocol);

    let tool_table_tokens = estimate_tokens(input.tool_table_json);
    if tool_table_tokens > total / 4 {
        return Err(ContextBudgetError::ContextBudgetTooSmall(BudgetShortfall {
            reason: "tool table exceeds a quarter of the budget",
            needed: tool_table_tokens,
            available: total / 4,
            tool_count: Some(input.tool_count),
            tool_table_bytes: Some(input.tool_table_json.len()),
        }));
    }

    let fixed = system_fixed_cost_with_protocol(
        safety,
        base,
        protocol.map(|segment| segment.content.as_str()),
    ) + tool_table_tokens;
    if fixed > total {
        return Err(shortfall("fixed segments exceed the budget", fixed, total));
    }

    let mut remaining = total - fixed;
    let mut truncated: Vec<TruncationRecord> = Vec::new();

    // ---- Prepare history once ----
    // The history already holds the processed tool-result view, so the budget
    // pipeline plans over it unchanged (p46).
    let history_layout = HistoryLayout::new(input.history);

    // ---- System ----
    let mut system_tokens = 0usize;
    let mut system_survivors: Vec<Segment> = Vec::new();

    if let Some(template) = input
        .segments
        .iter()
        .find(|s| s.kind == SegmentKind::AgentInstructions)
    {
        let granted = budget.agent_instructions.min(remaining);
        let plan = plan_instructions(
            &input.request.instructions.files,
            granted,
            budget.agent_instructions / 2,
        );
        truncated.extend(plan.records);
        if !plan.content.is_empty() {
            let mut seg = template.clone();
            seg.content = plan.content;
            let cost = system_segment_cost(&seg.content);
            system_tokens += cost;
            remaining -= cost;
            system_survivors.push(seg);
        }
    }

    let preset: Vec<&Segment> = input
        .segments
        .iter()
        .filter(|s| s.kind == SegmentKind::PresetInstructions)
        .collect();
    if !preset.is_empty() {
        let preset_cost: usize = preset.iter().map(|s| system_segment_cost(&s.content)).sum();
        if preset_cost > remaining {
            return Err(shortfall(
                "preset instructions do not fit",
                preset_cost,
                remaining,
            ));
        }
        for seg in preset {
            system_survivors.push(seg.clone());
        }
        system_tokens += preset_cost;
        remaining -= preset_cost;
    }

    if let Some(template) = input
        .segments
        .iter()
        .find(|s| s.kind == SegmentKind::SkillCatalog)
    {
        let granted = budget.skill_catalog.min(remaining);
        let plan = plan_catalog(&input.request.skills.entries, granted);
        truncated.extend(plan.records);
        if let Some(content) = plan.content {
            let mut seg = template.clone();
            seg.content = content;
            let cost = system_segment_cost(&seg.content);
            system_tokens += cost;
            remaining -= cost;
            system_survivors.push(seg);
        }
    }

    // ---- Mandatory tail ----
    let tail = history_layout.tail_tokens(input.history);
    if tail > remaining {
        return Err(shortfall(
            "mandatory history tail does not fit",
            tail,
            remaining,
        ));
    }
    remaining -= tail;

    // ---- Snapshot ----
    // Only `Inline` renders the channel. The other two modes carry the
    // snapshot elsewhere, so rendering it here would charge it twice
    // (p38.0 §3.4 rules 2-3).
    let inline_snapshot = matches!(input.request.snapshot, SnapshotInput::Inline);
    let mut snapshot_kept: Vec<Segment> = Vec::new();
    let mut snapshot_tokens = 0usize;

    // PolicyContext first: truncate each segment, then check the whole-policy
    // delta against what is left.
    let policy_segs: Vec<Segment> = input
        .segments
        .iter()
        .filter(|s| s.kind == SegmentKind::PolicyContext)
        .cloned()
        .collect();
    if inline_snapshot && !policy_segs.is_empty() {
        let mut truncated_policy: Vec<Segment> = Vec::new();
        for seg in &policy_segs {
            let t = truncate_to_tokens(&seg.content, budget.policy_context);
            if t.truncated {
                truncated.push(TruncationRecord {
                    kind: SegmentKind::PolicyContext,
                    source: seg.source.clone(),
                    reason: TruncationReason::PolicyBudget,
                    dropped: 0,
                    kept_seqs: None,
                    bytes_original: Some(t.bytes_original as u64),
                });
            }
            let mut kept = seg.clone();
            kept.content = t.text;
            truncated_policy.push(kept);
        }
        let delta = estimate_tokens(SNAPSHOT_INTRO)
            + MESSAGE_OVERHEAD
            + truncated_policy
                .iter()
                .map(|s| snapshot_section_marginal_cost(s.kind, &s.content))
                .sum::<usize>();
        if delta > remaining {
            return Err(shortfall("policy context does not fit", delta, remaining));
        }
        remaining -= delta;
        snapshot_tokens += delta;
        snapshot_kept.extend(truncated_policy);
    }

    // Then the fixed drop order, admitted highest-value first: the first kind
    // that does not fit is dropped whole together with every lower-value kind.
    for kind in SNAPSHOT_DROP_ORDER.iter().rev().copied() {
        if !inline_snapshot {
            break;
        }
        let kind_segs: Vec<Segment> = input
            .segments
            .iter()
            .filter(|s| s.kind == kind)
            .cloned()
            .collect();
        if kind_segs.is_empty() {
            continue;
        }

        let mut delta: usize = if snapshot_kept.is_empty() {
            estimate_tokens(SNAPSHOT_INTRO) + MESSAGE_OVERHEAD
        } else {
            0
        };
        delta += kind_segs
            .iter()
            .map(|s| snapshot_section_marginal_cost(s.kind, &s.content))
            .sum::<usize>();

        if delta > snapshot_cap(budget, kind).min(remaining) {
            let start = SNAPSHOT_DROP_ORDER
                .iter()
                .position(|k| *k == kind)
                .expect("kind is in the drop order");
            for dropped_kind in &SNAPSHOT_DROP_ORDER[..=start] {
                for seg in input.segments.iter().filter(|s| s.kind == *dropped_kind) {
                    truncated.push(TruncationRecord {
                        kind: seg.kind,
                        source: seg.source.clone(),
                        reason: TruncationReason::ChannelBudget,
                        dropped: 1,
                        kept_seqs: None,
                        bytes_original: None,
                    });
                }
            }
            break;
        }

        snapshot_kept.extend(kind_segs);
        remaining -= delta;
        snapshot_tokens += delta;
    }

    // ---- Candidate ----
    // The candidate is the trailing snapshot message the kernel will append.
    // It is budgeted and hashed here but never enters `outbound_history`
    // (p38.0 §3.4 rules 3-4).
    let candidate_text = match &input.request.snapshot {
        SnapshotInput::Candidate { text, .. } => {
            if text.is_empty() {
                return Err(ContextBudgetError::ConfigInvalid {
                    field: "snapshot.candidate",
                    value: 0,
                });
            }
            Some(text.as_str())
        }
        SnapshotInput::Inline | SnapshotInput::MaterializedInHistory => None,
    };
    let candidate_tokens =
        candidate_text.map_or(0, |text| MESSAGE_OVERHEAD + estimate_tokens(text));
    if candidate_tokens > remaining {
        return Err(shortfall(
            "candidate snapshot does not fit",
            candidate_tokens,
            remaining,
        ));
    }

    // ---- History ----
    let (full_history_cost, full_tool_tokens) = cost_of(input.history, 0, input.history.len());
    let plan = match input.history_policy {
        HistoryPolicy::AppendOnly => {
            let cap = match budget.history {
                BudgetRef::Fixed(cap) => cap,
                BudgetRef::Remaining => usize::MAX,
            };
            if full_history_cost > cap {
                return Err(overflow(CONFIGURED_HISTORY_CAP, full_history_cost, cap));
            }
            let mut plan = HistoryPlan {
                kept: input.history.to_vec(),
                tokens: full_history_cost,
                tool_result_tokens: full_tool_tokens,
                records: Vec::new(),
            };
            insert_pin_without_trim(&input, &mut plan, cap)?;
            plan
        }
        HistoryPolicy::EmergencyTrim => {
            let target = total.saturating_mul(9) / 10;
            let non_history = fixed + system_tokens + snapshot_tokens + candidate_tokens;
            let extra = target.saturating_sub(non_history.saturating_add(tail));
            let target_budget = tail.saturating_add(extra);
            let history_budget = match budget.history {
                BudgetRef::Remaining => target_budget,
                BudgetRef::Fixed(cap) => target_budget.min(cap),
            };
            plan_history_pinned(
                &input,
                &history_layout,
                history_budget,
                TruncationReason::EmergencyOverflow,
            )?
        }
    };
    truncated.extend(plan.records);
    let outbound_history: Vec<SessionMessage> = plan.kept.into_iter().map(|e| e.message).collect();
    let history_tokens = plan.tokens;
    let history_tool_result_tokens = plan.tool_result_tokens;

    let tokens_estimated =
        fixed + system_tokens + snapshot_tokens + candidate_tokens + history_tokens;
    if tokens_estimated > total {
        return Err(match input.history_policy {
            HistoryPolicy::AppendOnly => overflow(APPEND_ONLY_OVERFLOW, tokens_estimated, total),
            HistoryPolicy::EmergencyTrim => shortfall(
                "history still exceeds the effective budget after trimming",
                tokens_estimated,
                total,
            ),
        });
    }

    // ---- Assemble ----
    let mut segments: Vec<Segment> = Vec::new();
    let mut segment_tokens: Vec<u64> = Vec::new();

    // Assemble the System channel in the same key order the renderer uses:
    // safety, base, agent instructions, the fixed protocol, preset, skills.
    let mut system_parts: Vec<(Segment, u64)> = Vec::new();
    if let Some(seg) = input
        .segments
        .iter()
        .find(|s| s.kind == SegmentKind::SafetyPreamble)
    {
        system_parts.push((seg.clone(), estimate_tokens(safety) as u64));
    }
    if let Some(seg) = input
        .segments
        .iter()
        .find(|s| s.kind == SegmentKind::BasePrompt)
    {
        system_parts.push((
            seg.clone(),
            (estimate_tokens("\n\n") + estimate_tokens(base) + MESSAGE_OVERHEAD) as u64,
        ));
    }
    for seg in &system_survivors {
        system_parts.push((seg.clone(), system_segment_cost(&seg.content) as u64));
    }
    if let Some(seg) = protocol {
        system_parts.push((seg.clone(), system_segment_cost(&seg.content) as u64));
    }
    system_parts.sort_by(|left, right| crate::context::cmp_segment_key(&left.0, &right.0));
    for (seg, tokens) in system_parts {
        segments.push(seg);
        segment_tokens.push(tokens);
    }

    snapshot_kept.sort_by(crate::context::cmp_segment_key);
    let mut first_snapshot = true;
    for seg in &snapshot_kept {
        segments.push(seg.clone());
        let mut tokens = snapshot_section_marginal_cost(seg.kind, &seg.content);
        if first_snapshot {
            tokens += estimate_tokens(SNAPSHOT_INTRO) + MESSAGE_OVERHEAD;
            first_snapshot = false;
        }
        segment_tokens.push(tokens as u64);
    }

    segments.push(Segment::new(
        SegmentKind::History,
        "surface",
        "",
        0,
        BudgetClass::Fixed,
        false,
    ));
    segment_tokens.push((history_tokens - history_tool_result_tokens) as u64);
    segments.push(Segment::new(
        SegmentKind::ToolResults,
        "surface",
        "",
        0,
        BudgetClass::Fixed,
        false,
    ));
    segment_tokens.push(history_tool_result_tokens as u64);

    assert!(
        tokens_estimated <= total,
        "budget accounting exceeded the effective total"
    );

    // ---- Hashes ----
    let system_text = render_system(&segments);
    let snapshot_text = render_snapshot(&segments);
    let snapshot_hash = match &input.request.snapshot {
        SnapshotInput::Inline => {
            (!snapshot_text.is_empty()).then(|| sha256_hex_parts(&[snapshot_text.as_bytes()]))
        }
        SnapshotInput::MaterializedInHistory => {
            last_snapshot_text(&outbound_history).map(|text| sha256_hex_parts(&[text.as_bytes()]))
        }
        SnapshotInput::Candidate { text, .. } => Some(sha256_hex_parts(&[text.as_bytes()])),
    };
    let content_hash = request_content_hash(
        &system_text,
        (!snapshot_text.is_empty()).then_some(snapshot_text.as_str()),
        &outbound_history,
        candidate_text,
        input.tools,
    );
    let system_hash = input.system_prompt_hash.to_owned();

    // ---- Finalize records ----
    sort_truncations(&mut truncated);
    let mut deduped = input.deduped;
    sort_deduped(&mut deduped);

    let mut skill_skipped = input.request.skills.skipped.clone();
    skill_skipped.sort_by(|a, b| a.path.cmp(&b.path));

    let truncated_total = input.truncated_total_prior + truncated.len() as u64;

    Ok(BuiltContext {
        segments,
        segment_tokens,
        tokens_estimated,
        effective_total: total,
        tool_table_tokens,
        truncated,
        truncated_total,
        deduped,
        skill_skipped,
        content_hash,
        system_hash,
        snapshot_hash,
        outbound_history,
        model_limit_diagnostics: None,
    })
}

/// The text of the last history message that carries a materialized snapshot.
fn last_snapshot_text(history: &[SessionMessage]) -> Option<String> {
    history
        .iter()
        .rev()
        .find(|message| message.source.form == Some(ContextForm::Snapshot))
        .map(|message| {
            message
                .content
                .iter()
                .filter_map(|block| match block {
                    ContentBlock::Text { text } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<String>()
        })
}

/// The per-kind cap for a Snapshot kind, taken from [`ContextBudget`].
fn snapshot_cap(budget: &ContextBudget, kind: SegmentKind) -> usize {
    match kind {
        SegmentKind::CompactionSummary => budget.compaction_summary,
        SegmentKind::RuntimeContext => budget.runtime_context,
        SegmentKind::ActiveTodos => budget.active_todos,
        SegmentKind::GoalRound => budget.goal_round,
        SegmentKind::ExternalKnowledge => budget.external_knowledge,
        SegmentKind::Experience => budget.experience,
        // The same slice that bounds writes plus the fixed section overhead
        // the rendered heading and separators cost.
        SegmentKind::WorkspaceMemory => {
            memory_slice(budget.workspace_memory).saturating_add(section_overhead())
        }
        SegmentKind::UserMemory => budget.user_memory,
        SegmentKind::GroupBacklog => GROUP_BACKLOG_TOKEN_CAP,
        _ => unreachable!("not a snapshot-capped kind: {kind:?}"),
    }
}

/// A `ContextBudgetTooSmall` shortfall without a tool table.
fn shortfall(reason: &'static str, needed: usize, available: usize) -> ContextBudgetError {
    ContextBudgetError::ContextBudgetTooSmall(BudgetShortfall {
        reason,
        needed,
        available,
        tool_count: None,
        tool_table_bytes: None,
    })
}

/// A history overflow that emergency trimming may resolve.
fn overflow(reason: &'static str, needed: usize, available: usize) -> ContextBudgetError {
    ContextBudgetError::HistoryOverflow(BudgetShortfall {
        reason,
        needed,
        available,
        tool_count: None,
        tool_table_bytes: None,
    })
}

/// Plan the History channel, keeping an arbitrary pinned message.
///
/// The planner first runs over the whole history. When the pin already
/// survives, nothing is added. Otherwise its original bytes, frame, or excerpt
/// are charged separately, the original is removed from the tail slice, and
/// the pin is prepended to the kept suffix. A framed goal degrades to its
/// excerpt when the full pair does not fit.
fn plan_history_pinned(
    input: &BudgetInput<'_>,
    layout: &HistoryLayout,
    history_budget: usize,
    reason: TruncationReason,
) -> Result<HistoryPlan, ContextBudgetError> {
    let Some(pin) = input.history_pin.as_ref() else {
        return plan_history_with(layout, input.history, history_budget, reason);
    };

    let initial = plan_history_with(layout, input.history, history_budget, reason)?;
    if initial
        .kept
        .iter()
        .any(|entry| entry.message.id == pin.original.id)
    {
        return Ok(initial);
    }

    let mut pinned = pin_entries(pin);
    let (mut pinned_cost, _) = cost_of(&pinned, 0, pinned.len());
    if pinned_cost > history_budget
        && pin.render == PinRender::Framed
        && let Some(excerpt) = &pin.excerpt
    {
        pinned = vec![HistoryEntry {
            seq: pin.seq,
            message: excerpt.clone(),
        }];
        (pinned_cost, _) = cost_of(&pinned, 0, pinned.len());
    }
    let Some(tail_budget) = history_budget.checked_sub(pinned_cost) else {
        return Err(shortfall(
            "the pinned history message does not fit",
            pinned_cost,
            history_budget,
        ));
    };

    let tail: Vec<HistoryEntry> = input
        .history
        .iter()
        .filter(|entry| entry.message.id != pin.original.id)
        .cloned()
        .collect();
    let tail_layout = HistoryLayout::new(&tail);
    let mut plan = plan_history_with(&tail_layout, &tail, tail_budget, reason)?;

    let mut kept = pinned;
    kept.append(&mut plan.kept);
    plan.kept = kept;
    plan.tokens += pinned_cost;
    // The planner counts drops against the slice it saw, so the pinned entry
    // is not part of its dropped count. Keep the range starting at the pin.
    match plan.records.first_mut() {
        Some(record) => {
            if let Some(range) = &mut record.kept_seqs {
                range.first = pin.seq;
            }
        }
        None if plan.kept.len() < input.history.len() => {
            plan.records.push(TruncationRecord {
                kind: SegmentKind::History,
                source: "surface".to_string(),
                reason,
                dropped: (input.history.len() - plan.kept.len()) as u64,
                kept_seqs: Some(SeqRange {
                    first: pin.seq,
                    last: plan.kept.last().map_or(pin.seq, |entry| entry.seq),
                }),
                bytes_original: None,
            });
        }
        None => {}
    }
    Ok(plan)
}

/// The messages one pin inserts, in output order.
fn pin_entries(pin: &HistoryPin) -> Vec<HistoryEntry> {
    match pin.render {
        PinRender::Original => vec![HistoryEntry {
            seq: pin.seq,
            message: pin.original.clone(),
        }],
        PinRender::Framed => {
            let mut entries = Vec::with_capacity(2);
            if let Some(frame) = &pin.frame {
                entries.push(HistoryEntry {
                    seq: pin.seq,
                    message: frame.clone(),
                });
            }
            entries.push(HistoryEntry {
                seq: pin.seq,
                message: pin.original.clone(),
            });
            entries
        }
        PinRender::Excerpt => pin
            .excerpt
            .iter()
            .map(|message| HistoryEntry {
                seq: pin.seq,
                message: message.clone(),
            })
            .collect(),
    }
}

/// Adds a pin that is absent from an append-only history.
///
/// Append-only keeps every visible message, so the only pin that needs work is
/// one whose original was already shadowed by a compaction. The pin degrades
/// to its excerpt when the full frame does not fit.
fn insert_pin_without_trim(
    input: &BudgetInput<'_>,
    plan: &mut HistoryPlan,
    available: usize,
) -> Result<(), ContextBudgetError> {
    let Some(pin) = input.history_pin.as_ref() else {
        return Ok(());
    };
    if plan
        .kept
        .iter()
        .any(|entry| entry.message.id == pin.original.id)
    {
        return Ok(());
    }
    let mut entries = pin_entries(pin);
    let (mut cost, _) = cost_of(&entries, 0, entries.len());
    if cost > available
        && pin.render == PinRender::Framed
        && let Some(excerpt) = &pin.excerpt
    {
        entries = vec![HistoryEntry {
            seq: pin.seq,
            message: excerpt.clone(),
        }];
        (cost, _) = cost_of(&entries, 0, entries.len());
    }
    if cost > available {
        return Err(shortfall(
            "the pinned history message does not fit",
            cost,
            available,
        ));
    }
    let mut kept = entries;
    kept.append(&mut plan.kept);
    plan.kept = kept;
    plan.tokens += cost;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::budget::types::HistoryEntry;
    use crate::context::estimate::estimate_tokens;
    use crate::context::records::DedupRecord;
    use rsia_extension::{
        ContextRequest, SegmentChannel, SkillSkip, SkillSkipReason, SkillSnapshot, ToolId,
        ToolSource, ToolSpec,
    };
    use rsia_protocol::{
        ContentBlock, MessageId, MessageRole, MessageSource, PresetId, SessionId, Timestamp,
        TurnId, WorkspaceId,
    };
    use std::sync::Arc;

    fn seg(kind: SegmentKind, source: &str, content: &str) -> Segment {
        Segment::new(kind, source, content, 0, BudgetClass::Fixed, true)
    }

    fn request() -> &'static ContextRequest {
        Box::leak(Box::new(ContextRequest::new(
            SessionId::new(),
            TurnId::new(),
            PresetId::new(),
            0,
            WorkspaceId::parse("workspace-a").unwrap(),
            "/tmp",
        )))
    }

    fn request_with_skips(paths: &[&str]) -> &'static ContextRequest {
        let mut req = ContextRequest::new(
            SessionId::new(),
            TurnId::new(),
            PresetId::new(),
            0,
            WorkspaceId::parse("workspace-a").unwrap(),
            "/tmp",
        );
        let skills = SkillSnapshot {
            skipped: paths
                .iter()
                .map(|p| SkillSkip {
                    path: (*p).to_string(),
                    reason: SkillSkipReason::Unreadable,
                })
                .collect(),
            ..SkillSnapshot::default()
        };
        let instructions = req.instructions.clone();
        let runtime = req.runtime.clone();
        req = req.with_snapshots(instructions, Arc::new(skills), runtime);
        Box::leak(Box::new(req))
    }

    fn input_with<'a>(
        req: &'a ContextRequest,
        segments: Vec<Segment>,
        history: &'a [HistoryEntry],
        tools: &'a str,
    ) -> BudgetInput<'a> {
        BudgetInput {
            request: req,
            segments,
            deduped: Vec::new(),
            history,
            history_policy: HistoryPolicy::EmergencyTrim,
            history_pin: None,
            tool_table_json: tools,
            tools: &[],
            tool_count: 0,
            budget: ContextBudget::default(),
            context_window: 8192,
            call_input_limit: 6144,
            model_max_output_tokens: 2048,
            reserved_output_tokens: 2048,
            system_prompt_hash: "",
            truncated_total_prior: 0,
        }
    }

    fn input<'a>(
        segments: Vec<Segment>,
        history: &'a [HistoryEntry],
        tools: &'a str,
    ) -> BudgetInput<'a> {
        input_with(request(), segments, history, tools)
    }

    fn user(seq: u64, text: &str) -> HistoryEntry {
        HistoryEntry {
            seq,
            message: SessionMessage::new(
                MessageId::new(),
                MessageRole::User,
                vec![ContentBlock::Text { text: text.into() }],
                MessageSource {
                    producer: "cli".into(),
                    form: None,
                },
                None,
                false,
                Timestamp::from_millis(seq as i64),
            )
            .unwrap(),
        }
    }

    fn long_history() -> Vec<HistoryEntry> {
        (0..20).map(|i| user(i, &format!("message {i}"))).collect()
    }

    fn short_history() -> Vec<HistoryEntry> {
        vec![user(0, "hello")]
    }

    fn base_segments() -> Vec<Segment> {
        vec![
            seg(SegmentKind::SafetyPreamble, "s", "safe"),
            seg(SegmentKind::BasePrompt, "b", "base"),
        ]
    }

    fn system_segments() -> Vec<Segment> {
        vec![
            seg(SegmentKind::SafetyPreamble, "s", "safe"),
            seg(SegmentKind::BasePrompt, "b", "base"),
            seg(SegmentKind::AgentInstructions, "a", "instructions"),
        ]
    }

    fn system_segments_with_preset(tokens: usize) -> Vec<Segment> {
        vec![
            seg(SegmentKind::SafetyPreamble, "s", "safe"),
            seg(SegmentKind::BasePrompt, "b", "base"),
            seg(
                SegmentKind::PresetInstructions,
                "p",
                &"x".repeat(4 * tokens),
            ),
        ]
    }

    fn snapshot_segments() -> Vec<Segment> {
        snapshot_segments_with(&[
            (SegmentKind::PolicyContext, "policy"),
            (SegmentKind::RuntimeContext, &"r".repeat(4 * 600)),
            (SegmentKind::CompactionSummary, "summary"),
        ])
    }

    fn snapshot_segments_with(sections: &[(SegmentKind, &str)]) -> Vec<Segment> {
        let mut segs = vec![
            seg(SegmentKind::SafetyPreamble, "s", "safe"),
            seg(SegmentKind::BasePrompt, "b", "base"),
        ];
        for (kind, content) in sections {
            segs.push(seg(*kind, kind.as_str(), content));
        }
        segs
    }

    fn kinds(built: &BuiltContext) -> Vec<SegmentKind> {
        built.segments.iter().map(|s| s.kind).collect()
    }

    fn segments_of(built: &BuiltContext, kind: SegmentKind) -> Vec<&Segment> {
        built.segments.iter().filter(|s| s.kind == kind).collect()
    }

    #[test]
    fn mixed_fixed_system_snapshot_history_stays_within_the_total() {
        let segments = vec![
            seg(SegmentKind::SafetyPreamble, "s", "safe"),
            seg(SegmentKind::BasePrompt, "b", "base"),
            seg(SegmentKind::AgentInstructions, "a", &"x".repeat(4_000)),
            seg(SegmentKind::UserMemory, "u", &"y".repeat(4_000)),
        ];
        let history = [user(0, "hello")];
        let built = build_budgeted_context(input(segments, &history, "{}")).unwrap();
        assert!(built.tokens_estimated <= 5120);
        assert_eq!(
            built.tokens_estimated,
            built.segment_tokens.iter().sum::<u64>() as usize + built.tool_table_tokens
        );
    }

    #[test]
    fn fixed_parts_over_total_fail() {
        let segments = vec![
            seg(SegmentKind::SafetyPreamble, "s", &"s".repeat(24_000)),
            seg(SegmentKind::BasePrompt, "b", "base"),
        ];
        assert!(matches!(
            build_budgeted_context(input(segments, &[], "{}")),
            Err(ContextBudgetError::ContextBudgetTooSmall(_))
        ));
    }

    #[test]
    fn tool_table_over_one_quarter_fails_with_counts() {
        let tools = "x".repeat(4 * 1_281); // 1281 tokens out of 5120
        let err = build_budgeted_context(input(base_segments(), &[], &tools)).unwrap_err();
        let ContextBudgetError::ContextBudgetTooSmall(short) = err else {
            panic!("expected a too-small shortfall");
        };
        assert_eq!(short.tool_count, Some(0));
        assert_eq!(short.tool_table_bytes, Some(tools.len()));
    }

    #[test]
    fn snapshot_drop_order_keeps_policy_and_drops_low_value_first() {
        let built = build_budgeted_context(input(snapshot_segments(), &[], "{}")).unwrap();
        assert!(kinds(&built).contains(&SegmentKind::PolicyContext));
        assert!(!kinds(&built).contains(&SegmentKind::RuntimeContext));
        assert!(kinds(&built).contains(&SegmentKind::CompactionSummary));
    }

    #[test]
    fn a_punctured_snapshot_body_is_never_half_kept() {
        let segments = vec![
            seg(SegmentKind::SafetyPreamble, "s", "safe"),
            seg(SegmentKind::BasePrompt, "b", "base"),
            seg(SegmentKind::PolicyContext, "p", "policy"),
            seg(SegmentKind::UserMemory, "u", &"u".repeat(4 * 4_000)),
        ];
        let built = build_budgeted_context(input(segments, &[], "{}")).unwrap();
        assert!(!kinds(&built).contains(&SegmentKind::UserMemory));
    }

    #[test]
    fn policy_is_truncated_then_fails_if_it_still_does_not_fit() {
        let mut inp = input(
            vec![
                seg(SegmentKind::SafetyPreamble, "s", "safe"),
                seg(SegmentKind::BasePrompt, "b", "base"),
                seg(SegmentKind::PolicyContext, "p", &"p".repeat(4 * 3_000)),
            ],
            &[],
            "{}",
        );
        inp.budget.total = Some(900);
        assert!(matches!(
            build_budgeted_context(inp),
            Err(ContextBudgetError::ContextBudgetTooSmall(_))
        ));
    }

    #[test]
    fn system_hash_is_the_p37_value_under_any_history_drop() {
        let full = build_budgeted_context(input(system_segments(), &long_history(), "{}")).unwrap();
        let trimmed =
            build_budgeted_context(input(system_segments(), &short_history(), "{}")).unwrap();
        assert_eq!(full.system_hash, trimmed.system_hash);
        assert_eq!(
            segments_of(&full, SegmentKind::AgentInstructions),
            segments_of(&trimmed, SegmentKind::AgentInstructions)
        );
    }

    #[test]
    fn dedup_records_are_inert_and_the_builder_trusts_its_deduped_input() {
        let plain = build_budgeted_context(input(system_segments(), &[], "{}")).unwrap();
        let mut with_records = input(system_segments(), &[], "{}");
        with_records.deduped = vec![DedupRecord {
            kind: SegmentKind::UserMemory,
            kept_source: "a".into(),
            dropped_source: "b".into(),
        }];
        let annotated = build_budgeted_context(with_records).unwrap();
        assert_eq!(plain.tokens_estimated, annotated.tokens_estimated);
        assert_eq!(plain.content_hash, annotated.content_hash);
        assert_eq!(annotated.deduped.len(), 1);
    }

    fn tool(id: &str) -> ToolSpec {
        ToolSpec::new(
            ToolId::new(id).unwrap(),
            id,
            format!("{id} tool"),
            serde_json::json!({"type": "object"}),
            ToolSource::Builtin,
        )
    }

    #[test]
    fn tools_move_content_hash_only() {
        let read = [tool("fs.read")];
        let both = [tool("fs.read"), tool("fs.write")];
        let mut one = input(system_segments(), &[], "{}");
        one.tools = &read;
        let mut two = input(system_segments(), &[], "{}");
        two.tools = &both;
        let a = build_budgeted_context(one).unwrap();
        let b = build_budgeted_context(two).unwrap();
        assert_eq!(a.system_hash, b.system_hash);
        assert_eq!(a.tool_table_tokens, b.tool_table_tokens);
        assert_ne!(a.content_hash, b.content_hash);
    }

    #[test]
    fn the_same_input_builds_the_same_hashes_and_records() {
        let first =
            build_budgeted_context(input(system_segments(), &long_history(), "{}")).unwrap();
        let second =
            build_budgeted_context(input(system_segments(), &long_history(), "{}")).unwrap();
        assert_eq!(first.content_hash, second.content_hash);
        assert_eq!(first.snapshot_hash, second.snapshot_hash);
        assert_eq!(first.truncated, second.truncated);
    }

    #[test]
    fn truncated_total_is_monotonic() {
        let first =
            build_budgeted_context(input(system_segments(), &long_history(), "{}")).unwrap();
        let history = long_history();
        let mut next = input(system_segments(), &history, "{}");
        next.truncated_total_prior = first.truncated_total;
        let second = build_budgeted_context(next).unwrap();
        assert_eq!(
            second.truncated_total,
            first.truncated_total + second.truncated.len() as u64
        );
        assert!(second.truncated_total >= first.truncated_total);
    }

    #[test]
    fn skill_skips_are_copied_sorted_and_hash_inert() {
        let a = build_budgeted_context(input_with(
            request_with_skips(&["b", "a"]),
            system_segments(),
            &[],
            "{}",
        ))
        .unwrap();
        let b = build_budgeted_context(input_with(
            request_with_skips(&["a", "b"]),
            system_segments(),
            &[],
            "{}",
        ))
        .unwrap();
        assert_eq!(a.content_hash, b.content_hash);
        assert_eq!(a.skill_skipped, b.skill_skipped);
        assert!(a.skill_skipped.windows(2).all(|w| w[0].path <= w[1].path));
    }

    #[test]
    fn system_bytes_do_not_depend_on_history_or_memory() {
        let small = build_budgeted_context(input(system_segments(), &[], "{}")).unwrap();
        let large =
            build_budgeted_context(input(system_segments(), &long_history(), "{}")).unwrap();
        let sys = |b: &BuiltContext| -> Vec<(SegmentKind, u64)> {
            b.segments
                .iter()
                .zip(&b.segment_tokens)
                .filter(|(s, _)| s.channel == SegmentChannel::System)
                .map(|(s, t)| (s.kind, *t))
                .collect()
        };
        assert_eq!(sys(&small), sys(&large));
    }

    #[test]
    fn a_gated_runtime_segment_costs_nothing() {
        let with = vec![
            seg(SegmentKind::SafetyPreamble, "s", "safe"),
            seg(SegmentKind::BasePrompt, "b", "base"),
            seg(SegmentKind::RuntimeContext, "r", "- cwd: /w"),
        ];
        let without = vec![
            seg(SegmentKind::SafetyPreamble, "s", "safe"),
            seg(SegmentKind::BasePrompt, "b", "base"),
        ];
        let a = build_budgeted_context(input(with, &[], "{}")).unwrap();
        let b = build_budgeted_context(input(without, &[], "{}")).unwrap();
        assert!(a.tokens_estimated > b.tokens_estimated);
        assert!(
            a.segments
                .iter()
                .any(|s| s.kind == SegmentKind::RuntimeContext)
        );
        assert!(
            !b.segments
                .iter()
                .any(|s| s.kind == SegmentKind::RuntimeContext)
        );
    }

    #[test]
    fn an_oversized_summary_is_dropped_whole_after_runtime() {
        let mut inp = input(
            snapshot_segments_with(&[
                (SegmentKind::PolicyContext, "policy"),
                (SegmentKind::RuntimeContext, "runtime"),
                (SegmentKind::CompactionSummary, &"s".repeat(4 * 2_500)),
            ]),
            &[],
            "{}",
        );
        inp.budget.total = Some(1_600);
        let built = build_budgeted_context(inp).unwrap();
        assert!(kinds(&built).contains(&SegmentKind::PolicyContext));
        assert!(!kinds(&built).contains(&SegmentKind::RuntimeContext));
        assert!(!kinds(&built).contains(&SegmentKind::CompactionSummary));
        assert!(
            built
                .truncated
                .iter()
                .any(|r| r.kind == SegmentKind::CompactionSummary)
        );
    }

    #[test]
    fn an_oversized_policy_is_truncated_and_recorded_when_it_fits() {
        let mut inp = input(
            snapshot_segments_with(&[(SegmentKind::PolicyContext, &"p".repeat(4 * 3_000))]),
            &[],
            "{}",
        );
        inp.budget.total = Some(10_000);
        let built = build_budgeted_context(inp).unwrap();
        let policy = built
            .segments
            .iter()
            .find(|s| s.kind == SegmentKind::PolicyContext)
            .unwrap();
        assert!(estimate_tokens(&policy.content) <= 1_000);
        assert!(built.truncated.iter().any(|r| {
            r.kind == SegmentKind::PolicyContext && r.reason == TruncationReason::PolicyBudget
        }));
    }

    #[test]
    fn a_preset_that_does_not_fit_is_a_shortfall_not_a_half_segment() {
        let mut inp = input(system_segments_with_preset(3_000), &[], "{}");
        inp.budget.total = Some(500);
        assert!(matches!(
            build_budgeted_context(inp),
            Err(ContextBudgetError::ContextBudgetTooSmall(_))
        ));
    }

    #[test]
    fn a_fixed_history_cap_below_the_mandatory_tail_is_a_shortfall() {
        let history = long_history();
        let mut inp = input(base_segments(), &history, "{}");
        inp.budget.history = BudgetRef::Fixed(1);
        assert!(matches!(
            build_budgeted_context(inp),
            Err(ContextBudgetError::ContextBudgetTooSmall(_))
        ));
    }

    #[test]
    fn reserved_output_above_the_model_maximum_is_invalid_config() {
        let mut inp = input(base_segments(), &[], "{}");
        inp.reserved_output_tokens = 3_000;
        inp.model_max_output_tokens = 2_048;
        assert!(matches!(
            build_budgeted_context(inp),
            Err(ContextBudgetError::ConfigInvalid {
                field: "reserved_output_tokens",
                ..
            })
        ));
    }
}
