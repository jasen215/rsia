//! Safe compaction boundary selection (spec 65 §4).
//!
//! The boundary must be closed (no tool pair split, no `Reset`/`Branch`
//! inside the range), must keep the recent tail, and must be profitable.
//! Candidates are screened against precomputed closure state in one linear
//! scan; the chosen boundary is then confirmed by appending one probe
//! `Compaction` and running the real projection, so the cut rules have a
//! single source of truth.

use std::collections::{HashMap, HashSet};

use rsia_protocol::{
    ContentBlock, Event, EventId, MessageRole, SessionEvent, SessionMessage, ToolCallId,
};

use crate::context::compaction::policy::CompactionPolicy;
use crate::context::cost::history_message_cost;
use crate::surface::{Surface, project};

/// A safe, profitable compaction boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundaryPlan {
    /// The message events the compaction would shadow, in log order.
    pub shadowed: Vec<EventId>,
    /// The first visible message after the cut.
    pub first_kept: Option<EventId>,
    /// The post-compaction estimate including the summary reservation.
    pub tokens_after: u64,
    /// Whether the cut advanced past the surface's previous cut.
    pub boundary_moved: bool,
}

/// Why no boundary could be selected (spec 65 §§4-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BoundaryError {
    /// No candidate satisfied the closure, keep, and round-trip rules.
    #[error("no safe compaction boundary exists")]
    NoSafeBoundary,
    /// Candidates exist, but none is under the threshold and savings floor.
    #[error("the compaction would not save enough tokens")]
    NoGain,
}

/// A profitable candidate that did not reach the target, kept as a fallback.
struct Fallback {
    shadowed_len: usize,
    first_kept: EventId,
    new_cut: u64,
    tokens_after: u64,
}

/// Select the smallest profitable boundary, falling back to the largest one.
///
/// `effective_total` is the p35 capacity base; the target and trigger floors
/// come from the validated [`CompactionPolicy`] ratio paths.
///
/// `pinned_prefix` is the seq of the last event a caller requires to stay
/// visible (the subagent TaskEnvelope). No candidate may cut past it.
/// `estimate_after` maps a candidate's shadowed set and first kept event to its
/// real post-compaction estimate (including the summary reservation); `None`
/// drops the candidate. The callback is the only acceptance path; the old
/// linear hidden-cost arithmetic is never used to return a plan.
///
/// The scan is linear in the log plus the per-candidate estimate callback; the
/// only full log copy is the final probe projection.
///
/// # Errors
///
/// Returns [`BoundaryError::NoSafeBoundary`] when no candidate is structurally
/// valid or the final probe projection rejects the chosen plan, and
/// [`BoundaryError::NoGain`] when valid candidates exist but none is below the
/// trigger floor with at least `min_savings_tokens` saved.
#[allow(clippy::too_many_arguments)]
pub fn select_boundary(
    events: &[Event],
    surface: &Surface,
    policy: &CompactionPolicy,
    effective_total: u64,
    tokens_before: u64,
    _summary_reserve_tokens: u64,
    pinned_prefix: Option<u64>,
    estimate_after: &mut dyn FnMut(&[EventId], EventId) -> Option<u64>,
) -> Result<BoundaryPlan, BoundaryError> {
    let old_cut = surface.projected_from_seq;
    let visible = visible_messages(events, old_cut);
    let message_events: Vec<&Event> = events
        .iter()
        .filter(|event| event.seq >= old_cut && matches!(event.event, SessionEvent::Message(_)))
        .collect();
    let last_user = visible
        .iter()
        .rposition(|(_, message)| message.role == MessageRole::User);
    let Ok(target_floor) = policy.target_tokens(effective_total, effective_total) else {
        return Err(BoundaryError::NoSafeBoundary);
    };
    let Ok(trigger_floor) = policy.trigger_threshold(effective_total, effective_total) else {
        return Err(BoundaryError::NoSafeBoundary);
    };
    let Some(template) = events.last() else {
        return Err(BoundaryError::NoSafeBoundary);
    };
    let Some(probe_seq) = template.seq.checked_add(1) else {
        return Err(BoundaryError::NoSafeBoundary);
    };

    let resets: Vec<u64> = events
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::Reset { .. }))
        .map(|event| event.seq)
        .collect();
    let branches: Vec<u64> = events
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::Branch { .. }))
        .map(|event| event.seq)
        .collect();
    let result_seq = result_seqs(events);
    let cost_prefix = cost_prefix(&visible);
    let total_cost = *cost_prefix.last().expect("the prefix starts with zero");

    let mut closure = ClosureScan::new(&message_events, &result_seq);
    let mut shadowed: Vec<EventId> = Vec::new();
    let mut any_valid = false;
    let mut fallback: Option<Fallback> = None;

    for index in 0..visible.len() {
        let first_kept_event = visible[index].0;
        let new_cut = first_kept_event.seq;
        if new_cut <= old_cut {
            continue;
        }
        // The subagent TaskEnvelope is the task definition; folding it into a
        // summary would let a long task lose its objective (spec 87.1 §3.4
        // rule 13, AC-19). A cut past the pinned prefix shadows it, so every
        // such candidate is skipped. This is a `continue`, not a `break`: the
        // pin is not a monotone stop rule the way the keep floors are, and a
        // future caller may pin a prefix that is not the first visible message.
        if pinned_prefix.is_some_and(|pinned| new_cut > pinned) {
            continue;
        }
        closure.advance_to(new_cut, &mut shadowed);
        // An orphan result can never be repaired by moving the cut forward.
        if closure.violation() {
            break;
        }
        if shadowed.is_empty() || !closure.is_closed() {
            continue;
        }
        // These three constraints only tighten as the cut advances.
        if visible.len() - index < policy.min_keep_messages {
            break;
        }
        if total_cost - cost_prefix[index] < policy.keep_recent_tokens {
            break;
        }
        if last_user.is_some_and(|last| index > last) {
            break;
        }
        // A Reset at `old_cut` is the event that produced the current cut; it
        // is already applied and must not block the next compaction.
        let reset_lo = resets.partition_point(|seq| *seq <= old_cut);
        let reset_hi = resets.partition_point(|seq| *seq < new_cut);
        let branch_lo = branches.partition_point(|seq| *seq < old_cut);
        let branch_hi = branches.partition_point(|seq| *seq < new_cut);
        if reset_hi > reset_lo || branch_hi > branch_lo {
            break;
        }

        let Some(estimate) = estimate_after(&shadowed, first_kept_event.id) else {
            continue;
        };
        let tokens_after = estimate;

        any_valid = true;
        if tokens_after > trigger_floor || tokens_after > tokens_before {
            continue;
        }
        if tokens_before - tokens_after < policy.min_savings_tokens {
            continue;
        }
        if tokens_after <= target_floor {
            let plan = BoundaryPlan {
                shadowed: shadowed.clone(),
                first_kept: Some(first_kept_event.id),
                tokens_after,
                boundary_moved: new_cut > old_cut,
            };
            return finalize(plan, new_cut, events, template, probe_seq);
        }
        fallback = Some(Fallback {
            shadowed_len: shadowed.len(),
            first_kept: first_kept_event.id,
            new_cut,
            tokens_after,
        });
    }

    if let Some(candidate) = fallback {
        let plan = BoundaryPlan {
            shadowed: shadowed[..candidate.shadowed_len].to_vec(),
            first_kept: Some(candidate.first_kept),
            tokens_after: candidate.tokens_after,
            boundary_moved: candidate.new_cut > old_cut,
        };
        return finalize(plan, candidate.new_cut, events, template, probe_seq);
    }
    if any_valid {
        Err(BoundaryError::NoGain)
    } else {
        Err(BoundaryError::NoSafeBoundary)
    }
}

/// Confirm the chosen boundary with the real projection.
///
/// The acceptance of the probe implies the shadowed set matches the hidden
/// messages exactly and every tool pair is closed.
fn finalize(
    plan: BoundaryPlan,
    new_cut: u64,
    events: &[Event],
    template: &Event,
    probe_seq: u64,
) -> Result<BoundaryPlan, BoundaryError> {
    let first_kept = plan.first_kept.expect("every selected plan has a cut");
    let mut probe_log = Vec::with_capacity(events.len() + 1);
    probe_log.extend_from_slice(events);
    probe_log.push(probe_event(template, probe_seq, &plan.shadowed, first_kept));
    match project(&probe_log) {
        Ok(surface) => {
            debug_assert_eq!(
                surface.projected_from_seq, new_cut,
                "the probe boundary must match the selected cut"
            );
            Ok(plan)
        }
        Err(_) => Err(BoundaryError::NoSafeBoundary),
    }
}

/// The messages `project` keeps after `cut`, paired with their events.
///
/// This mirrors the projection's one omission: empty Assistant and System
/// messages never reach the surface.
fn visible_messages(events: &[Event], cut: u64) -> Vec<(&Event, &SessionMessage)> {
    events
        .iter()
        .filter(|event| event.seq >= cut)
        .filter_map(|event| match &event.event {
            SessionEvent::Message(message)
                if !(message.content.is_empty()
                    && matches!(message.role, MessageRole::Assistant | MessageRole::System)) =>
            {
                Some((event, message))
            }
            _ => None,
        })
        .collect()
}

/// The first result seq per tool-call id, over the whole log.
///
/// Mirrors p18's `Index::result_seq`: the first occurrence wins, exactly as
/// the projection keys its closure map.
fn result_seqs(events: &[Event]) -> HashMap<ToolCallId, u64> {
    let mut result_seq = HashMap::new();
    for event in events {
        if let SessionEvent::Message(message) = &event.event
            && message.role == MessageRole::Tool
            && let Some(id) = message.tool_call_id
        {
            result_seq.entry(id).or_insert(event.seq);
        }
    }
    result_seq
}

/// `cost_prefix[i]` is the summed visible-message cost before index `i`.
fn cost_prefix(visible: &[(&Event, &SessionMessage)]) -> Vec<u64> {
    let mut prefix = Vec::with_capacity(visible.len() + 1);
    prefix.push(0);
    for (_, message) in visible {
        let next = prefix.last().copied().unwrap_or(0) + history_message_cost(message) as u64;
        prefix.push(next);
    }
    prefix
}

/// Incremental tool-pair closure state for a monotonically advancing cut.
///
/// Absorbing one message is O(1) amortized; a dangling call with no result is
/// allowed (matching p18), while a result without its call, a duplicate
/// result, or a call whose result lies beyond the cut is not.
struct ClosureScan<'a> {
    messages: &'a [&'a Event],
    result_seq: &'a HashMap<ToolCallId, u64>,
    cursor: usize,
    open_calls: HashSet<ToolCallId>,
    known_open: usize,
    violation: bool,
}

impl<'a> ClosureScan<'a> {
    fn new(messages: &'a [&'a Event], result_seq: &'a HashMap<ToolCallId, u64>) -> Self {
        Self {
            messages,
            result_seq,
            cursor: 0,
            open_calls: HashSet::new(),
            known_open: 0,
            violation: false,
        }
    }

    /// Absorb every message strictly before `new_cut`.
    fn advance_to(&mut self, new_cut: u64, shadowed: &mut Vec<EventId>) {
        while let Some(event) = self.messages.get(self.cursor) {
            if event.seq >= new_cut {
                break;
            }
            self.absorb(event, shadowed);
            self.cursor += 1;
        }
    }

    fn absorb(&mut self, event: &Event, shadowed: &mut Vec<EventId>) {
        let SessionEvent::Message(message) = &event.event else {
            return;
        };
        for block in &message.content {
            if let ContentBlock::ToolCall { id, .. } = block
                && self.open_calls.insert(*id)
                && self.result_seq.contains_key(id)
            {
                self.known_open += 1;
            }
        }
        if message.role == MessageRole::Tool {
            let id = message
                .tool_call_id
                .expect("SessionMessage validates Tool messages");
            if self.open_calls.remove(&id) {
                if self.result_seq.contains_key(&id) {
                    self.known_open -= 1;
                }
            } else {
                self.violation = true;
            }
        }
        shadowed.push(event.id);
    }

    /// Whether every call in the hidden range has its result in the range.
    fn is_closed(&self) -> bool {
        !self.violation && self.known_open == 0
    }

    /// Whether the range contains an orphan or duplicate result forever.
    fn violation(&self) -> bool {
        self.violation
    }
}

/// Build the candidate `Compaction` probe appended during the final check.
fn probe_event(template: &Event, seq: u64, shadowed: &[EventId], first_kept: EventId) -> Event {
    Event::new(
        EventId::new(),
        template.session_id,
        seq,
        SessionEvent::Compaction {
            summary: String::new(),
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
