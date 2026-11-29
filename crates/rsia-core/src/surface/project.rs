//! The projection pass (spec 18 §4).
//!
//! Two passes over the slice. [`Index`] validates seq monotonicity and the
//! format version, and indexes what a cut needs: `EventId` to `seq`, and every
//! message's tool calls and result. [`State`] walks the events in order,
//! applies cuts, and builds the surface.

use std::collections::BTreeMap;

use rsia_protocol::{
    ContentBlock, Event, EventId, MessageRole, SessionEvent, SessionMessage, ToolCallId,
};

use super::{ProjectionError, Surface, hash};

/// The newest session format this build can project.
pub const MAX_FORMAT_VERSION: u16 = 2;

const REASON_TOOL_PAIR_SPLIT: &str = "the cut splits a tool call from its result";
const REASON_BRANCH_CUT_MISSING: &str = "branch inherited_cut is not in the log";
const REASON_FIRST_KEPT_MISSING: &str = "first_kept_event_id is not in the log";
const REASON_FIRST_KEPT_BEFORE_CUT: &str = "first_kept_event_id is earlier than the cut";
const REASON_SHADOWED_MISMATCH: &str = "shadowed_event_ids does not match the hidden messages";
const REASON_SEQ_OVERFLOW: &str = "compaction seq cannot advance past u64::MAX";

/// Project the log into the model-visible surface.
pub fn project(events: &[Event]) -> Result<Surface, ProjectionError> {
    let index = Index::build(events)?;
    let mut state = State::new();
    for event in events {
        state.step(event, &index)?;
    }
    Ok(state.finish())
}

/// One message event, reduced to what a cut boundary check needs.
struct LogMessage {
    seq: u64,
    event_id: EventId,
    tool_calls: Vec<ToolCallId>,
    result_id: Option<ToolCallId>,
}

/// Whole-slice facts the sequential pass needs.
struct Index {
    seq_by_id: BTreeMap<EventId, u64>,
    messages: Vec<LogMessage>,
    call_seq: BTreeMap<ToolCallId, u64>,
    result_seq: BTreeMap<ToolCallId, u64>,
}

impl Index {
    fn build(events: &[Event]) -> Result<Self, ProjectionError> {
        let mut previous = 0;
        let mut seq_by_id = BTreeMap::new();
        let mut messages = Vec::new();
        let mut call_seq = BTreeMap::new();
        let mut result_seq = BTreeMap::new();

        for event in events {
            if event.seq <= previous {
                return Err(ProjectionError::NonMonotonicSeq {
                    previous,
                    seq: event.seq,
                });
            }
            previous = event.seq;
            seq_by_id.insert(event.id, event.seq);

            match &event.event {
                SessionEvent::Header(header) if header.format_version > MAX_FORMAT_VERSION => {
                    return Err(ProjectionError::UnsupportedFormat {
                        found: header.format_version,
                        max: MAX_FORMAT_VERSION,
                    });
                }
                SessionEvent::Message(message) => {
                    let tool_calls: Vec<ToolCallId> = message
                        .content
                        .iter()
                        .filter_map(|block| match block {
                            ContentBlock::ToolCall { id, .. } => Some(*id),
                            _ => None,
                        })
                        .collect();
                    for id in &tool_calls {
                        call_seq.entry(*id).or_insert(event.seq);
                    }
                    let result_id = if message.role == MessageRole::Tool {
                        let id = message
                            .tool_call_id
                            .expect("SessionMessage validates Tool messages");
                        result_seq.entry(id).or_insert(event.seq);
                        Some(id)
                    } else {
                        None
                    };
                    messages.push(LogMessage {
                        seq: event.seq,
                        event_id: event.id,
                        tool_calls,
                        result_id,
                    });
                }
                _ => {}
            }
        }

        Ok(Self {
            seq_by_id,
            messages,
            call_seq,
            result_seq,
        })
    }

    /// Reject a cut in `[old_cut, new_cut)` that would leave half a tool pair.
    fn check_closure(
        &self,
        old_cut: u64,
        new_cut: u64,
        at_seq: u64,
    ) -> Result<(), ProjectionError> {
        for message in self
            .messages
            .iter()
            .filter(|message| old_cut <= message.seq && message.seq < new_cut)
        {
            for call in &message.tool_calls {
                if let Some(result) = self.result_seq.get(call)
                    && !(old_cut <= *result && *result < new_cut)
                {
                    return Err(ProjectionError::BadCompactionBoundary {
                        seq: at_seq,
                        reason: REASON_TOOL_PAIR_SPLIT,
                    });
                }
            }
            if let Some(id) = message.result_id {
                // A missing call and a call outside the range are the same
                // fault: the result would survive without its call.
                match self.call_seq.get(&id) {
                    Some(call) if old_cut <= *call && *call < new_cut => {}
                    _ => {
                        return Err(ProjectionError::BadCompactionBoundary {
                            seq: at_seq,
                            reason: REASON_TOOL_PAIR_SPLIT,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Resolve one compaction's retention boundary and assert its shadowed set.
    fn boundary(
        &self,
        at_seq: u64,
        old_cut: u64,
        first_kept: Option<EventId>,
        shadowed: &[EventId],
    ) -> Result<u64, ProjectionError> {
        let new_cut = match first_kept {
            Some(id) => {
                let seq =
                    *self
                        .seq_by_id
                        .get(&id)
                        .ok_or(ProjectionError::BadCompactionBoundary {
                            seq: at_seq,
                            reason: REASON_FIRST_KEPT_MISSING,
                        })?;
                if seq < old_cut {
                    return Err(ProjectionError::BadCompactionBoundary {
                        seq: at_seq,
                        reason: REASON_FIRST_KEPT_BEFORE_CUT,
                    });
                }
                seq
            }
            None => at_seq
                .checked_add(1)
                .ok_or(ProjectionError::BadCompactionBoundary {
                    seq: at_seq,
                    reason: REASON_SEQ_OVERFLOW,
                })?,
        };

        let mut expected: Vec<EventId> = self
            .messages
            .iter()
            .filter(|message| old_cut <= message.seq && message.seq < new_cut)
            .map(|message| message.event_id)
            .collect();
        let mut actual = shadowed.to_vec();
        expected.sort_unstable();
        actual.sort_unstable();
        if expected != actual {
            return Err(ProjectionError::BadCompactionBoundary {
                seq: at_seq,
                reason: REASON_SHADOWED_MISMATCH,
            });
        }
        Ok(new_cut)
    }
}

/// The sequential projection state.
struct State {
    cut_seq: u64,
    kept: Vec<(u64, SessionMessage)>,
    shadowed: Vec<EventId>,
    pending: BTreeMap<ToolCallId, u64>,
}

impl State {
    fn new() -> Self {
        Self {
            cut_seq: 0,
            kept: Vec::new(),
            shadowed: Vec::new(),
            pending: BTreeMap::new(),
        }
    }

    /// Move the cut forward, dropping everything it hides.
    fn advance_cut(&mut self, new_cut: u64) {
        if new_cut <= self.cut_seq {
            return;
        }
        self.cut_seq = new_cut;
        self.kept.retain(|(seq, _)| *seq >= new_cut);
        self.pending.retain(|_, seq| *seq >= new_cut);
    }

    fn step(&mut self, event: &Event, index: &Index) -> Result<(), ProjectionError> {
        match &event.event {
            SessionEvent::Reset { .. } => self.on_reset(event, index),
            SessionEvent::Branch {
                inherited_cut: Some(id),
                ..
            } => self.on_branch(event, *id, index),
            SessionEvent::Message(message) => self.on_message(event, message),
            SessionEvent::Compaction {
                shadowed_event_ids,
                first_kept_event_id,
                ..
            } => self.on_compaction(event, shadowed_event_ids, *first_kept_event_id, index),
            _ => Ok(()),
        }
    }

    /// Cut everything before a reset.
    fn on_reset(&mut self, event: &Event, index: &Index) -> Result<(), ProjectionError> {
        if event.seq <= self.cut_seq {
            return Ok(());
        }
        index.check_closure(self.cut_seq, event.seq, event.seq)?;
        self.advance_cut(event.seq);
        Ok(())
    }

    /// Inherit history up to and including the referenced event.
    fn on_branch(
        &mut self,
        event: &Event,
        inherited_cut: EventId,
        index: &Index,
    ) -> Result<(), ProjectionError> {
        let target =
            *index
                .seq_by_id
                .get(&inherited_cut)
                .ok_or(ProjectionError::BadCompactionBoundary {
                    seq: event.seq,
                    reason: REASON_BRANCH_CUT_MISSING,
                })?;
        if target > self.cut_seq {
            index.check_closure(self.cut_seq, target, event.seq)?;
            self.advance_cut(target);
        }
        Ok(())
    }

    /// Pair a message's tool calls and results, then keep it if it is visible.
    ///
    /// A message before the cut is invisible, so it must not touch the pending
    /// set: a compaction whose `first_kept_event_id` points forward leaves
    /// shadowed events to be scanned after the cut has already moved past them.
    fn on_message(
        &mut self,
        event: &Event,
        message: &SessionMessage,
    ) -> Result<(), ProjectionError> {
        if event.seq < self.cut_seq {
            return Ok(());
        }
        for block in &message.content {
            if let ContentBlock::ToolCall { id, .. } = block {
                self.pending.entry(*id).or_insert(event.seq);
            }
        }
        if message.role == MessageRole::Tool {
            let id = message
                .tool_call_id
                .expect("SessionMessage validates Tool messages");
            if self.pending.remove(&id).is_none() {
                return Err(ProjectionError::OrphanToolMessage { tool_call_id: id });
            }
        }
        // Empty Assistant and System messages carry nothing the provider sees;
        // an empty text block is not empty content.
        if message.content.is_empty()
            && matches!(message.role, MessageRole::Assistant | MessageRole::System)
        {
            return Ok(());
        }
        self.kept.push((event.seq, message.clone()));
        Ok(())
    }

    /// Apply one compaction's boundary and record what it hid.
    fn on_compaction(
        &mut self,
        event: &Event,
        shadowed: &[EventId],
        first_kept: Option<EventId>,
        index: &Index,
    ) -> Result<(), ProjectionError> {
        if event.seq < self.cut_seq {
            return Ok(());
        }
        let new_cut = index.boundary(event.seq, self.cut_seq, first_kept, shadowed)?;
        index.check_closure(self.cut_seq, new_cut, event.seq)?;
        self.advance_cut(new_cut);
        self.shadowed.extend(shadowed.iter().copied());
        Ok(())
    }

    fn finish(self) -> Surface {
        let messages: Vec<SessionMessage> =
            self.kept.into_iter().map(|(_, message)| message).collect();
        let projection_hash = hash::projection_hash(&messages);
        Surface {
            messages,
            projected_from_seq: self.cut_seq,
            shadowed: self.shadowed,
            projection_hash,
        }
    }
}
