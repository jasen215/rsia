//! Hit surface classification: which `seq` values a reset, a branch, or a
//! compaction removed from the model-visible surface (p79, spec 18).
//!
//! Search does not re-run the whole projection. It replays the log's cut
//! events and records each cut as a half-open `[start, end)` range; a hit
//! whose `seq` falls in one is shadowed by that event. The projection stays
//! the authority for tool-pair closure and `shadowed_event_ids` consistency;
//! this pass only refuses a cut it cannot resolve.

use std::collections::BTreeMap;

use rsia_core::StorageError;
use rsia_protocol::{DomainError, EventId, HitSurface, SessionEvent, SessionId, ShadowReason};

use crate::JsonlEventStore;

use super::query::internal;

/// The shadow ranges of one session's log, in ascending, non-overlapping
/// order.
pub(crate) struct ShadowInfo {
    pub(crate) ranges: Vec<ShadowRange>,
}

/// One half-open cut interval `[start, end)` and the event that moved the cut.
pub(crate) struct ShadowRange {
    pub start: u64,
    pub end: u64,
    pub reason: ShadowReason,
}

/// One event that moves the cut, with its references resolved after the scan.
enum CutEvent {
    Reset {
        seq: u64,
    },
    Branch {
        seq: u64,
        inherited_cut: EventId,
    },
    Compaction {
        seq: u64,
        first_kept_event_id: Option<EventId>,
    },
}

impl ShadowInfo {
    /// Classify one event `seq`: shadowed inside a range, current outside one.
    pub(crate) fn classify(&self, seq: u64) -> (HitSurface, Option<ShadowReason>) {
        let at = self.ranges.partition_point(|range| range.end <= seq);
        match self.ranges.get(at) {
            Some(range) if range.start <= seq => (HitSurface::Shadowed, Some(range.reason)),
            _ => (HitSurface::Current, None),
        }
    }
}

/// Scan the session log and build its shadow ranges.
///
/// A torn tail stops the scan after the last complete line: a writer appending
/// must never make a read fail.
pub(crate) fn load(store: &JsonlEventStore, session: SessionId) -> Result<ShadowInfo, DomainError> {
    let (seq_by_id, cuts) = scan(store, session)?;
    let mut ranges: Vec<ShadowRange> = Vec::new();
    let mut cut = 0u64;
    let mut unresolved: Option<String> = None;
    for event in cuts {
        match event {
            CutEvent::Reset { seq } => {
                if seq > cut {
                    ranges.push(ShadowRange {
                        start: cut,
                        end: seq,
                        reason: ShadowReason::Reset,
                    });
                    cut = seq;
                }
            }
            CutEvent::Branch { seq, inherited_cut } => match seq_by_id.get(&inherited_cut) {
                Some(target) if *target > cut => {
                    ranges.push(ShadowRange {
                        start: cut,
                        end: *target,
                        reason: ShadowReason::Branch,
                    });
                    cut = *target;
                }
                Some(_) => {}
                None => {
                    unresolved.get_or_insert_with(|| {
                        format!(
                            "branch at seq {seq} inherited_cut {inherited_cut} is not in the log"
                        )
                    });
                }
            },
            CutEvent::Compaction {
                seq,
                first_kept_event_id,
            } => {
                if seq < cut {
                    continue;
                }
                let new_cut = match first_kept_event_id {
                    Some(id) => match seq_by_id.get(&id) {
                        Some(target) => *target,
                        None => {
                            unresolved.get_or_insert_with(|| {
                                format!(
                                    "compaction at seq {seq} first_kept_event_id {id} is not in \
                                     the log"
                                )
                            });
                            continue;
                        }
                    },
                    None => seq.saturating_add(1),
                };
                if new_cut < cut {
                    return Err(internal(format!(
                        "compaction at seq {} moves the cut back from {} to {}",
                        seq, cut, new_cut
                    )));
                }
                if new_cut > cut {
                    ranges.push(ShadowRange {
                        start: cut,
                        end: new_cut,
                        reason: ShadowReason::Compaction,
                    });
                    cut = new_cut;
                }
            }
        }
    }
    if let Some(message) = unresolved {
        return Err(internal(message));
    }
    Ok(ShadowInfo { ranges })
}

/// Scan the log once, indexing every `EventId` and keeping only the cut
/// events. A torn tail ends the scan without failing it.
fn scan(
    store: &JsonlEventStore,
    session: SessionId,
) -> Result<(BTreeMap<EventId, u64>, Vec<CutEvent>), DomainError> {
    let mut seq_by_id = BTreeMap::new();
    let mut cuts = Vec::new();
    let outcome = store.replay_each(session, |event| {
        let seq = event.seq;
        seq_by_id.insert(event.id, seq);
        match &event.event {
            SessionEvent::Reset { .. } => cuts.push(CutEvent::Reset { seq }),
            SessionEvent::Branch {
                inherited_cut: Some(inherited_cut),
                ..
            } => cuts.push(CutEvent::Branch {
                seq,
                inherited_cut: *inherited_cut,
            }),
            SessionEvent::Compaction {
                first_kept_event_id,
                ..
            } => cuts.push(CutEvent::Compaction {
                seq,
                first_kept_event_id: *first_kept_event_id,
            }),
            _ => {}
        }
    });
    match outcome {
        Ok(()) | Err(StorageError::TornTail { .. }) => {}
        Err(error) => return Err(internal(error)),
    }
    Ok((seq_by_id, cuts))
}
