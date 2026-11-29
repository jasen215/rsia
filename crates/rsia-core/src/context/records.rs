//! Diagnostic records for dedup and budget truncation (spec 35).
//!
//! `build` records same-kind content dedup losers as [`DedupRecord`]s and the
//! budget pipeline records dropped or shrunk segments as [`TruncationRecord`]s.
//! Both are pure data: they feed `context.built` and never fail the build.
//!
//! Ordering is fixed so two builds of the same input produce byte-identical
//! diagnostics (spec 35 rule 22). The sort keys live here so every consumer
//! shares one deterministic order.

use std::cmp::Ordering;

use rsia_extension::SegmentKind;
use rsia_protocol::SeqRange;

/// The Snapshot drop order after `PolicyContext`, lowest keep value first.
/// The allocation loop admits in reverse (highest value first); `drop_rank` is
/// the position in this list (spec 35 rules 2, 20d, 110.2 §3.3).
///
/// `GroupBacklog` is first: it is dropped before every other Snapshot kind.
pub(crate) const SNAPSHOT_DROP_ORDER: [SegmentKind; 9] = [
    SegmentKind::GroupBacklog,
    SegmentKind::UserMemory,
    SegmentKind::WorkspaceMemory,
    SegmentKind::Experience,
    SegmentKind::ExternalKnowledge,
    SegmentKind::ActiveTodos,
    SegmentKind::GoalRound,
    SegmentKind::RuntimeContext,
    SegmentKind::CompactionSummary,
];

/// One same-kind content dedup decision: which source was kept and which was
/// dropped because it carried the same trimmed content (spec 35 rule 17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupRecord {
    /// The kind whose content collided.
    pub kind: SegmentKind,
    /// The source of the surviving segment (the smaller `source`).
    pub kept_source: String,
    /// The source of the dropped segment.
    pub dropped_source: String,
}

/// Why a segment was dropped or shrunk during budget truncation.
///
/// The wire name is stable and used verbatim in `context.built`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TruncationReason {
    /// Dropped whole because its channel exceeded its budget (spec 35 rule 2).
    ChannelBudget,
    /// Dropped whole because the complete request reached the emergency waterline.
    EmergencyOverflow,
    /// A `PolicyContext` over its cap was shrunk or dropped (rule 9).
    PolicyBudget,
    /// An instruction file was dropped or capped (rule 12).
    InstructionFileBudget,
    /// A skill-catalog entry was dropped whole (rule 13).
    CatalogBudget,
    /// A tool result was shrunk to its per-item cap (rule 4).
    ToolResultBudget,
}

impl TruncationReason {
    /// The stable `snake_case` wire name of this variant.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChannelBudget => "channel_budget",
            Self::EmergencyOverflow => "emergency_overflow",
            Self::PolicyBudget => "policy_budget",
            Self::InstructionFileBudget => "instruction_file_budget",
            Self::CatalogBudget => "catalog_budget",
            Self::ToolResultBudget => "tool_result_budget",
        }
    }
}

/// One budget truncation decision (spec 35 rule 10 and §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TruncationRecord {
    /// The kind that was dropped or shrunk.
    pub kind: SegmentKind,
    /// The source (a contributor id, a path, or a seq string) that was affected.
    pub source: String,
    /// Why the truncation happened.
    pub reason: TruncationReason,
    /// Bytes dropped, or the count of dropped seq values.
    pub dropped: u64,
    /// The inclusive seq range kept for a History/ToolResults drop, if any.
    pub kept_seqs: Option<SeqRange>,
    /// The original byte size of a shrunk source, when the source was capped
    /// rather than dropped whole.
    pub bytes_original: Option<u64>,
}

/// The channel rank used by [`sort_truncations`] (System, Snapshot, History).
pub(crate) fn channel_rank(kind: SegmentKind) -> u8 {
    crate::context::build::channel_rank(kind.channel())
}

/// The within-channel drop order (spec 35 rule 2), lowest dropped first.
pub(crate) fn drop_rank(kind: SegmentKind) -> u8 {
    match kind {
        SegmentKind::SkillCatalog => 0,
        SegmentKind::PresetInstructions => 1,
        SegmentKind::AgentInstructions => 2,
        SegmentKind::PolicyContext => 7,
        SegmentKind::ToolResults => 0,
        SegmentKind::History => 1,
        other => SNAPSHOT_DROP_ORDER
            .iter()
            .position(|k| *k == other)
            .unwrap_or(SNAPSHOT_DROP_ORDER.len()) as u8,
    }
}

/// Sorts truncation records by `(channel_rank, drop_rank, kept first seq or
/// u64::MAX, source)` (spec 35 rule 22).
pub(crate) fn sort_truncations(records: &mut [TruncationRecord]) {
    records.sort_by(|a, b| {
        channel_rank(a.kind)
            .cmp(&channel_rank(b.kind))
            .then_with(|| drop_rank(a.kind).cmp(&drop_rank(b.kind)))
            .then_with(|| kept_first(a.kept_seqs).cmp(&kept_first(b.kept_seqs)))
            .then_with(|| cmp_truncation_source(a, b))
    });
}

/// The first kept seq, or `u64::MAX` so `None` sorts after any kept range.
fn kept_first(kept: Option<SeqRange>) -> u64 {
    kept.map_or(u64::MAX, |range| range.first)
}

/// Compares two truncation sources deterministically (ruling R4): when
/// `kept_seqs` is `None` and the kind is `History` or `ToolResults`, `source`
/// is a seq string and must compare numerically; otherwise it compares
/// lexicographically.
fn cmp_truncation_source(a: &TruncationRecord, b: &TruncationRecord) -> Ordering {
    let numeric =
        a.kept_seqs.is_none() && matches!(a.kind, SegmentKind::History | SegmentKind::ToolResults);
    if numeric {
        seq_num(&a.source).cmp(&seq_num(&b.source))
    } else {
        a.source.cmp(&b.source)
    }
}

/// Parses a seq string, falling back to `u64::MAX` so a non-numeric source
/// sorts after every real seq.
fn seq_num(source: &str) -> u64 {
    source.parse().unwrap_or(u64::MAX)
}

/// Sorts dedup records by `(kind.order(), kept_source, dropped_source)`.
pub(crate) fn sort_deduped(records: &mut [DedupRecord]) {
    records.sort_by(|a, b| {
        a.kind
            .order()
            .cmp(&b.kind.order())
            .then_with(|| a.kept_source.cmp(&b.kept_source))
            .then_with(|| a.dropped_source.cmp(&b.dropped_source))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(kind: SegmentKind, source: &str, kept_seqs: Option<SeqRange>) -> TruncationRecord {
        TruncationRecord {
            kind,
            source: source.to_owned(),
            reason: TruncationReason::ChannelBudget,
            dropped: 0,
            kept_seqs,
            bytes_original: None,
        }
    }

    fn dedup(kind: SegmentKind, kept: &str, dropped: &str) -> DedupRecord {
        DedupRecord {
            kind,
            kept_source: kept.to_owned(),
            dropped_source: dropped.to_owned(),
        }
    }

    #[test]
    fn truncation_order_is_channel_then_drop_order_then_seq_then_source() {
        let mut records = vec![
            rec(SegmentKind::History, "surface", None),
            rec(SegmentKind::UserMemory, "u", None),
            rec(SegmentKind::AgentInstructions, "z.md", None),
            rec(SegmentKind::AgentInstructions, "a.md", None),
            rec(SegmentKind::SkillCatalog, "skill", None),
        ];
        sort_truncations(&mut records);
        let sources: Vec<_> = records.iter().map(|r| r.source.as_str()).collect();
        assert_eq!(sources, ["skill", "a.md", "z.md", "u", "surface"]);
    }

    #[test]
    fn dedup_records_order_by_kind_then_sources() {
        let mut rows = vec![
            dedup(SegmentKind::UserMemory, "b", "z"),
            dedup(SegmentKind::AgentInstructions, "b", "z"),
            dedup(SegmentKind::AgentInstructions, "a", "z"),
        ];
        sort_deduped(&mut rows);
        let keys: Vec<_> = rows
            .iter()
            .map(|r| (r.kind, r.kept_source.as_str()))
            .collect();
        assert_eq!(
            keys,
            [
                (SegmentKind::AgentInstructions, "a"),
                (SegmentKind::AgentInstructions, "b"),
                (SegmentKind::UserMemory, "b")
            ]
        );
    }

    #[test]
    fn history_sources_compare_numerically_when_kept_seqs_is_none() {
        let mut records = vec![
            rec(SegmentKind::History, "10", None),
            rec(SegmentKind::History, "2", None),
        ];
        sort_truncations(&mut records);
        let sources: Vec<_> = records.iter().map(|r| r.source.as_str()).collect();
        assert_eq!(sources, ["2", "10"]);
    }

    #[test]
    fn truncation_reason_wire_names_are_stable() {
        assert_eq!(TruncationReason::ChannelBudget.as_str(), "channel_budget");
        assert_eq!(TruncationReason::PolicyBudget.as_str(), "policy_budget");
        assert_eq!(
            TruncationReason::InstructionFileBudget.as_str(),
            "instruction_file_budget"
        );
        assert_eq!(TruncationReason::CatalogBudget.as_str(), "catalog_budget");
        assert_eq!(
            TruncationReason::ToolResultBudget.as_str(),
            "tool_result_budget"
        );
    }

    #[test]
    fn group_backlog_is_the_first_snapshot_dropped() {
        assert_eq!(SNAPSHOT_DROP_ORDER[0], SegmentKind::GroupBacklog);
        assert_eq!(drop_rank(SegmentKind::GroupBacklog), 0);

        let keep_order = [
            SegmentKind::CompactionSummary,
            SegmentKind::RuntimeContext,
            SegmentKind::GoalRound,
            SegmentKind::ActiveTodos,
            SegmentKind::ExternalKnowledge,
            SegmentKind::Experience,
            SegmentKind::WorkspaceMemory,
            SegmentKind::UserMemory,
            SegmentKind::GroupBacklog,
        ];
        let ranks: Vec<u8> = keep_order.iter().map(|kind| drop_rank(*kind)).collect();
        assert!(
            ranks.windows(2).all(|pair| pair[0] > pair[1]),
            "the keep order is unchanged: {ranks:?}"
        );
        let mut sorted = ranks;
        sorted.sort_unstable();
        assert_eq!(sorted, (0..9).collect::<Vec<u8>>());
    }

    #[test]
    fn a_kind_outside_the_snapshot_order_drops_last() {
        let drop_last = SNAPSHOT_DROP_ORDER.len() as u8;
        assert_eq!(drop_rank(SegmentKind::BasePrompt), drop_last);
        assert!(drop_rank(SegmentKind::BasePrompt) > drop_rank(SegmentKind::CompactionSummary));
    }
}
