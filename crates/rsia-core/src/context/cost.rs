//! The additive accounting cost model (spec 35 §3, rule 19 and the Global
//! Constraints).
//!
//! Every accounting piece is estimated separately with [`estimate_tokens`] and
//! the results are summed. This is conservative (ceil rounding can only
//! over-count) and deterministic. The per-piece sums may exceed a single
//! estimate over the full render by a few tokens; that slack is intentional.

use rsia_extension::SegmentKind;
use rsia_protocol::{ContentBlock, SessionMessage};

use crate::context::estimate::estimate_tokens;
use crate::context::render::{SNAPSHOT_INTRO, render_section};

/// The fixed per-message wrapper overhead in tokens (spec 35 rule 19).
pub const MESSAGE_OVERHEAD: usize = 4;

/// The fixed System-channel cost: the safety preamble, the base prompt, one
/// leading message, and the separator between them.
#[must_use]
pub fn system_fixed_cost(safety: &str, base: &str) -> usize {
    estimate_tokens(safety) + estimate_tokens("\n\n") + estimate_tokens(base) + MESSAGE_OVERHEAD
}

/// The fixed System cost including the subagent protocol when present.
///
/// The parent form stays [`system_fixed_cost`], so a parent build's accounting
/// is unchanged. `protocol = None` returns exactly that value; `Some` adds the
/// `\n\n` separator and the protocol estimate (spec 87.1 §3.6).
#[must_use]
pub fn system_fixed_cost_with_protocol(safety: &str, base: &str, protocol: Option<&str>) -> usize {
    system_fixed_cost(safety, base) + protocol.map_or(0, system_segment_cost)
}

/// The cost of one compressible System segment: its `\n\n` separator plus the
/// content.
#[must_use]
pub fn system_segment_cost(content: &str) -> usize {
    estimate_tokens("\n\n") + estimate_tokens(content)
}

/// The cost of a rendered Snapshot channel: zero when no section survives,
/// otherwise the intro plus the per-section pieces.
#[must_use]
pub fn snapshot_cost(sections: &[(SegmentKind, &str)]) -> usize {
    if sections.is_empty() {
        return 0;
    }
    estimate_tokens(SNAPSHOT_INTRO)
        + MESSAGE_OVERHEAD
        + sections
            .iter()
            .map(|(kind, content)| estimate_tokens("\n\n") + section_cost(*kind, content))
            .sum::<usize>()
}

/// The cost of one Snapshot section: its prefix plus `\n\n` plus the content.
#[must_use]
pub fn section_cost(kind: SegmentKind, content: &str) -> usize {
    estimate_tokens(&render_section(kind, content))
}

/// The marginal cost one rendered Snapshot section adds to its channel: the
/// `\n\n` separator plus [`section_cost`].
///
/// The shared channel envelope ([`SNAPSHOT_INTRO`] and [`MESSAGE_OVERHEAD`]) is
/// charged once, by the first surviving section, so it is deliberately
/// excluded. The budget builder and the memory slice read this one function, so
/// the charge that decides a drop and the limit a source is sized against cannot
/// drift.
#[must_use]
pub fn snapshot_section_marginal_cost(kind: SegmentKind, content: &str) -> usize {
    estimate_tokens("\n\n") + section_cost(kind, content)
}

/// The cost of one outbound history message: the fixed overhead plus each
/// separately-estimated content piece.
#[must_use]
pub fn history_message_cost(message: &SessionMessage) -> usize {
    MESSAGE_OVERHEAD + message.content.iter().map(block_cost).sum::<usize>()
}

/// The cost of one content block, estimated as its single rendered piece.
fn block_cost(block: &ContentBlock) -> usize {
    match block {
        // A signature is never serialized onto the wire this build sends
        // (spec 173 §4.2 leaves replay to the adapter), so charging it would
        // overstate the request. The adapter spec revisits this when it starts
        // replaying signatures.
        ContentBlock::Text { text } | ContentBlock::Reasoning { text, .. } => estimate_tokens(text),
        ContentBlock::ToolCall { args, .. } => {
            estimate_tokens(&serde_json::to_string(args).unwrap_or_default())
        }
        ContentBlock::Image { mime, .. } => estimate_tokens(&format!("[image omitted: {mime}]")),
        ContentBlock::File { name, .. } => estimate_tokens(&format!("[file omitted: {name}]")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_extension::{BudgetClass, Segment};

    #[test]
    fn pieces_are_additive_and_conservative() {
        assert_eq!(system_segment_cost(""), estimate_tokens("\n\n"));
        let sections = [(SegmentKind::PolicyContext, "sandbox=read")];
        let rendered = crate::context::render::render_snapshot(&[Segment::new(
            SegmentKind::PolicyContext,
            "p",
            "sandbox=read",
            0,
            BudgetClass::Fixed,
            true,
        )]);
        let want = estimate_tokens(&rendered) + MESSAGE_OVERHEAD;
        assert!(snapshot_cost(&sections) >= want);
        assert!(snapshot_cost(&sections) <= want + 8); // per-piece ceil slack
    }
}
