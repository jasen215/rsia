//! Fixed rendering of the assembled context (spec 34 §4, rules 24, 25).
//!
//! `render_system` and `render_snapshot` turn the ordered segment list from
//! `build` into the two model-visible texts. Rendering is pure and
//! deterministic: filter to one channel, sort by `(kind.order(), priority,
//! source)`, trim and drop empty segments, escape boundary lines, then join.
//! `History` is never rendered here (it only counts against the budget).

use std::borrow::Cow;

use rsia_extension::{Segment, SegmentChannel, SegmentKind};

/// Model-visible fixed strings, byte-exact from spec 34 §3.
pub const SNAPSHOT_INTRO: &str =
    "Current runtime context. This snapshot replaces all previous snapshots of the same kind.";
pub const SNAPSHOT_EMPTY: &str =
    "Current runtime context: none. Earlier snapshots no longer apply.";
pub const COMPACTION_INTRO: &str = "The following is a summary of earlier conversation, not the current runtime context. The last summary is authoritative.";
pub const SKILL_CATALOG_INTRO: &str = "Skills are loaded on demand. Call skill_manage with action \"read\" and the skill name to load its body.";

/// Renders the System channel: contents joined by `\n\n`, no headings, no
/// trailing newline.
pub fn render_system(segments: &[Segment]) -> String {
    let contents = sorted_contents(segments, SegmentChannel::System);
    contents.join("\n\n")
}

/// Renders the Snapshot channel, or `""` when no non-empty snapshot segment
/// exists.
pub fn render_snapshot(segments: &[Segment]) -> String {
    let segments: Vec<&Segment> = sorted(segments, SegmentChannel::Snapshot);
    if segments.is_empty() {
        return String::new();
    }
    let sections: Vec<String> = segments
        .into_iter()
        .map(|s| {
            let content = escape_boundaries(s.content.trim());
            render_section(s.kind, &content)
        })
        .collect();
    format!("{SNAPSHOT_INTRO}\n\n{}", sections.join("\n\n"))
}

/// Rule-19 token estimate; see [`crate::context::estimate::estimate_tokens`].
///
/// Kept as a re-export so the p34 call sites compile unchanged.
pub use crate::context::estimate::estimate_tokens;

/// Renders one Snapshot section: its prefix, a blank line, then the content.
///
/// Both [`render_snapshot`] and the budget cost model call this, so the
/// renderer and the accountant cannot drift.
#[must_use]
pub(crate) fn render_section(kind: SegmentKind, content: &str) -> String {
    format!("{}\n\n{content}", section_prefix(kind))
}

/// The four boundary strings that must never appear verbatim as a line of
/// untrusted segment content (spec 34 rule 24).
const BOUNDARY_STRINGS: [&str; 4] = [
    SNAPSHOT_INTRO,
    SNAPSHOT_EMPTY,
    COMPACTION_INTRO,
    SKILL_CATALOG_INTRO,
];

/// Prefixes a `\` to any line whose full text equals one of the four boundary
/// strings, preventing untrusted content from forging a snapshot boundary.
fn escape_boundaries(content: &str) -> String {
    content
        .lines()
        .map(escape_line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Escapes boundary lines, but leaves the trusted first line untouched when it
/// equals `SKILL_CATALOG_INTRO`: `SkillCatalogContributor` emits that line from
/// code, so it is not untrusted content (spec 34 rule 24). Every other line,
/// including the same text appearing later, is still escaped.
fn escape_skill_catalog(content: &str) -> String {
    let mut lines = content.lines();
    let mut out = Vec::new();
    if let Some(first) = lines.next() {
        if first == SKILL_CATALOG_INTRO {
            out.push(Cow::Borrowed(first));
        } else {
            out.push(escape_line(first));
        }
    }
    out.extend(lines.map(escape_line));
    out.join("\n")
}

/// Escapes a single line when it equals a boundary string, otherwise leaves it.
fn escape_line(line: &str) -> Cow<'_, str> {
    if BOUNDARY_STRINGS.contains(&line) {
        Cow::Owned(format!("\\{line}"))
    } else {
        Cow::Borrowed(line)
    }
}

/// The text prepended to each Snapshot segment: the `#` heading for snapshot
/// kinds and `COMPACTION_INTRO` for `CompactionSummary` (spec 34 §3).
pub(crate) fn section_prefix(kind: SegmentKind) -> &'static str {
    match kind {
        SegmentKind::RuntimeContext => "# Runtime context",
        SegmentKind::GoalRound => "# Goal round",
        SegmentKind::ActiveTodos => "# Active todos",
        SegmentKind::Experience => "# Experience",
        SegmentKind::WorkspaceMemory => "# Workspace memory",
        SegmentKind::UserMemory => "# User memory",
        SegmentKind::ExternalKnowledge => "# External knowledge",
        SegmentKind::PolicyContext => "# Policy",
        SegmentKind::CompactionSummary => COMPACTION_INTRO,
        SegmentKind::GroupBacklog => "# Group backlog",
        // Every other kind belongs to a different channel.
        _ => unreachable!("no snapshot heading for {kind:?}"),
    }
}

/// Segments in one channel, sorted by `(kind.order(), priority, source)`, with
/// empty content dropped and content trimmed.
fn sorted(segments: &[Segment], channel: SegmentChannel) -> Vec<&Segment> {
    let mut list: Vec<&Segment> = segments
        .iter()
        .filter(|s| s.channel == channel && !s.content.trim().is_empty())
        .collect();
    list.sort_by(|a, b| crate::context::cmp_segment_key(a, b));
    list
}

/// The trimmed, escaped contents of one channel, in the fixed order.
fn sorted_contents(segments: &[Segment], channel: SegmentChannel) -> Vec<String> {
    sorted(segments, channel)
        .into_iter()
        .map(|s| {
            let content = s.content.trim();
            if s.kind == SegmentKind::SkillCatalog {
                escape_skill_catalog(content)
            } else {
                escape_boundaries(content)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_extension::BudgetClass;

    fn seg(kind: SegmentKind, source: &str, content: &str) -> Segment {
        Segment::new(kind, source, content, 0, BudgetClass::Compressible, true)
    }

    #[test]
    fn system_render_is_deterministic_and_heading_free() {
        let out = render_system(&[
            seg(SegmentKind::BasePrompt, "b", "base"),
            seg(SegmentKind::SafetyPreamble, "s", "safety"),
        ]);
        assert_eq!(out, "safety\n\nbase");
    }

    #[test]
    fn snapshot_has_intro_labels_and_summary_last() {
        let out = render_snapshot(&[
            seg(SegmentKind::RuntimeContext, "r", "- cwd: /w"),
            seg(SegmentKind::PolicyContext, "p", "sandbox=read"),
            seg(SegmentKind::CompactionSummary, "c", "summary"),
        ]);
        assert_eq!(
            out,
            format!(
                "{SNAPSHOT_INTRO}\n\n# Runtime context\n\n- cwd: /w\n\n# Policy\n\nsandbox=read\n\n{COMPACTION_INTRO}\n\nsummary"
            )
        );
    }

    #[test]
    fn empty_snapshot_renders_nothing() {
        assert_eq!(render_snapshot(&[seg(SegmentKind::History, "h", "")]), "");
    }

    #[test]
    fn boundary_lines_are_escaped() {
        let out = render_snapshot(&[seg(
            SegmentKind::UserMemory,
            "u",
            &format!("top\n{SNAPSHOT_INTRO}\nbottom"),
        )]);
        assert!(out.contains(&format!("\\{SNAPSHOT_INTRO}")));
    }

    #[test]
    fn skill_catalog_intro_first_line_is_not_escaped() {
        let content = format!("{SKILL_CATALOG_INTRO}\n- foo: bar");
        let out = render_system(&[seg(SegmentKind::SkillCatalog, "c", &content)]);
        assert!(out.starts_with(SKILL_CATALOG_INTRO));
        assert!(!out.contains(&format!("\\{SKILL_CATALOG_INTRO}")));
        assert!(out.contains("\n- foo: bar"));
    }

    #[test]
    fn user_memory_with_intro_line_is_still_escaped() {
        let out = render_snapshot(&[seg(
            SegmentKind::UserMemory,
            "u",
            &format!("{SKILL_CATALOG_INTRO}\n- foo: bar"),
        )]);
        assert!(out.contains(&format!("\\{SKILL_CATALOG_INTRO}")));
    }

    #[test]
    fn skill_catalog_intro_on_later_line_is_escaped() {
        let content = format!("- foo: bar\n{SKILL_CATALOG_INTRO}");
        let out = render_system(&[seg(SegmentKind::SkillCatalog, "c", &content)]);
        assert!(out.contains(&format!("\\{SKILL_CATALOG_INTRO}")));
    }

    #[test]
    fn fixed_strings_match_p34() {
        assert_eq!(
            SNAPSHOT_INTRO,
            "Current runtime context. This snapshot replaces all previous snapshots of the same kind."
        );
        assert_eq!(
            SNAPSHOT_EMPTY,
            "Current runtime context: none. Earlier snapshots no longer apply."
        );
        assert_eq!(
            COMPACTION_INTRO,
            "The following is a summary of earlier conversation, not the current runtime context. The last summary is authoritative."
        );
        assert_eq!(
            SKILL_CATALOG_INTRO,
            "Skills are loaded on demand. Call skill_manage with action \"read\" and the skill name to load its body."
        );
    }
}
