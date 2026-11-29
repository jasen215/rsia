//! The group backlog renderer (spec 110.2 §3.3).
//!
//! One renderer serves both the daemon's dequeue-time freeze (which measures
//! the rendered size against the fixed cap) and the `GroupBacklog`
//! contributor, so the snapshot the model sees is exactly the text the
//! budget was computed from.

use rsia_extension::{BacklogEntry, SegmentKind};

use crate::context::budget::GROUP_BACKLOG_TOKEN_CAP;
use crate::context::cost::snapshot_cost;

/// The header of every non-empty backlog snapshot section.
pub const GROUP_BACKLOG_HEADER: &str = "[group chat context (unaddressed, context only)]";

/// The tokens the backlog content may use before the snapshot's fixed
/// overhead (intro, message wrapper, separator, and section prefix).
///
/// `snapshot_cap` charges the whole first section, so a freeze that spent the
/// full 1500 on content would hand the builder an over-cap section and lose it
/// whole. The daemon freezes against this share instead.
#[must_use]
pub fn backlog_content_token_cap() -> usize {
    GROUP_BACKLOG_TOKEN_CAP.saturating_sub(snapshot_cost(&[(SegmentKind::GroupBacklog, "")]))
}

/// Renders the frozen backlog, or `""` when there is nothing to show.
///
/// One `sender: text` line per entry, oldest first, under the fixed header. The
/// renderer is pure: it neither sorts nor truncates.
#[must_use]
pub fn render_group_backlog(entries: &[BacklogEntry]) -> String {
    if entries.is_empty() {
        return String::new();
    }
    let mut text = String::from(GROUP_BACKLOG_HEADER);
    for entry in entries {
        text.push('\n');
        text.push_str(&entry.sender);
        text.push_str(": ");
        text.push_str(&entry.text);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_backlog_renders_nothing() {
        assert_eq!(render_group_backlog(&[]), "");
    }

    #[test]
    fn entries_render_as_sender_text_lines() {
        let entries = [
            BacklogEntry {
                sender: "Alice".into(),
                text: "morning".into(),
            },
            BacklogEntry {
                sender: "Bob".into(),
                text: "today's release is delayed".into(),
            },
        ];
        assert_eq!(
            render_group_backlog(&entries),
            format!("{GROUP_BACKLOG_HEADER}\nAlice: morning\nBob: today's release is delayed")
        );
    }
}
