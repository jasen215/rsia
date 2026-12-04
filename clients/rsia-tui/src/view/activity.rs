//! The one-row activity strip: Todo progress plus active SubAgent and Shell
//! counts (spec 190).

use ratatui::text::Line;
use rsia_ui_model::{ToolStatus, UiNodeKind, UiPage, todo_counts};
use unicode_width::UnicodeWidthStr;

use crate::theme::hint_style;
use crate::view::SEPARATOR;
use crate::view::surface::truncate_display;

/// The minimum width at which the strip content is produced.
pub const STRIP_MIN_WIDTH: u16 = 12;

fn is_active(status: ToolStatus) -> bool {
    matches!(
        status,
        ToolStatus::Queued | ToolStatus::Preparing | ToolStatus::Running
    )
}

fn segments(page: &UiPage) -> Vec<String> {
    let mut segments = Vec::with_capacity(3);
    if let Some(todo) = page.facts.todo.as_ref() {
        let counts = todo_counts(todo);
        if counts.completed < counts.total {
            segments.push(format!("[todo] {}/{}", counts.completed, counts.total));
        }
    }

    let mut subagents = 0;
    let mut shells = 0;
    for node in &page.nodes {
        let UiNodeKind::ToolCall { tool, status, .. } = &node.kind else {
            continue;
        };
        if !is_active(*status) {
            continue;
        }
        match tool.as_str() {
            "task_delegate" | "task.delegate" => subagents += 1,
            "shell_exec" | "shell.exec" => shells += 1,
            _ => {}
        }
    }
    if subagents > 0 {
        segments.push(format!("[subagent] {subagents}"));
    }
    if shells > 0 {
        segments.push(format!("[shell] {shells}"));
    }
    segments
}

fn fitted(page: &UiPage, width: u16) -> Option<String> {
    if width < STRIP_MIN_WIDTH {
        return None;
    }
    let parts = segments(page);
    let mut iter = parts.into_iter();
    let mut text = iter.next()?;
    for segment in iter {
        let candidate = format!("{text}{SEPARATOR}{segment}");
        if candidate.width() <= usize::from(width) {
            text = candidate;
        } else {
            break;
        }
    }
    if text.width() > usize::from(width) {
        text = truncate_display(&text, width);
    }
    Some(text)
}

/// Whether the strip reserves a row at `width`.
#[must_use]
pub fn strip_visible(page: &UiPage, width: u16) -> bool {
    fitted(page, width).is_some()
}

/// The strip line at `width`, or `None` when no segment has content or `width`
/// is below [`STRIP_MIN_WIDTH`].
#[must_use]
pub fn render_strip(page: &UiPage, width: u16) -> Option<Line<'static>> {
    fitted(page, width).map(|text| Line::styled(text, hint_style()))
}
