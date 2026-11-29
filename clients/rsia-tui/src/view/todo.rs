//! The one-row Todo strip and the unified todos panel content (spec 62 §3,
//! 62.1 §3).
//!
//! Both borrow `UiFacts.todo` directly. They never re-project, never cache, and
//! never treat `content` as a key: duplicate content stays separate rows.
//! `None`, an empty list, an all-cancelled list, and an all-completed list
//! produce no strip.

use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use rsia_ui_model::{TodoCounts, TodoItemView, TodoStatus, TodoView, current_todo, todo_counts};
use unicode_width::UnicodeWidthStr;

use crate::theme::theme;
use crate::view::surface::clean_single_line;
pub use crate::view::surface::truncate_display;

/// The minimum width at which the strip shows ` · current`.
pub const STRIP_FULL_WIDTH: u16 = 40;

/// The minimum width at which the strip is drawn at all.
pub const STRIP_MIN_WIDTH: u16 = 12;

/// The strip summary: `[todo] done/total · first in_progress`.
///
/// Returns `None` when there is no list, nothing unfinished, or the width is
/// below [`STRIP_MIN_WIDTH`]. Only `current` is truncated; `[todo]` and the
/// counts keep their columns.
#[must_use]
pub fn render_strip(todo: Option<&TodoView>, width: u16) -> Option<Line<'static>> {
    let todo = todo?;
    let counts = todo_counts(todo);
    if !strip_visible_counts(counts, width) {
        return None;
    }

    let prefix = format!("[todo] {}/{}", counts.completed, counts.total);
    if width < STRIP_FULL_WIDTH {
        return Some(Line::from(truncate_display(&prefix, width)));
    }
    let Some(item) = current_todo(todo) else {
        return Some(Line::from(truncate_display(&prefix, width)));
    };
    let current = clean_single_line(&item.content);
    let remaining = usize::from(width).saturating_sub(prefix.width() + 3);
    if current.is_empty() || remaining == 0 {
        return Some(Line::from(truncate_display(&prefix, width)));
    }
    let budget = u16::try_from(remaining).unwrap_or(u16::MAX);
    let current = truncate_display(&current, budget);
    Some(Line::from(format!("{prefix} · {current}")))
}

/// Whether the strip reserves a row for `counts` at `width`.
///
/// `todo_counts` excludes cancelled items from `total`, so
/// `completed < total` is exactly "some pending or in-progress item remains".
fn strip_visible_counts(counts: TodoCounts, width: u16) -> bool {
    width >= STRIP_MIN_WIDTH && counts.completed < counts.total
}

/// Whether the strip reserves a row at `width`.
///
/// It shows only while some item is still pending or in progress: an empty,
/// all-cancelled, or all-completed list reserves no row (spec 62.1 §3.4).
pub(crate) fn strip_visible(todo: Option<&TodoView>, width: u16) -> bool {
    todo.is_some_and(|todo| strip_visible_counts(todo_counts(todo), width))
}

/// The unified panel title for the current list (spec 60.18).
///
/// A missing list is `todos`; an empty one still names its version and `0/0`;
/// an all-cancelled list says so instead of printing a zero total.
#[must_use]
pub fn panel_title(todo: Option<&TodoView>) -> String {
    let Some(todo) = todo else {
        return "todos".to_string();
    };
    if todo.items.is_empty() {
        return format!("todos · v{} · 0/0", todo.version);
    }
    let counts = todo_counts(todo);
    if counts.total == 0 {
        format!("todos · v{} · all cancelled", todo.version)
    } else {
        format!(
            "todos · v{} · {}/{}",
            todo.version, counts.completed, counts.total
        )
    }
}

/// The number of rows [`panel_rows`] returns for `todo`.
#[must_use]
pub fn panel_row_count(todo: Option<&TodoView>) -> usize {
    todo.map_or(1, |todo| todo.items.len().max(1))
}

/// Every item as one row, in list order and never capped at ten.
///
/// A missing or empty list renders one `No todos` row, matching
/// [`panel_row_count`].
#[must_use]
pub fn panel_rows(todo: Option<&TodoView>, width: u16) -> Vec<Line<'static>> {
    let Some(todo) = todo.filter(|todo| !todo.items.is_empty()) else {
        return vec![Line::from(truncate_display("No todos", width))];
    };
    todo.items
        .iter()
        .map(|item| item_line(item, width))
        .collect()
}

/// The glyph for each todo state, shared with the tool card symbol set
/// (spec 62.1 §3.1).
fn todo_glyph(status: TodoStatus) -> &'static str {
    match status {
        TodoStatus::Pending => "□",
        TodoStatus::InProgress => "▶",
        TodoStatus::Completed => "✓",
        TodoStatus::Cancelled => "⊘",
    }
}

/// The glyph style: pending dim, in-progress cyan, completed green,
/// cancelled yellow.
fn todo_glyph_style(status: TodoStatus) -> Style {
    let palette = theme();
    match status {
        TodoStatus::Pending => dim(),
        TodoStatus::InProgress => Style::default().fg(palette.accent),
        TodoStatus::Completed => Style::default().fg(palette.success),
        TodoStatus::Cancelled => Style::default().fg(palette.warning),
    }
}

/// The text style: unfinished text is normal; completed and cancelled fade out.
fn todo_text_style(status: TodoStatus) -> Style {
    match status {
        TodoStatus::Pending | TodoStatus::InProgress => Style::default(),
        TodoStatus::Completed => dim(),
        TodoStatus::Cancelled => dim().add_modifier(Modifier::CROSSED_OUT),
    }
}

/// One item row: a one-column glyph, a space, then the text.
fn item_line(item: &TodoItemView, width: u16) -> Line<'static> {
    let glyph = todo_glyph(item.status);
    let glyph_style = todo_glyph_style(item.status);
    let text_style = todo_text_style(item.status);
    let content = clean_single_line(&item.content);
    if width < 2 {
        let text = truncate_display(&format!("{glyph} {content}"), width);
        return Line::from(Span::styled(text, glyph_style));
    }
    Line::from(vec![
        Span::styled(format!("{glyph} "), glyph_style),
        Span::styled(truncate_display(&content, width - 2), text_style),
    ])
}

fn dim() -> Style {
    Style::default().add_modifier(Modifier::DIM)
}
