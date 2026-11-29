//! The session-picker list state.
//!
//! The picker owns the `session.list` page it last received and the cursor that
//! fetches the next page. Loading and failure flags are set by the event loop
//! (Task 10); this type only carries them so the picker can render progress and
//! a retry row. None of it enters [`rsia_ui_model::UiPage`].

use ratatui::style::Style;
use ratatui::text::Line;
use rsia_protocol::{Cursor, Page, SessionId, SessionSummary};

use crate::short_id;
use crate::view::focus_row;
use crate::view::list::FOCUS_PREFIX_WIDTH;
use crate::view::panel::ensure_visible;
use crate::view::truncate_display;
/// The bottom row shown while more pages exist.
const LOAD_MORE: &str = "  load more";
/// The bottom row shown after the last load-more request failed.
const LOAD_MORE_FAILED: &str = "  load more failed";

/// The client-local state of the open session picker.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionPickerState {
    /// Whether the picker owns the screen.
    pub open: bool,
    /// The sessions loaded so far, in daemon order.
    pub items: Vec<SessionSummary>,
    /// The index of the highlighted item.
    pub selected: usize,
    /// The first item row the last frame showed.
    pub window_start: usize,
    /// The cursor for the next page, `None` when the server sent none.
    pub next_cursor: Option<Cursor>,
    /// Whether more items exist after this page.
    pub has_more: bool,
    /// Whether a load-more request is in flight.
    pub loading_more: bool,
    /// Whether the last load-more request failed.
    pub load_more_failed: bool,
    /// The wall-clock time the page was opened, for relative age labels.
    pub now_ms: i64,
}

impl SessionPickerState {
    /// Replaces the list with `page` and opens the picker.
    ///
    /// Selection restarts at the first item and every load flag is cleared, so
    /// a fresh page never inherits progress from a previous list.
    pub fn open_page(&mut self, page: Page<SessionSummary>, now_ms: i64) {
        self.items = page.items;
        self.selected = 0;
        self.window_start = 0;
        self.next_cursor = page.next_cursor;
        self.has_more = page.has_more;
        self.loading_more = false;
        self.load_more_failed = false;
        self.now_ms = now_ms;
        self.open = true;
    }

    /// Closes the picker and drops the list.
    pub fn close(&mut self) {
        *self = Self::default();
    }

    /// Moves the selection down one item.
    ///
    /// Returns `true` when the selection is already on the last item and more
    /// items exist; the loop uses that as the load-more signal.
    #[expect(
        clippy::should_implement_trait,
        reason = "the picker contract fixes `next`; it moves the selection and reports load-more, not an iterator step"
    )]
    pub fn next(&mut self) -> bool {
        let Some(last) = self.items.len().checked_sub(1) else {
            return self.has_more;
        };
        if self.selected < last {
            self.selected += 1;
            return false;
        }
        self.has_more
    }

    /// Moves the selection up one item, clamped at the first.
    pub fn previous(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    /// Slides the window so the highlighted item stays inside `visible` rows.
    ///
    /// The window only moves when the selection leaves it, so moving one row
    /// past an edge scrolls exactly one row (spec 60.18).
    pub fn sync_window(&mut self, visible: usize) {
        self.window_start =
            ensure_visible(self.window_start, self.selected, self.items.len(), visible);
    }

    /// The highlighted session, cloned for the switch target.
    #[must_use]
    pub fn accept(&self) -> Option<SessionSummary> {
        self.items.get(self.selected).cloned()
    }
}

/// The relative age of a session in its largest whole unit.
///
/// The result is never negative: a clock that reports `created_ms` after
/// `now_ms` reads as `0s` rather than a negative duration.
#[must_use]
pub fn relative_age(now_ms: i64, created_ms: i64) -> String {
    if now_ms <= created_ms {
        return "0s".to_string();
    }
    let seconds = now_ms.saturating_sub(created_ms) / 1_000;
    if seconds < 60 {
        return format!("{seconds}s");
    }
    let minutes = seconds / 60;
    if minutes < 60 {
        return format!("{minutes}m");
    }
    let hours = minutes / 60;
    if hours < 24 {
        return format!("{hours}h");
    }
    format!("{}d", hours / 24)
}

/// The picker rows at `width`: one row per session, then the load-more row
/// when more items exist.
///
/// A closed picker renders nothing. The stored selection is clamped to the
/// item list so a page that shrinks never highlights a row that is gone.
#[must_use]
pub fn picker_lines(
    state: &SessionPickerState,
    current: SessionId,
    width: u16,
) -> Vec<Line<'static>> {
    if !state.open {
        return Vec::new();
    }
    let mut lines = Vec::with_capacity(state.items.len() + 1);
    let selected = state.selected.min(state.items.len().saturating_sub(1));
    if usize::from(width) >= FOCUS_PREFIX_WIDTH {
        let prefix_width = u16::try_from(FOCUS_PREFIX_WIDTH).unwrap_or(u16::MAX);
        let text_width = width.saturating_sub(prefix_width);
        for (index, summary) in state.items.iter().enumerate() {
            let mut text = format!(
                "{}  {}  {} turns  {}",
                short_id(&summary.session_id.to_string()),
                relative_age(state.now_ms, summary.created_at.as_millis()),
                summary.turn_count,
                short_id(&summary.workspace_id),
            );
            if summary.session_id == current {
                text.push_str(" [current]");
            }
            lines.push(focus_row(
                truncate_display(&text, text_width),
                index == selected,
                Style::default(),
            ));
        }
    }
    if let Some(trailing) = picker_trailing(state, width) {
        lines.push(trailing);
    }
    lines
}

/// The pinned load-more row for `state`, when the list has one.
///
/// This is the single owner of the marker condition: [`picker_lines`] appends
/// its result, and the renderer pins the same row below the scrolling window
/// instead of re-deriving the condition.
#[must_use]
pub(crate) fn picker_trailing(state: &SessionPickerState, width: u16) -> Option<Line<'static>> {
    if state.load_more_failed {
        Some(Line::from(truncate_display(LOAD_MORE_FAILED, width)))
    } else if state.has_more {
        Some(Line::from(truncate_display(LOAD_MORE, width)))
    } else {
        None
    }
}
