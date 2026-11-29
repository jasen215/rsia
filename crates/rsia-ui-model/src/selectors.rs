//! Derived values for the fixed bottom bar.
//!
//! Selectors read facts and return presentation values. They never mutate the
//! model and never call the daemon.

use crate::{TodoItemView, TodoStatus, TodoView, UsageView};

/// The todo summary shown in the status bar.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TodoCounts {
    pub completed: u64,
    /// Every item except cancelled ones.
    pub total: u64,
}

/// Counts completed items and totals without cancelled items.
pub fn todo_counts(todo: &TodoView) -> TodoCounts {
    let mut completed = 0_u64;
    let mut cancelled = 0_u64;
    for item in &todo.items {
        match item.status {
            TodoStatus::Completed => completed += 1,
            TodoStatus::Cancelled => cancelled += 1,
            TodoStatus::Pending | TodoStatus::InProgress => {}
        }
    }
    TodoCounts {
        completed,
        total: todo.items.len() as u64 - cancelled,
    }
}

/// The first in-progress item, or `None`.
pub fn current_todo(todo: &TodoView) -> Option<&TodoItemView> {
    todo.items
        .iter()
        .find(|item| item.status == TodoStatus::InProgress)
}

/// Context usage as a whole percentage.
///
/// Returns `None` unless both the used tokens and a nonzero window are known.
pub fn context_percent(usage: &UsageView) -> Option<u8> {
    let tokens = usage.context_tokens?;
    let window = usage.context_window?;
    if window == 0 {
        return None;
    }
    let percent = tokens.saturating_mul(100) / window;
    Some(u8::try_from(percent).unwrap_or(u8::MAX))
}
