//! The active todo snapshot renderer (spec 35.2 §3.6).
//!
//! Only `in_progress` and `pending` items are model-visible. The renderer keeps
//! the in-progress status lines no matter how tight the budget is, drops
//! pending items from the bottom, and discloses both item and budget truncation.

use crate::todo::{TodoItem, TodoStatus};

use crate::context::budget::truncate::truncate_to_tokens;
use crate::context::cost::MESSAGE_OVERHEAD;
use crate::context::estimate::estimate_tokens;
use crate::context::render::SNAPSHOT_INTRO;

/// The maximum number of rendered items.
pub const MAX_ITEMS: usize = 32;
/// The maximum Unicode characters per item body.
pub const MAX_ITEM_CHARS: usize = 120;
/// The line appended when items are omitted.
pub const TODOS_TRUNCATED: &str = "[todos truncated]";
/// The marker appended to an item body that was cut.
pub const ITEM_TRUNCATED: &str = " [item truncated]";

/// The title `section_prefix(ActiveTodos)` renders.
const TITLE: &str = "# Active todos";

/// Renders the active list into a segment body, or `None` when empty/disabled.
#[must_use]
pub fn render_active_todos(todos: &[TodoItem], budget_tokens: usize) -> Option<String> {
    if budget_tokens == 0 {
        return None;
    }
    let active: Vec<&TodoItem> = todos
        .iter()
        .filter(|todo| matches!(todo.status, TodoStatus::InProgress | TodoStatus::Pending))
        .collect();
    if active.is_empty() {
        return None;
    }

    let mut in_progress: Vec<String> = Vec::new();
    let mut pending: Vec<String> = Vec::new();
    let mut item_truncated = active.len() > MAX_ITEMS;
    for todo in active.into_iter().take(MAX_ITEMS) {
        let line = format!("- [{}] {}", todo.status.as_str(), item_body(&todo.content));
        if todo.status == TodoStatus::InProgress {
            in_progress.push(line);
        } else {
            pending.push(line);
        }
    }
    item_truncated |= in_progress.len() + pending.len() > MAX_ITEMS;

    let overhead = estimate_tokens(TITLE)
        + estimate_tokens("\n\n")
        + estimate_tokens(SNAPSHOT_INTRO)
        + MESSAGE_OVERHEAD;
    let target = budget_tokens.saturating_sub(overhead);
    if target == 0 {
        return None;
    }

    let mut lines = in_progress.clone();
    let mut omitted = item_truncated;
    for line in &pending {
        let mut candidate = lines.clone();
        candidate.push(line.clone());
        if omitted {
            candidate.push(TODOS_TRUNCATED.to_owned());
        }
        if estimate_tokens(&candidate.join("\n")) <= target {
            lines.push(line.clone());
        } else {
            omitted = true;
        }
    }
    if omitted {
        lines.push(TODOS_TRUNCATED.to_owned());
    }
    if estimate_tokens(&lines.join("\n")) <= target {
        return Some(lines.join("\n"));
    }

    // The in-progress lines alone do not fit. Keep the first status line and
    // cut its body to the budget; the marker states that the list is partial.
    let first = in_progress.first()?;
    let prefix = "- [in_progress] ";
    let marker_cost = estimate_tokens(TODOS_TRUNCATED) + estimate_tokens("\n");
    let content_budget = target.saturating_sub(estimate_tokens(prefix) + marker_cost);
    let content = first.strip_prefix(prefix).unwrap_or(first);
    let cut = truncate_to_tokens(content, content_budget).text;
    Some(format!("{prefix}{cut}\n{TODOS_TRUNCATED}"))
}

/// True when the candidate's active-todos section differs from the last one.
#[must_use]
pub fn active_todos_changed(candidate: &str, last: Option<&str>) -> bool {
    section(candidate) != section(last.unwrap_or(""))
}

/// The `# Active todos` section body, or `None` when absent.
#[must_use]
pub fn section(text: &str) -> Option<String> {
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if line.trim_end() == TITLE {
            let body: Vec<&str> = lines.take_while(|line| !line.starts_with("# ")).collect();
            return Some(body.join("\n").trim().to_owned());
        }
    }
    None
}

/// Folds CR/LF to one space and caps the item at the character budget.
fn item_body(content: &str) -> String {
    let folded = content
        .chars()
        .map(|ch| if matches!(ch, '\r' | '\n') { ' ' } else { ch })
        .collect::<String>();
    let mut capped: String = folded.chars().take(MAX_ITEM_CHARS).collect();
    if folded.chars().count() > MAX_ITEM_CHARS {
        capped.push_str(ITEM_TRUNCATED);
    }
    capped
}

#[cfg(test)]
mod tests {
    use super::{active_todos_changed, render_active_todos, section};
    use crate::todo::{TodoItem, TodoStatus};

    fn todo(content: &str, status: TodoStatus) -> TodoItem {
        TodoItem {
            content: content.into(),
            status,
        }
    }

    #[test]
    fn in_progress_leads_and_done_items_are_hidden() {
        let body = render_active_todos(
            &[
                todo("pending one", TodoStatus::Pending),
                todo("done", TodoStatus::Completed),
                todo("focus", TodoStatus::InProgress),
                todo("pending two", TodoStatus::Pending),
            ],
            1024,
        )
        .unwrap();
        assert!(body.find("focus").unwrap() < body.find("pending one").unwrap());
        assert!(!body.contains("done"));
    }

    #[test]
    fn newlines_fold_and_long_items_are_marked() {
        let body = render_active_todos(&[todo("a\nb", TodoStatus::InProgress)], 1024).unwrap();
        assert!(body.contains("- [in_progress] a b"));
        let long =
            render_active_todos(&[todo(&"x".repeat(200), TodoStatus::Pending)], 1024).unwrap();
        assert!(long.contains("[item truncated]"));
    }

    #[test]
    fn an_empty_list_is_no_segment() {
        assert_eq!(render_active_todos(&[], 1024), None);
        assert_eq!(
            render_active_todos(&[todo("hidden", TodoStatus::Pending)], 0),
            None
        );
        assert_eq!(render_active_todos(&[], 0), None);
        assert_eq!(
            render_active_todos(&[todo("done", TodoStatus::Completed)], 1024),
            None
        );
    }

    #[test]
    fn changed_section_is_detected() {
        let old = "# Runtime context\nx\n# Active todos\n- [pending] a\n# Experience\ny";
        let new = "# Runtime context\nx\n# Active todos\n- [pending] b\n# Experience\ny";
        assert!(active_todos_changed(new, Some(old)));
        assert!(!active_todos_changed(new, Some(new)));
        assert!(active_todos_changed(new, None));
        assert_eq!(section(old).as_deref(), Some("- [pending] a"));
    }

    #[test]
    fn more_than_the_item_cap_adds_the_truncation_marker() {
        let todos: Vec<TodoItem> = (0..40)
            .map(|index| todo(&format!("item {index}"), TodoStatus::Pending))
            .collect();
        let body = render_active_todos(&todos, 4096).unwrap();
        assert!(body.contains(super::TODOS_TRUNCATED));
        assert_eq!(
            body.lines().filter(|line| line.starts_with("- [")).count(),
            super::MAX_ITEMS
        );
    }

    #[test]
    fn a_tight_budget_keeps_the_in_progress_line() {
        let mut todos = vec![todo("focus", TodoStatus::InProgress)];
        todos.extend((0..6).map(|index| {
            todo(
                &format!("pending {index} {}", "x".repeat(80)),
                TodoStatus::Pending,
            )
        }));
        let body = render_active_todos(&todos, 80).unwrap();
        assert!(body.contains("- [in_progress] focus"), "{body}");
        assert!(body.contains(super::TODOS_TRUNCATED), "{body}");
    }
}
