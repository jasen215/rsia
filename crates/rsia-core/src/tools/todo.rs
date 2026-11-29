//! The `todo.write` contract (spec 56).
//!
//! The model sends a complete replacement list. Validation is pure and runs
//! after trimming and Unicode NFC, so the daemon can compare the canonical
//! fingerprint and persist exactly what the model saw. Every rejection is a
//! tool-level result, not a turn error.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use unicode_normalization::UnicodeNormalization;

use crate::todo::{TodoItem, TodoStatus, todo_fingerprint};
use rsia_extension::{ToolId, ToolSource, ToolSpec};

/// The stable internal id of the todo tool. It never reaches a provider.
pub const TODO_WRITE_ID: &str = "todo.write";
/// The model-facing wire name of the todo tool.
pub const TODO_WRITE_NAME: &str = "todo_write";
/// The largest accepted list.
pub const MAX_TODO_ITEMS: usize = 32;
/// The longest accepted content, in Unicode scalar values after normalization.
pub const MAX_TODO_CONTENT_CHARS: usize = 120;
/// The largest accepted compact JSON serialization of the item list.
pub const MAX_TODOS_BYTES: usize = 16 * 1024;
/// Per-call output ceiling (spec 56 §3 rule 1).
const TOOL_MAX_OUTPUT_BYTES: usize = 32_768;

/// The arguments `todo_write` accepts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TodoWriteArgs {
    pub todos: Vec<TodoWriteItem>,
}

/// One item in a replacement list, before normalization.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TodoWriteItem {
    pub content: String,
    pub status: TodoStatus,
}

/// Why a list was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TodoRejectedReason {
    EmptyContent,
    DuplicateContent,
    ContentTooLong,
    ContentHasControl,
    TooManyItems,
    TooLarge,
    MultipleInProgress,
    OutsideTurn,
}

/// The tool result payload for a rejected list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TodoRejected {
    pub reason: TodoRejectedReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
}

/// The success shape shared by the tool result and the event payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TodoWriteOutput {
    pub version: u64,
    pub fingerprint: String,
    pub item_count: usize,
    pub todos: Vec<TodoItem>,
}

/// The frozen `todo_write` contract.
#[must_use]
pub fn todo_write_spec() -> ToolSpec {
    let schema = serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["todos"],
        "properties": {
            "todos": {
                "type": "array",
                "description": format!(
                    "The complete replacement list, at most {} items and at most {} KiB of compact JSON.",
                    MAX_TODO_ITEMS,
                    MAX_TODOS_BYTES / 1024
                ),
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["content", "status"],
                    "properties": {
                        "content": {
                            "type": "string",
                            "description": format!(
                                "One line, 1 to {} Unicode scalar values after trim and NFC.",
                                MAX_TODO_CONTENT_CHARS
                            )
                        },
                        "status": {
                            "type": "string",
                            "enum": ["pending", "in_progress", "completed", "cancelled"]
                        }
                    }
                }
            }
        }
    });
    let mut spec = ToolSpec::new(
        ToolId::new(TODO_WRITE_ID).expect("the todo.write id is non-empty"),
        TODO_WRITE_NAME,
        DESCRIPTION,
        schema,
        ToolSource::Builtin,
    );
    spec.max_output_bytes = TOOL_MAX_OUTPUT_BYTES;
    spec
}

/// The model-visible description. Every sentence is a spec 56 §3.1 rule.
const DESCRIPTION: &str = "\
Replace the whole todo list for this session. Use it when a task has three or more steps; do not use it for a single step or a simple answer.\n\
Every call sends the complete list, and the new list replaces the old one entirely; list order is priority.\n\
Mark an item in_progress before starting it, with at most one in_progress at a time, and mark it completed as soon as it is done.\n\
Mark a failed task cancelled and append a corrected new item instead of pretending it completed.\n\
Mark an item completed only when it is actually complete, never because you intend to complete it.\n\
Send an empty list to clear progress.\n\
If work turns out to be more complex than expected after you start, create the list then; you do not need to predict it in the first step.\n\
Do not batch updates: call this tool immediately after starting, completing, or cancelling an item instead of saving it for the end.\n\
Status meanings: pending is not started, in_progress is active, completed is verified done, cancelled is abandoned or replaced.\n\
Each content must be a single line and unique within the list; duplicates, line breaks, or overly long text are rejected. Do not resubmit an unchanged list; the server treats it as a no-op.";

/// Normalizes and validates a replacement list.
///
/// The order is fixed (spec 56 §3 rule 3): count, then per item trim, NFC,
/// empty, control characters, length, and uniqueness. The two cross-item
/// checks follow: at most one `in_progress`, then the serialized size.
///
/// # Errors
///
/// Returns the first [`TodoRejected`] in that fixed order.
pub fn normalize_todos(args: &TodoWriteArgs) -> Result<Vec<TodoItem>, TodoRejected> {
    if args.todos.len() > MAX_TODO_ITEMS {
        return Err(TodoRejected {
            reason: TodoRejectedReason::TooManyItems,
            index: None,
        });
    }

    let mut items: Vec<TodoItem> = Vec::with_capacity(args.todos.len());
    let mut seen: HashSet<String> = HashSet::with_capacity(args.todos.len());
    for (index, item) in args.todos.iter().enumerate() {
        let content: String = item.content.trim().nfc().collect();
        if content.is_empty() {
            return Err(TodoRejected {
                reason: TodoRejectedReason::EmptyContent,
                index: Some(index),
            });
        }
        if content
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        {
            return Err(TodoRejected {
                reason: TodoRejectedReason::ContentHasControl,
                index: Some(index),
            });
        }
        if content.chars().count() > MAX_TODO_CONTENT_CHARS {
            return Err(TodoRejected {
                reason: TodoRejectedReason::ContentTooLong,
                index: Some(index),
            });
        }
        if !seen.insert(content.clone()) {
            return Err(TodoRejected {
                reason: TodoRejectedReason::DuplicateContent,
                index: Some(index),
            });
        }
        items.push(TodoItem {
            content,
            status: item.status,
        });
    }

    if items
        .iter()
        .filter(|item| item.status == TodoStatus::InProgress)
        .count()
        > 1
    {
        return Err(TodoRejected {
            reason: TodoRejectedReason::MultipleInProgress,
            index: None,
        });
    }

    let bytes = serde_json::to_vec(&items).expect("TodoItem is a plain serializable struct");
    if bytes.len() > MAX_TODOS_BYTES {
        return Err(TodoRejected {
            reason: TodoRejectedReason::TooLarge,
            index: None,
        });
    }

    Ok(items)
}

/// Builds the success shape, including the canonical fingerprint.
#[must_use]
pub fn todo_write_output(version: u64, todos: Vec<TodoItem>) -> TodoWriteOutput {
    TodoWriteOutput {
        version,
        fingerprint: todo_fingerprint(&todos),
        item_count: todos.len(),
        todos,
    }
}

/// Serializes a rejection into the tool result body.
#[must_use]
pub fn rejection_json(rejected: &TodoRejected) -> String {
    serde_json::to_string(rejected).expect("TodoRejected is a plain serializable struct")
}

/// The event payload for one accepted list.
#[must_use]
pub fn todo_updated_payload(output: &TodoWriteOutput) -> Value {
    serde_json::to_value(output).expect("TodoWriteOutput is a plain serializable struct")
}
