//! Display and summary strings for one tool row (spec 61.3 §3.4, spec 239).
//!
//! Both the live mapper and the rebuild projector call these functions, so a
//! reconnected card keeps the same title. The raw tool name remains the node's
//! identity; only the rendered name and the argument segment are derived here.

use serde_json::Value;

use crate::project::ARGS_SUMMARY_MAX_BYTES;

/// The one display-name table: wire name → what the row shows (spec 239 R5).
///
/// The dotted id (`ToolSpec.id`, e.g. `memory.write`) is not listed: it is
/// matched by [`same_shape`], which treats `.` and `_` as the same character.
/// Listing one spelling only would make a row possible to add for one spelling
/// and forget for the other. A new tool adds one row here; its display name may
/// equal its wire name.
///
/// The order follows `builtin_tool_specs()` plus `meta_tool_specs()`
/// (`crates/rsia-core/src/tools/builtin.rs`); correctness does not depend on it.
const DISPLAY_NAMES: [(&str, &str); 25] = [
    ("fs_read", "read"),
    ("fs_list", "list"),
    ("fs_write", "write"),
    ("fs_edit", "edit"),
    ("shell_exec", "bash"),
    ("shell_session", "shell_session"),
    ("ssh_exec", "ssh"),
    ("skill_manage", "skill_manage"),
    ("memory_write", "memory_write"),
    ("todo_write", "todo"),
    ("goal_create", "goal_create"),
    ("goal_read", "goal_read"),
    ("goal_update", "goal_update"),
    ("cron_create", "cron_create"),
    ("cron_list", "cron_list"),
    ("cron_get", "cron_get"),
    ("cron_update", "cron_update"),
    ("cron_delete", "cron_delete"),
    ("task_delegate", "task_delegate"),
    ("task_complete", "task_complete"),
    ("git_fetch", "fetch"),
    ("git_push", "push"),
    ("permission_request", "permission_request"),
    ("tool_search", "tool_search"),
    ("tool_describe", "tool_describe"),
];

/// The display name of a tool: the row's value, or the name itself.
///
/// Three steps (spec 239 R4): an exact match on the wire spelling, then an
/// equivalent match that treats `.` and `_` as the same character, then the
/// input unchanged. Unknown names, including `mcp__*`, keep their own spelling.
#[must_use]
pub fn display_name(tool: &str) -> &str {
    for &(wire, shown) in &DISPLAY_NAMES {
        if wire == tool {
            return shown;
        }
    }
    for &(wire, shown) in &DISPLAY_NAMES {
        if same_shape(wire, tool) {
            return shown;
        }
    }
    tool
}

/// Whether `tool` equals `table_key` once `.` and `_` are treated as one
/// character.
///
/// A byte comparison, not a rewrite: it never allocates, so [`display_name`]
/// can keep returning `&str`.
fn same_shape(table_key: &str, tool: &str) -> bool {
    table_key.len() == tool.len()
        && table_key
            .bytes()
            .zip(tool.bytes())
            .all(|(key, asked)| normalize_separator(key) == normalize_separator(asked))
}

fn normalize_separator(byte: u8) -> u8 {
    if byte == b'.' { b'_' } else { byte }
}

/// One-line summary of a tool call's arguments, derived from a JSON object.
///
/// Each tool surfaces one significant field; a missing or non-string field
/// produces an empty segment, and the renderer then omits it. Unknown tools,
/// including `mcp__*`, use a fixed priority key order and never a serialized
/// object. The result is single-line and capped at [`ARGS_SUMMARY_MAX_BYTES`].
#[must_use]
pub fn args_summary(tool: &str, args: &Value) -> String {
    let summary = match display_name(tool) {
        "read" => read_summary(args),
        "list" | "write" | "edit" => field_text(args, "path"),
        "bash" => bash_summary(args),
        "shell_session" => field_text(args, "action"),
        "ssh" => ssh_summary(args),
        "todo" => todo_summary(args),
        "skill_manage" => skill_summary(args),
        "memory_write" => field_text(args, "action"),
        "goal_create" => field_text(args, "objective"),
        // `goal_read` takes no arguments at all (an empty `properties` object,
        // `crates/rsia-core/src/tools/goal.rs`), so its row is always empty.
        "goal_read" => String::new(),
        "goal_update" | "cron_list" | "task_complete" => field_text(args, "status"),
        "cron_create" => field_text(args, "title"),
        "cron_get" | "cron_update" | "cron_delete" => field_text(args, "id"),
        "task_delegate" => delegate_summary(args),
        "fetch" => git_fetch_summary(args),
        "push" => field_text(args, "repo"),
        "tool_search" => field_text(args, "query"),
        "tool_describe" => names_summary(args),
        _ => generic_summary(args),
    };
    one_line(&summary)
}

/// Summarize a canonical `args_preview` string from a `tool.call` frame.
///
/// The preview is JSON when intact; a value truncated by the producer no
/// longer parses, and the raw text is kept instead (spec 61.3 §6).
#[must_use]
pub fn args_summary_preview(tool: &str, preview: &str) -> String {
    match serde_json::from_str::<Value>(preview) {
        Ok(args) => args_summary(tool, &args),
        Err(_) => one_line(preview),
    }
}

fn string_field<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

/// The significant field's value, or an empty string when it is absent or not
/// a string (spec 239 R8).
fn field_text(args: &Value, key: &str) -> String {
    string_field(args, key).unwrap_or_default().to_string()
}

/// `tool_describe` shows how many names it was asked about, never the names.
fn names_summary(args: &Value) -> String {
    args.get("names")
        .and_then(Value::as_array)
        .map_or_else(String::new, |names| format!("{} names", names.len()))
}

fn read_summary(args: &Value) -> String {
    let Some(path) = string_field(args, "path") else {
        return String::new();
    };
    let start = args.get("start_line").and_then(Value::as_u64);
    let end = args.get("end_line").and_then(Value::as_u64);
    match (start, end) {
        (Some(start), Some(end)) => format!("{path}:{start}-{end}"),
        (Some(start), None) => format!("{path}:{start}"),
        (None, Some(end)) => format!("{path}:1-{end}"),
        (None, None) => path.to_string(),
    }
}

fn bash_summary(args: &Value) -> String {
    crate::project::bash_command(args)
}

fn ssh_summary(args: &Value) -> String {
    let host = string_field(args, "host").unwrap_or_default();
    let command = args
        .get("command")
        .and_then(Value::as_array)
        .map(|argv| {
            argv.iter()
                .take(2)
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    match (host.is_empty(), command.is_empty()) {
        (true, true) => String::new(),
        (true, false) => command,
        (false, true) => host.to_string(),
        (false, false) => format!("{host} {command}"),
    }
}

fn git_fetch_summary(args: &Value) -> String {
    let operation = string_field(args, "operation").unwrap_or_default();
    let remote = string_field(args, "remote").unwrap_or_default();
    let branch = string_field(args, "branch").unwrap_or_default();
    [operation, remote, branch]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn skill_summary(args: &Value) -> String {
    let Some(action) = string_field(args, "action") else {
        return String::new();
    };
    match string_field(args, "name") {
        Some(name) => format!("{action} {name}"),
        None => action.to_string(),
    }
}

fn delegate_summary(args: &Value) -> String {
    let Some(objective) = string_field(args, "objective") else {
        return String::new();
    };
    match string_field(args, "preset_id") {
        Some(preset) => format!("{objective} ({preset})"),
        None => objective.to_string(),
    }
}

fn todo_summary(args: &Value) -> String {
    let Some(items) = args.get("todos").and_then(Value::as_array) else {
        return String::new();
    };
    format!("{} items", items.len())
}

/// The keys an unknown tool's summary tries, in order (spec 239 R12).
///
/// A hand-written order beats "first string field by key name", which picks an
/// arbitrary alphabetical winner instead of the argument the call is about.
const GENERIC_KEYS: [&str; 8] = [
    "query", "text", "command", "path", "name", "prompt", "code", "goal",
];

/// The summary of a tool this crate does not know, including `mcp__*`.
///
/// A bare string argument is its own text; otherwise the first present string
/// field among [`GENERIC_KEYS`] wins, and nothing else produces a segment. A
/// serialized object is deliberately not an option: it would put up to 512
/// bytes of arbitrary tool body on the row (spec 239 R12).
fn generic_summary(args: &Value) -> String {
    if let Some(text) = args.as_str() {
        return text.to_string();
    }
    let Some(map) = args.as_object() else {
        return String::new();
    };
    GENERIC_KEYS
        .iter()
        .find_map(|key| map.get(*key).and_then(Value::as_str))
        .unwrap_or_default()
        .to_string()
}

fn one_line(text: &str) -> String {
    // Truncation carries no ellipsis: this is a wire payload bound, not a
    // display bound, and the renderer decides what a clipped row looks like.
    let mut out = String::with_capacity(text.len().min(ARGS_SUMMARY_MAX_BYTES));
    for character in text.chars() {
        let character = if character.is_control() {
            ' '
        } else {
            character
        };
        if out.len() + character.len_utf8() > ARGS_SUMMARY_MAX_BYTES {
            break;
        }
        out.push(character);
    }
    out
}
