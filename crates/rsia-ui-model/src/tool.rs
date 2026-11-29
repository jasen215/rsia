//! Display and summary strings for one tool row (spec 61.3 §3.4).
//!
//! Both the live mapper and the rebuild projector call these functions, so a
//! reconnected card keeps the same title. The raw tool name remains the node's
//! identity; only the rendered name is normalized here.

use serde_json::Value;

use crate::project::ARGS_SUMMARY_MAX_BYTES;

/// The display name of a tool: the wire name with its prefix normalized.
///
/// The dot and underscore spellings both occur because `tool.call.tool_id`
/// carries `shell.exec` while committed events carry `shell_exec`. Unknown
/// names, including `mcp__*`, are returned unchanged.
#[must_use]
pub fn display_name(tool: &str) -> &str {
    match tool {
        "fs_read" | "fs.read" => "read",
        "fs_list" | "fs.list" => "list",
        "fs_write" | "fs.write" => "write",
        "fs_edit" | "fs.edit" => "edit",
        "shell_exec" | "shell.exec" => "bash",
        "skill_manage" => "skill_manage",
        "todo_write" | "todo.write" => "todo",
        _ => tool,
    }
}

/// One-line summary of a tool call's arguments, derived from a JSON object.
///
/// Known tools surface their most significant field; unknown tools, including
/// `mcp__*`, use the first string field in key order, otherwise the compact
/// JSON. The result is single-line and capped at
/// [`ARGS_SUMMARY_MAX_BYTES`]. Empty arguments produce an empty string, and
/// the renderer then omits the argument segment.
#[must_use]
pub fn args_summary(tool: &str, args: &Value) -> String {
    let summary = match display_name(tool) {
        "read" => read_summary(args),
        "write" | "edit" | "list" => string_field(args, "path").unwrap_or_default().to_string(),
        "bash" => bash_summary(args),
        "skill_manage" => skill_summary(args),
        "todo" => todo_summary(args),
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

fn read_summary(args: &Value) -> String {
    let Some(path) = string_field(args, "path") else {
        return String::new();
    };
    let Some(start) = args.get("start_line").and_then(Value::as_u64) else {
        return path.to_string();
    };
    match args.get("end_line").and_then(Value::as_u64) {
        Some(end) => format!("{path}:{start}-{end}"),
        None => format!("{path}:{start}"),
    }
}

fn bash_summary(args: &Value) -> String {
    crate::project::bash_command(args)
}

fn skill_summary(args: &Value) -> String {
    match (string_field(args, "action"), string_field(args, "name")) {
        (Some(action), Some(name)) => format!("{action} {name}"),
        (Some(action), None) => action.to_string(),
        (None, Some(name)) => name.to_string(),
        (None, None) => String::new(),
    }
}

fn todo_summary(args: &Value) -> String {
    let Some(items) = args
        .get("todos")
        .or_else(|| args.get("items"))
        .and_then(Value::as_array)
    else {
        return String::new();
    };
    format!("{} items", items.len())
}

fn generic_summary(args: &Value) -> String {
    if args.is_null() {
        return String::new();
    }
    if let Some(map) = args.as_object() {
        if map.is_empty() {
            return String::new();
        }
        let mut keys: Vec<&String> = map.keys().collect();
        keys.sort();
        if let Some(value) = keys
            .into_iter()
            .find_map(|key| map.get(key).and_then(Value::as_str))
        {
            return value.to_string();
        }
    }
    if args.as_array().is_some_and(Vec::is_empty) {
        return String::new();
    }
    serde_json::to_string(args).unwrap_or_default()
}

fn one_line(text: &str) -> String {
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
