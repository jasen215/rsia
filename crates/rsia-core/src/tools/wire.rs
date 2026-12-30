//! Wire-name grammar and the provider-facing JSON surface (spec 44 §3).

use rsia_extension::ToolSpec;

/// The frozen wire-name grammar: `^[A-Za-z0-9_-]{1,64}$`, ASCII only.
pub const WIRE_NAME_MAX_BYTES: usize = 64;

/// The dotted ids of the two meta tools.
pub const META_SEARCH_ID: &str = "tool.search";
pub const META_DESCRIBE_ID: &str = "tool.describe";

/// The wire names of the two meta tools.
pub const META_SEARCH_NAME: &str = "tool_search";
pub const META_DESCRIBE_NAME: &str = "tool_describe";

/// Names the two meta tools reserve; external providers may not use them.
pub const RESERVED_WIRE_NAMES: [&str; 2] = [META_SEARCH_NAME, META_DESCRIBE_NAME];

/// Default number of tools visible per turn (spec 44 §3).
pub const DEFAULT_VISIBLE_TOOLS: usize = 8;
/// Hard ceiling on the visible tool set (spec 44 §3).
pub const HARD_VISIBLE_TOOLS: usize = 32;
/// Hard ceiling on tools activated through the meta tools (spec 44 §3).
pub const MAX_ACTIVE_TOOLS: usize = 32;
/// Default `tool.search` result count (spec 44 §3).
pub const DEFAULT_SEARCH_RESULTS: usize = 8;
/// Hard ceiling on `tool.search` results (spec 44 §3).
pub const MAX_SEARCH_RESULTS: usize = 32;
/// Hard ceiling on a `tool.search` query, in bytes (spec 44 §3.4).
pub const MAX_SEARCH_QUERY_BYTES: usize = 256;
/// Longest single-line description a `tool.search` result carries.
pub const SUMMARY_DESCRIPTION_CHARS: usize = 200;
/// Hard ceiling on the number of names `tool.describe` accepts (spec 44 §3).
pub const MAX_DESCRIBE_NAMES: usize = 10;
/// Hard ceiling on a `tool.describe` response, in bytes (spec 44 §3).
pub const MAX_DESCRIBE_BYTES: usize = 32 * 1024;
/// Hard ceiling on serialized call arguments, in bytes (spec 44 §3).
pub const MAX_ARGS_BYTES: usize = 64 * 1024;
/// Hard ceiling on the number of compiled-in tools (spec 44 §3, revised by
/// spec 144 §3.3, spec 263 §2, spec 258 §3.2, spec 260 §3, spec 52.1: 18
/// builtins plus `goal.create`, `goal.read`, `goal.update`, and
/// `shell.session`, and spec 305 §3.1: `permission.request`).
pub const MAX_BUILTIN_TOOLS: usize = 23;

/// Validates a tool wire name against the frozen grammar.
///
/// A valid name is 1 to 64 bytes, each byte an ASCII alphanumeric, `-`, or
/// `_`. The two reserved meta names are rejected separately.
///
/// # Errors
///
/// Returns a message describing the first rule the name violates.
pub fn validate_wire_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > WIRE_NAME_MAX_BYTES {
        return Err(format!(
            "wire name {name:?} must be 1..={WIRE_NAME_MAX_BYTES} bytes"
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "wire name {name:?} must be ASCII alphanumeric, '-', or '_'"
        ));
    }
    if RESERVED_WIRE_NAMES.contains(&name) {
        return Err("reserved wire name".to_owned());
    }
    Ok(())
}

/// Renders one spec as the OpenAI-compatible `function` tool object.
#[must_use]
pub fn provider_tool_json(spec: &ToolSpec) -> serde_json::Value {
    serde_json::json!({
        "type": "function",
        "function": {
            "name": spec.name,
            "description": spec.description,
            "parameters": spec.schema,
        },
    })
}

/// The rule-19 token estimate of the serialized provider tool array (spec 44 §3.3.1).
#[must_use]
pub fn tool_array_tokens(specs: &[ToolSpec]) -> usize {
    let array: Vec<serde_json::Value> = specs.iter().map(provider_tool_json).collect();
    let text = serde_json::to_string(&array)
        .expect("a provider tool array is built from JSON values and always serializes");
    crate::context::estimate_tokens(&text)
}

/// The tool table's share of a context budget (spec 44 §3.3.1, P5): one quarter.
#[must_use]
pub fn tool_token_budget(total: usize) -> usize {
    total / 4
}
