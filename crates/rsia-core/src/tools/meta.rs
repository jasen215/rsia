//! The two meta tools, `tool.search` and `tool.describe` (spec 44 §3).

use std::sync::OnceLock;

use rsia_extension::{ToolId, ToolSource, ToolSpec};

use super::wire::{META_DESCRIBE_ID, META_DESCRIBE_NAME, META_SEARCH_ID, META_SEARCH_NAME};

/// Builds the two frozen meta-tool specs.
///
/// Both are `ToolSource::Builtin` so the kernel (feature 45) executes them, and
/// both schemas fit the v1 subset: ranges that the subset cannot express as
/// `minLength`/`maxLength` are carried in the property `description` instead.
#[must_use]
pub fn meta_tool_specs() -> [ToolSpec; 2] {
    meta_specs().clone()
}

/// The cached meta specs, reused by every selection.
pub(crate) fn cached_meta_tool_specs() -> &'static [ToolSpec; 2] {
    meta_specs()
}

fn meta_specs() -> &'static [ToolSpec; 2] {
    static META: OnceLock<[ToolSpec; 2]> = OnceLock::new();
    META.get_or_init(|| {
        [
            ToolSpec::new(
                ToolId::new(META_SEARCH_ID).expect("static meta id"),
                META_SEARCH_NAME,
                "Search the registered tool catalog by name and description. \
             Use this to find a tool that is not in the current visible set.",
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Search text, 1 to 256 bytes."
                        },
                        "limit": {
                            "type": "integer",
                            "description": "1 to 32 results, default 8."
                        }
                    },
                    "required": ["query"],
                    "additionalProperties": false
                }),
                ToolSource::Builtin,
            ),
            ToolSpec::new(
                ToolId::new(META_DESCRIBE_ID).expect("static meta id"),
                META_DESCRIBE_NAME,
                "Return the full specification, including the JSON schema, for one \
             or more tools given by wire name.",
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "names": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "1 to 10 wire names."
                        }
                    },
                    "required": ["names"],
                    "additionalProperties": false
                }),
                ToolSource::Builtin,
            ),
        ]
    })
}
