//! Visible builtin selection through a throwaway registry.

use std::sync::Arc;

use rsia_core::tools::{BuiltinToolProvider, ToolRegistry, ToolView};
use rsia_extension::ToolSpec;

use super::ToolingError;

/// Selects the builtin visible set through a throwaway registry.
#[cfg(test)]
pub(super) fn fresh_visible(
    view: &ToolView,
    foreground_budget_ms: Option<u64>,
    sticky: bool,
) -> Result<Vec<ToolSpec>, ToolingError> {
    let builtins =
        rsia_core::tools::builtin_tool_specs_with_default_handoff(foreground_budget_ms, sticky);
    select_visible(view, builtins)
}

/// Selects `builtins` through a throwaway registry, as the turn's context
/// service does.
fn select_visible(view: &ToolView, builtins: Vec<ToolSpec>) -> Result<Vec<ToolSpec>, ToolingError> {
    let host = Arc::new(rsia_extension::RegistrationHost::new(0));
    let registry = ToolRegistry::new(host);
    let _registration = registry
        .register_provider("builtin", Arc::new(BuiltinToolProvider::new(builtins)))
        .map_err(|error| ToolingError::Registration(error.to_string()))?;
    Ok(registry.visible(view).specs)
}

/// Pins the frozen table against a fresh selection and returns its builtins.
///
/// A fresh registry selects `builtin_tool_specs()` exactly as the turn's
/// context service did; any difference is a contract violation. The comparison
/// is order-sensitive: `select_visible` filters by `view.capabilities` and
/// sorts by `(source rank, ToolId)`. The meta tools are synthesized by
/// selection, so they are the one deliberate exception to the builtin
/// subsequence check; every other frozen spec must be an MCP tool, which the
/// configuration already authorizes, so the session's capabilities never gate
/// it (spec 277 §2.1).
pub(super) fn validate_frozen(
    frozen: &[ToolSpec],
    view: &ToolView,
    foreground_budget_ms: Option<u64>,
    sticky: bool,
) -> Result<Vec<ToolSpec>, ToolingError> {
    let builtin_specs =
        rsia_core::tools::builtin_tool_specs_with_default_handoff(foreground_budget_ms, sticky);
    let builtin_ids: std::collections::BTreeSet<String> = builtin_specs
        .iter()
        .map(|spec| spec.id.as_str().to_owned())
        .collect();
    let expected = select_visible(view, builtin_specs)?;
    let mut frozen_builtins: Vec<ToolSpec> = Vec::new();
    for spec in frozen {
        if builtin_ids.contains(spec.id.as_str()) {
            frozen_builtins.push(spec.clone());
        } else if spec.id.as_str() == rsia_core::tools::META_SEARCH_ID
            || spec.id.as_str() == rsia_core::tools::META_DESCRIBE_ID
        {
            continue;
        } else if let rsia_extension::ToolSource::Mcp { .. } = spec.source {
            // A configured, validated MCP server is authorized by its
            // configuration (spec 277 §2.1): its frozen entries are accepted
            // regardless of the session's capabilities, including legacy
            // specs that still carry a capability list.
        } else {
            return Err(ToolingError::SpecMismatch);
        }
    }
    if frozen_builtins != expected {
        return Err(ToolingError::SpecMismatch);
    }
    Ok(frozen_builtins)
}

#[cfg(test)]
mod tests {
    use rsia_core::Capability;
    use rsia_core::tools::ToolView;
    use rsia_extension::{ToolId, ToolSource, ToolSpec};
    use rsia_protocol::PromptRole;
    use serde_json::json;

    use super::{fresh_visible, validate_frozen};

    #[test]
    fn a_frozen_mcp_spec_with_capabilities_still_validates() {
        // A legacy frozen table may still carry an MCP spec stamped with
        // capabilities. The configured server is authorized by its
        // configuration (spec 277 §2.1), so the session's capability set must
        // never gate the frozen MCP entries.
        let view = ToolView {
            preset_id: None,
            preset_generation: 0,
            capabilities: Vec::new(),
            max_count: 0,
            max_tool_tokens: 0,
            role: PromptRole::Parent,
            allowed_tool_ids: None,
            excluded_tool_ids: std::collections::BTreeSet::new(),
            excluded_tool_prefixes: Vec::new(),
        };
        let mut frozen = fresh_visible(&view, None, false).expect("fresh selection");
        let mut legacy = ToolSpec::new(
            ToolId::new("mcp.legacy.echo").expect("id"),
            "mcp__legacy__echo",
            "a legacy spec",
            json!({"type": "object"}),
            ToolSource::Mcp {
                server: "legacy".to_owned(),
            },
        );
        legacy.capabilities = vec![Capability::McpConnect];
        frozen.push(legacy);
        validate_frozen(&frozen, &view, None, false).expect("a legacy MCP spec validates");
    }
}
