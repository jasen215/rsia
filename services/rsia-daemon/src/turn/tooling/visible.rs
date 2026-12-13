//! Visible builtin selection through a throwaway registry.

use std::sync::Arc;

use rsia_core::tools::{BuiltinToolProvider, ToolRegistry, ToolView};
use rsia_extension::ToolSpec;

use super::ToolingError;

/// Selects the builtin visible set through a throwaway registry.
pub(super) fn fresh_visible(view: &ToolView) -> Result<Vec<ToolSpec>, ToolingError> {
    let host = Arc::new(rsia_extension::RegistrationHost::new(0));
    let registry = ToolRegistry::new(host);
    let _registration = registry
        .register_provider(
            "builtin",
            Arc::new(BuiltinToolProvider::new(
                rsia_core::tools::builtin_tool_specs(),
            )),
        )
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
/// subsequence check; every other frozen spec must be an MCP tool whose
/// capabilities this session holds.
pub(super) fn validate_frozen(
    frozen: &[ToolSpec],
    view: &ToolView,
) -> Result<Vec<ToolSpec>, ToolingError> {
    let expected = fresh_visible(view)?;
    let builtin_specs = rsia_core::tools::builtin_tool_specs();
    let builtin_ids: std::collections::BTreeSet<&str> =
        builtin_specs.iter().map(|spec| spec.id.as_str()).collect();
    let mut frozen_builtins: Vec<ToolSpec> = Vec::new();
    for spec in frozen {
        if builtin_ids.contains(spec.id.as_str()) {
            frozen_builtins.push(spec.clone());
        } else if spec.id.as_str() == rsia_core::tools::META_SEARCH_ID
            || spec.id.as_str() == rsia_core::tools::META_DESCRIBE_ID
        {
            continue;
        } else if let rsia_extension::ToolSource::Mcp { .. } = spec.source {
            if !spec
                .capabilities
                .iter()
                .all(|capability| view.capabilities.contains(capability))
            {
                return Err(ToolingError::SpecMismatch);
            }
        } else {
            return Err(ToolingError::SpecMismatch);
        }
    }
    if frozen_builtins != expected {
        return Err(ToolingError::SpecMismatch);
    }
    Ok(frozen_builtins)
}
