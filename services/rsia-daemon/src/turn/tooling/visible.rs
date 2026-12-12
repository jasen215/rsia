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
