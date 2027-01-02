//! Shared tool-registry test fixtures.

use std::sync::Arc;

use rsia_core::tools::{ToolRegistry, ToolView};
use rsia_extension::{
    CallCtx, RegistrationHost, SeamFuture, ToolCall, ToolError, ToolId, ToolProvider, ToolQuery,
    ToolResult, ToolSource, ToolSpec,
};

/// Replaces a spec's schema after construction.
pub trait SpecExt {
    fn with_schema(self, schema: serde_json::Value) -> Self;
}

impl SpecExt for ToolSpec {
    fn with_schema(mut self, schema: serde_json::Value) -> Self {
        self.schema = schema;
        self
    }
}

/// A provider that lists a fixed set and never invokes a tool.
pub struct Provider(pub Vec<ToolSpec>);

impl ToolProvider for Provider {
    fn list(&self, _query: &ToolQuery) -> Vec<ToolSpec> {
        self.0.clone()
    }

    fn invoke(
        &self,
        _call: ToolCall,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>> {
        Box::pin(async { Err(ToolError::ToolNotFound) })
    }
}

/// Builds a Builtin-shaped spec with the given identity and source.
pub fn spec(id: &str, name: &str, source: ToolSource) -> ToolSpec {
    ToolSpec::new(
        ToolId::new(id).unwrap(),
        name,
        format!("{name} description"),
        serde_json::json!({"type": "object", "properties": {}, "additionalProperties": false}),
        source,
    )
}

/// Opens a registry over a fresh host and registers one provider.
pub fn registry_with(tools: Vec<ToolSpec>) -> (ToolRegistry, Arc<RegistrationHost>) {
    let host = Arc::new(RegistrationHost::new(1));
    let registry = ToolRegistry::new(Arc::clone(&host));
    let registration = registry
        .register_provider("fixture", Arc::new(Provider(tools)))
        .expect("registration");
    // The registration handle must outlive the assertions that read the host.
    std::mem::forget(registration);
    (registry, host)
}

/// A view that allows every capability and applies no count or budget ceiling.
pub fn view() -> ToolView {
    ToolView {
        preset_id: None,
        preset_generation: 0,
        capabilities: rsia_extension::Capability::ALL.to_vec(),
        max_count: 0,
        max_tool_tokens: 0,
        role: rsia_protocol::PromptRole::Parent,
        allowed_tool_ids: None,
        excluded_tool_ids: std::collections::BTreeSet::new(),
        excluded_tool_prefixes: Vec::new(),
    }
}

/// Builds `n` builtin specs with distinct ids and names.
pub fn builtins(n: usize) -> Vec<ToolSpec> {
    (0..n)
        .map(|i| {
            spec(
                &format!("builtin.{i}"),
                &format!("b{i}"),
                ToolSource::Builtin,
            )
        })
        .collect()
}
