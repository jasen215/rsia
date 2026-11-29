//! The frozen MCP tool provider.
//!
//! Registration reads a snapshot of the host's ready specs. Dispatch itself
//! lives in the builtin dispatcher, which routes a call back to the host, so
//! this provider never performs network I/O.

use std::sync::Arc;

use rsia_extension::{
    CallCtx, SeamFuture, ToolCall, ToolError, ToolProvider, ToolQuery, ToolResult, ToolSpec,
};

use crate::mcp::host::McpHost;

/// A [`ToolProvider`] over either a frozen spec list or a live [`McpHost`].
pub struct McpToolProvider {
    host: Option<Arc<McpHost>>,
    frozen: Option<Vec<ToolSpec>>,
}

impl McpToolProvider {
    /// Builds a provider that reads the host's current ready specs.
    #[must_use]
    pub fn new(host: Arc<McpHost>) -> Self {
        Self {
            host: Some(host),
            frozen: None,
        }
    }

    /// Builds a provider over a snapshot that never touches the host again.
    #[must_use]
    pub fn frozen(specs: Vec<ToolSpec>) -> Self {
        Self {
            host: None,
            frozen: Some(specs),
        }
    }
}

impl ToolProvider for McpToolProvider {
    /// Returns the frozen snapshot when one exists, otherwise the host's ready
    /// specs. Filtering and ordering belong to the registry.
    fn list(&self, _query: &ToolQuery) -> Vec<ToolSpec> {
        if let Some(frozen) = &self.frozen {
            return frozen.clone();
        }
        match &self.host {
            Some(host) => host.ready_specs(),
            None => Vec::new(),
        }
    }

    /// Dispatch belongs to the builtin dispatcher, which routes the call back
    /// to [`McpHost::invoke`]; reaching this provider directly is a bug.
    fn invoke(
        &self,
        _call: ToolCall,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>> {
        Box::pin(async { Err(ToolError::InternalError) })
    }
}

#[cfg(test)]
mod tests {
    use super::{McpHost, McpToolProvider};
    use rsia_extension::{
        ToolCall, ToolError, ToolId, ToolProvider, ToolQuery, ToolSource, ToolSpec,
    };
    use serde_json::json;
    use std::sync::Arc;

    fn spec(id: &str) -> ToolSpec {
        ToolSpec::new(
            ToolId::new(id).unwrap(),
            "mcp__srv__one",
            "one",
            json!({}),
            ToolSource::Mcp {
                server: "srv".to_owned(),
            },
        )
    }

    #[test]
    fn provider_list_returns_frozen_specs() {
        let provider = McpToolProvider::frozen(vec![spec("mcp.srv.one")]);
        let listed = provider.list(&ToolQuery::registration());
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id.as_str(), "mcp.srv.one");
    }

    #[tokio::test]
    async fn provider_invoke_is_internal_error() {
        let dir = tempfile::tempdir().unwrap();
        let log = crate::log::DaemonLog::open(dir.path()).unwrap();
        let provider = McpToolProvider::new(McpHost::inactive(Arc::new(log)));
        let limits = rsia_extension::Limits::new(1_000, 1_024);
        let cancel = rsia_extension::CancelToken::new();
        let ctx = rsia_extension::CallCtx::new(None, None, &limits, &cancel);
        let call = ToolCall::new(
            rsia_protocol::ToolCallId::new(),
            ToolId::new("mcp.srv.one").unwrap(),
            json!({}),
        );
        let outcome = provider.invoke(call, &ctx).await;
        assert!(matches!(outcome, Err(ToolError::InternalError)));
    }
}
