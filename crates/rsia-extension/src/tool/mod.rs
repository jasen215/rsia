//! `ToolProvider` and its tool payloads.
//!
//! A tool provider answers two questions: which tools it exposes for a query,
//! and the result of invoking one of them. The trait has exactly those two
//! methods. Registry lookup, conflict detection, visibility filtering,
//! ordering, argument validation, and timeout enforcement belong to feature 44
//! and the kernel, not to this module.
//!
//! `ToolSpec::new` fills in the policy defaults the kernel would otherwise
//! duplicate (empty capabilities, a 30 second timeout, a 64 KiB output
//! ceiling). They are plain public fields, so an implementation may replace
//! them; the kernel still tightens them with the turn limits before a call.

pub mod output;

use rsia_protocol::{PresetId, ToolCallId};
use serde::{Deserialize, Serialize};

use crate::ctx::CallCtx;
use crate::enums::Capability;
use crate::error::ToolError;
use crate::future::SeamFuture;
use crate::ids::{ModuleId, ToolId};
use crate::tool::output::ToolOutputMeta;

/// Where a tool implementation comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolSource {
    /// Compiled into the kernel.
    Builtin,
    /// Served by an MCP server.
    Mcp {
        /// The configured server name.
        server: String,
    },
    /// Hosted by a wasm extension module.
    Wasm {
        /// The module that hosts the implementation.
        module: ModuleId,
    },
    /// Invoked through the code-mode bridge.
    Codemode,
}

/// What a provider advertises for one tool.
///
/// Non-exhaustive: the kernel may add fields without breaking extension code,
/// which builds this type through [`ToolSpec::new`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    /// The identifier the tool is registered under.
    pub id: ToolId,
    /// The model-facing tool name.
    pub name: String,
    /// The description shown to the model.
    pub description: String,
    /// The JSON Schema the arguments must match.
    pub schema: serde_json::Value,
    /// The capabilities invoking this tool requires.
    pub capabilities: Vec<Capability>,
    /// Default wall-clock budget for one call, in milliseconds.
    pub timeout_ms: u64,
    /// Default ceiling for one call's output, in bytes.
    pub max_output_bytes: usize,
    /// Where the implementation comes from.
    pub source: ToolSource,
    /// The tool source declares that this call does not change external state.
    ///
    /// A source sets this only when it knows the call is side-effect free. MCP
    /// never sets it: a server's `annotations` do not participate in approval
    /// (spec 269 §2.4).
    #[serde(default)]
    pub read_only: bool,
}

impl ToolSpec {
    /// Builds a spec with the default policy fields.
    ///
    /// `capabilities` starts empty, `timeout_ms` is 30 seconds, and
    /// `max_output_bytes` is 64 KiB.
    #[must_use]
    pub fn new(
        id: ToolId,
        name: impl Into<String>,
        description: impl Into<String>,
        schema: serde_json::Value,
        source: ToolSource,
    ) -> Self {
        Self {
            id,
            name: name.into(),
            description: description.into(),
            schema,
            capabilities: Vec::new(),
            timeout_ms: 30_000,
            max_output_bytes: 64 * 1024,
            source,
            read_only: false,
        }
    }

    /// Marks this spec as a read-only declaration.
    #[must_use]
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }
}

/// Which tools a caller wants to see.
///
/// Non-exhaustive: the kernel may add filters such as a session or a maximum
/// risk class without breaking extension code.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolQuery {
    /// The preset whose tool set applies, or `None` for the registration set.
    pub preset_id: Option<PresetId>,
    /// The preset revision, so an implementation can invalidate cached lists.
    pub preset_generation: u64,
    /// The largest number of specs the caller wants back.
    pub max: usize,
}

impl ToolQuery {
    /// Asks for the tools visible under one preset revision.
    #[must_use]
    pub fn new(preset_id: PresetId, preset_generation: u64, max: usize) -> Self {
        Self {
            preset_id: Some(preset_id),
            preset_generation,
            max,
        }
    }

    /// Asks for every tool a provider can register, without a preset filter.
    #[must_use]
    pub fn registration() -> Self {
        Self {
            preset_id: None,
            preset_generation: 0,
            max: usize::MAX,
        }
    }
}

/// One tool invocation request.
///
/// Non-exhaustive: the kernel may add fields without breaking extension code,
/// which builds this type through [`ToolCall::new`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    /// The identifier of this call in the turn.
    pub id: ToolCallId,
    /// The tool being invoked.
    pub tool_id: ToolId,
    /// The arguments, validated against the tool's schema by the kernel.
    pub args: serde_json::Value,
}

impl ToolCall {
    /// Builds a call from its identifier, tool, and arguments.
    #[must_use]
    pub fn new(id: ToolCallId, tool_id: ToolId, args: serde_json::Value) -> Self {
        Self { id, tool_id, args }
    }
}

/// The outcome of one tool invocation.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolResult {
    /// The call this result answers.
    pub tool_call_id: ToolCallId,
    /// The textual output shown to the model.
    pub output: String,
    /// Whether `output` describes a tool-level failure.
    pub is_error: bool,
    /// Structured accounting for the processed output, when processing changed it.
    pub output_meta: Option<ToolOutputMeta>,
}

impl ToolResult {
    /// Builds a result for the call it answers.
    #[must_use]
    pub fn new(tool_call_id: ToolCallId, output: impl Into<String>, is_error: bool) -> Self {
        Self {
            tool_call_id,
            output: output.into(),
            is_error,
            output_meta: None,
        }
    }

    /// Attaches the structured output accounting for this result.
    #[must_use]
    pub fn with_output_meta(mut self, meta: ToolOutputMeta) -> Self {
        self.output_meta = Some(meta);
        self
    }
}

/// An extension that exposes callable tools to the kernel.
///
/// The trait is exactly two methods: `list` describes the tools, `invoke`
/// runs one. The kernel owns filtering, ordering, and timeout policy.
pub trait ToolProvider: Send + Sync {
    /// Returns the specs this provider offers for the query.
    ///
    /// Filtering, ordering, and deduplication belong to feature 44, so the
    /// returned list is passed through unchanged.
    fn list(&self, query: &ToolQuery) -> Vec<ToolSpec>;

    /// Invokes one tool.
    ///
    /// # Errors
    ///
    /// Returns `ToolError` when the call cannot produce a tool outcome, for
    /// example an unknown tool, a cancelled call, or an internal failure.
    fn invoke(
        &self,
        call: ToolCall,
        ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>>;
}
