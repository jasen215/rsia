//! Tool payloads and `ToolProvider`: serde round-trips, registration queries,
//! and dispatch through a trait object.

use crate::support;

use rsia_extension::{
    CallCtx, CancelToken, Capability, Limits, ModuleId, SeamFuture, ToolCall, ToolError, ToolId,
    ToolProvider, ToolQuery, ToolResult, ToolSource, ToolSpec,
};
use rsia_protocol::{PresetId, ToolCallId};
use serde::Serialize;
use serde::de::DeserializeOwned;
use support::block_on;

fn round_trip<T>(value: &T) -> T
where
    T: Serialize + DeserializeOwned,
{
    let json = serde_json::to_string(value).unwrap();
    serde_json::from_str(&json).unwrap()
}

fn schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "properties": {
            "path": { "type": "string" },
            "limit": { "type": "integer" }
        },
        "required": ["path"]
    })
}

fn tool_id() -> ToolId {
    ToolId::new("fs.read").unwrap()
}

/// Returns one fixed spec and echoes the `text` argument back, so any
/// difference in the returned result is attributable to dispatch alone.
struct FakeToolProvider;

impl ToolProvider for FakeToolProvider {
    fn list(&self, _query: &ToolQuery) -> Vec<ToolSpec> {
        vec![ToolSpec::new(
            tool_id(),
            "fs_read",
            "Reads a file",
            schema(),
            ToolSource::Builtin,
        )]
    }

    fn invoke(
        &self,
        call: ToolCall,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>> {
        Box::pin(async move {
            let text = call.args["text"].as_str().unwrap_or_default().to_owned();
            Ok(ToolResult::new(call.id, format!("echo: {text}"), false))
        })
    }
}

/// Pins the trait's supertraits: the kernel stores providers behind a trait
/// object and shares it across tasks.
fn assert_send_sync<T: Send + Sync + ?Sized>(_value: &T) {}

#[test]
fn tool_spec_round_trips_with_object_schema() {
    let mut spec = ToolSpec::new(
        tool_id(),
        "fs_read",
        "Reads a file",
        schema(),
        ToolSource::Mcp {
            server: "files".to_owned(),
        },
    );

    // `new` defaults, readable and mutable through the public fields.
    assert!(spec.capabilities.is_empty());
    assert_eq!(spec.timeout_ms, 30_000);
    assert_eq!(spec.max_output_bytes, 64 * 1024);

    spec.capabilities.push(Capability::FsRead);
    spec.timeout_ms = 5_000;

    let restored = round_trip(&spec);
    assert_eq!(restored, spec);
    assert_eq!(restored.id, tool_id());
    assert_eq!(restored.name, "fs_read");
    assert_eq!(restored.description, "Reads a file");
    assert_eq!(restored.schema, schema());
    assert_eq!(restored.capabilities, vec![Capability::FsRead]);
    assert_eq!(restored.timeout_ms, 5_000);
    assert_eq!(restored.max_output_bytes, 64 * 1024);
}

#[test]
fn read_only_defaults_false_and_round_trips() {
    let fresh = ToolSpec::new(
        tool_id(),
        "fs_read",
        "Reads a file",
        schema(),
        ToolSource::Builtin,
    );
    assert!(!fresh.read_only);

    let marked = fresh.clone().with_read_only(true);
    assert!(marked.read_only);
    assert_eq!(round_trip(&marked), marked);
    assert!(!round_trip(&fresh).read_only);
}

#[test]
fn every_tool_source_round_trips() {
    let sources = [
        ToolSource::Builtin,
        ToolSource::Mcp {
            server: "files".to_owned(),
        },
        ToolSource::Wasm {
            module: ModuleId::new("sandbox-module").unwrap(),
        },
        ToolSource::Codemode,
    ];

    for source in sources {
        assert_eq!(round_trip(&source), source);
    }
}

#[test]
fn tool_call_round_trips_and_preserves_args() {
    let call = ToolCall::new(
        ToolCallId::new(),
        tool_id(),
        serde_json::json!({ "path": "/tmp/a.rs", "nested": { "limit": 3 } }),
    );

    let restored = round_trip(&call);
    assert_eq!(restored, call);
    assert_eq!(restored.id, call.id);
    assert_eq!(restored.tool_id, tool_id());
    assert_eq!(restored.args["path"], "/tmp/a.rs");
    assert_eq!(restored.args["nested"]["limit"], 3);
}

#[test]
fn tool_result_round_trips() {
    let call_id = ToolCallId::new();
    let result = ToolResult::new(call_id, "output", true);

    let restored = round_trip(&result);
    assert_eq!(restored, result);
    assert_eq!(restored.tool_call_id, call_id);
    assert_eq!(restored.output, "output");
    assert!(restored.is_error);
}

#[test]
fn registration_query_is_unfiltered() {
    let query = ToolQuery::registration();
    assert!(query.preset_id.is_none());
    assert_eq!(query.preset_generation, 0);
    assert_eq!(query.max, usize::MAX);

    let preset = PresetId::new();
    let scoped = ToolQuery::new(preset, 7, 16);
    assert_eq!(scoped.preset_id, Some(preset));
    assert_eq!(scoped.preset_generation, 7);
    assert_eq!(scoped.max, 16);
}

#[test]
fn boxed_provider_lists_and_invokes() {
    let provider: Box<dyn ToolProvider> = Box::new(FakeToolProvider);
    assert_send_sync(&*provider);

    let listed = provider.list(&ToolQuery::registration());
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, tool_id());
    assert_eq!(listed[0].source, ToolSource::Builtin);

    let call_id = ToolCallId::new();
    let call = ToolCall::new(call_id, tool_id(), serde_json::json!({ "text": "hello" }));

    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);

    let result = block_on(provider.invoke(call, &ctx)).unwrap();
    assert_eq!(result, ToolResult::new(call_id, "echo: hello", false));
}
