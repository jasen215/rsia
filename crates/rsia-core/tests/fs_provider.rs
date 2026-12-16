#![allow(dead_code, unused_imports)]
mod support;

use std::sync::Arc;

use rsia_core::tools::fs::{FsToolProvider, fs_read_spec, fs_tool_specs};
use rsia_core::tools::{validate_tool_schema, validate_wire_name};
use rsia_extension::{Capability, ToolCall, ToolId, ToolProvider, ToolQuery};
use support::fs::{MemoryStore, config};

#[test]
fn all_specs_pass_the_p44_schema_and_wire_name_rules() {
    let specs = fs_tool_specs();
    assert_eq!(specs.len(), 4);
    for spec in &specs {
        validate_wire_name(&spec.name).unwrap();
        validate_tool_schema(spec).unwrap();
        assert_eq!(spec.max_output_bytes, 64 * 1024);
        assert_eq!(spec.timeout_ms, 30_000);
        assert_eq!(spec.source, rsia_extension::ToolSource::Builtin);
    }
    assert_eq!(specs[0].id.as_str(), "fs.read");
    assert_eq!(specs[0].name, "fs_read");
    assert_eq!(specs[0].capabilities, vec![Capability::FsRead]);
    assert_eq!(specs[1].id.as_str(), "fs.list");
    assert_eq!(specs[1].name, "fs_list");
    assert_eq!(specs[1].capabilities, vec![Capability::FsRead]);
    assert_eq!(specs[2].id.as_str(), "fs.write");
    assert_eq!(specs[2].name, "fs_write");
    assert_eq!(specs[2].capabilities, vec![Capability::FsWrite]);
    assert_eq!(specs[3].id.as_str(), "fs.edit");
    assert_eq!(specs[3].name, "fs_edit");
    assert_eq!(specs[3].capabilities, vec![Capability::FsWrite]);
}

#[test]
fn the_provider_lists_all_tools_and_rejects_an_unknown_id() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FsToolProvider::new(config(tmp.path(), Arc::new(MemoryStore::default())));
    let listed = provider.list(&ToolQuery::registration());
    assert_eq!(listed.len(), 4);
    let call = ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new("fs.unknown").unwrap(),
        serde_json::json!({}),
    );
    let limits = rsia_extension::Limits::new(30_000, 64 * 1024);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = rsia_extension::CallCtx::new(None, None, &limits, &cancel);
    let err = support::block_on_poll_once(provider.invoke(call, &ctx)).unwrap_err();
    assert_eq!(err, rsia_extension::ToolError::ToolNotFound);
}

#[test]
fn the_provider_dispatches_list_and_read_to_the_executors() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("hello.txt"), "hello provider\n").unwrap();
    let provider = FsToolProvider::new(config(tmp.path(), Arc::new(MemoryStore::default())));
    let limits = rsia_extension::Limits::new(30_000, 64 * 1024);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = rsia_extension::CallCtx::new(None, None, &limits, &cancel);

    let list = ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new("fs.list").unwrap(),
        serde_json::json!({ "path": "." }),
    );
    let listed = support::block_on_poll_once(provider.invoke(list, &ctx)).unwrap();
    assert!(!listed.is_error);
    assert!(listed.output.contains("hello.txt"));

    let read = ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new("fs.read").unwrap(),
        serde_json::json!({ "path": "hello.txt" }),
    );
    let read = support::block_on_poll_once(provider.invoke(read, &ctx)).unwrap();
    assert!(!read.is_error);
    assert!(read.output.contains("hello provider"));
}

#[test]
fn the_provider_dispatches_write_and_edit_to_the_executors() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FsToolProvider::new(config(tmp.path(), Arc::new(MemoryStore::default())));
    let limits = rsia_extension::Limits::new(30_000, 64 * 1024);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = rsia_extension::CallCtx::new(None, None, &limits, &cancel);

    let write = ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new("fs.write").unwrap(),
        serde_json::json!({ "path": "notes.txt", "content": "alpha\nbeta\n" }),
    );
    let written = support::block_on_poll_once(provider.invoke(write, &ctx)).unwrap();
    assert!(!written.is_error);
    let outcome: serde_json::Value = serde_json::from_str(&written.output).unwrap();
    assert_eq!(outcome["changed"], serde_json::json!(true));

    let edit = ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new("fs.edit").unwrap(),
        serde_json::json!({
            "path": "notes.txt",
            "old": "beta",
            "new": "gamma",
            "replace_all": false
        }),
    );
    let edited = support::block_on_poll_once(provider.invoke(edit, &ctx)).unwrap();
    assert!(!edited.is_error);
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("notes.txt")).unwrap(),
        "alpha\ngamma\n"
    );
}

#[test]
fn malformed_write_arguments_are_reported_as_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FsToolProvider::new(config(tmp.path(), Arc::new(MemoryStore::default())));
    let limits = rsia_extension::Limits::new(30_000, 64 * 1024);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = rsia_extension::CallCtx::new(None, None, &limits, &cancel);
    let call = ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new("fs.write").unwrap(),
        serde_json::json!({ "path": "notes.txt" }),
    );
    let err = support::block_on_poll_once(provider.invoke(call, &ctx)).unwrap_err();
    match err {
        rsia_extension::ToolError::InvalidParams { field, .. } => assert_eq!(field, "args"),
        other => panic!("expected InvalidParams, got {other:?}"),
    }
}

#[test]
fn malformed_arguments_are_reported_as_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FsToolProvider::new(config(tmp.path(), Arc::new(MemoryStore::default())));
    let limits = rsia_extension::Limits::new(30_000, 64 * 1024);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = rsia_extension::CallCtx::new(None, None, &limits, &cancel);
    let call = ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new("fs.read").unwrap(),
        serde_json::json!({ "path": 7 }),
    );
    let err = support::block_on_poll_once(provider.invoke(call, &ctx)).unwrap_err();
    match err {
        rsia_extension::ToolError::InvalidParams { field, .. } => assert_eq!(field, "args"),
        other => panic!("expected InvalidParams, got {other:?}"),
    }
}

#[test]
fn the_fs_read_schema_has_only_path_and_range_properties() {
    let spec = fs_read_spec();
    let properties = spec.schema["properties"].as_object().unwrap();
    let mut keys: Vec<_> = properties.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["end_line", "path", "start_line"]);
    assert!(spec.description.contains("at most 2000 lines"));
    assert!(spec.description.contains("shell_exec"));
}

#[test]
fn max_capture_bytes_is_rejected_before_deserialization() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FsToolProvider::new(config(tmp.path(), Arc::new(MemoryStore::default())));
    let limits = rsia_extension::Limits::new(30_000, 64 * 1024);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = rsia_extension::CallCtx::new(None, None, &limits, &cancel);
    let call = ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new("fs.read").unwrap(),
        serde_json::json!({ "path": "a.txt", "max_capture_bytes": 1024 }),
    );
    let error = support::block_on_poll_once(provider.invoke(call, &ctx)).unwrap_err();
    assert_eq!(
        error,
        rsia_extension::ToolError::InvalidParams {
            field: "args".into(),
            message: "max_capture_bytes is no longer a model-facing parameter; use start_line and end_line".into(),
        }
    );
}
