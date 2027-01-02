#![allow(dead_code, unused_imports)]
use crate::support;

use std::collections::BTreeSet;
use std::sync::Arc;

use rsia_core::tools::fs::{FsToolProvider, fs_read_spec, fs_tool_specs};
use rsia_core::tools::{validate_args, validate_tool_schema, validate_wire_name};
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
fn the_fs_read_schema_has_only_path_range_and_reason_properties() {
    let spec = fs_read_spec();
    let properties = spec.schema["properties"].as_object().unwrap();
    let mut keys: Vec<_> = properties.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["end_line", "path", "reason", "start_line"]);
    assert!(spec.description.contains("at most 2000 lines"));
    assert!(spec.description.contains("shell_exec"));
}

#[test]
fn every_fs_schema_declares_the_optional_reason_property_without_max_length() {
    for spec in fs_tool_specs() {
        let reason = &spec.schema["properties"]["reason"];
        assert_eq!(reason["type"], "string", "{}", spec.id);
        assert!(
            reason.get("maxLength").is_none(),
            "{}: the v1 subset cannot express maxLength",
            spec.id
        );
        let required: Vec<&str> = spec.schema["required"]
            .as_array()
            .map(|entries| entries.iter().filter_map(|entry| entry.as_str()).collect())
            .unwrap_or_default();
        assert!(!required.contains(&"reason"), "{}", spec.id);
        let description = reason["description"]
            .as_str()
            .expect("a reason description");
        for fragment in [
            "approver",
            "never used in any decision",
            "256 bytes",
            "language of the current user request",
        ] {
            assert!(description.contains(fragment), "{}: {fragment}", spec.id);
        }
        assert!(validate_tool_schema(&spec).is_ok(), "{}", spec.id);
    }
}

#[test]
fn an_fs_schema_accepts_a_string_reason_and_rejects_a_non_string() {
    let minimal = [
        ("fs.read", serde_json::json!({ "path": "a.txt" })),
        ("fs.list", serde_json::json!({})),
        (
            "fs.write",
            serde_json::json!({ "path": "a.txt", "content": "x" }),
        ),
        (
            "fs.edit",
            serde_json::json!({ "path": "a.txt", "old": "a", "new": "b" }),
        ),
    ];
    let specs = fs_tool_specs();
    assert_eq!(specs.len(), minimal.len());
    for (spec, (id, mut args)) in specs.iter().zip(minimal) {
        assert_eq!(spec.id.as_str(), id);
        assert!(validate_args(&spec.schema, &args).is_ok(), "{id}");
        args["reason"] = serde_json::json!("why");
        assert!(
            validate_args(&spec.schema, &args).is_ok(),
            "{id}: string reason"
        );
        for bad in [serde_json::json!(7), serde_json::json!({ "x": 1 })] {
            args["reason"] = bad.clone();
            assert!(validate_args(&spec.schema, &args).is_err(), "{id}: {bad}");
        }
    }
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

const OUTSIDE_NOTE: &str = "Paths outside the workspace roots are allowed when the operator's rules permit them; if a call is refused, the refusal carries the next step.";
const PATH_DESCRIPTION: &str = "Relative to the session cwd or absolute.";
const LIST_PATH_DESCRIPTION: &str = "Relative to the session cwd or absolute; default \".\".";

#[test]
fn no_fs_description_or_path_property_claims_the_path_must_be_inside_a_root() {
    for spec in fs_tool_specs() {
        assert!(
            !spec.description.contains("inside a workspace root"),
            "{}: {}",
            spec.id,
            spec.description
        );
        let path = &spec.schema["properties"]["path"]["description"];
        let path = path.as_str().expect("a path description");
        assert!(
            !path.contains("inside a workspace root"),
            "{}: {path}",
            spec.id
        );
        assert_eq!(spec.schema["additionalProperties"], false);
    }
}

#[test]
fn every_fs_description_carries_the_same_shared_outside_note() {
    let specs = fs_tool_specs();
    for spec in &specs {
        assert_eq!(
            spec.description.matches(OUTSIDE_NOTE).count(),
            1,
            "{}: {}",
            spec.id,
            spec.description
        );
    }
    assert!(
        specs[0]
            .description
            .starts_with("Read a file and report its contents, binary or text.")
    );
    assert!(specs[0].description.contains("at most 2000 lines"));
    assert!(specs[0].description.contains("shell_exec"));
}

#[test]
fn the_path_properties_use_the_short_relative_or_absolute_text() {
    for spec in fs_tool_specs() {
        let path = spec.schema["properties"]["path"]["description"]
            .as_str()
            .expect("a path description");
        let expected = if spec.id.as_str() == "fs.list" {
            LIST_PATH_DESCRIPTION
        } else {
            PATH_DESCRIPTION
        };
        assert_eq!(path, expected, "{}", spec.id);
    }
}

#[test]
fn descriptions_do_not_mention_approval_read_scope_or_shell_bans() {
    for spec in fs_tool_specs() {
        let text = spec.description.to_lowercase();
        for forbidden in ["approval", "read_scope", "full_disk", "bypass"] {
            assert!(!text.contains(forbidden), "{}: {forbidden}", spec.id);
        }
        assert!(!text.contains("do not use shell"), "{}", spec.id);
    }
    let read = &fs_tool_specs()[0];
    let properties: BTreeSet<&str> = read.schema["properties"]
        .as_object()
        .expect("properties")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        properties,
        BTreeSet::from(["end_line", "path", "reason", "start_line"])
    );
}
