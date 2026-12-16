#![allow(dead_code, unused_imports)]
//! Tool-view exclusion (spec 110.2 §3.3).
//!
//! An excluded id leaves the visible set, the name index, and the resolvable
//! pool, so neither `tool.search` nor `turn` resolution can reach it.

use std::collections::BTreeSet;
use std::sync::Arc;

use rsia_core::tools::registry::ToolView;
use rsia_core::tools::{BuiltinToolProvider, ToolRegistry, builtin_tool_specs};
use rsia_extension::{Capability, Registration, RegistrationHost, ToolId, ToolSource, ToolSpec};
use rsia_protocol::PromptRole;

fn view(excluded: &[&str]) -> ToolView {
    ToolView {
        preset_id: None,
        preset_generation: 0,
        capabilities: Capability::ALL.to_vec(),
        max_count: 0,
        max_tool_tokens: 0,
        role: PromptRole::Parent,
        allowed_tool_ids: None,
        excluded_tool_ids: excluded
            .iter()
            .map(|id| ToolId::new(*id).expect("a test tool id"))
            .collect::<BTreeSet<_>>(),
        excluded_tool_prefixes: Vec::new(),
    }
}

fn view_with_prefixes(prefixes: &[&str]) -> ToolView {
    ToolView {
        excluded_tool_prefixes: prefixes.iter().map(|p| (*p).to_string()).collect(),
        ..view(&[])
    }
}

fn registry() -> (ToolRegistry, Vec<Registration>) {
    let host = Arc::new(RegistrationHost::new(0));
    let registry = ToolRegistry::new(host);
    let builtin = registry
        .register_provider(
            "builtin",
            Arc::new(BuiltinToolProvider::new(builtin_tool_specs())),
        )
        .expect("the builtin catalog registers");
    // One external tool makes `select_visible` synthesize the meta tools.
    let external = ToolSpec::new(
        ToolId::new("mcp.alpha").expect("a test tool id"),
        "mcp_alpha",
        "An external tool.",
        serde_json::json!({"type": "object"}),
        ToolSource::Mcp {
            server: "alpha".to_string(),
        },
    );
    let mcp = registry
        .register_provider("mcp", Arc::new(BuiltinToolProvider::new(vec![external])))
        .expect("the external catalog registers");
    (registry, vec![builtin, mcp])
}

#[test]
fn an_excluded_tool_is_not_visible_or_resolvable() {
    let (registry, _registrations) = registry();
    let turn = registry.open_turn(view(&["fs.write", "tool.search"]));

    assert!(
        !turn
            .specs()
            .iter()
            .any(|spec| spec.id.as_str() == "fs.write"),
        "fs.write must not be visible"
    );
    assert!(
        !turn
            .specs()
            .iter()
            .any(|spec| spec.id.as_str() == "tool.search"),
        "tool.search must not be visible"
    );
    assert!(
        turn.specs()
            .iter()
            .any(|spec| spec.id.as_str() == "fs.read"),
        "fs.read stays visible"
    );
    assert!(
        turn.resolve_call("fs.write").is_err(),
        "fs.write must not resolve"
    );
    assert!(
        turn.resolve_call("tool.search").is_err(),
        "tool.search must not resolve"
    );
    assert!(
        turn.search("write", None)
            .expect("a valid query")
            .iter()
            .all(|hit| hit.name != "fs_write"),
        "tool.search must not surface an excluded tool"
    );
}

#[test]
fn an_excluded_meta_tool_is_not_selected() {
    let (registry, _registrations) = registry();
    let turn = registry.open_turn(view(&["tool.search"]));
    assert!(
        turn.specs()
            .iter()
            .all(|spec| spec.id.as_str() != "tool.search")
    );
    assert!(
        turn.specs()
            .iter()
            .any(|spec| spec.id.as_str() == "tool.describe"),
        "the other meta tool stays"
    );
}

#[test]
fn a_prefix_hides_an_external_tool_and_its_call_cannot_resolve() {
    let (registry, _registrations) = registry();
    let turn = registry.open_turn(view_with_prefixes(&["mcp."]));

    assert!(
        turn.specs()
            .iter()
            .all(|spec| spec.id.as_str() != "mcp.alpha"),
        "mcp.alpha must be filtered by its prefix"
    );
    assert!(
        turn.specs()
            .iter()
            .any(|spec| spec.id.as_str() == "fs.read"),
        "unrelated tools stay visible"
    );
    assert!(
        turn.resolve_call("mcp.alpha").is_err(),
        "a prefixed exclusion must also block resolution"
    );
}

#[test]
fn a_prefix_hides_a_meta_tool_and_its_call_cannot_resolve() {
    let (registry, _registrations) = registry();
    let turn = registry.open_turn(view_with_prefixes(&["tool."]));

    assert!(
        turn.specs()
            .iter()
            .all(|spec| !spec.id.as_str().starts_with("tool.")),
        "every meta tool must be filtered by the prefix"
    );
    assert!(
        turn.resolve_call("tool.search").is_err(),
        "the hidden meta tool must not resolve"
    );
}

#[test]
fn a_cron_tool_is_not_visible_or_resolvable_when_excluded_by_id() {
    let host = Arc::new(RegistrationHost::new(0));
    let registry = ToolRegistry::new(host);
    let cron = ToolSpec::new(
        ToolId::new("cron.create").expect("a test tool id"),
        "cron_create",
        "Create a cron job.",
        serde_json::json!({"type": "object", "additionalProperties": false}),
        ToolSource::Builtin,
    );
    let _cron = registry
        .register_provider("cron", Arc::new(BuiltinToolProvider::new(vec![cron])))
        .expect("the cron catalog registers");
    let turn = registry.open_turn(view(&["cron.create"]));

    assert!(
        turn.specs()
            .iter()
            .all(|spec| spec.id.as_str() != "cron.create"),
        "an excluded cron tool must not be visible"
    );
    assert!(
        turn.resolve_call("cron.create").is_err(),
        "an excluded cron tool must not resolve"
    );
}
