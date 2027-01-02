#![allow(dead_code, unused_imports)]
//! Task 8: frozen turn tool set, search, describe, activation, and validation.

use crate::support;

use std::sync::Arc;

use rsia_core::tools::ToolRegistry;
use rsia_extension::{
    Capability, RegistrationHost, ToolCall, ToolError, ToolId, ToolSource, ToolSpec,
};

use support::tools::{Provider, registry_with, spec, view};

#[test]
fn search_is_deterministic_and_ranks_exact_then_prefix_then_coverage() {
    let source = || ToolSource::Mcp { server: "s".into() };
    let tools = vec![
        spec("x.alpha", "alpha", source()),
        spec("x.alphabet", "alphabet", source()),
        spec("x.beta", "beta_alpha", source()),
    ];
    let (registry, _) = registry_with(tools);
    let mut view = view();
    view.max_count = 2;
    let set = registry.open_turn(view);
    let first = set.search("alpha", None).unwrap();
    let again = set.search("alpha", None).unwrap();
    assert_eq!(first, again);
    assert_eq!(first[0].name, "alpha");
    assert_eq!(first[1].name, "alphabet");
    assert!(set.search("", None).is_err());
    assert!(set.search(&"x".repeat(257), None).is_err());
    assert!(set.search("alpha", Some(0)).is_err());
}

#[test]
fn search_never_returns_capability_denied_or_registry_removed_tools() {
    let mut restricted = spec("fs.read", "fs_read", ToolSource::Builtin);
    restricted.capabilities = vec![Capability::FsRead];
    let (registry, _host) = registry_with(vec![restricted]);
    let mut restricted_view = view();
    restricted_view.capabilities = vec![];
    assert!(
        registry
            .open_turn(restricted_view)
            .search("read", None)
            .unwrap()
            .is_empty()
    );

    let (registry, host) = registry_with(vec![spec("fs.list", "fs_list", ToolSource::Builtin)]);
    let set = registry.open_turn(view());
    let registration = registry
        .register_provider(
            "extra",
            Arc::new(Provider(vec![spec(
                "x.extra",
                "extra",
                ToolSource::Builtin,
            )])),
        )
        .unwrap();
    assert!(set.search("extra", None).unwrap().is_empty());
    registration.dispose().unwrap();
    assert!(host.tool_id_by_name("extra").is_none());
    assert!(
        registry
            .open_turn(view())
            .search("extra", None)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn describe_limits_dedups_and_never_leaks_unknown_names() {
    let (registry, _) = registry_with(vec![
        spec("x.one", "one", ToolSource::Builtin),
        spec("x.two", "two", ToolSource::Builtin),
    ]);
    let set = registry.open_turn(view());
    assert_eq!(
        set.describe(&["one".into(), "one".into()]).unwrap().len(),
        1
    );
    assert!(set.describe(&["missing".into()]).is_err());
    let eleven: Vec<String> = (0..11).map(|i| format!("n{i}")).collect();
    assert!(set.describe(&eleven).is_err());
}

#[test]
fn activation_is_atomic_and_capped_per_turn() {
    let mut tools: Vec<ToolSpec> = (0..6)
        .map(|i| {
            spec(
                &format!("builtin.{i}"),
                &format!("b{i}"),
                ToolSource::Builtin,
            )
        })
        .collect();
    tools.extend((0..40).map(|i| {
        spec(
            &format!("mcp.x.{i:02}"),
            &format!("x{i:02}"),
            ToolSource::Mcp { server: "s".into() },
        )
    }));
    let (registry, _) = registry_with(tools);
    let mut turn_view = view();
    turn_view.max_count = 8;
    let set = registry.open_turn(turn_view);
    // Six builtins plus two meta tools are visible, forty tools are deferred.
    assert_eq!(set.visible_tools().deferred_available, 40);
    for i in 0..32 {
        set.resolve_call(&format!("x{i:02}")).expect("activation");
    }
    let error = set.resolve_call("x32").expect_err("activation limit");
    assert!(matches!(error, ToolError::InvalidParams { ref field, .. } if field == "name"));
    let next = registry.open_turn(view());
    assert!(
        next.resolve_call("x32").is_ok(),
        "a new turn resets the count"
    );
}

#[test]
fn the_turn_set_is_frozen_against_registration_and_disposal() {
    let (registry, host) = registry_with(vec![spec("x.one", "one", ToolSource::Builtin)]);
    let set = registry.open_turn(view());
    let before = serde_json::to_vec(set.specs()).unwrap();
    let visible_before = serde_json::to_vec(set.visible_tools()).unwrap();

    let extra = registry
        .register_provider(
            "extra",
            Arc::new(Provider(vec![spec(
                "x.extra",
                "extra",
                ToolSource::Builtin,
            )])),
        )
        .unwrap();
    assert_eq!(serde_json::to_vec(set.specs()).unwrap(), before);
    assert_eq!(
        serde_json::to_vec(set.visible_tools()).unwrap(),
        visible_before
    );
    assert!(
        set.resolve_call("extra").is_err(),
        "registry-added name is outside the snapshot"
    );

    extra.dispose().unwrap();
    assert!(host.tool_id_by_name("extra").is_none());
    assert!(
        set.search("one", None)
            .unwrap()
            .iter()
            .any(|summary| summary.name == "one")
    );
}

#[test]
fn validation_reports_schema_and_lifecycle_failures() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {"action": {"type": "string", "enum": ["read"]}},
        "required": ["action"],
        "additionalProperties": false
    });
    let tool = ToolSpec::new(
        ToolId::new("skill.manage").unwrap(),
        "skill_manage",
        "d",
        schema,
        ToolSource::Builtin,
    );
    let host = Arc::new(RegistrationHost::new(1));
    let registry = ToolRegistry::new(Arc::clone(&host));
    let first = registry
        .register_provider("first", Arc::new(Provider(vec![tool])))
        .unwrap();
    std::mem::forget(first);
    let disposed = registry
        .register_provider(
            "other",
            Arc::new(Provider(vec![spec(
                "x.other",
                "other",
                ToolSource::Builtin,
            )])),
        )
        .unwrap();
    let set = registry.open_turn(view());
    let id = set.resolve_call("skill_manage").unwrap();
    let call =
        |args: serde_json::Value| ToolCall::new(rsia_protocol::ToolCallId::new(), id.clone(), args);

    assert!(
        set.validate(&call(serde_json::json!({"action": "read"})))
            .is_ok()
    );
    let error = set
        .validate(&call(serde_json::json!({"action": "list"})))
        .unwrap_err();
    assert!(matches!(error, ToolError::InvalidParams { ref field, .. } if field == "#/action"));

    let other_id = set.resolve_call("other").unwrap();
    disposed.dispose().unwrap();
    let call = ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        other_id,
        serde_json::json!({}),
    );
    assert!(matches!(set.validate(&call), Err(ToolError::ToolNotFound)));
}

#[test]
fn describe_of_no_names_returns_an_empty_list() {
    let (registry, _) = registry_with(vec![spec("x.one", "one", ToolSource::Builtin)]);
    let set = registry.open_turn(view());
    let empty: [String; 0] = [];
    assert!(set.describe(&empty).unwrap().is_empty());
}

#[test]
fn oversized_describe_batch_is_rejected_without_activation() {
    let mut tools: Vec<ToolSpec> = (0..6)
        .map(|i| {
            spec(
                &format!("builtin.{i}"),
                &format!("b{i}"),
                ToolSource::Builtin,
            )
        })
        .collect();
    tools.extend((0..32).map(|i| {
        spec(
            &format!("mcp.x.{i:02}"),
            &format!("x{i:02}"),
            ToolSource::Mcp { server: "s".into() },
        )
    }));
    let mut huge = spec("mcp.huge", "huge", ToolSource::Mcp { server: "s".into() });
    huge.description = "z".repeat(40_000);
    tools.push(huge);

    let (registry, _) = registry_with(tools);
    let set = registry.open_turn(view());

    // Describing the huge tool alone exceeds 32 KiB and must activate nothing.
    let error = set.describe(&["huge".into()]).unwrap_err();
    assert!(matches!(error, ToolError::InvalidParams { ref field, .. } if field == "names"));

    // The failed describe consumed no activation slot: all 32 deferred tools
    // still activate, and only the 33rd hits the ceiling.
    for i in 0..32 {
        set.resolve_call(&format!("x{i:02}")).expect("activation");
    }
    let error = set.resolve_call("huge").unwrap_err();
    assert!(matches!(error, ToolError::InvalidParams { ref field, .. } if field == "name"));
}
