#![allow(dead_code, unused_imports)]
//! Task 7: deterministic visible tool selection (spec 44).

use crate::support;

use std::sync::Arc;

use rsia_core::tools::{ToolRegistry, builtin_tool_specs, meta_tool_specs, validate_tool_schema};
use rsia_extension::{RegistrationError, RegistrationHost, ToolQuery, ToolSource, ToolSpec};

use rsia_protocol::PromptRole;
use support::tools::{Provider, SpecExt, builtins, registry_with, spec, view};

#[test]
fn twenty_four_builtins_are_rejected_at_the_ceiling() {
    let host = Arc::new(RegistrationHost::new(1));
    let registry = ToolRegistry::new(Arc::clone(&host));
    let error = registry
        .register_provider("fixture", Arc::new(Provider(builtins(24))))
        .err()
        .expect("twenty-four builtins exceed the ceiling");
    let RegistrationError::InvalidSpec { message } = error else {
        panic!("expected InvalidSpec, got {error:?}");
    };
    assert!(message.contains("spec revision"), "{message}");
}

#[test]
fn six_builtins_and_forty_externals_fill_the_default_eight() {
    let mut tools: Vec<ToolSpec> = (0..6)
        .map(|i| {
            spec(
                &format!("builtin.{i}"),
                &format!("builtin_{i}"),
                ToolSource::Builtin,
            )
        })
        .collect();
    tools.extend((0..40).map(|i| {
        spec(
            &format!("mcp.tool.{i:02}"),
            &format!("mcp_tool_{i:02}"),
            ToolSource::Mcp { server: "s".into() },
        )
    }));
    let (registry, _) = registry_with(tools);
    let visible = registry.visible(&view());
    assert_eq!(visible.specs.len(), 8);
    assert_eq!(visible.deferred_available, 40);
    assert!(visible.dropped.is_empty());
    let ids: Vec<&str> = visible.specs.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(&ids[..2], &["tool.describe", "tool.search"]);
    assert!(ids[2..].iter().all(|id| id.starts_with("builtin.")));
}

#[test]
fn twenty_three_real_builtins_and_an_external_keep_both_meta_tools() {
    let mut tools = builtin_tool_specs();
    tools.push(spec(
        "mcp.extra",
        "mcp_extra",
        ToolSource::Mcp { server: "s".into() },
    ));
    let (registry, _) = registry_with(tools);
    let visible = registry.visible(&view());
    let ids: Vec<&str> = visible.specs.iter().map(|spec| spec.id.as_str()).collect();
    assert_eq!(visible.specs.len(), 24);
    assert_eq!(&ids[..2], &["tool.describe", "tool.search"]);
    assert!(ids.contains(&"todo.write"));
    assert!(ids.contains(&"cron.create"));
    assert!(ids.contains(&"task.delegate"));
    assert!(!ids.contains(&"task.complete"));
    assert_eq!(
        visible.deferred_available, 1,
        "the external tool is deferred"
    );
}

#[test]
fn an_explicit_max_count_is_not_extended_for_meta_tools() {
    let mut tools = builtin_tool_specs();
    tools.push(spec(
        "mcp.extra",
        "mcp_extra",
        ToolSource::Mcp { server: "s".into() },
    ));
    let (registry, _) = registry_with(tools);
    let mut view = view();
    view.max_count = 2;
    let visible = registry.visible(&view);
    let ids: Vec<&str> = visible.specs.iter().map(|spec| spec.id.as_str()).collect();
    assert_eq!(
        visible.specs.len(),
        22,
        "twenty-two parent builtins exceed the explicit ceiling"
    );
    assert!(ids.iter().all(|id| !id.starts_with("tool.")));
}

#[test]
fn registration_order_never_changes_the_visible_bytes() {
    let forward: Vec<ToolSpec> = ["b.tool", "a.tool", "c.tool"]
        .into_iter()
        .map(|id| spec(id, &id.replace('.', "_"), ToolSource::Builtin))
        .collect();
    let mut reverse = forward.clone();
    reverse.reverse();
    let (first, _) = registry_with(forward);
    let (second, _) = registry_with(reverse);
    assert_eq!(
        serde_json::to_vec(&first.visible(&view())).unwrap(),
        serde_json::to_vec(&second.visible(&view())).unwrap()
    );
}

#[test]
fn source_rank_then_tool_id_is_the_only_order() {
    let tools = vec![
        spec("z.codemode", "z_codemode", ToolSource::Codemode),
        spec("a.mcp", "a_mcp", ToolSource::Mcp { server: "s".into() }),
        spec(
            "m.wasm",
            "m_wasm",
            ToolSource::Wasm {
                module: rsia_extension::ModuleId::new("m").unwrap(),
            },
        ),
        spec("b.builtin", "b_builtin", ToolSource::Builtin),
        spec("a.builtin", "a_builtin", ToolSource::Builtin),
    ];
    let (registry, _) = registry_with(tools);
    let mut view = view();
    view.max_count = 32;
    let visible = registry.visible(&view);
    let ids: Vec<&str> = visible.specs.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "tool.describe",
            "tool.search",
            "a.builtin",
            "b.builtin",
            "m.wasm",
            "a.mcp",
            "z.codemode"
        ]
    );
}

#[test]
fn invalid_specs_and_conflicts_leave_no_partial_registration() {
    let (registry, host) = registry_with(vec![]);
    let dotted = registry
        .register_provider(
            "bad",
            Arc::new(Provider(vec![spec("a.b", "a.b", ToolSource::Builtin)])),
        )
        .err()
        .expect("dotted");
    assert!(matches!(dotted, RegistrationError::InvalidSpec { .. }));

    let mixed = registry.register_provider(
        "bad",
        Arc::new(Provider(vec![
            spec("ok.tool", "ok_tool", ToolSource::Builtin),
            spec("bad.tool", "bad_tool", ToolSource::Builtin).with_schema(
                serde_json::json!({"type": "object", "properties": {}, "additionalProperties": true}),
            ),
        ])),
    );
    assert!(matches!(mixed, Err(RegistrationError::InvalidSpec { .. })));
    assert!(host.tools(&ToolQuery::registration()).is_empty());

    let first = registry
        .register_provider(
            "one",
            Arc::new(Provider(vec![spec("x.one", "same", ToolSource::Builtin)])),
        )
        .expect("first");
    let conflict = registry
        .register_provider(
            "two",
            Arc::new(Provider(vec![spec("x.two", "same", ToolSource::Builtin)])),
        )
        .err()
        .expect("conflict");
    assert!(matches!(conflict, RegistrationError::Conflict { .. }));
    assert_eq!(host.tool_specs(first.id()).unwrap().len(), 1);
}

#[test]
fn budget_removes_codemode_then_mcp_then_wasm_and_never_builtins() {
    let mut tools: Vec<ToolSpec> = (0..6)
        .map(|i| {
            spec(
                &format!("builtin.{i}"),
                &format!("b{i}"),
                ToolSource::Builtin,
            )
        })
        .collect();
    tools.push(spec(
        "w.one",
        "w_one",
        ToolSource::Wasm {
            module: rsia_extension::ModuleId::new("m").unwrap(),
        },
    ));
    tools.push(spec(
        "m.one",
        "m_one",
        ToolSource::Mcp { server: "s".into() },
    ));
    tools.push(spec("c.one", "c_one", ToolSource::Codemode));
    let (registry, _) = registry_with(tools);
    let mut tight = view();
    tight.max_count = 32;
    tight.max_tool_tokens = 1;
    let visible = registry.visible(&tight);
    assert!(visible.over_budget);
    assert_eq!(visible.dropped.len(), 3);
    assert!(
        !visible
            .specs
            .iter()
            .any(|s| s.source != ToolSource::Builtin)
    );
    assert!(
        visible
            .specs
            .iter()
            .any(|s| s.id.as_str() == "tool.search" || s.id.as_str() == "tool.describe")
    );
}

#[test]
fn meta_tool_specs_pass_the_v1_schema_subset() {
    for spec in meta_tool_specs() {
        validate_tool_schema(&spec)
            .unwrap_or_else(|v| panic!("meta spec {} failed validation: {v:?}", spec.id));
    }
}

#[test]
fn reserved_meta_tool_ids_are_rejected() {
    let host = Arc::new(RegistrationHost::new(1));
    let registry = ToolRegistry::new(host);
    let search = registry.register_provider(
        "meta",
        Arc::new(Provider(vec![spec(
            "tool.search",
            "search",
            ToolSource::Builtin,
        )])),
    );
    assert!(matches!(search, Err(RegistrationError::InvalidSpec { .. })));

    let describe = registry.register_provider(
        "meta",
        Arc::new(Provider(vec![spec(
            "tool.describe",
            "describe",
            ToolSource::Builtin,
        )])),
    );
    assert!(matches!(
        describe,
        Err(RegistrationError::InvalidSpec { .. })
    ));
}

#[test]
fn memory_write_is_visible_only_to_the_parent_role() {
    let (registry, _) = registry_with(builtin_tool_specs());

    let parent = registry.visible(&view());
    assert!(
        parent
            .specs
            .iter()
            .any(|spec| spec.id.as_str() == "memory.write")
    );

    let mut subagent_view = view();
    subagent_view.role = PromptRole::Subagent;
    let subagent = registry.visible(&subagent_view);
    assert!(
        !subagent
            .specs
            .iter()
            .any(|spec| spec.id.as_str() == "memory.write"),
        "a child never sees memory.write"
    );
    assert!(
        subagent
            .specs
            .iter()
            .any(|spec| spec.id.as_str() == "task.complete")
    );
}
