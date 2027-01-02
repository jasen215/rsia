#![allow(dead_code, unused_imports)]
//! Task 10: one test per p44 acceptance criterion, AC-1 through AC-19.
//!
//! Each test is self-contained: it builds its own host and registry and never
//! relies on another test's registration state.

use crate::support;

use std::sync::Arc;

use rsia_core::tools::{
    ToolRegistry, meta_tool_specs, provider_tool_json, tool_array_tokens, tool_token_budget,
};
use rsia_extension::{
    Capability, ModuleId, RegistrationError, RegistrationHost, ToolCall, ToolError, ToolId,
    ToolQuery, ToolSource, ToolSpec,
};

use support::tools::{Provider, SpecExt, builtins, registry_with, spec, view};

/// AC-1: a duplicate id or a duplicate wire name is `Conflict`, never overwrite.
#[test]
fn ac_01_duplicate_id_or_name_is_conflict() {
    let (registry, _) = registry_with(vec![spec("x.one", "same", ToolSource::Builtin)]);

    // Same wire name, different id.
    let dup_name = registry.register_provider(
        "two",
        Arc::new(Provider(vec![spec("x.two", "same", ToolSource::Builtin)])),
    );
    assert!(matches!(dup_name, Err(RegistrationError::Conflict { .. })));

    // Same id, different wire name.
    let dup_id = registry.register_provider(
        "three",
        Arc::new(Provider(vec![spec("x.one", "other", ToolSource::Builtin)])),
    );
    assert!(matches!(dup_id, Err(RegistrationError::Conflict { .. })));
}

/// AC-2: forty tools still yield the default eight visible: six builtins plus
/// the two meta tools, in `(rank, ToolId)` order.
#[test]
fn ac_02_default_visibility_is_six_builtins_plus_two_meta() {
    let mut tools = builtins(6);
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
    let ids: Vec<&str> = visible.specs.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(&ids[..2], &["tool.describe", "tool.search"]);
    assert!(ids[2..].iter().all(|id| id.starts_with("builtin.")));
}

/// AC-3: missing required, wrong type, and extra field each normalize to
/// `InvalidParams` carrying the offending JSON Pointer.
#[test]
fn ac_03_invalid_params_carry_the_right_pointer() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "count": {"type": "integer"}
        },
        "required": ["name"],
        "additionalProperties": false
    });
    let tool = ToolSpec::new(
        ToolId::new("validate.tool").unwrap(),
        "validate_tool",
        "d",
        schema,
        ToolSource::Builtin,
    );
    let host = Arc::new(RegistrationHost::new(1));
    let registry = ToolRegistry::new(Arc::clone(&host));
    let registration = registry
        .register_provider("first", Arc::new(Provider(vec![tool])))
        .unwrap();
    std::mem::forget(registration);
    let set = registry.open_turn(view());
    let id = set.resolve_call("validate_tool").unwrap();
    let call =
        |args: serde_json::Value| ToolCall::new(rsia_protocol::ToolCallId::new(), id.clone(), args);

    // Missing required -> "#/name".
    let missing = set.validate(&call(serde_json::json!({}))).unwrap_err();
    assert!(matches!(missing, ToolError::InvalidParams { ref field, .. } if field == "#/name"));

    // Wrong type -> "#/count".
    let wrong_type = set
        .validate(&call(
            serde_json::json!({"name": "x", "count": "not-an-int"}),
        ))
        .unwrap_err();
    assert!(matches!(wrong_type, ToolError::InvalidParams { ref field, .. } if field == "#/count"));

    // Extra field -> "#/extra".
    let extra = set
        .validate(&call(serde_json::json!({"name": "x", "extra": true})))
        .unwrap_err();
    assert!(matches!(extra, ToolError::InvalidParams { ref field, .. } if field == "#/extra"));
}

/// AC-4: disposal removes the tool from later turns and is idempotent; a turn
/// opened before disposal keeps its frozen snapshot.
#[test]
fn ac_04_dispose_removes_visible_and_search_and_is_idempotent() {
    let host = Arc::new(RegistrationHost::new(1));
    let registry = ToolRegistry::new(Arc::clone(&host));
    let registration = registry
        .register_provider(
            "fixture",
            Arc::new(Provider(vec![
                spec("x.one", "one", ToolSource::Builtin),
                spec("x.two", "two", ToolSource::Builtin),
            ])),
        )
        .unwrap();
    let id = registration.id();

    // A turn opened before disposal keeps its snapshot.
    let pre = registry.open_turn(view());
    assert!(pre.specs().iter().any(|s| s.id.as_str() == "x.one"));

    // First disposal consumes the handle.
    registration.dispose().unwrap();
    // A second disposal is idempotent and still `Ok(())`.
    assert!(host.dispose(id).is_ok());

    // A turn opened after disposal excludes the tool from visible, search, and
    // describe.
    let post = registry.open_turn(view());
    assert!(
        post.specs()
            .iter()
            .all(|s| s.id.as_str() != "x.one" && s.id.as_str() != "x.two")
    );
    assert!(post.search("one", None).unwrap().is_empty());
    assert!(matches!(
        post.describe(&["one".into()]),
        Err(ToolError::ToolNotFound)
    ));

    // The pre-existing turn keeps its frozen snapshot (AC-14 contract).
    assert!(pre.specs().iter().any(|s| s.id.as_str() == "x.one"));
}

/// AC-5: schema-subset violations reject registration: `additionalProperties:
/// true` on a builtin, an out-of-subset keyword, and a non-object root.
#[test]
fn ac_05_schema_subset_rejections() {
    let host = Arc::new(RegistrationHost::new(1));
    let registry = ToolRegistry::new(host);

    let open = spec("x.open", "x_open", ToolSource::Builtin).with_schema(serde_json::json!({
        "type": "object", "properties": {}, "additionalProperties": true
    }));
    assert!(matches!(
        registry.register_provider("open", Arc::new(Provider(vec![open]))),
        Err(RegistrationError::InvalidSpec { .. })
    ));

    let unknown_keyword =
        spec("x.kw", "x_kw", ToolSource::Builtin).with_schema(serde_json::json!({
            "type": "object", "properties": {}, "additionalProperties": false, "minLength": 5
        }));
    assert!(matches!(
        registry.register_provider("kw", Arc::new(Provider(vec![unknown_keyword]))),
        Err(RegistrationError::InvalidSpec { .. })
    ));

    let non_object = spec("x.arr", "x_arr", ToolSource::Builtin).with_schema(serde_json::json!({
        "type": "array", "items": {"type": "string"}
    }));
    assert!(matches!(
        registry.register_provider("arr", Arc::new(Provider(vec![non_object]))),
        Err(RegistrationError::InvalidSpec { .. })
    ));
}

/// AC-6: with a 8192 window and 2048 reserved output the tool budget is 1280.
/// Six short builtins plus two meta tools fit; a large external candidate is
/// dropped while builtins and meta remain.
#[test]
fn ac_06_tool_array_is_within_1280_tokens_and_budget_drops_externals() {
    // Window 8192 minus reserved output 2048 minus prompt slack
    // `max(1024, window/100)` leaves 5120 for input; the tool table gets one
    // quarter of that.
    let window = 8192u32;
    let reserved_output = 2048u32;
    let slack = rsia_core::context::budget::ContextBudget::estimate_slack(window);
    let total = window as usize - reserved_output as usize - slack;
    assert_eq!(total, 5120);
    let budget = tool_token_budget(total);
    assert_eq!(budget, 1280);

    // Phase 1: six short builtins plus two meta tools fit the budget.
    let mut eight = builtins(6);
    eight.extend(meta_tool_specs().to_vec());
    assert_eq!(eight.len(), 8);
    assert!(tool_array_tokens(&eight) <= budget);

    // Phase 2: a large external candidate is dropped, builtins and meta remain.
    let mut large = spec("mcp.large", "large", ToolSource::Mcp { server: "s".into() });
    large.description = "z".repeat(40_000);
    let mut tools = builtins(6);
    tools.push(large);
    let (registry, _) = registry_with(tools);
    let mut tight = view();
    tight.max_count = 32;
    tight.max_tool_tokens = budget;
    let visible = registry.visible(&tight);

    assert!(
        visible.dropped.iter().any(|id| id.as_str() == "mcp.large"),
        "the large external must be trimmed by the budget"
    );
    assert!(!visible.specs.iter().any(|s| s.id.as_str() == "mcp.large"));
    assert!(visible.specs.iter().any(|s| s.id.as_str() == "tool.search"));
    assert!(
        visible
            .specs
            .iter()
            .any(|s| s.id.as_str() == "tool.describe")
    );
    assert!(
        visible
            .specs
            .iter()
            .filter(|s| s.id.as_str().starts_with("builtin."))
            .count()
            == 6
    );
}

/// AC-7: two registration orders of the same tool set serialize byte-identically.
#[test]
fn ac_07_two_registration_orders_are_byte_identical() {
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

/// AC-8: the visible order is `(source rank, ToolId)`, never registration or
/// usage order.
#[test]
fn ac_08_order_is_rank_then_tool_id() {
    let tools = vec![
        spec("z.codemode", "z_codemode", ToolSource::Codemode),
        spec("a.mcp", "a_mcp", ToolSource::Mcp { server: "s".into() }),
        spec(
            "m.wasm",
            "m_wasm",
            ToolSource::Wasm {
                module: ModuleId::new("m").unwrap(),
            },
        ),
        spec("b.builtin", "b_builtin", ToolSource::Builtin),
        spec("a.builtin", "a_builtin", ToolSource::Builtin),
    ];
    let (registry, _) = registry_with(tools);
    let mut wide = view();
    wide.max_count = 32;
    let visible = registry.visible(&wide);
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

/// AC-9: `skill_manage` carries `Capability::FsRead`; a view without `FsRead`
/// hides it from visible and search, but direct resolve still returns its id so
/// feature 45 can answer `Forbidden`.
#[test]
fn ac_09_skill_manage_is_gated_by_fs_read() {
    let mut tool = spec("skill.manage", "skill_manage", ToolSource::Builtin);
    tool.capabilities = vec![Capability::FsRead];
    let (registry, _) = registry_with(vec![tool]);

    let mut restricted = view();
    restricted.capabilities = vec![];
    let set = registry.open_turn(restricted);

    assert!(set.specs().iter().all(|s| s.id.as_str() != "skill.manage"));
    assert!(set.search("skill", None).unwrap().is_empty());

    let id = set.resolve_call("skill_manage").expect("direct resolve");
    assert_eq!(id.as_str(), "skill.manage");
}

/// AC-10: only the wire name is sent on the provider surface; the dotted
/// `ToolId` stays internal.
#[test]
fn ac_10_only_the_wire_name_is_sent() {
    let (registry, _) = registry_with(vec![spec(
        "skill.manage",
        "skill_manage",
        ToolSource::Builtin,
    )]);
    let set = registry.open_turn(view());
    let array: Vec<serde_json::Value> = set.specs().iter().map(provider_tool_json).collect();
    let json = serde_json::to_string(&array).unwrap();
    assert!(json.contains("skill_manage"));
    assert!(!json.contains("skill.manage"));
}

/// AC-11: illegal wire names are `InvalidSpec`, never silently accepted.
#[test]
fn ac_11_illegal_wire_names_are_invalid_spec() {
    let host = Arc::new(RegistrationHost::new(1));
    let registry = ToolRegistry::new(host);
    let illegal = vec![
        String::new(),
        "tool search".to_owned(),
        "tool.search".to_owned(),
        "a".repeat(65),
        "tool_search".to_owned(),
        "tool_describe".to_owned(),
        "中文".to_owned(),
    ];
    for name in illegal {
        let tool = ToolSpec::new(
            ToolId::new("x.bad").unwrap(),
            name,
            "d".to_owned(),
            serde_json::json!({"type": "object", "properties": {}, "additionalProperties": false}),
            ToolSource::Builtin,
        );
        let result = registry.register_provider("bad", Arc::new(Provider(vec![tool])));
        assert!(
            matches!(result, Err(RegistrationError::InvalidSpec { .. })),
            "illegal wire name must be rejected"
        );
    }
}

/// AC-12: search is deterministic and rejects empty, over-long, and zero-limit
/// queries.
#[test]
fn ac_12_search_is_deterministic_and_validates_inputs() {
    let source = || ToolSource::Mcp { server: "s".into() };
    let tools = vec![
        spec("x.alpha", "alpha", source()),
        spec("x.alphabet", "alphabet", source()),
        spec("x.beta", "beta_alpha", source()),
    ];
    let (registry, _) = registry_with(tools);
    let mut narrow = view();
    narrow.max_count = 2;
    let set = registry.open_turn(narrow);
    let first = set.search("alpha", None).unwrap();
    let again = set.search("alpha", None).unwrap();
    assert_eq!(first, again);
    assert_eq!(first[0].name, "alpha");
    assert_eq!(first[1].name, "alphabet");
    assert!(set.search("", None).is_err());
    assert!(set.search(&"x".repeat(257), None).is_err());
    assert!(set.search("alpha", Some(0)).is_err());
}

/// AC-13: describe rejects more than ten names, unknown names, and a response
/// over 32 KiB, with the right error variants.
#[test]
fn ac_13_describe_limits_and_tool_not_found() {
    let (registry, _) = registry_with(vec![spec("x.one", "one", ToolSource::Builtin)]);
    let set = registry.open_turn(view());

    let eleven: Vec<String> = (0..11).map(|i| format!("n{i}")).collect();
    let error = set.describe(&eleven).unwrap_err();
    assert!(matches!(error, ToolError::InvalidParams { ref field, .. } if field == "names"));

    assert!(matches!(
        set.describe(&["missing".into()]),
        Err(ToolError::ToolNotFound)
    ));

    // Ten tools whose combined description exceeds 32 KiB.
    let tools: Vec<ToolSpec> = (0..10)
        .map(|i| {
            let mut t = spec(
                &format!("mcp.x.{i:02}"),
                &format!("x{i:02}"),
                ToolSource::Mcp { server: "s".into() },
            );
            t.description = "z".repeat(4000);
            t
        })
        .collect();
    let (registry2, _) = registry_with(tools);
    let set2 = registry2.open_turn(view());
    let names: Vec<String> = (0..10).map(|i| format!("x{i:02}")).collect();
    let error = set2.describe(&names).unwrap_err();
    assert!(matches!(error, ToolError::InvalidParams { ref field, .. } if field == "names"));
}

/// AC-14: a turn's visible set is frozen against late registration, disposal,
/// and deferred activation.
#[test]
fn ac_14_turn_set_is_frozen_against_late_registration_and_activation() {
    let mut tools = builtins(6);
    tools.push(spec(
        "mcp.deferred",
        "deferred",
        ToolSource::Mcp { server: "s".into() },
    ));
    let (registry, _) = registry_with(tools);
    let mut narrow = view();
    narrow.max_count = 8;
    let set = registry.open_turn(narrow);
    let before = serde_json::to_vec(set.specs()).unwrap();

    // Late registration is outside the snapshot.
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
    assert!(set.resolve_call("extra").is_err());

    // Disposal of the late registration leaves the snapshot unchanged.
    extra.dispose().unwrap();
    assert_eq!(serde_json::to_vec(set.specs()).unwrap(), before);

    // Deferred activation does not change the visible specs.
    set.resolve_call("deferred").unwrap();
    assert_eq!(serde_json::to_vec(set.specs()).unwrap(), before);
}

/// AC-15: deferred activation is capped at 32 per turn and resets per turn.
#[test]
fn ac_15_activation_limit_is_32_per_turn() {
    let mut tools = builtins(6);
    tools.extend((0..40).map(|i| {
        spec(
            &format!("mcp.x.{i:02}"),
            &format!("x{i:02}"),
            ToolSource::Mcp { server: "s".into() },
        )
    }));
    let (registry, _) = registry_with(tools);
    let mut narrow = view();
    narrow.max_count = 8;
    let set = registry.open_turn(narrow);
    assert_eq!(set.visible_tools().deferred_available, 40);
    for i in 0..32 {
        set.resolve_call(&format!("x{i:02}")).expect("activation");
    }
    let error = set.resolve_call("x32").expect_err("activation limit");
    assert!(matches!(error, ToolError::InvalidParams { ref field, .. } if field == "name"));

    // A new turn resets the activation count.
    let next = registry.open_turn(view());
    assert!(next.resolve_call("x32").is_ok());
}

/// AC-16: object key order is irrelevant to the canonical form, but array
/// order is not.
#[test]
fn ac_16_key_order_is_irrelevant_and_array_order_is_not() {
    use rsia_core::context::canonical_json;
    use rsia_core::context::turn_context::tool_policy_hash;

    let left = spec("a.tool", "a_tool", ToolSource::Builtin).with_schema(serde_json::json!({
        "type": "object",
        "properties": {"x": {"type": "string"}, "y": {"type": "integer"}}
    }));
    let right = spec("a.tool", "a_tool", ToolSource::Builtin).with_schema(serde_json::json!({
        "type": "object",
        "properties": {"y": {"type": "integer"}, "x": {"type": "string"}}
    }));
    assert_eq!(
        tool_policy_hash(std::slice::from_ref(&left)),
        tool_policy_hash(std::slice::from_ref(&right))
    );
    assert_eq!(canonical_json(&left.schema), canonical_json(&right.schema));

    let one = spec("a.tool", "a_tool", ToolSource::Builtin).with_schema(serde_json::json!({
        "type": "object", "properties": {}, "enum": [1, 2]
    }));
    let two = spec("a.tool", "a_tool", ToolSource::Builtin).with_schema(serde_json::json!({
        "type": "object", "properties": {}, "enum": [2, 1]
    }));
    assert_ne!(
        tool_policy_hash(std::slice::from_ref(&one)),
        tool_policy_hash(std::slice::from_ref(&two))
    );
    assert_ne!(canonical_json(&one.schema), canonical_json(&two.schema));
}

/// AC-17: an external schema may open `additionalProperties`, a builtin may not.
#[test]
fn ac_17_external_schema_may_open_and_builtin_may_not() {
    let open = serde_json::json!({
        "type": "object", "properties": {}, "additionalProperties": true
    });
    let host = Arc::new(RegistrationHost::new(1));
    let registry = ToolRegistry::new(host);

    let builtin = ToolSpec::new(
        ToolId::new("b.open").unwrap(),
        "b_open",
        "d",
        open.clone(),
        ToolSource::Builtin,
    );
    assert!(matches!(
        registry.register_provider("b", Arc::new(Provider(vec![builtin]))),
        Err(RegistrationError::InvalidSpec { .. })
    ));

    let external = ToolSpec::new(
        ToolId::new("m.open").unwrap(),
        "m_open",
        "d",
        open,
        ToolSource::Mcp { server: "s".into() },
    );
    assert!(
        registry
            .register_provider("m", Arc::new(Provider(vec![external])))
            .is_ok()
    );
}

/// AC-18: the budget removes codemode, then mcp, then wasm, never builtins or
/// meta, and reports `over_budget` when trimming cannot fit.
#[test]
fn ac_18_budget_removal_order_and_over_budget() {
    let mut tools = builtins(6);
    tools.push(spec(
        "w.one",
        "w_one",
        ToolSource::Wasm {
            module: ModuleId::new("m").unwrap(),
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
    let order: Vec<&str> = visible.dropped.iter().map(|id| id.as_str()).collect();
    assert_eq!(order, vec!["c.one", "m.one", "w.one"]);
    assert!(
        visible
            .specs
            .iter()
            .all(|s| s.source == ToolSource::Builtin)
    );
    assert!(
        visible
            .specs
            .iter()
            .any(|s| s.id.as_str() == "tool.search" || s.id.as_str() == "tool.describe")
    );
}

/// AC-19: a failed registration leaves no tools behind (all-or-nothing).
#[test]
fn ac_19_failed_registration_leaves_no_tools() {
    let (registry, host) = registry_with(vec![]);
    let mixed = registry.register_provider(
        "bad",
        Arc::new(Provider(vec![
            spec("ok.tool", "ok_tool", ToolSource::Builtin),
            spec("bad.tool", "bad_tool", ToolSource::Builtin).with_schema(serde_json::json!({
                "type": "object", "properties": {}, "additionalProperties": true
            })),
        ])),
    );
    assert!(matches!(mixed, Err(RegistrationError::InvalidSpec { .. })));
    assert!(host.tools(&ToolQuery::registration()).is_empty());
}
