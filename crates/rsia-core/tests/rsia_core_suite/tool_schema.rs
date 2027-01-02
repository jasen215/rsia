#![allow(dead_code, unused_imports)]
use rsia_core::tools::{SchemaViolation, validate_tool_schema, validate_wire_name};
use rsia_extension::{ToolId, ToolSource, ToolSpec};

fn spec(name: &str, source: ToolSource, schema: serde_json::Value) -> ToolSpec {
    ToolSpec::new(
        ToolId::new("fixture.tool").unwrap(),
        name,
        "d",
        schema,
        source,
    )
}

fn object_schema(extra: serde_json::Value) -> serde_json::Value {
    let mut schema = serde_json::json!({
        "type": "object",
        "properties": {},
        "additionalProperties": false
    });
    schema
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    schema
}

#[test]
fn wire_names_follow_the_frozen_grammar() {
    for ok in ["tool_search_check", "fs-read", "Abc_123", "a"] {
        assert!(validate_wire_name(ok).is_ok(), "{ok}");
    }
    for bad in ["", "skill.manage", "a b", "工具", "a\n", &"x".repeat(65)] {
        assert!(validate_wire_name(bad).is_err(), "{bad:?}");
    }
    assert!(validate_wire_name("tool_search").is_err());
    assert!(validate_wire_name("tool_describe").is_err());
}

#[test]
fn valid_subset_schemas_are_accepted() {
    assert!(
        validate_tool_schema(&spec(
            "ok",
            ToolSource::Builtin,
            object_schema(
                serde_json::json!({"properties": {"x": {"type": "string", "enum": ["a"]}}})
            )
        ))
        .is_ok()
    );
    assert!(
        validate_tool_schema(&spec(
            "open",
            ToolSource::Mcp { server: "s".into() },
            serde_json::json!({"type": "object", "properties": {}})
        ))
        .is_ok()
    );
}

#[test]
fn illegal_roots_and_keywords_are_rejected() {
    let cases = [
        serde_json::json!({"type": "string"}),
        serde_json::json!({"type": "object", "oneOf": [{"type": "object", "properties": {}}]}),
        serde_json::json!({"type": "object", "properties": {}, "$ref": "#/x"}),
        serde_json::json!({"type": "object", "properties": {}, "additionalProperties": "no"}),
        serde_json::json!({"type": "object", "properties": {"x": {"type": "string", "minLength": 1}}, "additionalProperties": false}),
    ];
    for schema in cases {
        let error =
            validate_tool_schema(&spec("bad", ToolSource::Builtin, schema)).expect_err("rejected");
        assert!(error.pointer.starts_with('#'), "{}", error.pointer);
    }
}

#[test]
fn enum_const_and_required_must_match_the_node() {
    let wrong_enum = object_schema(serde_json::json!({
        "properties": {"x": {"type": "integer", "enum": ["one"]}}
    }));
    let error: SchemaViolation =
        validate_tool_schema(&spec("bad", ToolSource::Builtin, wrong_enum)).unwrap_err();
    assert_eq!(error.pointer, "#/properties/x/enum");

    let missing_required = object_schema(serde_json::json!({"required": ["absent"]}));
    assert!(validate_tool_schema(&spec("bad", ToolSource::Builtin, missing_required)).is_err());
}

#[test]
fn builtin_roots_must_close_additional_properties() {
    for root in [
        serde_json::json!({"type": "object", "properties": {}}),
        serde_json::json!({"type": "object", "properties": {}, "additionalProperties": true}),
    ] {
        assert!(validate_tool_schema(&spec("bad", ToolSource::Builtin, root)).is_err());
    }
}

#[test]
fn the_tool_table_share_of_a_5120_token_budget_is_1280() {
    assert_eq!(rsia_core::tools::tool_token_budget(5120), 1280);
    assert_eq!(rsia_core::tools::tool_token_budget(0), 0);
}
