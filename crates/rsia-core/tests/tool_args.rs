#![allow(dead_code, unused_imports)]
use rsia_core::tools::{validate_args, validate_call_args};
use rsia_extension::ToolSpec;

fn schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "count": {"type": "integer"},
            "action": {"type": "string", "enum": ["read", "list"]},
            "tags": {"type": "array", "items": {"type": "string"}}
        },
        "required": ["action"],
        "additionalProperties": false
    })
}

#[test]
fn missing_required_fields_name_the_property_pointer() {
    let error = validate_args(&schema(), &serde_json::json!({})).unwrap_err();
    assert_eq!(error.field, "#/action");
}

#[test]
fn types_are_not_coerced() {
    let error = validate_args(
        &schema(),
        &serde_json::json!({"action": "read", "count": "5"}),
    )
    .unwrap_err();
    assert_eq!(error.field, "#/count");
    assert!(
        validate_args(
            &schema(),
            &serde_json::json!({"action": "read", "count": 5.0})
        )
        .is_err()
    );
    assert!(
        validate_args(
            &schema(),
            &serde_json::json!({"action": "read", "count": 5})
        )
        .is_ok()
    );
}

#[test]
fn unknown_fields_and_enum_values_are_rejected() {
    let extra = validate_args(
        &schema(),
        &serde_json::json!({"action": "read", "extra": 1}),
    )
    .unwrap_err();
    assert_eq!(extra.field, "#/extra");

    let action = validate_args(&schema(), &serde_json::json!({"action": "install"})).unwrap_err();
    assert_eq!(action.field, "#/action");
}

#[test]
fn an_open_schema_accepts_unknown_fields() {
    let open = serde_json::json!({
        "type": "object",
        "properties": {"action": {"type": "string"}},
        "required": ["action"]
    });
    assert!(validate_args(&open, &serde_json::json!({"action": "read", "extra": 1})).is_ok());
}

#[test]
fn array_items_use_indexed_pointers() {
    let error = validate_args(
        &schema(),
        &serde_json::json!({"action": "read", "tags": ["ok", 2]}),
    )
    .unwrap_err();
    assert_eq!(error.field, "#/tags/1");
}

#[test]
fn oversized_argument_json_uses_the_root_pointer() {
    let spec = ToolSpec::new(
        rsia_extension::ToolId::new("a.b").unwrap(),
        "a_b",
        "d",
        schema(),
        rsia_extension::ToolSource::Builtin,
    );
    let args = serde_json::json!({"action": "read", "name": "x".repeat(64 * 1024)});
    let error = validate_call_args(&spec, &args).unwrap_err();
    assert_eq!(error.field, "#");
}

#[test]
fn a_root_without_type_acts_as_an_object() {
    let root = serde_json::json!({
        "properties": {"action": {"type": "string"}},
        "required": ["action"],
        "additionalProperties": false
    });
    let missing = validate_args(&root, &serde_json::json!({})).unwrap_err();
    assert_eq!(missing.field, "#/action");
    let unknown =
        validate_args(&root, &serde_json::json!({"action": "read", "extra": 1})).unwrap_err();
    assert_eq!(unknown.field, "#/extra");
    assert!(validate_args(&root, &serde_json::json!({"action": "read"})).is_ok());
}

#[test]
fn nested_nodes_without_type_only_apply_oneof_const_enum() {
    // A nested node with no `type` but with `properties` does not recurse into
    // the value as an object: the absent type means no container checks run.
    let nested = serde_json::json!({
        "type": "object",
        "properties": {
            "box": {
                "properties": {"inner": {"type": "string"}},
                "required": ["inner"]
            }
        },
        "additionalProperties": false
    });
    // `box` has no `type`, so the nested `properties`/`required` are ignored and
    // any value is accepted there.
    assert!(validate_args(&nested, &serde_json::json!({"box": "anything"})).is_ok());

    // But a `const` on a typeless nested node still applies.
    let with_const = serde_json::json!({
        "type": "object",
        "properties": {"box": {"const": 7}},
        "additionalProperties": false
    });
    assert!(validate_args(&with_const, &serde_json::json!({"box": 7})).is_ok());
    assert!(validate_args(&with_const, &serde_json::json!({"box": 8})).is_err());
}

#[test]
fn oneof_requires_exactly_one_match() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "v": {
                "oneOf": [
                    {"type": "string"},
                    {"type": "integer"}
                ]
            }
        },
        "required": ["v"],
        "additionalProperties": false
    });

    // Exactly one branch matches.
    assert!(validate_args(&schema, &serde_json::json!({"v": "s"})).is_ok());
    assert!(validate_args(&schema, &serde_json::json!({"v": 3})).is_ok());

    // Zero branches match.
    let zero = validate_args(&schema, &serde_json::json!({"v": true})).unwrap_err();
    assert_eq!(zero.field, "#/v");

    // More than one branch matches.
    let both = serde_json::json!({
        "type": "object",
        "properties": {
            "v": {
                "oneOf": [
                    {"type": "number"},
                    {"type": "integer"}
                ]
            }
        },
        "required": ["v"],
        "additionalProperties": false
    });
    let many = validate_args(&both, &serde_json::json!({"v": 3})).unwrap_err();
    assert_eq!(many.field, "#/v");
    assert_eq!(many.message, "oneOf matched more than one branch");
}

#[test]
fn const_mismatch_and_match_are_reported() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {"mode": {"const": "strict"}},
        "additionalProperties": false
    });
    let error = validate_args(&schema, &serde_json::json!({"mode": "loose"})).unwrap_err();
    assert_eq!(error.field, "#/mode");
    assert!(validate_args(&schema, &serde_json::json!({"mode": "strict"})).is_ok());
}

#[test]
fn pointer_segments_escape_tilde_and_slash() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {"a/b~c": {"type": "string"}},
        "additionalProperties": false
    });
    let error = validate_args(&schema, &serde_json::json!({"a/b~c": 1})).unwrap_err();
    assert_eq!(error.field, "#/a~1b~0c");
}

#[test]
fn additional_properties_true_accepts_unknown_keys() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": {"action": {"type": "string"}},
        "additionalProperties": true
    });
    assert!(validate_args(&schema, &serde_json::json!({"action": "read", "extra": 1})).is_ok());
}
