//! The v1 JSON Schema subset validator (spec 44 §3.3.1).
//!
//! This is not a general JSON Schema implementation. It accepts exactly the
//! keyword whitelist below and rejects everything else at the offending JSON
//! Pointer, returning the first violation in document order. Determinism and
//! exact diagnostics matter more than coverage.

use rsia_extension::{ToolSource, ToolSpec};
use serde_json::Value;

use super::wire::MAX_ARGS_BYTES;

/// A single rejected schema location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaViolation {
    /// JSON Pointer (RFC 6901) to the offending keyword or value.
    pub pointer: String,
    /// Human-readable reason.
    pub message: String,
}

/// The keywords the subset accepts. Everything else rejects registration at
/// its JSON Pointer.
pub const ALLOWED_KEYWORDS: [&str; 12] = [
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "enum",
    "const",
    "oneOf",
    "description",
    "title",
    "default",
    "examples",
];

/// The single-type forms the subset accepts. Arrays of types are not allowed.
pub const VALID_TYPES: [&str; 7] = [
    "object", "array", "string", "integer", "number", "boolean", "null",
];

fn violation(pointer: &str, message: impl Into<String>) -> SchemaViolation {
    SchemaViolation {
        pointer: pointer.to_owned(),
        message: message.into(),
    }
}

/// Appends `key` to `parent`, escaping `~` as `~0` and `/` as `~1` (RFC 6901).
pub fn child_pointer(parent: &str, key: &str) -> String {
    let escaped = key.replace('~', "~0").replace('/', "~1");
    if parent == "#" {
        format!("#/{escaped}")
    } else {
        format!("{parent}/{escaped}")
    }
}

/// The argument-validation type test (spec 44 §3.3.1): does `value` satisfy
/// the single type name `typ`? `integer` is any JSON integer, `number` any
/// JSON number, and the rest map to the obvious `serde_json` shapes.
pub fn value_matches_type(typ: &str, value: &Value) -> bool {
    match typ {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "number" => value.is_number(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        _ => false,
    }
}

/// Validates `spec.schema` against the subset.
///
/// # Errors
///
/// Returns the first [`SchemaViolation`] in document order.
pub fn validate_tool_schema(spec: &ToolSpec) -> Result<(), SchemaViolation> {
    validate_node(&spec.schema, "#", true, &spec.source)
}

fn validate_node(
    node: &Value,
    pointer: &str,
    is_root: bool,
    source: &ToolSource,
) -> Result<(), SchemaViolation> {
    let obj = node
        .as_object()
        .ok_or_else(|| violation(pointer, "schema node must be an object"))?;

    // 1. Every keyword must be in the whitelist. `serde_json` orders object
    //    keys, so this is also the deterministic document order.
    for key in obj.keys() {
        if !ALLOWED_KEYWORDS.contains(&key.as_str()) {
            return Err(violation(
                &child_pointer(pointer, key),
                format!("keyword {key} is not in the v1 subset"),
            ));
        }
    }

    // 2. `type`, when present, must be a single supported type name.
    let type_name: Option<&str> = match obj.get("type") {
        None => None,
        Some(Value::String(s)) => {
            if !VALID_TYPES.contains(&s.as_str()) {
                return Err(violation(
                    &child_pointer(pointer, "type"),
                    format!("unsupported type {s}"),
                ));
            }
            Some(s.as_str())
        }
        Some(_) => {
            return Err(violation(
                &child_pointer(pointer, "type"),
                "type must be a single type name, not an array",
            ));
        }
    };

    // 3. The root must be an object: `type` absent or `"object"`.
    if is_root
        && let Some(t) = type_name
        && t != "object"
    {
        return Err(violation(
            &child_pointer(pointer, "type"),
            "root type must be object",
        ));
    }

    // 4. `oneOf` is allowed only off the root; each branch is a full node.
    if let Some(one_of) = obj.get("oneOf") {
        if is_root {
            return Err(violation(
                &child_pointer(pointer, "oneOf"),
                "oneOf is not allowed at the root",
            ));
        }
        let branches = one_of
            .as_array()
            .ok_or_else(|| violation(&child_pointer(pointer, "oneOf"), "oneOf must be an array"))?;
        for (index, branch) in branches.iter().enumerate() {
            let branch_pointer = format!("{}/{}", child_pointer(pointer, "oneOf"), index);
            validate_node(branch, &branch_pointer, false, source)?;
        }
    }

    // 5. `additionalProperties` must be a boolean; a Builtin root must set it
    //    to `false`.
    if let Some(additional) = obj.get("additionalProperties")
        && !additional.is_boolean()
    {
        return Err(violation(
            &child_pointer(pointer, "additionalProperties"),
            "additionalProperties must be a boolean",
        ));
    }
    if is_root && matches!(source, ToolSource::Builtin) {
        match obj.get("additionalProperties") {
            Some(Value::Bool(false)) => {}
            _ => {
                return Err(violation(
                    &child_pointer(pointer, "additionalProperties"),
                    "builtin schemas must set additionalProperties to false",
                ));
            }
        }
    }

    // 6. Container keywords apply only when the effective type matches.
    let is_object_node = type_name == Some("object") || (is_root && type_name.is_none());
    let is_array_node = type_name == Some("array");

    if is_object_node {
        if let Some(properties_value) = obj.get("properties") {
            let properties = properties_value.as_object().ok_or_else(|| {
                violation(
                    &child_pointer(pointer, "properties"),
                    "properties must be an object",
                )
            })?;
            for (name, subschema) in properties {
                let subschema_pointer = child_pointer(&child_pointer(pointer, "properties"), name);
                validate_node(subschema, &subschema_pointer, false, source)?;
            }
        }

        if let Some(required_value) = obj.get("required") {
            let required = required_value.as_array().ok_or_else(|| {
                violation(
                    &child_pointer(pointer, "required"),
                    "required must be an array",
                )
            })?;
            for entry in required {
                let name = entry.as_str().ok_or_else(|| {
                    violation(
                        &child_pointer(pointer, "required"),
                        "required entries must be strings",
                    )
                })?;
                let declared = obj
                    .get("properties")
                    .and_then(|p| p.as_object())
                    .map(|p| p.contains_key(name))
                    .unwrap_or(false);
                if !declared {
                    return Err(violation(
                        &child_pointer(pointer, "required"),
                        format!("required property {name} is not declared in properties"),
                    ));
                }
            }
        }
    }

    if is_array_node && let Some(items_value) = obj.get("items") {
        validate_node(items_value, &child_pointer(pointer, "items"), false, source)?;
    }

    // 7. `enum` must be non-empty and, with `const`, type-checked against the
    //    node's `type`.
    if let Some(enum_value) = obj.get("enum") {
        let values = enum_value
            .as_array()
            .ok_or_else(|| violation(&child_pointer(pointer, "enum"), "enum must be an array"))?;
        if values.is_empty() {
            return Err(violation(
                &child_pointer(pointer, "enum"),
                "enum must not be empty",
            ));
        }
        if let Some(t) = type_name {
            for value in values {
                if !value_matches_type(t, value) {
                    return Err(violation(
                        &child_pointer(pointer, "enum"),
                        format!("enum value {value} does not match type {t}"),
                    ));
                }
            }
        }
    }

    if let Some(const_value) = obj.get("const")
        && let Some(t) = type_name
        && !value_matches_type(t, const_value)
    {
        return Err(violation(
            &child_pointer(pointer, "const"),
            format!("const value {const_value} does not match type {t}"),
        ));
    }

    Ok(())
}

/// A rejected argument value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgsViolation {
    /// JSON Pointer (RFC 6901) to the offending value.
    pub field: String,
    /// Human-readable reason.
    pub message: String,
}

fn args_violation(field: &str, message: impl Into<String>) -> ArgsViolation {
    ArgsViolation {
        field: field.to_owned(),
        message: message.into(),
    }
}

/// Validates `args` against `schema`, returning the first violation in
/// document order with its JSON Pointer (RFC 6901) rooted at `#`.
pub fn validate_args(schema: &Value, args: &Value) -> Result<(), ArgsViolation> {
    validate_value(schema, args, "#")
}

/// Validates a call's arguments against `spec.schema`, first enforcing
/// [`MAX_ARGS_BYTES`]. A serialization failure or an over-limit payload is
/// reported at the root pointer `#`.
pub fn validate_call_args(spec: &ToolSpec, args: &Value) -> Result<(), ArgsViolation> {
    match serde_json::to_vec(args) {
        Ok(bytes) if bytes.len() <= MAX_ARGS_BYTES => validate_args(&spec.schema, args),
        _ => Err(args_violation(
            "#",
            "argument payload exceeds the byte ceiling",
        )),
    }
}

fn validate_value(schema: &Value, value: &Value, pointer: &str) -> Result<(), ArgsViolation> {
    let Some(obj) = schema.as_object() else {
        // A non-object schema node constrains nothing.
        return Ok(());
    };

    // 1. `oneOf`: exactly one branch must validate the value.
    if let Some(branches) = obj.get("oneOf").and_then(Value::as_array) {
        let matches = branches
            .iter()
            .filter(|branch| validate_value(branch, value, pointer).is_ok())
            .count();
        if matches == 0 {
            return Err(args_violation(
                pointer,
                "value matched none of the oneOf branches",
            ));
        }
        if matches > 1 {
            return Err(args_violation(
                pointer,
                "oneOf matched more than one branch",
            ));
        }
    }

    // 2. `const` and `enum`: plain value equality.
    if let Some(c) = obj.get("const")
        && c != value
    {
        return Err(args_violation(
            pointer,
            format!("value {value} does not equal const {c}"),
        ));
    }
    if let Some(values) = obj.get("enum").and_then(Value::as_array)
        && !values.iter().any(|v| v == value)
    {
        return Err(args_violation(
            pointer,
            format!("value {value} is not one of the enum values"),
        ));
    }

    // 3. `type`, when present, must match.
    let type_name = match obj.get("type") {
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    };
    if let Some(t) = type_name
        && !value_matches_type(t, value)
    {
        return Err(args_violation(
            pointer,
            format!("value {value} does not match type {t}"),
        ));
    }

    // 4/5. Container recursion applies when the node declares the type, and at
    // the root an absent `type` defaults to `object` (mirroring the registration
    // validator). Nested nodes without a `type` apply only oneOf/const/enum.
    match type_name {
        Some("object") => validate_object(obj, value, pointer)?,
        Some("array") => validate_array(obj, value, pointer)?,
        None if pointer == "#" => validate_object(obj, value, pointer)?,
        _ => {}
    }

    Ok(())
}

fn validate_object(
    schema_obj: &serde_json::Map<String, Value>,
    value: &Value,
    pointer: &str,
) -> Result<(), ArgsViolation> {
    let Some(object) = value.as_object() else {
        return Ok(());
    };

    if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
        for name in required.iter().filter_map(Value::as_str) {
            if !object.contains_key(name) {
                return Err(args_violation(
                    &child_pointer(pointer, name),
                    format!("missing required property {name}"),
                ));
            }
        }
    }

    let properties = schema_obj.get("properties").and_then(Value::as_object);
    for (key, val) in object {
        let child_ptr = child_pointer(pointer, key);
        if let Some(prop_schema) = properties.and_then(|p| p.get(key)) {
            validate_value(prop_schema, val, &child_ptr)?;
        } else if schema_obj.get("additionalProperties") == Some(&Value::Bool(false)) {
            return Err(args_violation(
                &child_ptr,
                format!("unknown property {key}"),
            ));
        }
    }

    Ok(())
}

fn validate_array(
    schema_obj: &serde_json::Map<String, Value>,
    value: &Value,
    pointer: &str,
) -> Result<(), ArgsViolation> {
    let Some(array) = value.as_array() else {
        return Ok(());
    };
    if let Some(items) = schema_obj.get("items") {
        for (index, item) in array.iter().enumerate() {
            validate_value(items, item, &format!("{pointer}/{index}"))?;
        }
    }
    Ok(())
}
