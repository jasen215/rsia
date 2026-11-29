//! The `loosen` transform from server schemas into the v1 subset.
//!
//! The transform only drops or widens keywords: the server stays the
//! parameter authority, and the client can never reject an argument the
//! server would accept.

use rsia_core::tools::schema::{VALID_TYPES, child_pointer, value_matches_type};
use serde_json::{Map, Value, json};

/// The deepest local `$ref` chain the transform follows.
const MAX_LOOSEN_DEPTH: usize = 8;
/// Records the first removal only.
fn record_removal(first: &mut Option<(String, String)>, keyword: &str, pointer: &str) {
    if first.is_none() {
        *first = Some((keyword.to_owned(), pointer.to_owned()));
    }
}

/// Resolves a local `$ref` against the original root.
fn resolve_ref<'a>(root: &'a Value, reference: &str) -> Option<&'a Value> {
    let (container, name) = reference
        .strip_prefix("#/$defs/")
        .map(|name| ("$defs", name))
        .or_else(|| {
            reference
                .strip_prefix("#/definitions/")
                .map(|name| ("definitions", name))
        })?;
    if name.is_empty() || name.contains('/') {
        return None;
    }
    let name = name.replace("~1", "/").replace("~0", "~");
    root.get(container)?.get(name.as_str())
}

/// Picks the single type a node keeps, recording an unsupported one.
fn select_type(
    original: Option<&Value>,
    pointer: &str,
    first_removed: &mut Option<(String, String)>,
) -> Option<String> {
    let chosen = match original {
        Some(Value::String(name)) if VALID_TYPES.contains(&name.as_str()) => Some(name.clone()),
        Some(Value::Array(names)) => names.iter().find_map(|value| {
            value
                .as_str()
                .filter(|name| VALID_TYPES.contains(name))
                .map(str::to_owned)
        }),
        Some(_) => None,
        None => return None,
    };
    if chosen.is_none() && original.is_some() {
        record_removal(first_removed, "type", &child_pointer(pointer, "type"));
    }
    chosen
}

/// Loosens `node` into the v1 subset, recording the first dropped item.
///
/// Every rule only drops or widens a keyword, so the client can never reject
/// an argument the server would accept.
pub(crate) fn loosen(
    root: &Value,
    node: &Value,
    pointer: &str,
    depth: usize,
    is_root: bool,
    first_removed: &mut Option<(String, String)>,
) -> Value {
    if depth > MAX_LOOSEN_DEPTH {
        record_removal(first_removed, "depth", pointer);
        return root_node(is_root);
    }
    let Some(object) = node.as_object() else {
        record_removal(first_removed, "value", pointer);
        return root_node(is_root);
    };

    if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
        return match resolve_ref(root, reference) {
            Some(target) => loosen(root, target, pointer, depth + 1, is_root, first_removed),
            None => {
                record_removal(first_removed, "$ref", &child_pointer(pointer, "$ref"));
                root_node(is_root)
            }
        };
    }

    let effective_type = if is_root {
        // The root must be an object to match MCP call arguments.
        if object
            .get("type")
            .is_some_and(|value| value.as_str() != Some("object"))
        {
            record_removal(first_removed, "type", &child_pointer(pointer, "type"));
        }
        Some("object".to_owned())
    } else {
        select_type(object.get("type"), pointer, first_removed)
    };

    let mut out = Map::new();
    for (key, value) in object {
        match key.as_str() {
            "type" => {
                if let Some(name) = &effective_type {
                    out.insert("type".to_owned(), Value::String(name.clone()));
                }
            }
            "properties" => {
                let properties_pointer = child_pointer(pointer, "properties");
                match value.as_object() {
                    Some(properties) => {
                        let mut loosened = Map::new();
                        for (name, subschema) in properties {
                            let subschema_pointer = child_pointer(&properties_pointer, name);
                            loosened.insert(
                                name.clone(),
                                loosen(
                                    root,
                                    subschema,
                                    &subschema_pointer,
                                    depth + 1,
                                    false,
                                    first_removed,
                                ),
                            );
                        }
                        out.insert("properties".to_owned(), Value::Object(loosened));
                    }
                    None => {
                        record_removal(first_removed, "properties", &properties_pointer);
                        out.insert("properties".to_owned(), Value::Object(Map::new()));
                    }
                }
            }
            "required" => match value.as_array() {
                Some(entries) => {
                    // The output keeps every property name, so the original
                    // `properties` keys are exactly the declared names.
                    let known: Vec<&str> = object
                        .get("properties")
                        .and_then(Value::as_object)
                        .map(|properties| properties.keys().map(String::as_str).collect())
                        .unwrap_or_default();
                    let filtered = entries
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|name| known.contains(name))
                        .map(|name| Value::String(name.to_owned()))
                        .collect();
                    out.insert("required".to_owned(), Value::Array(filtered));
                }
                None => {
                    record_removal(
                        first_removed,
                        "required",
                        &child_pointer(pointer, "required"),
                    );
                }
            },
            "additionalProperties" => {
                if value.is_boolean() {
                    out.insert("additionalProperties".to_owned(), value.clone());
                } else {
                    record_removal(
                        first_removed,
                        "additionalProperties",
                        &child_pointer(pointer, "additionalProperties"),
                    );
                    out.insert("additionalProperties".to_owned(), Value::Bool(true));
                }
            }
            "items" => {
                let items_pointer = child_pointer(pointer, "items");
                out.insert(
                    "items".to_owned(),
                    loosen(root, value, &items_pointer, depth + 1, false, first_removed),
                );
            }
            "enum" => match value.as_array() {
                Some(values)
                    if !values.is_empty()
                        && effective_type.as_deref().is_none_or(|typ| {
                            values.iter().all(|value| value_matches_type(typ, value))
                        }) =>
                {
                    out.insert("enum".to_owned(), value.clone());
                }
                _ => record_removal(first_removed, "enum", &child_pointer(pointer, "enum")),
            },
            "const" => {
                if effective_type
                    .as_deref()
                    .is_none_or(|typ| value_matches_type(typ, value))
                {
                    out.insert("const".to_owned(), value.clone());
                } else {
                    record_removal(first_removed, "const", &child_pointer(pointer, "const"));
                }
            }
            "description" | "title" | "default" | "examples" => {
                out.insert(key.clone(), value.clone());
            }
            "oneOf" => {
                if is_root {
                    record_removal(first_removed, "oneOf", &child_pointer(pointer, "oneOf"));
                } else {
                    match value.as_array() {
                        Some(branches) if !branches.is_empty() => {
                            let one_of_pointer = child_pointer(pointer, "oneOf");
                            let loosened = branches
                                .iter()
                                .enumerate()
                                .map(|(index, branch)| {
                                    loosen(
                                        root,
                                        branch,
                                        &format!("{one_of_pointer}/{index}"),
                                        depth + 1,
                                        false,
                                        first_removed,
                                    )
                                })
                                .collect();
                            out.insert("oneOf".to_owned(), Value::Array(loosened));
                        }
                        _ => {
                            record_removal(
                                first_removed,
                                "oneOf",
                                &child_pointer(pointer, "oneOf"),
                            );
                        }
                    }
                }
            }
            "anyOf" => record_removal(first_removed, "anyOf", &child_pointer(pointer, "anyOf")),
            _ => record_removal(first_removed, key, &child_pointer(pointer, key)),
        }
    }

    Value::Object(out)
}

/// The placeholder for a non-object node; the root must stay an object.
fn root_node(is_root: bool) -> Value {
    if is_root {
        json!({"type": "object"})
    } else {
        json!({})
    }
}
