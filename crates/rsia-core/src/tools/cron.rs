//! The five model-facing cron tools (p130 §3.4).
//!
//! The specs are the model surface only: the dotted ids drive exclusion and
//! dispatch, the wire names are what the model calls. `after_seconds` is entry
//! sugar and is lowered to `At` before the service sees it, so the stored rule
//! is always one of the three kernel forms.

use rsia_extension::{ToolId, ToolSource, ToolSpec};

use crate::cron::{CRON_TOOL_IDS, CRON_TOOL_NAMES};

/// The nested `rule` parameter: exactly one of the three kernel forms.
///
/// `oneOf` is legal below the root, and the `rule` node deliberately carries
/// no `additionalProperties`: the validator must descend into the matching
/// branch before it rejects a key.
fn rule_schema() -> serde_json::Value {
    serde_json::json!({
        "description": "The schedule: exactly one of after_seconds, every_seconds, or cron with time_zone. On create, an omitted time_zone falls back to the deployment [cron] time_zone; on update it is required. runtime_timezone is a host fact, not a schedule default.",
        "oneOf": [
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["after_seconds"],
                "properties": {
                    "after_seconds": {
                        "type": "integer",
                        "description": "1..=31536000 seconds from now."
                    }
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["every_seconds"],
                "properties": {
                    "every_seconds": {
                        "type": "integer",
                        "description": "At least 60 seconds."
                    }
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["cron"],
                "properties": {
                    "cron": {
                        "type": "string",
                        "description": "Five-field expression, no seconds."
                    },
                    "time_zone": {
                        "type": "string",
                        "description": "IANA zone such as Asia/Shanghai. Required on update; on create it may be omitted when the deployment sets a default. An explicit value always wins."
                    }
                }
            }
        ]
    })
}

/// The id schema shared by get, update, and delete.
fn id_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "string",
        "description": "A 26-character cron job id."
    })
}

fn create_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["title", "prompt", "rule"],
        "properties": {
            "title": {
                "type": "string",
                "description": "Short label for the job, 1..=120 characters."
            },
            "prompt": {
                "type": "string",
                "description": "The reminder text sent when the job fires, 1..=8192 bytes."
            },
            "kind": {
                "type": "string",
                "enum": ["agent"],
                "description": "The payload kind; only agent is available to a model tool."
            },
            "rule": rule_schema(),
            "delivery": {
                "type": "object",
                "additionalProperties": false,
                "required": ["kind"],
                "properties": {
                    "kind": { "const": "session" }
                },
                "description": "Where a fire goes; only the calling session is supported."
            }
        }
    })
}

fn list_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "status": {
                "type": "string",
                "enum": ["active", "paused", "completed", "cancelled"],
                "description": "Only return jobs in this state."
            },
            "limit": {
                "type": "integer",
                "description": "Maximum rows to return, 1..=100."
            }
        }
    })
}

fn get_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id"],
        "properties": { "id": id_schema() }
    })
}

fn update_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id", "expected_revision"],
        "properties": {
            "id": id_schema(),
            "expected_revision": {
                "type": "integer",
                "description": "The revision last read; a stale value is refused."
            },
            "title": {
                "type": "string",
                "description": "New short label, 1..=120 characters."
            },
            "prompt": {
                "type": "string",
                "description": "New reminder text, 1..=8192 bytes."
            },
            "kind": {
                "type": "string",
                "enum": ["agent"],
                "description": "The payload kind; only agent is available to a model tool."
            },
            "rule": rule_schema()
        }
    })
}

fn delete_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id"],
        "properties": { "id": id_schema() }
    })
}

/// Every cron tool, in [`CRON_TOOL_IDS`] order.
#[must_use]
pub fn cron_tool_specs() -> Vec<ToolSpec> {
    let specs = [
        (
            "Create a scheduled reminder that belongs to the calling session. When rule.cron omits time_zone, the deployment default applies; the result returns the effective time_zone.",
            create_schema(),
        ),
        (
            "List the cron jobs that belong to the calling session.",
            list_schema(),
        ),
        (
            "Read one cron job that belongs to the calling session.",
            get_schema(),
        ),
        (
            "Edit a cron job that belongs to the calling session.",
            update_schema(),
        ),
        (
            "Delete a cron job that belongs to the calling session.",
            delete_schema(),
        ),
    ];
    CRON_TOOL_IDS
        .iter()
        .zip(CRON_TOOL_NAMES)
        .zip(specs)
        .map(|((id, name), (description, schema))| {
            ToolSpec::new(
                ToolId::new(*id).expect("every cron tool id is non-empty"),
                *name,
                description,
                schema,
                ToolSource::Builtin,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::cron_tool_specs;
    use crate::cron::{CRON_TOOL_IDS, CRON_TOOL_NAMES};

    #[test]
    fn the_five_specs_follow_the_shared_tables() {
        let specs = cron_tool_specs();
        let ids: Vec<&str> = specs.iter().map(|spec| spec.id.as_str()).collect();
        assert_eq!(ids, CRON_TOOL_IDS);
        let names: Vec<&str> = specs.iter().map(|spec| spec.name.as_str()).collect();
        assert_eq!(names, CRON_TOOL_NAMES);
        for spec in &specs {
            assert!(!spec.description.is_empty());
            assert_eq!(spec.schema["additionalProperties"], false);
        }
    }

    #[test]
    fn the_rule_is_one_nested_object_with_three_forms() {
        let specs = cron_tool_specs();
        for spec in [&specs[0], &specs[3]] {
            let rule = &spec.schema["properties"]["rule"];
            let branches = rule["oneOf"]
                .as_array()
                .expect("the rule has oneOf branches");
            assert_eq!(branches.len(), 3);
            assert!(rule.get("additionalProperties").is_none());
            assert!(
                branches
                    .iter()
                    .all(|branch| branch["additionalProperties"] == false)
            );
            for flat in ["after_seconds", "every_seconds", "cron", "time_zone"] {
                assert!(
                    spec.schema["properties"].get(flat).is_none(),
                    "{} must not flatten {flat}",
                    spec.name
                );
            }
        }
        assert_eq!(specs[0].schema["required"][2], serde_json::json!("rule"));
        assert!(
            !specs[3].schema["required"]
                .as_array()
                .expect("update has required fields")
                .contains(&serde_json::json!("rule"))
        );
    }

    #[test]
    fn the_schema_accepts_a_nested_rule_and_rejects_a_flat_one() {
        let specs = cron_tool_specs();
        let create = &specs[0];
        for rule in [
            serde_json::json!({ "after_seconds": 3600 }),
            serde_json::json!({ "every_seconds": 60 }),
            serde_json::json!({ "cron": "0 9 * * 1", "time_zone": "Asia/Shanghai" }),
        ] {
            let args = serde_json::json!({ "title": "t", "prompt": "p", "rule": rule });
            crate::tools::validate_call_args(create, &args).expect("the nested rule is valid");
        }
        let flat = serde_json::json!({
            "title": "t",
            "prompt": "p",
            "after_seconds": 3600,
        });
        assert!(crate::tools::validate_call_args(create, &flat).is_err());
        let empty = serde_json::json!({ "title": "t", "prompt": "p", "rule": {} });
        assert!(crate::tools::validate_call_args(create, &empty).is_err());
    }
}
