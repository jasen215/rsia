#![allow(dead_code, unused_imports)]
//! The `todo.write` contract (spec 56): identity, schema, normalization, and
//! the frozen success and rejection shapes.

use rsia_core::todo::{TodoStatus, todo_fingerprint};
use rsia_core::tools::todo::{
    TodoRejected, TodoRejectedReason, TodoWriteArgs, TodoWriteItem, normalize_todos,
    todo_updated_payload, todo_write_output, todo_write_spec,
};
use rsia_core::tools::validate_wire_name;
use rsia_core::tools::{validate_call_args, validate_tool_schema};

fn reject(args: &TodoWriteArgs) -> TodoRejected {
    normalize_todos(args).expect_err("the list is invalid")
}

#[test]
fn the_spec_has_the_frozen_identity_and_limits() {
    let spec = todo_write_spec();
    assert_eq!(spec.id.as_str(), "todo.write");
    assert_eq!(spec.name, "todo_write");
    assert!(validate_wire_name(&spec.name).is_ok());
    assert_eq!(spec.timeout_ms, 30_000);
    assert_eq!(spec.max_output_bytes, 32_768);
    assert!(spec.capabilities.is_empty());
    assert!(validate_tool_schema(&spec).is_ok());
}

#[test]
fn the_schema_has_no_keyword_outside_the_p44_subset() {
    let schema = todo_write_spec().schema;
    let text = serde_json::to_string(&schema).unwrap();
    for forbidden in ["\"maxItems\"", "\"minLength\"", "\"maxLength\""] {
        assert!(
            !text.contains(forbidden),
            "{forbidden} is not in the p44 subset"
        );
    }
    assert_eq!(schema["required"], serde_json::json!(["todos"]));
    assert_eq!(schema["additionalProperties"], serde_json::json!(false));
}

#[test]
fn an_invalid_status_is_invalid_params() {
    let spec = todo_write_spec();
    let args = serde_json::json!({
        "todos": [{"content": "one", "status": "doing"}]
    });
    assert!(
        validate_call_args(&spec, &args).is_err(),
        "the status enum rejects an unknown value"
    );
}

#[test]
fn the_description_carries_all_ten_behavior_rules() {
    let description = todo_write_spec().description;
    for rule in [
        "three or more steps",
        "new list replaces the old one",
        "at most one in_progress",
        "Mark a failed task cancelled",
        "only when it is actually complete",
        "empty list",
        "more complex than expected",
        "Do not batch updates",
        "pending is not started",
        "single line and unique",
    ] {
        assert!(description.contains(rule), "missing {rule:?}");
    }
}

#[test]
fn normalization_trims_then_applies_nfc() {
    let args = TodoWriteArgs {
        todos: vec![TodoWriteItem {
            content: "  e\u{301}  ".into(),
            status: TodoStatus::Pending,
        }],
    };
    let items = normalize_todos(&args).expect("normalized");
    assert_eq!(items[0].content, "\u{e9}");
    assert_eq!(items[0].content.chars().count(), 1);
}

#[test]
fn every_rejection_names_its_reason_and_index() {
    let one = |content: &str, status| TodoWriteArgs {
        todos: vec![TodoWriteItem {
            content: content.into(),
            status,
        }],
    };
    assert_eq!(
        reject(&one(" ", TodoStatus::Pending)).reason,
        TodoRejectedReason::EmptyContent
    );
    let long = "x".repeat(121);
    assert_eq!(
        reject(&one(&long, TodoStatus::Pending)).reason,
        TodoRejectedReason::ContentTooLong
    );
    assert_eq!(
        reject(&one("a\nb", TodoStatus::Pending)).reason,
        TodoRejectedReason::ContentHasControl
    );
    assert_eq!(
        reject(&one("a\tb", TodoStatus::Pending)).reason,
        TodoRejectedReason::ContentHasControl
    );
    assert_eq!(
        reject(&one("a\u{2028}b", TodoStatus::Pending)).reason,
        TodoRejectedReason::ContentHasControl
    );
    let duplicate = TodoWriteArgs {
        todos: vec![
            TodoWriteItem {
                content: "a".into(),
                status: TodoStatus::Pending,
            },
            TodoWriteItem {
                content: "a".into(),
                status: TodoStatus::Completed,
            },
        ],
    };
    let duplicated = reject(&duplicate);
    assert_eq!(duplicated.reason, TodoRejectedReason::DuplicateContent);
    assert_eq!(duplicated.index, Some(1));
}

#[test]
fn item_count_and_serialized_size_are_both_bounded() {
    let too_many = TodoWriteArgs {
        todos: (0..33)
            .map(|i| TodoWriteItem {
                content: format!("item {i}"),
                status: TodoStatus::Pending,
            })
            .collect(),
    };
    assert_eq!(reject(&too_many).reason, TodoRejectedReason::TooManyItems);

    // 32 x 120 four-byte scalars passes both per-item limits but serializes
    // above 16 KiB with JSON quotes and status fields.
    let huge = TodoWriteArgs {
        todos: (0..32)
            .map(|index| TodoWriteItem {
                content: format!(
                    "{}{}",
                    char::from_u32(0x1F600 + index).expect("a valid scalar"),
                    "\u{1F600}".repeat(119)
                ),
                status: TodoStatus::Pending,
            })
            .collect(),
    };
    assert_eq!(reject(&huge).reason, TodoRejectedReason::TooLarge);
}

#[test]
fn two_in_progress_items_are_rejected_and_an_empty_list_is_allowed() {
    let two_active = TodoWriteArgs {
        todos: vec![
            TodoWriteItem {
                content: "one".into(),
                status: TodoStatus::InProgress,
            },
            TodoWriteItem {
                content: "two".into(),
                status: TodoStatus::InProgress,
            },
        ],
    };
    assert_eq!(
        reject(&two_active).reason,
        TodoRejectedReason::MultipleInProgress
    );
    assert!(
        normalize_todos(&TodoWriteArgs { todos: vec![] })
            .unwrap()
            .is_empty()
    );
}

#[test]
fn the_output_shape_matches_the_event_payload() {
    let output = todo_write_output(
        2,
        normalize_todos(&TodoWriteArgs {
            todos: vec![TodoWriteItem {
                content: "one".into(),
                status: TodoStatus::InProgress,
            }],
        })
        .unwrap(),
    );
    let value = serde_json::to_value(&output).unwrap();
    assert_eq!(value["version"], 2);
    assert_eq!(value["item_count"], 1);
    assert_eq!(
        value["todos"],
        serde_json::json!([{"content":"one","status":"in_progress"}])
    );
    assert_eq!(value["fingerprint"], todo_fingerprint(&output.todos));
    assert_eq!(
        todo_updated_payload(&output),
        value,
        "the event payload is exactly the success shape"
    );
}
