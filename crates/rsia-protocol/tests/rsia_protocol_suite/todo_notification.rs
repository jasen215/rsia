#![allow(dead_code, unused_imports)]
use rsia_protocol::methods::NotificationSpec;
use rsia_protocol::ui_page::{
    TODO_NOTIFICATION_MAX_BYTES, TODO_NOTIFICATION_MAX_ITEMS, todo_notification_payload,
};

#[test]
fn the_catalog_accepts_todos_as_an_optional_key() {
    let spec = NotificationSpec::find("todo.updated").unwrap();
    assert_eq!(spec.optional_payload, ["todos"]);
}

#[test]
fn todos_is_omitted_when_the_count_disagrees() {
    let todos = serde_json::json!([{"content": "a", "status": "pending"}]);
    let payload = todo_notification_payload(1, "f", 2, Some(&todos));
    assert!(payload.get("todos").is_none());
    assert_eq!(payload["item_count"], 2);
}

#[test]
fn todos_is_omitted_above_the_byte_cap() {
    let todos = serde_json::json!([{"content": "x".repeat(17 * 1024), "status": "pending"}]);
    let payload = todo_notification_payload(1, "f", 1, Some(&todos));
    assert!(payload.get("todos").is_none());
}

#[test]
fn todos_is_carried_when_every_bound_holds() {
    let todos = serde_json::json!([{"content": "a", "status": "pending"}]);
    let payload = todo_notification_payload(1, "f", 1, Some(&todos));
    assert_eq!(payload["todos"], todos);
}

#[test]
fn todos_is_omitted_above_the_item_cap() {
    let items: Vec<serde_json::Value> = (0..=TODO_NOTIFICATION_MAX_ITEMS)
        .map(|index| serde_json::json!({"content": index.to_string(), "status": "pending"}))
        .collect();
    let todos = serde_json::Value::Array(items);
    let payload = todo_notification_payload(1, "f", TODO_NOTIFICATION_MAX_ITEMS + 1, Some(&todos));
    assert!(payload.get("todos").is_none());
}

#[test]
fn the_bounds_are_the_published_ones() {
    assert_eq!(TODO_NOTIFICATION_MAX_ITEMS, 32);
    assert_eq!(TODO_NOTIFICATION_MAX_BYTES, 16 * 1024);
}
