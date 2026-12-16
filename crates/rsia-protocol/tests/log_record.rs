#![allow(dead_code, unused_imports)]
use rsia_protocol::methods::{LogRecordParams, validate_params};
use rsia_protocol::{ErrorCode, Level, LogId, LogRecordInput, LogSource, TraceId};

#[test]
fn level_is_a_lowercase_closed_set_in_severity_order() {
    assert_eq!(Level::parse(" WARN "), Some(Level::Warn));
    assert_eq!(Level::parse("verbose"), None);
    assert_eq!(Level::Warn.as_str(), "warn");
    assert!(Level::Trace < Level::Debug && Level::Debug < Level::Info);
    assert!(Level::Info < Level::Warn && Level::Warn < Level::Error);
    assert!(serde_json::from_str::<Level>("\"warn\"").is_ok());
    assert!(serde_json::from_str::<Level>("\"verbose\"").is_err());
}

#[test]
fn log_source_is_a_lowercase_closed_set() {
    assert_eq!(LogSource::parse("MCP"), Some(LogSource::Mcp));
    assert_eq!(LogSource::Mcp.as_str(), "mcp");
    assert_eq!(LogSource::parse("daemon"), None);
}

#[test]
fn absent_optional_fields_are_omitted_and_present_ones_round_trip() {
    let value = serde_json::json!({
        "level": "info",
        "source": "client",
        "category": "client.ui",
        "message": "connected",
        "fields": {"client": "rsia-tui"}
    });
    let input: LogRecordInput = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(input).unwrap(), value);
}

#[test]
fn the_three_log_ids_are_distinct_ulids() {
    assert_ne!(LogId::new(), LogId::new());
    let text = TraceId::new().to_string();
    assert_eq!(TraceId::parse(&text).unwrap().to_string(), text);
}

fn input(category: &str, fields: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"level": "info", "source": "client", "category": category,
                       "message": "x", "fields": fields})
}

#[test]
fn a_batch_of_257_records_is_rejected() {
    let records: Vec<_> = (0..257)
        .map(|_| input("client.ui", serde_json::json!({})))
        .collect();
    let error =
        validate_params::<LogRecordParams>(&serde_json::json!({"records": records})).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidParams);
    assert_eq!(error.details.unwrap()["path"], "params.records");
}

#[test]
fn fields_must_be_an_object_and_category_is_bounded() {
    let error = validate_params::<LogRecordParams>(&serde_json::json!({
        "records": [input("client.ui", serde_json::json!("no"))]
    }))
    .unwrap_err();
    assert_eq!(error.details.unwrap()["path"], "params.records[0].fields");

    let long = "x".repeat(65);
    let error = validate_params::<LogRecordParams>(&serde_json::json!({
        "records": [input(&long, serde_json::json!({}))]
    }))
    .unwrap_err();
    assert_eq!(error.details.unwrap()["path"], "params.records[0].category");
}
