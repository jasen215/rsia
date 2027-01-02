#![allow(dead_code, unused_imports)]
use rsia_protocol::{Level, LogRecordInput, LogSource, Timestamp};
use rsia_storage::log_record::{LevelFilter, LogRecord};
use serde_json::json;

fn rec(level: Level, source: LogSource, category: &str) -> LogRecord {
    LogRecord::at(
        Timestamp::from_millis(0),
        level,
        source,
        category,
        "message",
    )
}

#[test]
fn a_record_serializes_the_spec_fields_and_omits_absent_optionals() {
    let record = LogRecord::at(
        Timestamp::from_millis(1_793_232_000_000),
        Level::Info,
        LogSource::Client,
        "client.ui",
        "connected",
    );
    let value = serde_json::to_value(&record).unwrap();
    let mut keys: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    // serde_json's default Map is a BTreeMap, so keys are alphabetical. Every
    // optional field is omitted when it is None.
    assert_eq!(
        keys,
        [
            "category", "fields", "id", "level", "message", "source", "ts"
        ]
    );
    assert_eq!(value["level"], "info");
    assert_eq!(value["source"], "client");
    assert_eq!(value["fields"], json!({}));
    for omitted in ["session_id", "turn_id", "trace_id", "span_id", "redaction"] {
        assert!(value.get(omitted).is_none(), "{omitted} must be omitted");
    }
}

#[test]
fn an_input_becomes_a_record_with_an_object_fields_value() {
    let input: LogRecordInput = serde_json::from_value(json!({
        "level": "warn", "source": "client", "category": "client.ui", "message": "x"
    }))
    .unwrap();
    let record = LogRecord::from(input);
    assert_eq!(record.level, Level::Warn);
    assert_eq!(record.fields, json!({}));
}

#[test]
fn default_filter_keeps_info_and_hides_trace_and_debug() {
    let mut filter = LevelFilter::new(Level::Info);
    assert!(!filter.allows(&rec(Level::Trace, LogSource::Kernel, "x")));
    assert!(!filter.allows(&rec(Level::Debug, LogSource::Kernel, "x")));
    assert!(filter.allows(&rec(Level::Info, LogSource::Kernel, "x")));
    filter = filter.with_source(LogSource::Provider, Level::Debug);
    assert!(filter.allows(&rec(Level::Debug, LogSource::Provider, "x")));
    assert!(!filter.allows(&rec(Level::Debug, LogSource::Client, "x")));
    filter = filter.with_category("turn", Level::Trace);
    assert!(filter.allows(&rec(Level::Trace, LogSource::Client, "turn")));
    assert!(filter.allows(&rec(Level::Error, LogSource::Client, "turn")));
}

#[test]
fn env_specs_report_invalid_entries_without_changing_the_filter() {
    let mut filter = LevelFilter::new(Level::Info);
    let warnings = filter.set_from_sources("provider=debug, nope=debug, client=bogus");
    assert_eq!(warnings.len(), 2);
    assert_eq!(filter.effective(LogSource::Provider, "x"), Level::Debug);
    assert_eq!(filter.effective(LogSource::Client, "x"), Level::Info);
    let warnings = filter.set_from_categories("turn=debug,=info");
    assert_eq!(warnings.len(), 1);
    assert_eq!(filter.effective(LogSource::Client, "turn"), Level::Debug);
}
