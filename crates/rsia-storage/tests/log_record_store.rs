#![allow(dead_code, unused_imports)]
use std::path::{Path, PathBuf};

use rsia_core::{RedactionMode, RedactionPolicy, SourceKind};
use rsia_protocol::{Level, LogSource, MAX_LOG_MESSAGE_BYTES, Timestamp};
use rsia_storage::log_record::{LevelFilter, LogRecord, LogStore};
use serde_json::{Value, json};

const SECRET: &str = "sk-live-0123456789abcdef";

fn ts() -> Timestamp {
    Timestamp::from_millis(1_793_232_000_000)
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "jsonl"))
        .collect();
    paths.sort();
    paths
}

fn read_all(dir: &Path) -> String {
    files(dir)
        .iter()
        .map(|path| std::fs::read_to_string(path).unwrap())
        .collect()
}

fn records(dir: &Path) -> Vec<Value> {
    read_all(dir)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn jsonl_files(dir: &Path) -> usize {
    files(dir).len()
}

#[test]
fn a_rule_shaped_secret_is_replaced_and_marked() {
    let dir = tempfile::tempdir().unwrap();
    let store = LogStore::open(dir.path(), LevelFilter::new(Level::Trace)).unwrap();
    store.record(LogRecord::at(
        ts(),
        Level::Info,
        LogSource::Client,
        "client.ui",
        format!("token {SECRET}"),
    ));
    store.flush();
    let text = read_all(dir.path());
    assert!(!text.contains(SECRET), "{text}");
    assert!(text.contains("[[redacted:"), "{text}");
    assert_eq!(records(dir.path())[0]["redaction"], "Prefix");
}

#[test]
fn nested_field_strings_are_redacted_too() {
    let dir = tempfile::tempdir().unwrap();
    let store = LogStore::open(dir.path(), LevelFilter::new(Level::Trace)).unwrap();
    let mut record = LogRecord::at(
        ts(),
        Level::Info,
        LogSource::Client,
        "client.ui",
        "connected",
    );
    record.fields = json!({"nested": {"token": SECRET}});
    store.record(record);
    store.flush();
    let text = read_all(dir.path());
    assert!(!text.contains(SECRET), "{text}");
    assert!(text.contains("[[redacted:"), "{text}");
    assert_eq!(records(dir.path())[0]["redaction"], "Prefix");
}

#[test]
fn an_oversized_message_and_fields_are_truncated_and_marked() {
    let dir = tempfile::tempdir().unwrap();
    let store = LogStore::open(dir.path(), LevelFilter::new(Level::Trace)).unwrap();
    store.record(LogRecord::at(
        ts(),
        Level::Info,
        LogSource::Client,
        "client.ui",
        "x".repeat(20_000),
    ));
    let mut record = LogRecord::at(ts(), Level::Info, LogSource::Client, "client.ui", "second");
    record.fields = json!({"big": "x".repeat(20_000)});
    store.record(record);
    store.flush();
    let records = records(dir.path());
    let message = records[0]["message"].as_str().unwrap();
    assert!(message.ends_with(" ...truncated"), "{}", message.len());
    assert!(
        message.len() <= MAX_LOG_MESSAGE_BYTES + " ...truncated".len(),
        "{}",
        message.len()
    );
    assert_eq!(records[1]["fields"]["truncated"], true);
    assert!(records[1]["fields"]["bytes"].as_u64().unwrap() > 8192);
}

#[test]
fn trace_is_not_written_by_default_and_a_source_floor_enables_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = LogStore::open(dir.path(), LevelFilter::new(Level::Info)).unwrap();
    store.record(LogRecord::at(
        ts(),
        Level::Trace,
        LogSource::Client,
        "client.ui",
        "trace",
    ));
    store.flush();
    assert_eq!(jsonl_files(dir.path()), 0);
    assert_eq!(store.counts().filtered, 1);

    let enabled = tempfile::tempdir().unwrap();
    let filter = LevelFilter::new(Level::Info).with_source(LogSource::Client, Level::Trace);
    let store = LogStore::open(enabled.path(), filter).unwrap();
    store.record(LogRecord::at(
        ts(),
        Level::Trace,
        LogSource::Client,
        "client.ui",
        "trace",
    ));
    store.flush();
    assert_eq!(jsonl_files(enabled.path()), 1);
    assert_eq!(records(enabled.path())[0]["level"], "trace");
}

#[test]
fn a_newline_stays_inside_one_jsonl_line() {
    let dir = tempfile::tempdir().unwrap();
    let store = LogStore::open(dir.path(), LevelFilter::new(Level::Trace)).unwrap();
    store.record(LogRecord::at(
        ts(),
        Level::Info,
        LogSource::Client,
        "client.ui",
        "a\nb",
    ));
    store.flush();
    let text = read_all(dir.path());
    assert_eq!(text.lines().count(), 1, "{text:?}");
    let record: Value = serde_json::from_str(text.trim_end()).unwrap();
    assert_eq!(record["message"], "a\nb");
}

#[test]
fn a_redaction_failure_drops_the_record_and_keeps_no_original() {
    let dir = tempfile::tempdir().unwrap();
    let policy = RedactionPolicy {
        ruleset: "bad".to_owned(),
        version: "1".to_owned(),
        mode: RedactionMode::Sentinel,
        source: SourceKind::Structured,
        allowlist: Vec::new(),
    };
    let store =
        LogStore::open_with_policy(dir.path(), LevelFilter::new(Level::Trace), policy).unwrap();
    store.record(LogRecord::at(
        ts(),
        Level::Info,
        LogSource::Client,
        "client.ui",
        format!("token {SECRET}"),
    ));
    store.flush();
    assert_eq!(jsonl_files(dir.path()), 0);
    assert!(!read_all(dir.path()).contains(SECRET));
    assert_eq!(store.counts().redaction_failed, 1);
}

#[test]
fn allows_level_matches_allows_for_the_same_record() {
    let filter = LevelFilter::new(Level::Info).with_category("client.ui", Level::Error);
    let record = LogRecord::at(ts(), Level::Warn, LogSource::Client, "client.ui", "x");
    assert!(!filter.allows_level(record.level, record.source, &record.category));
    assert_eq!(
        filter.allows_level(record.level, record.source, &record.category),
        filter.allows(&record)
    );
    assert!(filter.allows_level(Level::Error, LogSource::Client, "client.ui"));
}

#[test]
fn record_for_bridge_returns_a_redacted_record_when_the_filter_rejects_it() {
    let dir = tempfile::tempdir().unwrap();
    let filter = LevelFilter::new(Level::Info).with_category("client.ui", Level::Error);
    let store = LogStore::open(dir.path(), filter).unwrap();
    let record = LogRecord::at(
        ts(),
        Level::Warn,
        LogSource::Client,
        "client.ui",
        format!("token {SECRET}"),
    );
    let returned = store.record_for_bridge(record).expect("a redacted record");
    store.flush();
    assert_eq!(returned.level, Level::Warn);
    assert!(!returned.message.contains(SECRET), "{}", returned.message);
    assert_eq!(jsonl_files(dir.path()), 0);
    assert_eq!(store.counts().filtered, 1);
}

#[test]
fn record_for_bridge_returns_none_when_redaction_fails() {
    let dir = tempfile::tempdir().unwrap();
    let policy = RedactionPolicy {
        ruleset: "bad".to_owned(),
        version: "1".to_owned(),
        mode: RedactionMode::Sentinel,
        source: SourceKind::Structured,
        allowlist: Vec::new(),
    };
    let store =
        LogStore::open_with_policy(dir.path(), LevelFilter::new(Level::Trace), policy).unwrap();
    let record = LogRecord::at(
        ts(),
        Level::Info,
        LogSource::Client,
        "client.ui",
        format!("token {SECRET}"),
    );
    assert!(store.record_for_bridge(record).is_none());
    assert_eq!(store.counts().redaction_failed, 1);
}

#[test]
fn record_still_filters_before_it_redacts() {
    let dir = tempfile::tempdir().unwrap();
    let store = LogStore::open(dir.path(), LevelFilter::new(Level::Info)).unwrap();
    store.record(LogRecord::at(
        ts(),
        Level::Trace,
        LogSource::Client,
        "client.ui",
        format!("token {SECRET}"),
    ));
    store.flush();
    assert_eq!(jsonl_files(dir.path()), 0);
    assert_eq!(store.counts().filtered, 1);
    assert_eq!(store.counts().redaction_failed, 0);
}
