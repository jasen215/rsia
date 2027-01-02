#![allow(dead_code, unused_imports)]
use std::sync::Arc;

use rsia_daemon::DaemonLog;
use rsia_daemon::log::TracingBridge;
use rsia_protocol::{Level, SessionId, TurnId};
use rsia_storage::LevelFilter;
use serde_json::Value;
use tracing::subscriber::with_default;

/// A secret the `rsia.redact.v2` ruleset recognizes.
const SECRET: &str = "sk-live-0123456789abcdef";

fn records_text(dir: &std::path::Path) -> String {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .map(|entry| entry.unwrap().path())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    files.sort();
    files
        .iter()
        .map(|path| std::fs::read_to_string(path).unwrap())
        .collect()
}

fn records(dir: &std::path::Path) -> Vec<Value> {
    records_text(dir)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn ac6_a_category_floor_hides_warn_from_records_but_not_errors() {
    let dir = tempfile::tempdir().unwrap();
    let mut filter = LevelFilter::new(Level::Info);
    let warnings = filter.set_from_categories("rsia_storage::registry::session_create=error");
    assert!(warnings.is_empty(), "{warnings:?}");
    let log = Arc::new(DaemonLog::open_with_filter(dir.path(), Level::Info, filter).unwrap());

    with_default(TracingBridge::new(Arc::clone(&log)), || {
        tracing::warn!(
            target: "rsia_storage::registry::session_create",
            "only errors"
        );
    });
    log.flush();

    let errors = std::fs::read_to_string(log.errors_path()).unwrap();
    assert!(errors.contains("only errors"), "{errors}");
    assert!(records_text(log.records_dir()).is_empty());
}

#[test]
fn ac10_info_and_debug_write_nothing_at_error_level() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(DaemonLog::open_with_level(dir.path(), Level::Error).unwrap());

    with_default(TracingBridge::new(Arc::clone(&log)), || {
        tracing::info!(target: "unit::filtered", "info hidden");
        tracing::debug!(target: "unit::filtered", "debug hidden");
    });
    log.flush();

    assert_eq!(std::fs::read_to_string(log.path()).unwrap(), "");
    assert_eq!(std::fs::read_to_string(log.errors_path()).unwrap(), "");
    assert!(records_text(log.records_dir()).is_empty());
}

#[test]
fn the_two_sinks_filter_independently() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(
        DaemonLog::open_with_filter(dir.path(), Level::Debug, LevelFilter::new(Level::Info))
            .unwrap(),
    );

    with_default(TracingBridge::new(Arc::clone(&log)), || {
        tracing::debug!(target: "unit::debug", "daemon only");
    });
    log.flush();

    let daemon = std::fs::read_to_string(log.path()).unwrap();
    assert!(daemon.contains("daemon only"), "{daemon}");
    assert_eq!(std::fs::read_to_string(log.errors_path()).unwrap(), "");
    assert!(records_text(log.records_dir()).is_empty());
    assert_eq!(log.log_counts().filtered, 1);
}

#[test]
fn ac7_a_secret_in_the_message_and_in_a_field_never_reaches_any_sink() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(DaemonLog::open(dir.path()).unwrap());

    with_default(TracingBridge::new(Arc::clone(&log)), || {
        tracing::warn!(
            target: "unit::redact",
            token = %SECRET,
            "provider echoed {SECRET}"
        );
    });
    log.flush();

    for path in [log.path(), log.errors_path()] {
        let text = std::fs::read_to_string(path).unwrap();
        assert!(!text.contains(SECRET), "{path:?}: {text}");
        assert!(text.contains("redacted"), "{path:?}: {text}");
    }
    let text = records_text(log.records_dir());
    assert!(!text.contains(SECRET), "{text}");
    assert!(text.contains("redacted"), "{text}");
    assert_eq!(records(log.records_dir())[0]["redaction"], "Prefix");
}

#[test]
fn ac13_the_text_line_and_the_record_match_the_goldens() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(DaemonLog::open(dir.path()).unwrap());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let scope = rsia_runtime::log_scope::LogScope {
        conn: Some(4),
        session: Some(SessionId::parse("01M6JXYJ79Q433G8HEEV90TBJM").unwrap()),
        turn: Some(TurnId::parse("01M6JY17QEVRWJPAD5KY7MB068").unwrap()),
    };

    with_default(TracingBridge::new(Arc::clone(&log)), || {
        runtime.block_on(rsia_runtime::log_scope::scoped(scope, async {
            tracing::warn!(
                target: "rsia_storage::registry::session_create",
                error = %"sqlite error: disk I/O error",
                "session row write failed; the header event is authoritative"
            );
        }));
    });
    log.flush();

    let line = std::fs::read_to_string(log.path()).unwrap();
    let (_, rest) = line.split_once(' ').unwrap();
    let normalized = format!("<ts> {}", rest.trim_end());
    assert_eq!(
        normalized,
        include_str!("../fixtures/tracing_bridge.golden.text").trim_end()
    );

    let raw = records_text(log.records_dir());
    let mut value: Value = serde_json::from_str(raw.trim_end()).unwrap();
    value["id"] = Value::from("<ulid>");
    value["ts"] = Value::from(0);
    assert_eq!(
        serde_json::to_string_pretty(&value).unwrap(),
        include_str!("../fixtures/tracing_bridge.golden.json").trim_end()
    );
}
