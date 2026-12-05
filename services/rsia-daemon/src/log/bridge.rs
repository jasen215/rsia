//! The daemon's minimum `tracing` subscriber.
//!
//! It never builds spans: the workspace has no `span!` calls, so a fixed
//! placeholder id satisfies the trait while events keep their target, level,
//! fields, and task-local scope. Every accepted event takes one redaction and
//! reaches the two existing text sinks and the structured record store.

use std::borrow::Cow;
use std::sync::Arc;

use rsia_protocol::{LogSource, MAX_LOG_CATEGORY_BYTES};
use rsia_storage::log_record::LogRecord;

use super::{DaemonLog, LogLevel, LogScope};

/// A subscriber that writes every accepted event to one [`DaemonLog`].
pub struct TracingBridge {
    log: Arc<DaemonLog>,
}

impl TracingBridge {
    /// A bridge that writes every accepted event to `log`.
    pub fn new(log: Arc<DaemonLog>) -> Self {
        Self { log }
    }
}

impl tracing::Subscriber for TracingBridge {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        self.log.accepts(
            map_level(metadata.level()),
            LogSource::Kernel,
            category(metadata.target()).as_ref(),
        )
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let Some(_guard) = enter() else {
            return;
        };
        let metadata = event.metadata();
        let mut visitor = EventVisitor::default();
        event.record(&mut visitor);
        let category = category(metadata.target());
        let message = visitor
            .message
            .unwrap_or_else(|| metadata.name().to_owned());
        let mut record = LogRecord::new(
            map_level(metadata.level()),
            LogSource::Kernel,
            category.as_ref(),
            message,
        );
        record.fields = serde_json::Value::Object(visitor.fields);
        let scope = rsia_runtime::log_scope::current();
        if let Some(session) = scope.session {
            record = record.session(session);
        }
        if let Some(turn) = scope.turn {
            record = record.turn(turn);
        }
        self.log.bridge(scope.into(), record);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Install the bridge as the process-wide subscriber.
///
/// A second install keeps the first subscriber and writes one warning to the
/// log that failed to install; startup continues either way.
pub fn install(log: Arc<DaemonLog>) {
    let bridge = TracingBridge::new(Arc::clone(&log));
    if tracing::subscriber::set_global_default(bridge).is_err() {
        log.warn("tracing bridge skipped reason=global_subscriber_present");
    }
}

impl From<rsia_runtime::log_scope::LogScope> for LogScope {
    fn from(scope: rsia_runtime::log_scope::LogScope) -> Self {
        Self {
            conn: scope.conn,
            session: scope.session,
            turn: scope.turn,
        }
    }
}

/// Map a `tracing` level onto the protocol level with the same name.
fn map_level(level: &tracing::Level) -> LogLevel {
    if *level == tracing::Level::TRACE {
        LogLevel::Trace
    } else if *level == tracing::Level::DEBUG {
        LogLevel::Debug
    } else if *level == tracing::Level::INFO {
        LogLevel::Info
    } else if *level == tracing::Level::WARN {
        LogLevel::Warn
    } else {
        LogLevel::Error
    }
}

/// Borrow a short target; truncate a long one at a UTF-8 boundary.
fn category(target: &str) -> Cow<'_, str> {
    if target.len() <= MAX_LOG_CATEGORY_BYTES {
        Cow::Borrowed(target)
    } else {
        let mut end = MAX_LOG_CATEGORY_BYTES;
        while !target.is_char_boundary(end) {
            end -= 1;
        }
        Cow::Owned(target[..end].to_owned())
    }
}

thread_local! {
    static IN_EVENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Set while one event is being written; a nested event is dropped.
struct Reentry;

fn enter() -> Option<Reentry> {
    IN_EVENT.with(|flag| {
        if flag.replace(true) {
            None
        } else {
            Some(Reentry)
        }
    })
}

impl Drop for Reentry {
    fn drop(&mut self) {
        IN_EVENT.with(|flag| flag.set(false));
    }
}

/// Collects the message separately from the remaining fields.
#[derive(Default)]
struct EventVisitor {
    message: Option<String>,
    fields: serde_json::Map<String, serde_json::Value>,
}

impl EventVisitor {
    fn set(&mut self, field: &tracing::field::Field, value: serde_json::Value) {
        if field.name() == "message" {
            self.message = Some(match value {
                serde_json::Value::String(text) => text,
                other => other.to_string(),
            });
        } else {
            self.fields.insert(field.name().to_owned(), value);
        }
    }
}

impl tracing::field::Visit for EventVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.set(field, value.into());
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.set(field, value.into());
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.set(field, value.into());
    }

    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        self.set(field, value.into());
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.set(field, value.into());
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.set(field, format!("{value:?}").into());
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::sync::Arc;

    use rsia_protocol::{SessionId, TurnId};
    use serde_json::Value;
    use tracing::subscriber::with_default;

    use super::{TracingBridge, category, enter};
    use crate::log::{DaemonLog, LogLevel};

    // This module relies on nextest's process isolation: callsite interest is
    // process-global, so concurrent dispatchers in one test process can hide
    // each other's events.

    fn open() -> (tempfile::TempDir, Arc<DaemonLog>) {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open_with_level(dir.path(), LogLevel::Trace).unwrap();
        (dir, Arc::new(log))
    }

    fn text(log: &DaemonLog) -> String {
        std::fs::read_to_string(log.path()).unwrap()
    }

    fn records(log: &DaemonLog) -> Vec<Value> {
        let mut files: Vec<_> = std::fs::read_dir(log.records_dir())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        files.sort();
        files
            .iter()
            .flat_map(|path| {
                std::fs::read_to_string(path)
                    .unwrap()
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect::<Vec<Value>>()
            })
            .collect()
    }

    #[test]
    fn all_five_levels_reach_both_sinks() {
        let (_dir, log) = open();
        with_default(TracingBridge::new(Arc::clone(&log)), || {
            tracing::trace!(target: "unit::levels", "x");
            tracing::debug!(target: "unit::levels", "x");
            tracing::info!(target: "unit::levels", "x");
            tracing::warn!(target: "unit::levels", "x");
            tracing::error!(target: "unit::levels", "x");
        });
        log.flush();
        let levels: Vec<_> = text(&log)
            .lines()
            .map(|line| line.split(' ').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(levels, ["trace", "debug", "info", "warn", "error"]);
        let levels: Vec<_> = records(&log)
            .iter()
            .map(|record| record["level"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(levels, ["trace", "debug", "info", "warn", "error"]);
    }

    #[test]
    fn message_and_fields_are_split_correctly() {
        let (_dir, log) = open();
        with_default(TracingBridge::new(Arc::clone(&log)), || {
            tracing::warn!(target: "unit::fields", error = %"boom", count = 3, "x");
        });
        log.flush();
        let record = &records(&log)[0];
        assert_eq!(record["message"], "x");
        assert_eq!(record["fields"]["count"], 3);
        assert_eq!(record["fields"]["error"], "boom");
        assert!(record["fields"].get("message").is_none());
    }

    #[test]
    fn a_numeric_message_field_becomes_the_message() {
        let (_dir, log) = open();
        with_default(TracingBridge::new(Arc::clone(&log)), || {
            tracing::warn!(target: "unit::numeric_message", message = 3);
        });
        log.flush();
        let record = &records(&log)[0];
        assert_eq!(record["message"], "3");
        assert!(record["fields"].get("message").is_none());
    }

    #[test]
    fn an_event_without_a_message_uses_its_metadata_name() {
        let (_dir, log) = open();
        with_default(TracingBridge::new(Arc::clone(&log)), || {
            tracing::event!(target: "unit::noname", tracing::Level::INFO, {});
        });
        log.flush();
        let message = records(&log)[0]["message"].as_str().unwrap().to_owned();
        assert!(message.starts_with("event "), "{message}");
    }

    #[test]
    fn the_record_source_is_kernel_and_the_category_is_the_bounded_target() {
        let (_dir, log) = open();
        with_default(TracingBridge::new(Arc::clone(&log)), || {
            tracing::warn!(target: "unit::category", "x");
        });
        log.flush();
        let record = &records(&log)[0];
        assert_eq!(record["source"], "kernel");
        assert_eq!(record["category"], "unit::category");

        assert!(matches!(category("unit::category"), Cow::Borrowed(_)));
        let long = "é".repeat(40);
        let bounded = category(&long);
        assert!(bounded.len() <= 64, "{}", bounded.len());
        assert!(bounded.is_char_boundary(bounded.len()));
        assert!(matches!(bounded, Cow::Owned(_)));
    }

    #[test]
    fn a_scoped_event_uses_the_scope_token() {
        let (_dir, log) = open();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let session = SessionId::new();
        let turn = TurnId::new();
        let scope = rsia_runtime::log_scope::LogScope {
            conn: Some(4),
            session: Some(session),
            turn: Some(turn),
        };
        with_default(TracingBridge::new(Arc::clone(&log)), || {
            runtime.block_on(rsia_runtime::log_scope::scoped(scope, async {
                tracing::warn!(target: "unit::scope", "scoped");
            }));
        });
        log.flush();
        let line = text(&log);
        let scope_token = line.lines().next().unwrap().split(' ').nth(2).unwrap();
        assert_eq!(scope_token, format!("conn=4,session={session},turn={turn}"));
        let record = &records(&log)[0];
        assert_eq!(record["session_id"], session.to_string());
        assert_eq!(record["turn_id"], turn.to_string());
    }

    #[test]
    fn a_second_reentry_is_dropped() {
        let first = enter().expect("the first event enters");
        assert!(enter().is_none());
        drop(first);
        assert!(enter().is_some());
    }

    #[test]
    fn a_bridged_newline_stays_on_one_line() {
        let (_dir, log) = open();
        with_default(TracingBridge::new(Arc::clone(&log)), || {
            tracing::warn!(target: "unit::newline", "a\nb");
        });
        log.flush();
        let text = text(&log);
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains("a\\nb"), "{text}");
    }

    #[test]
    fn a_multibyte_target_truncates_on_a_char_boundary() {
        let long = "é".repeat(40);
        let bounded = category(&long);
        assert!(bounded.len() <= 64, "{}", bounded.len());
        assert!(bounded.is_char_boundary(bounded.len()));
    }

    #[test]
    fn an_event_without_a_scope_uses_a_dash() {
        let (_dir, log) = open();
        with_default(TracingBridge::new(Arc::clone(&log)), || {
            tracing::info!(target: "unit::noscope", "plain");
        });
        log.flush();
        let line = text(&log);
        let scope_token = line.lines().next().unwrap().split(' ').nth(2).unwrap();
        assert_eq!(scope_token, "-");
        let record = &records(&log)[0];
        assert!(record.get("session_id").is_none());
        assert!(record.get("turn_id").is_none());
    }

    #[test]
    fn a_short_scope_is_borrowed_without_allocating() {
        let short = "unit::borrowed";
        let bounded = category(short);
        assert_eq!(bounded, short);
        assert!(matches!(bounded, Cow::Borrowed(_)));
    }
}
