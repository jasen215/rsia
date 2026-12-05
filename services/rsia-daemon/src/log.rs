//! The daemon's two operational log files.
//!
//! `daemon.log` holds lines at or above the resolved minimum level, and
//! `errors.log` holds warn and error lines regardless of that minimum. Lines
//! are formatted once and handed to a background writer; a write failure is
//! dropped: a full disk must not turn a served request into an error.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use rsia_protocol::{LogSource, SessionId, TurnId};
use rsia_provider::secret::SecretScrubber;
use rsia_storage::log_record::{LOG_RECORDS_DIR, LevelFilter, LogCounts, LogRecord, LogStore};

use crate::sync::lock;
use writer::{Targets, Writer};

/// The maximum number of bytes of one log line's text field.
pub const LOG_TEXT_MAX_BYTES: usize = 8192;

/// The current-file name of the filtered sink.
pub(crate) const DAEMON_LOG_FILE: &str = "daemon.log";

/// The current-file name of the warn-and-error sink.
pub(crate) const ERRORS_LOG_FILE: &str = "errors.log";

/// The optional identifiers that prefix a log line's text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogScope {
    /// The connection that produced the line.
    pub conn: Option<u64>,
    /// The session that produced the line.
    pub session: Option<SessionId>,
    /// The turn that produced the line.
    pub turn: Option<TurnId>,
}

mod bridge;
mod drop;
mod format;
mod writer;

pub use bridge::{TracingBridge, install};
pub(crate) use drop::{DropCounter, DropKey};

/// The severity written as the first field after the timestamp.
///
/// This is the protocol `Level`, so the text log and structured records share
/// one ordering and one set of names.
pub use rsia_protocol::Level as LogLevel;

/// Resolve `RSIA_LOG_LEVEL`: an absent or empty value is `info`, a valid name
/// is itself, and anything else falls back to `info` with a warning to write.
#[must_use]
pub fn level_from_env(value: Option<&str>) -> (LogLevel, Option<String>) {
    match value.map(str::trim).filter(|value| !value.is_empty()) {
        None => (LogLevel::Info, None),
        Some(value) => match LogLevel::parse(value) {
            Some(level) => (level, None),
            None => (
                LogLevel::Info,
                Some(format!(
                    "rsia log level invalid value={value} fallback=info"
                )),
            ),
        },
    }
}

/// Resolve the minimum level in the order `--log-level` > environment > `info`.
///
/// A command-line value suppresses the environment entirely, including its
/// fallback warning: the operator named the level, so nothing inherited can
/// override or complain.
#[must_use]
pub fn resolve_level(cli: Option<LogLevel>, env: Option<&str>) -> (LogLevel, Option<String>) {
    match cli {
        Some(level) => (level, None),
        None => level_from_env(env),
    }
}

/// The daemon log, created owner-readable and written as timestamped lines.
pub struct DaemonLog {
    path: PathBuf,
    errors_path: PathBuf,
    min_level: LogLevel,
    writer: Writer,
    structured: LogStore,
    drops: Mutex<Vec<Weak<DropCounter>>>,
}

impl DaemonLog {
    /// Open both log files under `logs_dir` at the default `info` minimum.
    pub fn open(logs_dir: &Path) -> io::Result<Self> {
        Self::open_with_level(logs_dir, LogLevel::Info)
    }

    /// Open both log files under `logs_dir`, creating the directory if needed.
    pub fn open_with_level(logs_dir: &Path, min_level: LogLevel) -> io::Result<Self> {
        Self::open_with_filter(logs_dir, min_level, LevelFilter::new(min_level))
    }

    /// Open both log files and the structured record store.
    ///
    /// `min_level` filters the text sinks; `filter` is the structured log's
    /// default floor plus any per-source or per-category overrides.
    pub fn open_with_filter(
        logs_dir: &Path,
        min_level: LogLevel,
        filter: LevelFilter,
    ) -> io::Result<Self> {
        Ok(Self {
            path: logs_dir.join(DAEMON_LOG_FILE),
            errors_path: logs_dir.join(ERRORS_LOG_FILE),
            min_level,
            writer: Writer::files(logs_dir)?,
            structured: LogStore::open(&logs_dir.join(LOG_RECORDS_DIR), filter)?,
            drops: Mutex::new(Vec::new()),
        })
    }

    /// The minimum level this log writes.
    #[must_use]
    pub fn level(&self) -> LogLevel {
        self.min_level
    }

    /// Whether a `debug` line would reach any sink.
    ///
    /// Callers on a hot path can use this to skip building the message.
    #[must_use]
    pub fn debug_enabled(&self) -> bool {
        LogLevel::Debug >= self.min_level
    }

    /// Whether either text sink or the structured sink accepts an event.
    ///
    /// The text minimum level only controls `daemon.log`; `errors.log` always
    /// takes warn and above, and the structured filter is independent.
    #[must_use]
    pub fn accepts(&self, level: LogLevel, source: LogSource, category: &str) -> bool {
        let targets = self.targets(level);
        targets.daemon || targets.errors || self.structured.allows_level(level, source, category)
    }

    /// Append one bridged event: one redaction, then one text line.
    ///
    /// The structured record is enqueued by `record_for_bridge`; the text line
    /// uses the redacted and bounded record that call returns.
    pub(crate) fn bridge(&self, scope: LogScope, record: LogRecord) {
        let Some(record) = self.structured.record_for_bridge(record) else {
            return;
        };
        let targets = self.targets(record.level);
        if targets.daemon || targets.errors {
            self.write(record.level, scope, &format::bridge_text(&record));
        }
    }

    /// Append one `info` line, prefixed with Unix milliseconds.
    pub fn line(&self, text: &str) {
        self.info(text);
    }

    /// Append one `info` line.
    pub fn info(&self, text: &str) {
        self.write(LogLevel::Info, LogScope::default(), text);
    }

    /// Append one `debug` line.
    pub fn debug(&self, text: &str) {
        self.write(LogLevel::Debug, LogScope::default(), text);
    }

    /// Append one `warn` line.
    pub fn warn(&self, text: &str) {
        self.write(LogLevel::Warn, LogScope::default(), text);
    }

    /// Append one `error` line.
    pub fn error(&self, text: &str) {
        self.write(LogLevel::Error, LogScope::default(), text);
    }

    /// Append one `info` line after removing every registered secret and
    /// applying the redaction ruleset.
    pub fn line_scrubbed(&self, scrubber: &SecretScrubber, text: &str) {
        self.scrubbed(LogLevel::Info, scrubber, text);
    }

    /// Scrub first, then apply the level filter and append.
    ///
    /// Redaction runs even for a line the filter will drop, so no path can
    /// observe or write an unscrubbed secret.
    pub fn scrubbed(&self, level: LogLevel, scrubber: &SecretScrubber, text: &str) {
        self.write(level, LogScope::default(), &scrubber.scrub(text));
    }

    /// A view of this log that stamps every line with `scope`.
    #[must_use]
    pub fn scoped(&self, scope: LogScope) -> ScopedLog<'_> {
        ScopedLog { log: self, scope }
    }

    /// Block until every line and record enqueued before this call is on disk.
    pub fn flush(&self) {
        self.structured.flush();
        self.writer.flush();
    }

    /// Emit one structured record.
    pub fn record(&self, record: LogRecord) {
        self.structured.record(record);
    }

    /// Build and emit one structured record with no extra fields.
    pub fn emit(
        &self,
        level: LogLevel,
        source: LogSource,
        category: &str,
        message: impl Into<String>,
    ) {
        self.structured.emit(level, source, category, message);
    }

    /// The directory the structured records are written to.
    #[must_use]
    pub fn records_dir(&self) -> &Path {
        self.structured.records_dir()
    }

    /// A snapshot of the structured log's counters.
    #[must_use]
    pub fn log_counts(&self) -> LogCounts {
        self.structured.counts()
    }

    /// Drain the queue, write the drop summary, and stop the writer thread.
    ///
    /// The process ends through `std::process::exit`, which runs no
    /// destructors, so shutdown is explicit. Later writes are counted as
    /// dropped.
    pub fn shutdown(&self) {
        self.structured.shutdown();
        let counters: Vec<Arc<DropCounter>> = {
            let mut registered = lock(&self.drops);
            registered.retain(|counter| counter.strong_count() > 0);
            registered.iter().filter_map(Weak::upgrade).collect()
        };
        for counter in counters {
            counter.flush_all(self);
        }
        self.writer.shutdown();
    }

    /// Arrange for `counter` to be flushed when this log shuts down.
    pub(crate) fn register_drops(&self, counter: &Arc<DropCounter>) {
        lock(&self.drops).push(Arc::downgrade(counter));
    }

    /// Which text sinks accept one level.
    fn targets(&self, level: LogLevel) -> Targets {
        Targets {
            daemon: level >= self.min_level,
            errors: level >= LogLevel::Warn,
        }
    }

    /// Append one line at `level` to each sink that accepts it.
    fn write(&self, level: LogLevel, scope: LogScope, text: &str) {
        let targets = self.targets(level);
        if !targets.daemon && !targets.errors {
            return;
        }
        let text = format::sanitize(text);
        let stamp = unix_millis();
        let line = format::format_line(stamp, level, scope, &text);
        self.writer.enqueue(line, targets);
    }

    /// The path this log writes to.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The path of the error-only sink.
    pub fn errors_path(&self) -> &Path {
        &self.errors_path
    }
}

/// A [`DaemonLog`] that prefixes every line with a fixed scope.
pub struct ScopedLog<'a> {
    log: &'a DaemonLog,
    scope: LogScope,
}

impl ScopedLog<'_> {
    /// Append one `info` line.
    pub fn info(&self, text: &str) {
        self.log.write(LogLevel::Info, self.scope, text);
    }

    /// Append one `debug` line.
    pub fn debug(&self, text: &str) {
        self.log.write(LogLevel::Debug, self.scope, text);
    }

    /// Append one `warn` line.
    pub fn warn(&self, text: &str) {
        self.log.write(LogLevel::Warn, self.scope, text);
    }

    /// Append one `error` line.
    pub fn error(&self, text: &str) {
        self.log.write(LogLevel::Error, self.scope, text);
    }

    /// Scrub first, then append at `level`.
    pub fn scrubbed(&self, level: LogLevel, scrubber: &SecretScrubber, text: &str) {
        self.log.write(level, self.scope, &scrubber.scrub(text));
    }
}

pub(crate) fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use rsia_extension::SecretValue;
    use rsia_protocol::{LogSource, TurnId};
    use rsia_provider::secret::SecretScrubber;
    use rsia_storage::log_record::{LevelFilter, LogRecord};

    use super::{DaemonLog, LogLevel, LogScope, level_from_env, resolve_level};

    #[test]
    fn a_structured_record_lands_in_the_records_directory() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        log.emit(
            LogLevel::Info,
            LogSource::Kernel,
            "daemon.startup",
            "prepared",
        );
        log.flush();
        let text = std::fs::read_dir(log.records_dir())
            .unwrap()
            .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect::<String>();
        assert!(text.contains("\"source\":\"kernel\""), "{text}");
        assert!(text.contains("\"category\":\"daemon.startup\""), "{text}");
    }

    #[test]
    fn a_registered_secret_never_reaches_the_log_file() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        let scrubber = SecretScrubber::new();
        scrubber.register(&SecretValue::new("sk-live-123"));
        log.line_scrubbed(&scrubber, "provider echoed sk-live-123");
        log.flush();
        let text = std::fs::read_to_string(log.path()).unwrap();
        assert!(text.contains("[REDACTED:secret]"), "{text}");
        assert!(!text.contains("sk-live-123"), "{text}");
    }

    #[test]
    fn a_warn_line_carries_its_level_token() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        log.warn("turn notification dropped method=message.delta");
        log.flush();
        let text = std::fs::read_to_string(log.path()).unwrap();
        let line = text.lines().next().expect("one line");
        let mut parts = line.splitn(4, ' ');
        assert!(parts.next().unwrap().parse::<u128>().is_ok(), "{line}");
        assert_eq!(parts.next(), Some("warn"), "{line}");
        assert_eq!(parts.next(), Some("-"), "{line}");
        assert_eq!(
            parts.next(),
            Some("turn notification dropped method=message.delta")
        );
    }

    #[test]
    fn info_filter_hides_debug_and_keeps_info() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        assert_eq!(log.level(), LogLevel::Info);
        log.debug("connection 1 opened");
        log.info("daemon stopped");
        log.flush();
        let text = std::fs::read_to_string(log.path()).unwrap();
        assert!(!text.contains("connection 1 opened"), "{text}");
        assert!(text.contains("info - daemon stopped"), "{text}");
    }

    #[test]
    fn warn_filter_hides_info_and_keeps_warn() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open_with_level(dir.path(), LogLevel::Warn).unwrap();
        log.info("daemon stopped");
        log.warn("no provider configured;");
        log.flush();
        let text = std::fs::read_to_string(log.path()).unwrap();
        assert!(!text.contains("daemon stopped"), "{text}");
        assert!(text.contains("warn - no provider configured;"), "{text}");
    }

    #[test]
    fn the_errors_sink_ignores_the_min_level() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open_with_level(dir.path(), LogLevel::Error).unwrap();
        log.info("hidden info");
        log.warn("still an error file line");
        log.flush();
        let daemon = std::fs::read_to_string(log.path()).unwrap();
        let errors = std::fs::read_to_string(log.errors_path()).unwrap();
        assert!(!daemon.contains("hidden info"), "{daemon}");
        assert!(!daemon.contains("still an error file line"), "{daemon}");
        assert!(!errors.contains("hidden info"), "{errors}");
        assert!(
            errors.contains("warn - still an error file line"),
            "{errors}"
        );
    }

    #[test]
    fn the_errors_sink_holds_only_warn_and_error() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        log.info("ordinary info");
        log.warn("a warning");
        log.flush();
        let errors = std::fs::read_to_string(log.errors_path()).unwrap();
        assert!(!errors.contains("ordinary info"), "{errors}");
        assert!(errors.contains("warn - a warning"), "{errors}");
    }

    #[test]
    fn shutdown_flushes_every_line_and_each_file_ends_with_a_newline() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        let daemon_path = log.path().to_path_buf();
        let errors_path = log.errors_path().to_path_buf();
        for index in 0..500 {
            log.info(&format!("line {index}"));
        }
        log.warn("last warning");
        drop(log);
        let daemon = std::fs::read_to_string(&daemon_path).unwrap();
        let errors = std::fs::read_to_string(&errors_path).unwrap();
        assert_eq!(daemon.lines().count(), 501, "{}", daemon.lines().count());
        assert!(daemon.ends_with('\n'), "{daemon:?}");
        assert_eq!(errors.lines().count(), 1);
        assert!(errors.ends_with('\n'), "{errors:?}");
    }

    #[test]
    fn shutdown_persists_every_queued_line_without_dropping_the_handle() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        let daemon_path = log.path().to_path_buf();
        let errors_path = log.errors_path().to_path_buf();
        for index in 0..500 {
            log.info(&format!("shutdown line {index}"));
        }
        log.warn("shutdown warning");
        log.shutdown();
        let daemon = std::fs::read_to_string(&daemon_path).unwrap();
        let errors = std::fs::read_to_string(&errors_path).unwrap();
        assert_eq!(daemon.lines().count(), 501, "{}", daemon.lines().count());
        assert!(daemon.ends_with('\n'), "{daemon:?}");
        assert_eq!(errors.lines().count(), 1);
        assert!(errors.ends_with('\n'), "{errors:?}");
    }

    #[test]
    fn a_scoped_line_uses_the_scope_token() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        let turn = TurnId::new();
        log.scoped(LogScope {
            conn: Some(4),
            session: None,
            turn: Some(turn),
        })
        .warn("dropped");
        log.flush();
        let text = std::fs::read_to_string(log.path()).unwrap();
        assert!(
            text.contains(&format!("warn conn=4,turn={turn} dropped")),
            "{text}"
        );
    }

    #[test]
    fn an_invalid_env_value_falls_back_to_info_with_a_reason() {
        let (level, reason) = level_from_env(Some("verbose"));
        assert_eq!(level, LogLevel::Info);
        assert_eq!(
            reason.as_deref(),
            Some("rsia log level invalid value=verbose fallback=info")
        );
    }

    #[test]
    fn env_values_are_case_insensitive_and_trimmed() {
        assert_eq!(level_from_env(Some(" DeBuG ")).0, LogLevel::Debug);
        assert_eq!(level_from_env(Some("")).0, LogLevel::Info);
        assert_eq!(level_from_env(None).0, LogLevel::Info);
    }

    #[test]
    fn cli_level_wins_over_env_and_suppresses_fallback() {
        assert_eq!(
            resolve_level(Some(LogLevel::Debug), Some("error")),
            (LogLevel::Debug, None)
        );
        assert_eq!(
            resolve_level(Some(LogLevel::Warn), Some("verbose")),
            (LogLevel::Warn, None)
        );
    }

    #[test]
    fn absent_cli_level_uses_env() {
        assert_eq!(resolve_level(None, Some("debug")), (LogLevel::Debug, None));
        assert_eq!(resolve_level(None, Some("verbose")).0, LogLevel::Info);
        assert_eq!(resolve_level(None, None), (LogLevel::Info, None));
    }

    #[test]
    fn a_registered_secret_never_reaches_the_log_file_at_every_level() {
        for level in [LogLevel::Error, LogLevel::Warn, LogLevel::Info] {
            let dir = tempfile::tempdir().unwrap();
            let log = DaemonLog::open_with_level(dir.path(), level).unwrap();
            let scrubber = SecretScrubber::new();
            scrubber.register(&SecretValue::new("sk-live-123"));
            log.scrubbed(level, &scrubber, "provider echoed sk-live-123");
            log.flush();
            for path in [log.path(), log.errors_path()] {
                let text = std::fs::read_to_string(path).unwrap_or_default();
                assert!(!text.contains("sk-live-123"), "{level:?} {path:?}: {text}");
            }
            let daemon = std::fs::read_to_string(log.path()).unwrap();
            assert!(daemon.contains("[REDACTED:secret]"), "{level:?}: {daemon}");
            if level >= LogLevel::Warn {
                let errors = std::fs::read_to_string(log.errors_path()).unwrap();
                assert!(errors.contains("[REDACTED:secret]"), "{level:?}: {errors}");
            }
        }
    }

    #[test]
    fn accepts_answers_for_both_text_sinks_and_the_structured_filter() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        assert!(log.accepts(LogLevel::Info, LogSource::Kernel, "a"));
        assert!(!log.accepts(LogLevel::Debug, LogSource::Kernel, "a"));
        assert!(log.accepts(LogLevel::Warn, LogSource::Kernel, "a"));

        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open_with_level(dir.path(), LogLevel::Error).unwrap();
        assert!(!log.accepts(LogLevel::Info, LogSource::Kernel, "a"));
        assert!(log.accepts(LogLevel::Warn, LogSource::Kernel, "a"));

        let dir = tempfile::tempdir().unwrap();
        let filter = LevelFilter::new(LogLevel::Info).with_category("a", LogLevel::Debug);
        let log = DaemonLog::open_with_filter(dir.path(), LogLevel::Error, filter).unwrap();
        assert!(log.accepts(LogLevel::Debug, LogSource::Kernel, "a"));
        assert!(!log.accepts(LogLevel::Debug, LogSource::Kernel, "b"));
    }

    #[test]
    fn bridge_writes_the_text_line_and_the_structured_record() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        let mut record =
            LogRecord::new(LogLevel::Warn, LogSource::Kernel, "test::bridge", "message");
        record.fields = serde_json::json!({"count": 3});
        log.bridge(
            LogScope {
                conn: Some(4),
                session: None,
                turn: None,
            },
            record,
        );
        log.flush();
        let daemon = std::fs::read_to_string(log.path()).unwrap();
        let errors = std::fs::read_to_string(log.errors_path()).unwrap();
        for text in [&daemon, &errors] {
            assert!(
                text.contains(" warn conn=4 message target=test::bridge count=3"),
                "{text}"
            );
        }
        let record: serde_json::Value = serde_json::from_str(
            std::fs::read_to_string(
                std::fs::read_dir(log.records_dir())
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .path(),
            )
            .unwrap()
            .lines()
            .next()
            .unwrap(),
        )
        .unwrap();
        assert_eq!(record["level"], "warn");
        assert_eq!(record["source"], "kernel");
        assert_eq!(record["category"], "test::bridge");
        assert_eq!(record["fields"]["count"], 3);
    }
}
