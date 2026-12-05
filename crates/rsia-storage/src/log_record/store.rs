//! Redact, bound, and enqueue one record (spec 66 §4).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rsia_core::tools::output::{default_policy, redact};
use rsia_core::{RedactionKind, RedactionMode, RedactionPolicy, SourceKind};
use rsia_protocol::{
    Level, LogSource, MAX_LOG_CATEGORY_BYTES, MAX_LOG_FIELDS_BYTES, MAX_LOG_MESSAGE_BYTES,
};
use serde_json::{Value, json};

use super::filter::LevelFilter;
use super::record::LogRecord;
use super::writer::{Counters, LogCounts, LogWriter};

/// The suffix appended when a text field is cut.
const TRUNCATED: &str = " ...truncated";

/// The redaction policy every log record uses.
///
/// `Sentinel` is deliberate: a replacement such as `[[redacted:prefix.openai]]`
/// cannot be replayed as a credential, and the rule family is what the record's
/// `redaction` field names.
#[must_use]
pub fn log_redaction_policy() -> RedactionPolicy {
    default_policy(SourceKind::Structured, RedactionMode::Sentinel)
}

/// The process-wide structured log.
pub struct LogStore {
    writer: LogWriter,
    filter: LevelFilter,
    policy: RedactionPolicy,
    counters: Arc<Counters>,
    dir: PathBuf,
}

impl LogStore {
    /// Open `dir` with the standard redaction policy.
    pub fn open(dir: &Path, filter: LevelFilter) -> io::Result<Self> {
        Self::open_with_policy(dir, filter, log_redaction_policy())
    }

    /// Open `dir` with an injected policy, used to test the failure path.
    pub fn open_with_policy(
        dir: &Path,
        filter: LevelFilter,
        policy: RedactionPolicy,
    ) -> io::Result<Self> {
        let counters = Arc::new(Counters::default());
        let writer = LogWriter::open(dir, Arc::clone(&counters))?;
        Ok(Self {
            writer,
            filter,
            policy,
            counters,
            dir: dir.to_path_buf(),
        })
    }

    /// Redact, bound, and enqueue one record.
    pub fn record(&self, mut record: LogRecord) {
        if !self.filter.allows(&record) {
            self.counters.filtered.fetch_add(1, Ordering::Relaxed);
            return;
        }

        if self.redact_and_bound(&mut record).is_err() {
            self.failed_redaction();
            return;
        }

        self.enqueue(&record);
    }

    /// Redact and bound one record, then enqueue it unless the floor rejects it.
    ///
    /// The record is returned even when the structured floor rejects it, because
    /// the text sink may still accept the same event. Only a redaction failure
    /// returns `None`: no sink may see an unredacted record.
    pub fn record_for_bridge(&self, mut record: LogRecord) -> Option<LogRecord> {
        if self.redact_and_bound(&mut record).is_err() {
            self.failed_redaction();
            return None;
        }
        if !self.filter.allows(&record) {
            self.counters.filtered.fetch_add(1, Ordering::Relaxed);
            return Some(record);
        }
        self.enqueue(&record);
        Some(record)
    }

    /// The structured floor for one source and category, without a record.
    #[must_use]
    pub fn allows_level(&self, level: Level, source: LogSource, category: &str) -> bool {
        self.filter.allows_level(level, source, category)
    }

    /// Build and enqueue a record with no extra fields.
    pub fn emit(
        &self,
        level: Level,
        source: LogSource,
        category: &str,
        message: impl Into<String>,
    ) {
        self.record(LogRecord::new(level, source, category, message));
    }

    /// Block until every record enqueued before this call is on disk.
    pub fn flush(&self) {
        self.writer.flush();
    }

    /// Drain the queue and stop the writer thread.
    pub fn shutdown(&self) {
        self.writer.shutdown();
    }

    /// A snapshot of the counters.
    #[must_use]
    pub fn counts(&self) -> LogCounts {
        self.writer.counts()
    }

    /// The directory this store writes to.
    #[must_use]
    pub fn records_dir(&self) -> &Path {
        &self.dir
    }

    fn failed_redaction(&self) {
        self.counters
            .redaction_failed
            .fetch_add(1, Ordering::Relaxed);
        eprintln!("log record dropped reason=redaction_failed");
    }

    /// Serialize and hand one record to the writer, counting a failure.
    fn enqueue(&self, record: &LogRecord) {
        match serde_json::to_string(record) {
            Ok(line) => self.writer.record(line, record.level, record.ts),
            Err(_) => {
                self.counters
                    .serialize_failed
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!("log record dropped reason=serialize_failed");
            }
        }
    }

    /// Redact every string field and bound the record's text fields.
    fn redact_and_bound(&self, record: &mut LogRecord) -> Result<(), ()> {
        let redacted = redact(&record.message, &self.policy).map_err(|_| ())?;
        let mut marker = redacted.hits.first().map(|hit| hit.kind);
        record.message = redacted.text;
        redact_value(&mut record.fields, &self.policy, &mut marker)?;
        if record.redaction.is_none() {
            record.redaction = marker;
        }

        truncate(&mut record.category, MAX_LOG_CATEGORY_BYTES);
        truncate(&mut record.message, MAX_LOG_MESSAGE_BYTES);
        bound_fields(&mut record.fields);
        Ok(())
    }
}

/// Redact every string value in `value`; object keys are left unchanged.
fn redact_value(
    value: &mut Value,
    policy: &RedactionPolicy,
    marker: &mut Option<RedactionKind>,
) -> Result<(), ()> {
    match value {
        Value::String(text) => {
            let redacted = redact(text, policy).map_err(|_| ())?;
            if marker.is_none() {
                *marker = redacted.hits.first().map(|hit| hit.kind);
            }
            *text = redacted.text;
        }
        Value::Array(items) => {
            for item in items {
                redact_value(item, policy, marker)?;
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                redact_value(item, policy, marker)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Cut `text` at a UTF-8 boundary and mark the cut.
fn truncate(text: &mut String, max: usize) {
    if text.len() <= max {
        return;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push_str(TRUNCATED);
}

/// Keep `fields` an object and bound its serialized size.
fn bound_fields(fields: &mut Value) {
    if !fields.is_object() {
        *fields = json!({});
        return;
    }
    let Ok(encoded) = serde_json::to_string(fields) else {
        *fields = json!({});
        return;
    };
    if encoded.len() > MAX_LOG_FIELDS_BYTES {
        *fields = json!({"bytes": encoded.len(), "truncated": true});
    }
}
