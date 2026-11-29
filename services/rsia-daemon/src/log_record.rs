//! `log.record`: the fire-and-forget batch report (spec 66 §4).
//!
//! The handler only assigns identity and scope: `LogRecord::from` stamps the
//! `id` and `ts`, and an omitted session is filled from the connection that
//! reported it. Filtering, redaction, truncation, and the bounded queue all
//! live behind [`DaemonLog::record`], so this path never blocks the caller.

use std::sync::Arc;

use rsia_protocol::{Ack, LogRecordParams};
use rsia_storage::LogRecord;
use serde_json::Value;

use crate::handlers::{decode_params, encode};
use crate::log::DaemonLog;
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};

/// `log.record`.
pub struct LogRecordHandler {
    log: Arc<DaemonLog>,
}

impl LogRecordHandler {
    /// A handler writing into `log`.
    #[must_use]
    pub fn new(log: Arc<DaemonLog>) -> Self {
        Self { log }
    }
}

impl Handler for LogRecordHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: LogRecordParams = decode_params(params)?;
            let attached = conn.active_session();
            for input in params.records {
                let mut record = LogRecord::from(input);
                if record.session_id.is_none() {
                    record.session_id = attached;
                }
                self.log.record(record);
            }
            encode(Ack {
                accepted: true,
                idempotent_replay: false,
            })
        })
    }
}

/// The last record in `dir`, oldest segment first.
///
/// A lib test reads a real segment after `flush`, so it needs the same view an
/// operator would have rather than a captured mock.
#[cfg(test)]
pub(crate) fn last_record(dir: &std::path::Path) -> Value {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .expect("the records directory exists")
        .map(|entry| entry.expect("a readable entry").path())
        .collect();
    files.sort();
    let path = files.pop().expect("at least one segment");
    let text = std::fs::read_to_string(path).expect("a readable segment");
    serde_json::from_str(text.lines().last().expect("at least one record"))
        .expect("one JSON record")
}
