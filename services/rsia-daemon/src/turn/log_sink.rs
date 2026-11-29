//! The diagnostic-log adapter (spec 44.2 §3.3).

use rsia_provider::secret::SecretScrubber;
use rsia_runtime::TurnLog;

use crate::log::DaemonLog;

/// Writes engine diagnostics through the daemon log with secret scrubbing.
pub struct DaemonLogSink<'a> {
    log: &'a DaemonLog,
    scrubber: &'a SecretScrubber,
}

impl<'a> DaemonLogSink<'a> {
    /// Bind the adapter to the process log and scrubber.
    #[must_use]
    pub fn new(log: &'a DaemonLog, scrubber: &'a SecretScrubber) -> Self {
        Self { log, scrubber }
    }
}

impl TurnLog for DaemonLogSink<'_> {
    fn line(&self, text: &str) {
        self.log.line_scrubbed(self.scrubber, text);
    }
}
