use std::sync::Mutex;

use rsia_extension::{RetryFailure, RetryRecorder};
use rsia_protocol::ErrorCode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryRecord {
    pub provider_id: String,
    pub model: String,
    pub code: ErrorCode,
    pub status: Option<u16>,
}

#[derive(Default)]
pub struct RetryLog {
    events: Mutex<Vec<RetryRecord>>,
}

impl RetryLog {
    pub fn events(&self) -> Vec<RetryRecord> {
        self.events.lock().expect("retry log lock").clone()
    }
}

impl RetryRecorder for RetryLog {
    fn scheduled(&self, failure: &RetryFailure<'_>) {
        self.events
            .lock()
            .expect("retry log lock")
            .push(RetryRecord {
                provider_id: failure.provider_id.to_owned(),
                model: failure.model.to_owned(),
                code: failure.code,
                status: failure.status,
            });
    }
}
