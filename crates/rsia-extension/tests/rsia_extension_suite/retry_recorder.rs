use std::sync::Mutex;

use rsia_extension::{CallCtx, CancelToken, Limits, RetryFailure, RetryRecorder};
use rsia_protocol::ErrorCode;

type Recorded = (String, String, ErrorCode, Option<u16>);

#[derive(Default)]
struct Log {
    events: Mutex<Vec<Recorded>>,
}

impl Log {
    fn events(&self) -> Vec<Recorded> {
        self.events.lock().expect("log lock").clone()
    }
}

impl RetryRecorder for Log {
    fn scheduled(&self, failure: &RetryFailure<'_>) {
        self.events.lock().expect("log lock").push((
            failure.provider_id.to_owned(),
            failure.model.to_owned(),
            failure.code,
            failure.status,
        ));
    }
}

#[test]
fn a_call_ctx_carries_an_optional_recorder_and_stays_copy() {
    let limits = Limits::new(1_000, 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    assert!(ctx.retries.is_none());

    let log = Log::default();
    let ctx = ctx.with_retry_recorder(&log);
    let copied = ctx;
    assert!(copied.retries.is_some());

    copied
        .retries
        .expect("a recorder is attached")
        .scheduled(&RetryFailure {
            provider_id: "p",
            model: "m",
            code: ErrorCode::ProviderUnavailable,
            status: Some(429),
        });
    assert_eq!(
        log.events(),
        vec![(
            "p".into(),
            "m".into(),
            ErrorCode::ProviderUnavailable,
            Some(429)
        )]
    );
    assert!(format!("{ctx:?}").contains("Some(..)"));
    assert!(!format!("{ctx:?}").contains("dyn"));
}
