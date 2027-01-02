//! Mid-stream endings: error after text, and hanging after text.

use crate::support;

use std::sync::Mutex;

use rsia_extension::{
    CancelToken, DeltaSink, Provider, ProviderError, SinkClosed, ToolCallDelta, Usage,
};
use rsia_testkit::{CallOutcome, ScriptedProvider, ScriptedTurn};

use support::{RecordingSink, cancel, ctx, limits, test_request};

/// Records text and cancels the call as soon as the first fragment arrives.
struct CancelOnFirstText {
    token: CancelToken,
    texts: Mutex<Vec<String>>,
}

impl CancelOnFirstText {
    fn new(token: CancelToken) -> Self {
        Self {
            token,
            texts: Mutex::new(Vec::new()),
        }
    }

    fn texts(&self) -> Vec<String> {
        self.texts.lock().unwrap().clone()
    }
}

impl DeltaSink for CancelOnFirstText {
    fn text(&self, delta: &str) -> Result<(), SinkClosed> {
        self.texts.lock().unwrap().push(delta.to_string());
        self.token.cancel();
        Ok(())
    }

    fn reasoning(&self, _delta: &str) -> Result<(), SinkClosed> {
        Ok(())
    }

    fn tool_call(&self, _delta: &ToolCallDelta) -> Result<(), SinkClosed> {
        Ok(())
    }
}

#[tokio::test]
async fn text_then_error_keeps_the_streamed_text() {
    let provider = ScriptedProvider::new(vec![ScriptedTurn::TextThenError {
        chunks: vec!["he".to_string(), "llo".to_string()],
        error: ProviderError::ProviderTimeout,
    }]);
    let sink = RecordingSink::default();
    let limits = limits();
    let cancel = cancel();
    let error = provider
        .complete(test_request("scripted-1"), &sink, &ctx(&limits, &cancel))
        .await
        .expect_err("the scripted error ends the call");

    assert_eq!(error, ProviderError::ProviderTimeout);
    assert_eq!(sink.texts().concat(), "hello");
    assert_eq!(
        provider.calls()[0].outcome,
        CallOutcome::Failed(ProviderError::ProviderTimeout)
    );
}

#[tokio::test]
async fn text_then_hang_stops_when_the_token_is_cancelled() {
    let provider = ScriptedProvider::new(vec![ScriptedTurn::TextThenHang {
        chunks: vec!["par".to_string()],
    }]);
    let token = CancelToken::new();
    let sink = CancelOnFirstText::new(token.clone());
    let limits = limits();
    let error = provider
        .complete(test_request("scripted-1"), &sink, &ctx(&limits, &token))
        .await
        .expect_err("cancellation ends the hang");

    assert_eq!(error, ProviderError::Aborted);
    assert_eq!(sink.texts(), vec!["par"]);
    assert_eq!(
        provider.calls()[0].outcome,
        CallOutcome::Failed(ProviderError::Aborted)
    );
}

#[tokio::test]
async fn text_with_usage_reports_the_scripted_usage() {
    let reported = usage(11, 5);
    let provider = ScriptedProvider::new(vec![ScriptedTurn::TextWithUsage {
        chunks: vec!["ok".to_string()],
        usage: reported,
    }]);
    let sink = RecordingSink::default();
    let limits = limits();
    let cancel = cancel();
    let completion = provider
        .complete(test_request("scripted-1"), &sink, &ctx(&limits, &cancel))
        .await
        .expect("completion");

    assert_eq!(completion.usage, reported);
    assert_eq!(sink.texts(), vec!["ok"]);
}

/// `Usage` is `#[non_exhaustive]`, so it is built field by field from the
/// default outside the crate.
fn usage(input_tokens: u64, output_tokens: u64) -> Usage {
    let mut usage = Usage::default();
    usage.input_tokens = input_tokens;
    usage.output_tokens = output_tokens;
    usage
}
