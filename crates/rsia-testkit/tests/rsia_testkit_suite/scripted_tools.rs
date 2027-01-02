//! Tool calls, scripted errors, and sink closure.

use crate::support;

use rsia_extension::{Provider, ProviderError, SinkClosed};
use rsia_protocol::ContentBlock;
use rsia_testkit::{CallOutcome, ScriptedProvider, ScriptedTurn};

use support::{ClosedSink, RecordingSink, cancel, ctx, echo_call, limits, test_request};

#[tokio::test]
async fn tool_calls_are_streamed_then_finalized() {
    let call = echo_call();
    let provider = ScriptedProvider::new(vec![ScriptedTurn::ToolCalls(vec![call.clone()])]);
    let sink = RecordingSink::default();
    let limits = limits();
    let cancel = cancel();
    let completion = provider
        .complete(test_request("m"), &sink, &ctx(&limits, &cancel))
        .await
        .expect("tool completion");

    assert_eq!(sink.tool_deltas().len(), 1);
    let expected_id = call.id.to_string();
    assert_eq!(
        sink.tool_deltas()[0].id.as_deref(),
        Some(expected_id.as_str())
    );
    assert!(matches!(
        &completion.message.content[0],
        ContentBlock::ToolCall { id, .. } if *id == call.id
    ));
}

#[tokio::test]
async fn scripted_errors_are_returned_once() {
    let provider = ScriptedProvider::new(vec![ScriptedTurn::Error(ProviderError::ProviderTimeout)]);
    let limits = limits();
    let cancel = cancel();
    let error = provider
        .complete(
            test_request("m"),
            &RecordingSink::default(),
            &ctx(&limits, &cancel),
        )
        .await
        .expect_err("scripted error");

    assert_eq!(error, ProviderError::ProviderTimeout);
    assert!(matches!(
        &provider.calls()[0].outcome,
        CallOutcome::Failed(ProviderError::ProviderTimeout)
    ));
}

#[tokio::test]
async fn cancelled_sink_maps_to_aborted() {
    let provider = ScriptedProvider::new(vec![ScriptedTurn::Text {
        chunks: vec!["a".to_string()],
        delay: None,
    }]);
    let sink = ClosedSink(SinkClosed::Cancelled);
    let limits = limits();
    let cancel = cancel();
    let error = provider
        .complete(test_request("m"), &sink, &ctx(&limits, &cancel))
        .await
        .expect_err("cancelled sink");

    assert_eq!(error, ProviderError::Aborted);
}

#[tokio::test]
async fn closed_sink_completes_with_cancelled_finish_reason() {
    let provider = ScriptedProvider::new(vec![ScriptedTurn::Text {
        chunks: vec!["a".to_string()],
        delay: None,
    }]);
    let sink = ClosedSink(SinkClosed::Closed);
    let limits = limits();
    let cancel = cancel();
    let completion = provider
        .complete(test_request("m"), &sink, &ctx(&limits, &cancel))
        .await
        .expect("closed sink completes");

    assert_eq!(
        completion.finish_reason,
        rsia_extension::FinishReason::Cancelled
    );
}
