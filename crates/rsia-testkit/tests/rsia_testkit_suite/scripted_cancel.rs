//! Hang and cancellation.

use crate::support;

use rsia_extension::{CancelToken, Provider, ProviderError};
use rsia_testkit::{ScriptedProvider, ScriptedTurn};

use support::{RecordingSink, ctx, limits, test_request};

#[tokio::test]
async fn hang_returns_aborted_when_cancelled() {
    let provider = ScriptedProvider::new(vec![ScriptedTurn::Hang]);
    let sink = RecordingSink::default();
    let token = CancelToken::new();
    token.cancel();
    let limits = limits();
    let started = std::time::Instant::now();
    let error = provider
        .complete(test_request("m"), &sink, &ctx(&limits, &token))
        .await
        .expect_err("cancelled hang");

    assert_eq!(error, ProviderError::Aborted);
    assert!(started.elapsed() < std::time::Duration::from_millis(100));
    assert!(sink.texts().is_empty());
}

#[tokio::test]
async fn hang_stays_pending_without_cancel() {
    let provider = ScriptedProvider::new(vec![ScriptedTurn::Hang]);
    let sink = RecordingSink::default();
    let token = CancelToken::new();
    let limits = limits();
    let result = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        provider.complete(test_request("m"), &sink, &ctx(&limits, &token)),
    )
    .await;

    assert!(result.is_err(), "Hang must not complete on its own");
}

#[tokio::test]
async fn cancellation_during_chunk_delay_is_observed() {
    let provider = ScriptedProvider::new(vec![ScriptedTurn::Text {
        chunks: vec!["a".to_string(), "b".to_string()],
        delay: Some(std::time::Duration::from_secs(30)),
    }]);
    let sink = RecordingSink::default();
    let token = CancelToken::new();
    let limits = limits();
    let cancel = token.clone();

    let result = tokio::time::timeout(std::time::Duration::from_millis(500), async {
        tokio::spawn(async move { cancel.cancel() });
        provider
            .complete(test_request("m"), &sink, &ctx(&limits, &token))
            .await
    })
    .await
    .expect("cancel interrupts the delay");

    assert_eq!(result.expect_err("cancelled"), ProviderError::Aborted);
}
