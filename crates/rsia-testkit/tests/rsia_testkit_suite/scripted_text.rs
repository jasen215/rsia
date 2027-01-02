//! Scripted text, call records, and exhaustion.

use crate::support;

use rsia_extension::{CredentialHandle, Provider, ProviderError};
use rsia_protocol::{MessageId, MessageRole};
use rsia_testkit::{CallOutcome, ScriptedOptions, ScriptedProvider, ScriptedTurn};

use support::{RecordingSink, cancel, ctx, limits, test_request};

#[tokio::test]
async fn text_is_streamed_in_chunk_order() {
    let provider = ScriptedProvider::new(vec![ScriptedTurn::Text {
        chunks: vec!["hel".to_string(), "lo".to_string()],
        delay: None,
    }]);
    let sink = RecordingSink::default();
    let limits = limits();
    let cancel = cancel();
    let request = test_request("scripted-1");
    provider
        .complete(request, &sink, &ctx(&limits, &cancel))
        .await
        .expect("completion");

    assert_eq!(sink.texts(), vec!["hel", "lo"]);
    provider.assert_call_count(1);
    provider.assert_script_consumed();
    assert_eq!(provider.calls()[0].model, "scripted-1");
    assert_eq!(
        provider.calls()[0].first_role,
        Some(MessageRole::User),
        "the call record keeps the first request role"
    );
}

#[tokio::test]
async fn request_message_id_is_used_for_the_completion() {
    let provider = ScriptedProvider::new(vec![ScriptedTurn::Text {
        chunks: vec!["ok".to_string()],
        delay: None,
    }]);
    let id = MessageId::new();
    let limits = limits();
    let cancel = cancel();
    let completion = provider
        .complete(
            test_request("scripted-1").with_message_id(id),
            &RecordingSink::default(),
            &ctx(&limits, &cancel),
        )
        .await
        .expect("completion");

    assert_eq!(completion.message.id, id);
    assert_eq!(provider.calls()[0].message_id, Some(id));
}

#[tokio::test]
async fn missing_request_message_id_fails_closed() {
    let provider = ScriptedProvider::new(vec![ScriptedTurn::Text {
        chunks: vec!["never".to_string()],
        delay: None,
    }]);
    let mut request = test_request("scripted-1");
    request.message_id = None;
    let sink = RecordingSink::default();
    let limits = limits();
    let cancel = cancel();
    let error = provider
        .complete(request, &sink, &ctx(&limits, &cancel))
        .await
        .expect_err("a request without a message id fails closed");

    assert_eq!(error, ProviderError::InternalError);
    assert!(
        sink.texts().is_empty(),
        "no text may reach the sink when the id is missing"
    );
    assert_eq!(
        provider.calls()[0].outcome,
        CallOutcome::Failed(ProviderError::InternalError)
    );
    assert_eq!(provider.calls()[0].message_id, None);
}

#[tokio::test]
async fn call_records_redact_credentials() {
    let provider = ScriptedProvider::new(vec![ScriptedTurn::Text {
        chunks: vec!["ok".to_string()],
        delay: None,
    }]);
    let mut request = test_request("scripted-1");
    request.credential = Some(CredentialHandle::new("sk-super-secret"));
    let limits = limits();
    let cancel = cancel();
    provider
        .complete(request, &RecordingSink::default(), &ctx(&limits, &cancel))
        .await
        .expect("completion");

    assert!(!format!("{:?}", provider.calls()).contains("sk-super-secret"));
}

#[tokio::test]
async fn exhaustion_returns_internal_error_and_sets_the_flag() {
    let provider = ScriptedProvider::new(Vec::new());
    let limits = limits();
    let cancel = cancel();
    let error = provider
        .complete(
            test_request("m"),
            &RecordingSink::default(),
            &ctx(&limits, &cancel),
        )
        .await
        .expect_err("empty script reports exhaustion");

    assert_eq!(error, rsia_extension::ProviderError::InternalError);
    assert!(provider.exhausted());
    assert!(matches!(
        &provider.calls()[0].outcome,
        CallOutcome::Exhausted
    ));
}

#[tokio::test]
async fn repeat_last_resends_the_final_turn() {
    let provider = ScriptedProvider::with_options(
        vec![ScriptedTurn::Text {
            chunks: vec!["same".to_string()],
            delay: None,
        }],
        ScriptedOptions { repeat_last: true },
    );
    let limits = limits();
    let cancel = cancel();
    for _ in 0..2 {
        provider
            .complete(
                test_request("m"),
                &RecordingSink::default(),
                &ctx(&limits, &cancel),
            )
            .await
            .expect("completion");
    }
    assert_eq!(provider.calls().len(), 2);
    assert!(!provider.exhausted());
}
