#![allow(dead_code, unused_imports)]
//! Redacted provider diagnostics (spec 32 rule 27; AC-3).

use std::sync::Arc;

use rsia_core::config::ReasoningFormat;
use rsia_core::sse::MAX_EVENT_BYTES;
use rsia_extension::{CancelToken, CredentialHandle, FinishReason, ProviderError};
use rsia_protocol::ErrorCode;
use rsia_provider::diagnostics::DiagnosticOutcome;
use rsia_provider::exchange::open_stream;
use rsia_provider::request::{RequestField, RequestShape};
use rsia_provider::transport::HttpRequest;
use rsia_testkit::sse::{ScriptedChunk, ScriptedResponse, ScriptedTransport};

#[path = "support/provider.rs"]
mod provider_harness;

fn request() -> HttpRequest {
    HttpRequest {
        method: "POST",
        url: "https://example.test/v1/chat/completions".into(),
        headers: vec![("Authorization".into(), "Bearer sentinel-secret".into())],
        body: b"{\"secret\":\"sentinel-secret\"}".to_vec(),
    }
}

#[tokio::test]
async fn credentials_are_redacted_from_body_excerpt() {
    let secret = "sentinel-secret";
    let transport = ScriptedTransport::new(vec![ScriptedResponse::json(
        500,
        format!("upstream said {secret}"),
    )]);
    let recorder = provider_harness::Recorder::default();
    let _ = open_stream(
        &transport,
        &request(),
        &provider_harness::config(),
        &CancelToken::new(),
        &recorder,
        "p",
        "m",
        None,
        Some(secret),
        None,
        None,
        None,
        None,
    )
    .await;
    let events = recorder.events();
    assert_eq!(
        events[0].outcome,
        DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderUnavailable
        }
    );
    let excerpt = events[0].body_excerpt.as_deref().unwrap();
    assert!(excerpt.contains("[redacted]"));
    assert!(!excerpt.contains(secret));
    assert!(excerpt.len() <= 4096);
}

#[tokio::test]
async fn diagnostics_never_include_headers_or_the_request_body() {
    let transport = ScriptedTransport::new(vec![ScriptedResponse::json(500, "boom")]);
    let recorder = provider_harness::Recorder::default();
    let _ = open_stream(
        &transport,
        &request(),
        &provider_harness::config(),
        &CancelToken::new(),
        &recorder,
        "p",
        "m",
        None,
        Some("sentinel-secret"),
        None,
        None,
        None,
        None,
    )
    .await;
    let rendered = format!("{:?}", recorder.events());
    assert!(!rendered.contains("sentinel-secret"));
    assert!(!rendered.contains("Authorization"));
}

#[tokio::test]
async fn ac5_a_successful_stream_records_no_body_excerpt() {
    let recorder = Arc::new(provider_harness::Recorder::default());
    let provider = provider_harness::recording_provider(
        vec![ScriptedResponse::sse(
            200,
            vec![
                ScriptedChunk::Bytes(
                    b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\n"
                        .to_vec(),
                ),
                ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
            ],
        )],
        &recorder,
    );
    let completion = provider_harness::call(&provider, provider_harness::request())
        .await
        .expect("the stream completes");
    assert_eq!(completion.finish_reason, FinishReason::Stop);
    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].body_excerpt, None);
}

#[tokio::test]
async fn ac5_a_dropped_tool_round_succeeds_without_an_excerpt() {
    let recorder = Arc::new(provider_harness::Recorder::default());
    let provider = provider_harness::recording_provider(
        vec![ScriptedResponse::sse(
            200,
            vec![
                ScriptedChunk::Bytes(
                    b"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{}\"}}]}}]}\n\n"
                        .to_vec(),
                ),
                ScriptedChunk::Bytes(
                    b"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n"
                        .to_vec(),
                ),
                ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
            ],
        )],
        &recorder,
    );
    let completion = provider_harness::call(&provider, provider_harness::request())
        .await
        .expect("the dropped round completes");
    assert_eq!(completion.finish_reason, FinishReason::Length);
    assert_eq!(recorder.events()[0].body_excerpt, None);
}

fn test_shape() -> RequestShape {
    RequestShape {
        dialect: ReasoningFormat::OpenRouter,
        effort: None,
        fields: vec![
            RequestField::MaxTokens,
            RequestField::StreamOptionsIncludeUsage,
        ],
        body_bytes: 42,
    }
}

#[tokio::test]
async fn open_stream_attaches_the_shape_to_failure() {
    let shape = test_shape();
    let transport = ScriptedTransport::new(vec![ScriptedResponse::json(500, "boom")]);
    let recorder = provider_harness::Recorder::default();
    let _ = open_stream(
        &transport,
        &request(),
        &provider_harness::config(),
        &CancelToken::new(),
        &recorder,
        "p",
        "m",
        None,
        None,
        None,
        None,
        Some(&shape),
        None,
    )
    .await;
    assert_eq!(recorder.events()[0].request_shape, Some(shape));
}

#[tokio::test]
async fn open_stream_attaches_the_shape_to_cancellation() {
    let shape = test_shape();
    let cancel = CancelToken::new();
    cancel.cancel();
    let recorder = provider_harness::Recorder::default();
    assert!(matches!(
        open_stream(
            &ScriptedTransport::new(Vec::new()),
            &request(),
            &provider_harness::config(),
            &cancel,
            &recorder,
            "p",
            "m",
            None,
            None,
            None,
            None,
            Some(&shape),
            None,
        )
        .await,
        Err(ProviderError::Aborted)
    ));
    assert_eq!(recorder.events()[0].request_shape, Some(shape));
}

#[tokio::test]
async fn ac7_a_secret_inside_a_stream_frame_never_reaches_the_excerpt() {
    let secret = "sk-live-123";
    let mut req = provider_harness::request();
    req.credential = Some(CredentialHandle::new(secret));
    let recorder = Arc::new(provider_harness::Recorder::default());
    let mut config = provider_harness::config();
    config.retry.stream_replays = 0;
    let provider = provider_harness::recording_provider_with(
        config,
        vec![ScriptedResponse::sse(
            200,
            vec![ScriptedChunk::Bytes(
                format!("data: {{\"error\":{{\"message\":\"upstream said {secret}\"}}}}\n\n")
                    .into_bytes(),
            )],
        )],
        &recorder,
    );
    let error = provider_harness::call(&provider, req).await.unwrap_err();
    assert_eq!(error, ProviderError::StreamError);
    let events = recorder.events();
    let excerpt = events[0]
        .body_excerpt
        .as_deref()
        .expect("the error frame is kept");
    assert!(excerpt.contains("[redacted]"), "{excerpt}");
    assert!(!excerpt.contains(secret), "{excerpt}");
}

#[tokio::test]
async fn a_decoder_ceiling_failure_has_no_frame_excerpt() {
    let recorder = Arc::new(provider_harness::Recorder::default());
    let provider = provider_harness::recording_provider(
        vec![ScriptedResponse::sse(
            200,
            vec![ScriptedChunk::Bytes(
                format!("data: {}\n\n", "x".repeat(MAX_EVENT_BYTES + 1)).into_bytes(),
            )],
        )],
        &recorder,
    );
    let error = provider_harness::call(&provider, provider_harness::request())
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::DecodeError);
    // None of the four 174 §4.1 sources passes the decoder ceiling; the spec
    // declares this an uncovered scope.
    assert_eq!(recorder.events()[0].body_excerpt, None);
}
