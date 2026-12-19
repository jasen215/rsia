#![allow(dead_code, unused_imports)]
//! The adapter end to end over a scripted transport (spec 32 §4.4; AC-1,
//! AC-8, AC-10, AC-11, AC-13, AC-15, AC-18).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_core::config::{Compat, ModelSpec, ProviderConfig, RetryPolicy, Timeouts};
use rsia_core::context::model_limits::{ModelLimitsObserver, ModelRoute, ObservedHeaders};
use rsia_core::sse::MAX_EVENT_BYTES;
use rsia_extension::{
    CallCtx, CancelToken, Completion, CompletionRequest, DeltaSink, Limits, Provider,
    ProviderError, ProviderFailure, SinkClosed, ToolCallDelta, ToolId, ToolSource, ToolSpec,
};
use rsia_protocol::{ErrorCode, MessageId, TurnId};
use rsia_provider::OpenAiCompatibleProvider;
use rsia_provider::diagnostics::{
    DiagnosticEvent, DiagnosticOutcome, NoDiagnostics, ProviderDiagnostics,
};
use rsia_provider::request::RequestField;
use rsia_provider::transport::Transport;
use rsia_testkit::sse::{ScriptedChunk, ScriptedResponse, ScriptedTransport};

#[path = "support/retry_log.rs"]
mod retry_log;

use retry_log::{RetryLog, RetryRecord};

fn spec() -> ModelSpec {
    ModelSpec {
        model: "m".into(),
        label: None,
        context_window: 4096,
        max_output_tokens: 512,
        capabilities: None,
        reasoning: None,
    }
}

fn config() -> ProviderConfig {
    ProviderConfig {
        provider_id: "p".into(),
        kind: "openai_compatible".into(),
        base_url: "https://example.test/v1".into(),
        models: vec![spec()],
        secret_ref: None,
        oauth: None,
        native_compaction: None,
        compat: Compat::default(),
        timeouts: Timeouts::default(),
        retry: RetryPolicy::default(),
    }
}

fn request() -> CompletionRequest {
    CompletionRequest::new("m", vec![], vec![], 64).with_message_id(MessageId::new())
}

fn frame(payload: &str) -> Vec<u8> {
    format!("data: {payload}\n\n").into_bytes()
}

fn provider(
    config: ProviderConfig,
    responses: Vec<ScriptedResponse>,
) -> (Arc<OpenAiCompatibleProvider>, Arc<ScriptedTransport>) {
    let transport = Arc::new(ScriptedTransport::new(responses));
    let provider = OpenAiCompatibleProvider::new(
        Arc::new(config),
        Arc::clone(&transport) as Arc<dyn rsia_provider::transport::Transport>,
        Arc::new(NoDiagnostics),
    )
    .expect("known kind");
    (Arc::new(provider), transport)
}

#[derive(Default)]
struct Recorder {
    events: Mutex<Vec<DiagnosticEvent>>,
}

/// A provider whose diagnostics land in `recorder`.
fn recording_provider(
    responses: Vec<ScriptedResponse>,
    recorder: &Arc<Recorder>,
) -> OpenAiCompatibleProvider {
    recording_provider_with(config(), responses, recorder)
}

/// A provider with a chosen config whose diagnostics land in `recorder`.
fn recording_provider_with(
    config: ProviderConfig,
    responses: Vec<ScriptedResponse>,
    recorder: &Arc<Recorder>,
) -> OpenAiCompatibleProvider {
    let diagnostics: Arc<dyn ProviderDiagnostics> = <Arc<Recorder>>::clone(recorder);
    OpenAiCompatibleProvider::new(
        Arc::new(config),
        Arc::new(ScriptedTransport::new(responses)),
        diagnostics,
    )
    .expect("known kind")
}

fn success_response(text: &str) -> ScriptedResponse {
    ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(&format!(
                r#"{{"choices":[{{"delta":{{"content":"{text}"}},"finish_reason":"stop"}}]}}"#
            ))),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    )
}

impl Recorder {
    fn events(&self) -> Vec<DiagnosticEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl ProviderDiagnostics for Recorder {
    fn record(&self, event: DiagnosticEvent) {
        self.events.lock().unwrap().push(event);
    }
}

#[tokio::test]
async fn success_diagnostics_carry_the_finish_reason() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![ScriptedResponse::sse(
            200,
            vec![ScriptedChunk::Bytes(
                b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":null}]}\n\n\
              data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"length\"}]}\n\n\
              data: [DONE]\n\n"
                    .to_vec(),
            )],
        )],
        &recorder,
    );
    let sink = Sink::default();
    let completion = call(&provider, request(), &sink, 1_000)
        .await
        .expect("the stream completes");
    assert_eq!(
        completion.finish_reason,
        rsia_extension::FinishReason::Length
    );
    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].finish_reason.as_deref(), Some("length"));
    assert_eq!(events[0].outcome, DiagnosticOutcome::Ok);
    assert!(events[0].saw_done);
}

#[tokio::test]
async fn a_stream_without_a_terminal_frame_records_failed_with_evidence() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![ScriptedResponse::sse(
            200,
            vec![ScriptedChunk::Bytes(frame(
                r#"{"choices":[{"delta":{"content":"hi"}}]}"#,
            ))],
        )],
        &recorder,
    );
    let turn = TurnId::new();
    let error = call_in_turn(&provider, request(), &Sink::default(), 5_000, Some(turn))
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::StreamInterrupted);
    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].turn_id, Some(turn));
    assert_eq!(
        events[0].outcome,
        DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderStreamInterrupted
        }
    );
    assert_eq!(events[0].status, Some(200));
    assert_eq!(events[0].attempt, 0);
    assert!(!events[0].saw_done);
    assert_eq!(events[0].finish_reason, None);
    assert_eq!(events[0].parse_failures, 0);
}

#[tokio::test(start_paused = true)]
async fn a_stream_phase_cancel_records_cancelled() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![ScriptedResponse::sse(200, vec![ScriptedChunk::Pending])],
        &recorder,
    );
    let limits = Limits::new(60_000, 64 * 1024);
    let cancel = CancelToken::new();
    let token = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1)).await;
        token.cancel();
    });
    let turn = TurnId::new();
    let ctx = CallCtx::new(Some(turn), None, &limits, &cancel);
    let error = provider
        .complete(request(), &Sink::default(), &ctx)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::Aborted);
    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].outcome, DiagnosticOutcome::Cancelled);
    assert_eq!(events[0].turn_id, Some(turn));
    assert!(!events[0].saw_done);
}

#[tokio::test]
async fn a_missing_message_id_records_a_failed_diagnostic() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(Vec::new(), &recorder);
    let turn = TurnId::new();
    let request = CompletionRequest::new("m", vec![], vec![], 64);
    assert!(request.message_id.is_none());
    let error = call_in_turn(&provider, request, &Sink::default(), 5_000, Some(turn))
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::InternalError);
    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].turn_id, Some(turn));
    assert_eq!(
        events[0].outcome,
        DiagnosticOutcome::Failed {
            code: ErrorCode::InternalError
        }
    );
    assert_eq!(events[0].status, None);
    assert_eq!(events[0].attempt, 0);
    assert!(!events[0].saw_done);
    assert_eq!(events[0].parse_failures, 0);
}

#[tokio::test(start_paused = true)]
async fn a_retried_call_reports_the_successful_attempt_index() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![
            ScriptedResponse::json(500, "{}"),
            ScriptedResponse::sse(
                200,
                vec![ScriptedChunk::Bytes(
                    b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
                        .to_vec(),
                )],
            ),
        ],
        &recorder,
    );
    call_in_turn(&provider, request(), &Sink::default(), 5_000, None)
        .await
        .expect("the second attempt succeeds");
    let events = recorder.events();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].attempt, 0);
    assert_eq!(
        events[0].outcome,
        DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderUnavailable
        }
    );
    assert_eq!(events[1].attempt, 1);
    assert_eq!(events[1].outcome, DiagnosticOutcome::Ok);
}

#[tokio::test(start_paused = true)]
async fn an_abort_during_backoff_keeps_only_the_failed_attempt() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(vec![ScriptedResponse::json(500, "{}")], &recorder)
        .with_retry_override(RetryPolicy {
            base_delay_ms: 60_000,
            max_delay_ms: 60_000,
            ..RetryPolicy::default()
        });
    let limits = Limits::new(60_000, 64 * 1024);
    let cancel = CancelToken::new();
    let token = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1)).await;
        token.cancel();
    });
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let error = provider
        .complete(request(), &Sink::default(), &ctx)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::Aborted);
    let events = recorder.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(
        events[0].outcome,
        DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderUnavailable
        }
    );
}

#[derive(Default)]
struct Sink {
    texts: Mutex<Vec<String>>,
    reasoning: Mutex<Vec<String>>,
    tools: Mutex<Vec<ToolCallDelta>>,
    closed: Option<SinkClosed>,
}

impl Sink {
    fn closed(reason: SinkClosed) -> Self {
        Self {
            closed: Some(reason),
            ..Self::default()
        }
    }

    fn check(&self) -> Result<(), SinkClosed> {
        match self.closed {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }
}

impl DeltaSink for Sink {
    fn text(&self, delta: &str) -> Result<(), SinkClosed> {
        self.check()?;
        self.texts.lock().unwrap().push(delta.to_string());
        Ok(())
    }

    fn reasoning(&self, delta: &str) -> Result<(), SinkClosed> {
        self.check()?;
        self.reasoning.lock().unwrap().push(delta.to_string());
        Ok(())
    }

    fn tool_call(&self, delta: &ToolCallDelta) -> Result<(), SinkClosed> {
        self.check()?;
        self.tools.lock().unwrap().push(delta.clone());
        Ok(())
    }
}

async fn call(
    provider: &dyn Provider,
    request: CompletionRequest,
    sink: &Sink,
    timeout_ms: u64,
) -> Result<Completion, ProviderError> {
    call_in_turn(provider, request, sink, timeout_ms, None).await
}

async fn call_in_turn(
    provider: &dyn Provider,
    request: CompletionRequest,
    sink: &Sink,
    timeout_ms: u64,
    turn_id: Option<TurnId>,
) -> Result<Completion, ProviderError> {
    call_with_limit(provider, request, sink, timeout_ms, 64 * 1024, turn_id).await
}

async fn call_with_limit(
    provider: &dyn Provider,
    request: CompletionRequest,
    sink: &Sink,
    timeout_ms: u64,
    max_output_bytes: usize,
    turn_id: Option<TurnId>,
) -> Result<Completion, ProviderError> {
    let limits = Limits::new(timeout_ms, max_output_bytes);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(turn_id, None, &limits, &cancel);
    provider.complete(request, sink, &ctx).await
}

async fn call_with_retries(
    provider: &dyn Provider,
    request: CompletionRequest,
    sink: &Sink,
    retries: &RetryLog,
) -> Result<Completion, ProviderError> {
    let limits = Limits::new(5_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel).with_retry_recorder(retries);
    provider.complete(request, sink, &ctx).await
}

#[tokio::test]
async fn a_fake_endpoint_streams_text_and_tool_calls_end_to_end() {
    let first = br#"data: {"choices":[{"delta":{"content":"he"}}]}
"#
    .to_vec();
    let mut joined = first;
    joined.extend_from_slice(b"\n: keep-alive\n\n");
    joined.extend_from_slice(&frame(r#"{"choices":[{"delta":{"content":"llo"}}]}"#));
    joined.extend_from_slice(&frame(
        r#"{"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3}}"#,
    ));
    joined.extend_from_slice(&frame(r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"read","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#));
    joined.extend_from_slice(b"data: [DONE]\n\n");
    let (provider, _transport) = provider(
        config(),
        vec![ScriptedResponse::sse(
            200,
            vec![ScriptedChunk::Bytes(joined)],
        )],
    );
    let sink = Sink::default();
    let completion = call(provider.as_ref(), request(), &sink, 5_000)
        .await
        .unwrap();
    assert_eq!(*sink.texts.lock().unwrap(), vec!["he", "llo"]);
    assert_eq!(sink.tools.lock().unwrap().len(), 1);
    assert_eq!(completion.usage.input_tokens, 7);
    assert_eq!(completion.usage.output_tokens, 3);
    let text: String = completion
        .message
        .content
        .iter()
        .filter_map(|block| match block {
            rsia_protocol::ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(text, "hello");
}

#[tokio::test]
async fn an_unknown_kind_fails_before_any_request() {
    let mut config = config();
    config.kind = "anthropic".into();
    let transport = Arc::new(ScriptedTransport::new(Vec::new()));
    let error = match OpenAiCompatibleProvider::new(
        Arc::new(config),
        Arc::clone(&transport) as Arc<dyn rsia_provider::transport::Transport>,
        Arc::new(NoDiagnostics),
    ) {
        Ok(_) => panic!("unknown kind must not build"),
        Err(error) => error,
    };
    assert_eq!(error, ProviderError::ProviderCapability);
    assert_eq!(transport.request_count(), 0);
}

#[tokio::test]
async fn a_tools_request_runs_under_any_declaration() {
    // Spec 32.6 §3.1 v2: the declaration list only enables, so tools can no
    // longer be disabled through the key - a tools request proceeds under
    // every declaration shape.
    for capabilities in [
        None,
        Some(vec![]),
        Some(vec![rsia_core::config::ModelCapability::Vision]),
    ] {
        let mut config = config();
        config.models[0].capabilities = capabilities.clone();
        let (provider, transport) = provider(config, Vec::new());
        let tool = ToolSpec::new(
            ToolId::new("read").unwrap(),
            "read",
            "read",
            serde_json::json!({"type": "object"}),
            ToolSource::Builtin,
        );
        let _ = call(
            provider.as_ref(),
            CompletionRequest::new("m", vec![], vec![tool], 64).with_message_id(MessageId::new()),
            &Sink::default(),
            5_000,
        )
        .await;
        assert!(
            transport.request_count() >= 1,
            "declaration {capabilities:?} must not block a tools request"
        );
    }
}

#[tokio::test]
async fn a_missing_credential_for_a_secret_ref_is_an_auth_error() {
    let mut config = config();
    config.secret_ref = Some("keychain:p".into());
    let (provider, transport) = provider(config, Vec::new());
    let error = call(provider.as_ref(), request(), &Sink::default(), 5_000)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::ProviderAuthError);
    assert_eq!(transport.request_count(), 0);
}

#[tokio::test]
async fn done_completes_without_waiting_for_eof() {
    let response = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(r#"{"choices":[{"delta":{"content":"hi"}}]}"#)),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
            ScriptedChunk::Pending,
        ],
    );
    let (provider, _transport) = provider(config(), vec![response]);
    let sink = Sink::default();
    let completion = tokio::time::timeout(
        Duration::from_secs(1),
        call(provider.as_ref(), request(), &sink, 60_000),
    )
    .await
    .expect("done wins over an open connection")
    .unwrap();
    assert_eq!(*sink.texts.lock().unwrap(), vec!["hi"]);
    assert_eq!(completion.finish_reason, rsia_extension::FinishReason::Stop);
}

#[tokio::test(start_paused = true)]
async fn a_comment_keepalive_resets_idle() {
    let mut config = config();
    config.timeouts.idle_ms = 500;
    config.timeouts.first_event_ms = 500;
    let response = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(r#"{"choices":[{"delta":{"content":"a"}}]}"#)),
            ScriptedChunk::Delay(Duration::from_millis(300)),
            ScriptedChunk::Bytes(b": keep-alive\n\n".to_vec()),
            ScriptedChunk::Delay(Duration::from_millis(300)),
            ScriptedChunk::Bytes(frame(r#"{"choices":[{"delta":{"content":"b"}}]}"#)),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    );
    let (provider, _transport) = provider(config, vec![response]);
    let sink = Sink::default();
    let completion = call(provider.as_ref(), request(), &sink, 60_000)
        .await
        .unwrap();
    assert_eq!(*sink.texts.lock().unwrap(), vec!["a", "b"]);
    assert_eq!(completion.finish_reason, rsia_extension::FinishReason::Stop);
}

#[tokio::test]
async fn a_non_sse_success_body_is_a_decode_error() {
    let (provider, _transport) = provider(config(), vec![ScriptedResponse::json(200, "{}")]);
    let error = call(provider.as_ref(), request(), &Sink::default(), 5_000)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::DecodeError);
}

#[tokio::test]
async fn a_stream_without_a_terminal_frame_is_interrupted() {
    let response = ScriptedResponse::sse(
        200,
        vec![ScriptedChunk::Bytes(frame(
            r#"{"choices":[{"delta":{"content":"hi"}}]}"#,
        ))],
    );
    let (provider, _transport) = provider(config(), vec![response]);
    let error = call(provider.as_ref(), request(), &Sink::default(), 5_000)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::StreamInterrupted);
}

#[tokio::test]
async fn an_error_frame_is_a_stream_error() {
    let mut config = config();
    config.retry.stream_replays = 0;
    let response = ScriptedResponse::sse(
        200,
        vec![ScriptedChunk::Bytes(frame(
            r#"{"error":{"message":"boom"}}"#,
        ))],
    );
    let (provider, _transport) = provider(config, vec![response]);
    let error = call(provider.as_ref(), request(), &Sink::default(), 5_000)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::StreamError);
}

#[tokio::test]
async fn an_undecodable_stream_is_a_decode_error() {
    let response = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(b"data: not json\n\n".to_vec()),
            ScriptedChunk::Bytes(b"data: not json\n\n".to_vec()),
            ScriptedChunk::Bytes(b"data: not json\n\n".to_vec()),
        ],
    );
    let (provider, _transport) = provider(config(), vec![response]);
    let error = call(provider.as_ref(), request(), &Sink::default(), 5_000)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::DecodeError);
}

#[tokio::test]
async fn an_oversized_stream_is_an_output_cap() {
    let response = ScriptedResponse::sse(
        200,
        vec![ScriptedChunk::Bytes(frame(
            r#"{"choices":[{"delta":{"content":"abcde"}}]}"#,
        ))],
    );
    let (provider, _transport) = provider(config(), vec![response]);
    let error = call_with_limit(
        provider.as_ref(),
        request(),
        &Sink::default(),
        5_000,
        4,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(error, ProviderError::OutputCap);
}

#[tokio::test]
async fn a_stream_error_frame_terminates_with_its_mapped_error() {
    let response = ScriptedResponse::sse(
        200,
        vec![ScriptedChunk::Bytes(frame(r#"{"error":{"code":401}}"#))],
    );
    let (provider, _transport) = provider(config(), vec![response]);
    let error = call(provider.as_ref(), request(), &Sink::default(), 5_000)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::ProviderAuthError);
}

#[tokio::test]
async fn sink_closed_cancelled_returns_aborted_and_closed_returns_cancelled_completion() {
    let response = || {
        ScriptedResponse::sse(
            200,
            vec![
                ScriptedChunk::Bytes(frame(r#"{"choices":[{"delta":{"content":"hi"}}]}"#)),
                ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
            ],
        )
    };
    let (cancelled_provider, _) = provider(config(), vec![response()]);
    let error = call(
        cancelled_provider.as_ref(),
        request(),
        &Sink::closed(SinkClosed::Cancelled),
        5_000,
    )
    .await
    .unwrap_err();
    assert_eq!(error, ProviderError::Aborted);

    let (closed_provider, _) = provider(config(), vec![response()]);
    let completion = call(
        closed_provider.as_ref(),
        request(),
        &Sink::closed(SinkClosed::Closed),
        5_000,
    )
    .await
    .unwrap();
    assert_eq!(
        completion.finish_reason,
        rsia_extension::FinishReason::Cancelled
    );
}

#[tokio::test(start_paused = true)]
async fn finish_reason_without_tools_ends_after_five_quiet_seconds() {
    let response = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(
                r#"{"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"completion_tokens":1}}"#,
            )),
            ScriptedChunk::Pending,
        ],
    );
    let (provider, _transport) = provider(config(), vec![response]);
    let completion = call(provider.as_ref(), request(), &Sink::default(), 60_000)
        .await
        .unwrap();
    assert_eq!(completion.finish_reason, rsia_extension::FinishReason::Stop);
}

#[tokio::test(start_paused = true)]
async fn finish_reason_with_tools_keeps_reading_past_the_grace() {
    let response = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(
                r#"{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}"#,
            )),
            ScriptedChunk::Delay(Duration::from_secs(3)),
            ScriptedChunk::Bytes(frame(
                r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":"{}"}}]}}]}"#,
            )),
            ScriptedChunk::Delay(Duration::from_secs(6)),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    );
    let (provider, _transport) = provider(config(), vec![response]);
    let sink = Sink::default();
    let completion = call(provider.as_ref(), request(), &sink, 60_000)
        .await
        .unwrap();
    assert_eq!(sink.tools.lock().unwrap().len(), 1);
    assert_eq!(
        completion.finish_reason,
        rsia_extension::FinishReason::ToolCalls
    );
}

#[tokio::test]
async fn a_trailing_event_without_a_blank_line_reaches_the_sink() {
    let response = ScriptedResponse::sse(
        200,
        vec![ScriptedChunk::Bytes(
            br#"data: {"choices":[{"delta":{"content":"tail"},"finish_reason":"stop"}]}"#.to_vec(),
        )],
    );
    let (provider, _transport) = provider(config(), vec![response]);
    let sink = Sink::default();
    let completion = call(provider.as_ref(), request(), &sink, 5_000)
        .await
        .unwrap();
    assert_eq!(*sink.texts.lock().unwrap(), vec!["tail"]);
    let text: String = completion
        .message
        .content
        .iter()
        .filter_map(|block| match block {
            rsia_protocol::ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(text, "tail");
}

mod message_identity {
    use super::*;

    #[tokio::test]
    async fn a_request_without_a_message_id_never_reaches_the_transport() {
        let (provider, transport) = provider(config(), vec![]);
        let sink = Sink::default();
        let request = CompletionRequest::new("m", vec![], vec![], 64);
        assert!(request.message_id.is_none());
        let error = call(provider.as_ref(), request, &sink, 1_000)
            .await
            .unwrap_err();
        assert_eq!(error, ProviderError::InternalError);
        assert_eq!(transport.request_count(), 0);
    }

    #[tokio::test]
    async fn the_completion_uses_the_request_message_id() {
        let id = MessageId::new();
        let (provider, _transport) = provider(config(), vec![success_response("hi")]);
        let sink = Sink::default();
        let completion = call(
            provider.as_ref(),
            request().with_message_id(id),
            &sink,
            1_000,
        )
        .await
        .unwrap();
        assert_eq!(completion.message.id, id);
    }

    #[tokio::test]
    async fn a_known_overflow_body_maps_to_context_overflow() {
        let overflow = ScriptedResponse::json(
            400,
            r#"{"error":{"code":"context_length_exceeded","message":"maximum context length is 4096 tokens"}}"#,
        );
        let (provider, _transport) = provider(config(), vec![overflow]);
        let error = call(
            provider.as_ref(),
            request().with_message_id(MessageId::new()),
            &Sink::default(),
            1_000,
        )
        .await
        .unwrap_err();
        assert_eq!(error, ProviderError::ContextOverflow);
    }

    #[tokio::test]
    async fn an_unclassified_client_error_is_a_rejection() {
        // 405 is in no status-table row: not retryable, not an overflow, so it
        // ends as the routing layer's `Rejected` fold.
        let (provider, _transport) = provider(config(), vec![ScriptedResponse::json(405, "{}")]);
        let error = call(provider.as_ref(), request(), &Sink::default(), 1_000)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            ProviderError::Classified {
                failure: ProviderFailure::Rejected,
                retry_after_ms: None,
            }
        );
    }

    #[tokio::test]
    async fn a_generic_bad_request_is_not_context_overflow() {
        let generic = ScriptedResponse::json(
            400,
            r#"{"error":{"code":"invalid_request_error","message":"tools are malformed"}}"#,
        );
        let (provider, _transport) = provider(config(), vec![generic]);
        let error = call(
            provider.as_ref(),
            request().with_message_id(MessageId::new()),
            &Sink::default(),
            1_000,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            ProviderError::Classified {
                failure: ProviderFailure::Rejected,
                retry_after_ms: None,
            }
        );
    }

    #[tokio::test]
    async fn a_quota_exhausted_429_is_reported_once_with_1052() {
        let recorder = Arc::new(Recorder::default());
        let provider = recording_provider(
            vec![ScriptedResponse::json(
                429,
                r#"{"error":{"code":"insufficient_quota","message":"You exceeded your current quota"}}"#,
            )],
            &recorder,
        );
        let error = call(&provider, request(), &Sink::default(), 1_000)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            ProviderError::Classified {
                failure: ProviderFailure::QuotaExceeded,
                retry_after_ms: None,
            }
        );
        let events = recorder.events();
        assert_eq!(events.len(), 1, "one attempt, so exactly one diagnostic");
        assert_eq!(
            events[0].outcome,
            DiagnosticOutcome::Failed {
                code: ErrorCode::ProviderQuotaExceeded
            }
        );
        assert_eq!(events[0].status, Some(429));
        assert_eq!(events[0].attempt, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_quota_marker_ignores_retry_after_and_never_retries() {
        let quota = ScriptedResponse::json(429, r#"{"error":{"code":"insufficient_quota"}}"#)
            .with_header("retry-after", "120");
        let (provider, transport) = provider(config(), vec![quota]);
        let started = tokio::time::Instant::now();
        let error = call(provider.as_ref(), request(), &Sink::default(), 1_000)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            ProviderError::Classified {
                failure: ProviderFailure::QuotaExceeded,
                retry_after_ms: None,
            },
            "quota wins over Retry-After and drops the hint"
        );
        assert_eq!(
            transport.request_count(),
            1,
            "the same candidate is not retried"
        );
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "no backoff was waited out"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_429_without_a_quota_marker_keeps_the_existing_retries() {
        let rate_limited =
            || ScriptedResponse::json(429, r#"{"error":{"message":"rate limit reached"}}"#);
        let (provider, transport) = provider(
            config(),
            vec![
                rate_limited(),
                rate_limited(),
                rate_limited(),
                rate_limited(),
            ],
        );
        let error = call(provider.as_ref(), request(), &Sink::default(), 1_000)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            ProviderError::Classified {
                failure: ProviderFailure::RateLimited,
                retry_after_ms: None,
            }
        );
        assert_eq!(
            transport.request_count(),
            4,
            "max_retries = 3, so four attempts, unchanged by this feature"
        );
    }

    #[tokio::test]
    async fn a_400_with_quota_text_stays_a_rejection() {
        let quota_text = ScriptedResponse::json(
            400,
            r#"{"error":{"message":"Your credit balance is too low"}}"#,
        );
        let (provider, transport) = provider(config(), vec![quota_text]);
        let error = call(provider.as_ref(), request(), &Sink::default(), 1_000)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            ProviderError::Classified {
                failure: ProviderFailure::Rejected,
                retry_after_ms: None,
            },
            "the quota gate is 429-only"
        );
        assert_eq!(transport.request_count(), 1);
    }
}

#[derive(Clone)]
struct RecordingObserver {
    route: Arc<Mutex<Option<ModelRoute>>>,
    headers: Arc<Mutex<Option<ObservedHeaders>>>,
}

impl RecordingObserver {
    fn new() -> Self {
        Self {
            route: Arc::new(Mutex::new(None)),
            headers: Arc::new(Mutex::new(None)),
        }
    }

    fn snapshot(&self) -> Observed {
        Observed {
            route: self.route.lock().unwrap().clone(),
            headers: self.headers.lock().unwrap().clone(),
        }
    }
}

struct Observed {
    route: Option<ModelRoute>,
    headers: Option<ObservedHeaders>,
}

impl ModelLimitsObserver for RecordingObserver {
    fn observe_headers(&self, route: &ModelRoute, headers: ObservedHeaders) {
        *self.route.lock().unwrap() = Some(route.clone());
        *self.headers.lock().unwrap() = Some(headers);
    }
}

fn config_with_limit_headers() -> ProviderConfig {
    let mut config = config();
    config.compat.context_window_header = Some("x-context-window".into());
    config.compat.max_completion_tokens_header = Some("x-max-completion-tokens".into());
    config.compat.models_etag_header = Some("x-models-etag".into());
    config
}

fn observing_provider(
    config: ProviderConfig,
    response: ScriptedResponse,
) -> (
    Arc<OpenAiCompatibleProvider>,
    Arc<ScriptedTransport>,
    RecordingObserver,
) {
    let observer = RecordingObserver::new();
    let transport = Arc::new(ScriptedTransport::new(vec![response]));
    let provider = OpenAiCompatibleProvider::new(
        Arc::new(config),
        Arc::clone(&transport) as Arc<dyn rsia_provider::transport::Transport>,
        Arc::new(NoDiagnostics),
    )
    .expect("known kind")
    .with_limits_observer(Arc::new(observer.clone()));
    (Arc::new(provider), transport, observer)
}

#[tokio::test]
async fn response_headers_are_observed_on_success() {
    let response = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(
                r#"{"choices":[{"delta":{"content":"hi"},"finish_reason":"stop"}]}"#,
            )),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    )
    .with_header("x-context-window", "1000000")
    .with_header("x-models-etag", "\"abc\"");
    let (provider, _transport, observer) =
        observing_provider(config_with_limit_headers(), response);

    call(
        provider.as_ref(),
        request().with_message_id(MessageId::new()),
        &Sink::default(),
        1_000,
    )
    .await
    .expect("call succeeds");

    let observed = observer.snapshot();
    let headers = observed.headers.expect("headers observed");
    let route = observed.route.expect("route observed");
    assert_eq!(headers.context_window, Some(1_000_000));
    assert_eq!(headers.models_etag.as_deref(), Some("\"abc\""));
    assert_eq!(route.provider_id, "p");
    assert_eq!(route.model, "m");
}

#[tokio::test]
async fn response_headers_are_observed_on_an_error_status() {
    let response = ScriptedResponse::json(400, r#"{"error":{"message":"bad"}}"#)
        .with_header("x-context-window", "1000000")
        .with_header("x-models-etag", "\"abc\"");
    let (provider, _transport, observer) =
        observing_provider(config_with_limit_headers(), response);

    call(
        provider.as_ref(),
        request().with_message_id(MessageId::new()),
        &Sink::default(),
        1_000,
    )
    .await
    .expect_err("400 fails the call");

    let observed = observer.snapshot();
    let headers = observed.headers.expect("headers observed");
    assert_eq!(headers.context_window, Some(1_000_000));
    assert_eq!(headers.models_etag.as_deref(), Some("\"abc\""));
}

#[tokio::test]
async fn unusable_limit_headers_are_named_not_recorded() {
    let response = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(
                r#"{"choices":[{"delta":{"content":"hi"},"finish_reason":"stop"}]}"#,
            )),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    )
    .with_header("X-Context-Window", "999")
    .with_header("X-Max-Completion-Tokens", "2048");
    let (provider, _transport, observer) =
        observing_provider(config_with_limit_headers(), response);

    call(
        provider.as_ref(),
        request().with_message_id(MessageId::new()),
        &Sink::default(),
        1_000,
    )
    .await
    .expect("call succeeds");

    let observed = observer.snapshot();
    let headers = observed.headers.expect("headers observed");
    assert_eq!(headers.context_window, None);
    assert_eq!(headers.max_completion_tokens, Some(2_048));
    assert_eq!(headers.invalid, vec!["context_window"]);
}

#[tokio::test(start_paused = true)]
async fn an_empty_data_event_resets_idle() {
    let mut config = config();
    config.timeouts.idle_ms = 500;
    config.timeouts.first_event_ms = 500;
    let response = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(r#"{"choices":[{"delta":{"content":"a"}}]}"#)),
            ScriptedChunk::Delay(Duration::from_millis(300)),
            ScriptedChunk::Bytes(b"data:\n\n".to_vec()),
            ScriptedChunk::Delay(Duration::from_millis(300)),
            ScriptedChunk::Bytes(b"data:\n\n".to_vec()),
            ScriptedChunk::Delay(Duration::from_millis(300)),
            ScriptedChunk::Bytes(frame(r#"{"choices":[{"delta":{"content":"b"}}]}"#)),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    );
    let (provider, _transport) = provider(config, vec![response]);
    let sink = Sink::default();
    let completion = call(provider.as_ref(), request(), &sink, 60_000)
        .await
        .expect("an empty data event keeps the stream alive");
    assert_eq!(*sink.texts.lock().unwrap(), vec!["a", "b"]);
    assert_eq!(completion.finish_reason, rsia_extension::FinishReason::Stop);
}

#[tokio::test]
async fn an_event_over_the_ceiling_is_a_decode_error() {
    let oversized = format!("data: {}\n\n", "a".repeat(MAX_EVENT_BYTES + 1));
    let response = ScriptedResponse::sse(200, vec![ScriptedChunk::Bytes(oversized.into_bytes())]);
    let (provider, _transport) = provider(config(), vec![response]);
    let error = call(provider.as_ref(), request(), &Sink::default(), 5_000)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::DecodeError);
}

#[tokio::test]
async fn a_tail_event_is_ingested_before_the_interruption() {
    let response = ScriptedResponse::sse(
        200,
        vec![ScriptedChunk::Bytes(
            br#"data: {"choices":[{"delta":{"content":"tail"}}]}"#.to_vec(),
        )],
    );
    let (provider, _transport) = provider(config(), vec![response]);
    let sink = Sink::default();
    let error = call(provider.as_ref(), request(), &sink, 5_000)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::StreamInterrupted);
    assert_eq!(*sink.texts.lock().unwrap(), vec!["tail"]);
}

#[tokio::test]
async fn ac1_a_transport_error_before_any_content_replays_and_succeeds() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![
            ScriptedResponse::sse(200, vec![ScriptedChunk::Error("reset".into())]),
            success_response("ok"),
        ],
        &recorder,
    );
    let sink = Sink::default();
    let completion = call(&provider, request(), &sink, 5_000)
        .await
        .expect("the replay succeeds");
    assert_eq!(*sink.texts.lock().unwrap(), vec!["ok"]);
    assert_eq!(completion.finish_reason, rsia_extension::FinishReason::Stop);
    let events = recorder.events();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].attempt, 0);
    assert_eq!(
        events[0].outcome,
        DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderStreamInterrupted
        }
    );
    assert_eq!(events[1].attempt, 1);
    assert_eq!(events[1].outcome, DiagnosticOutcome::Ok);
}

#[tokio::test]
async fn ac6_a_second_zero_commit_failure_surfaces_and_numbers_both_attempts() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![
            ScriptedResponse::sse(200, vec![ScriptedChunk::Error("reset".into())]),
            ScriptedResponse::sse(200, vec![ScriptedChunk::Error("reset".into())]),
        ],
        &recorder,
    );
    let error = call(&provider, request(), &Sink::default(), 5_000)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::StreamInterrupted);
    let events = recorder.events();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(
        events.iter().map(|event| event.attempt).collect::<Vec<_>>(),
        vec![0, 1]
    );
    assert!(events.iter().all(|event| matches!(
        event.outcome,
        DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderStreamInterrupted
        }
    )));
}

#[tokio::test]
async fn ac5_zero_budget_keeps_the_old_single_attempt_behavior() {
    let recorder = Arc::new(Recorder::default());
    let mut config = config();
    config.retry.stream_replays = 0;
    let provider = recording_provider_with(
        config,
        vec![
            ScriptedResponse::sse(200, vec![ScriptedChunk::Error("reset".into())]),
            success_response("unused"),
        ],
        &recorder,
    );
    let error = call(&provider, request(), &Sink::default(), 5_000)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::StreamInterrupted);
    assert_eq!(recorder.events().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_zero_commit_idle_timeout_replays() {
    let recorder = Arc::new(Recorder::default());
    let mut config = config();
    config.timeouts.first_event_ms = 100;
    config.timeouts.idle_ms = 100;
    let provider = recording_provider_with(
        config,
        vec![
            ScriptedResponse::sse(200, vec![ScriptedChunk::Pending]),
            success_response("ok"),
        ],
        &recorder,
    );
    let completion = call(&provider, request(), &Sink::default(), 60_000)
        .await
        .expect("the timeout replays");
    assert_eq!(completion.finish_reason, rsia_extension::FinishReason::Stop);
    let events = recorder.events();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].attempt, 0);
    assert_eq!(
        events[0].outcome,
        DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderTimeout
        }
    );
    assert_eq!(events[1].attempt, 1);
    assert_eq!(events[1].outcome, DiagnosticOutcome::Ok);
}

#[tokio::test(start_paused = true)]
async fn a_deadline_exhausted_timeout_does_not_replay() {
    let recorder = Arc::new(Recorder::default());
    let mut config = config();
    config.timeouts.connect_ms = 10;
    config.timeouts.first_event_ms = 100;
    config.timeouts.idle_ms = 100;
    config.timeouts.total_ms = 100;
    let provider = recording_provider_with(
        config,
        vec![
            ScriptedResponse::sse(200, vec![ScriptedChunk::Pending]),
            success_response("unused"),
        ],
        &recorder,
    );
    let error = call(&provider, request(), &Sink::default(), 60_000)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::ProviderTimeout);
    let events = recorder.events();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].attempt, 0);
}

fn empty_stop_response(output: u64) -> ScriptedResponse {
    ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(&format!(
                r#"{{"choices":[{{"delta":{{"role":"assistant","content":null}},"finish_reason":"stop"}}],"usage":{{"prompt_tokens":0,"completion_tokens":{output}}}}}"#
            ))),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    )
}

#[tokio::test]
async fn an_empty_stop_replays_with_consecutive_diagnostics() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![empty_stop_response(0), success_response("ok")],
        &recorder,
    );
    let sink = Sink::default();
    let completion = call(&provider, request(), &sink, 5_000)
        .await
        .expect("empty stream replays");
    assert_eq!(completion.finish_reason, rsia_extension::FinishReason::Stop);
    assert_eq!(*sink.texts.lock().unwrap(), vec!["ok"]);
    let events = recorder.events();
    assert_eq!(events.len(), 2);
    assert_eq!(
        events.iter().map(|event| event.attempt).collect::<Vec<_>>(),
        vec![0, 1]
    );
    assert_eq!(
        events[0].outcome,
        DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderEmptyCompletion
        }
    );
    assert_eq!(events[1].outcome, DiagnosticOutcome::Ok);
}

#[tokio::test]
async fn an_empty_stop_budget_exhaustion_returns_stop() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![empty_stop_response(0), empty_stop_response(0)],
        &recorder,
    );
    let completion = call(&provider, request(), &Sink::default(), 5_000)
        .await
        .expect("budget exhaustion preserves Stop");
    assert_eq!(completion.finish_reason, rsia_extension::FinishReason::Stop);
    assert_eq!(recorder.events().len(), 2);
    assert_eq!(recorder.events()[1].outcome, DiagnosticOutcome::Ok);
}

#[tokio::test]
async fn a_zero_output_stop_with_reasoning_is_not_an_empty_transport_replay() {
    let recorder = Arc::new(Recorder::default());
    let empty = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(
                r#"{"choices":[{"delta":{"reasoning_content":"why"},"finish_reason":"stop"}]}"#,
            )),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    );
    let provider = recording_provider(vec![empty, success_response("unused")], &recorder);
    let completion = call(&provider, request(), &Sink::default(), 5_000)
        .await
        .expect("reasoning-only reaches runtime");
    assert_eq!(completion.finish_reason, rsia_extension::FinishReason::Stop);
    assert_eq!(recorder.events().len(), 1);
}

#[tokio::test]
async fn an_output_token_bearing_stop_is_not_an_empty_transport_replay() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![empty_stop_response(1), success_response("unused")],
        &recorder,
    );
    let completion = call(&provider, request(), &Sink::default(), 5_000)
        .await
        .expect("nonzero output is retained");
    assert_eq!(completion.finish_reason, rsia_extension::FinishReason::Stop);
    assert_eq!(recorder.events().len(), 1);
}

#[tokio::test]
async fn an_unemitted_stream_error_replays() {
    let recorder = Arc::new(Recorder::default());
    let failed = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(r#"{"choices":[{"delta":{"content":""}}]}"#)),
            ScriptedChunk::Bytes(frame(r#"{"error":{"message":"upstream failed"}}"#)),
        ],
    );
    let provider = recording_provider(vec![failed, success_response("ok")], &recorder);
    let sink = Sink::default();
    call(&provider, request(), &sink, 5_000)
        .await
        .expect("unemitted stream error replays");
    assert_eq!(*sink.texts.lock().unwrap(), vec!["ok"]);
    assert_eq!(recorder.events().len(), 2);
    assert_eq!(
        recorder.events()[0].outcome,
        DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderStreamError
        }
    );
}

#[tokio::test]
async fn empty_string_deltas_preserve_commit_but_allow_unemitted_replay() {
    let recorder = Arc::new(Recorder::default());
    let failed = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(r#"{"choices":[{"delta":{"content":""}}]}"#)),
            ScriptedChunk::Error("reset".into()),
        ],
    );
    let provider = recording_provider(vec![failed, success_response("ok")], &recorder);
    let sink = Sink::default();
    call(&provider, request(), &sink, 5_000)
        .await
        .expect("empty delta has no emitted output");
    assert_eq!(*sink.texts.lock().unwrap(), vec!["ok"]);
    assert_eq!(recorder.events().len(), 2);
}

#[tokio::test]
async fn a_tool_delta_before_stream_error_never_replays() {
    for arguments in [r#""{}""#, r#""not-json""#] {
        let recorder = Arc::new(Recorder::default());
        let failed = ScriptedResponse::sse(
            200,
            vec![
                ScriptedChunk::Bytes(frame(&format!(
                    r#"{{"choices":[{{"delta":{{"tool_calls":[{{"index":0,"id":"a","function":{{"name":"read","arguments":{arguments}}}}}]}}}}]}}"#
                ))),
                ScriptedChunk::Bytes(frame(r#"{"error":{"message":"upstream failed"}}"#)),
            ],
        );
        let provider = recording_provider(vec![failed, success_response("unused")], &recorder);
        assert_eq!(
            call(&provider, request(), &Sink::default(), 5_000)
                .await
                .unwrap_err(),
            ProviderError::StreamError
        );
        assert_eq!(recorder.events().len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn a_deadline_exhausted_empty_stop_does_not_replay() {
    let recorder = Arc::new(Recorder::default());
    let empty = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(
                r#"{"choices":[{"delta":{},"finish_reason":"stop"}]}"#,
            )),
            ScriptedChunk::Delay(Duration::from_millis(20)),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    );
    let mut config = config();
    config.timeouts.total_ms = 10;
    let provider =
        recording_provider_with(config, vec![empty, success_response("unused")], &recorder);
    let completion = call(&provider, request(), &Sink::default(), 5_000)
        .await
        .expect("deadline does not fabricate an error");
    assert_eq!(completion.finish_reason, rsia_extension::FinishReason::Stop);
    assert_eq!(recorder.events().len(), 1);
}

#[tokio::test]
async fn stream_replay_zero_disables_empty_stop_and_stream_error_replay() {
    for failed in [
        empty_stop_response(0),
        ScriptedResponse::sse(
            200,
            vec![ScriptedChunk::Bytes(frame(
                r#"{"error":{"message":"upstream failed"}}"#,
            ))],
        ),
    ] {
        let recorder = Arc::new(Recorder::default());
        let mut config = config();
        config.retry.stream_replays = 0;
        let provider =
            recording_provider_with(config, vec![failed, success_response("unused")], &recorder);
        let result = call(&provider, request(), &Sink::default(), 5_000).await;
        if let Ok(completion) = result {
            assert_eq!(completion.finish_reason, rsia_extension::FinishReason::Stop);
        } else {
            assert_eq!(result.unwrap_err(), ProviderError::StreamError);
        }
        assert_eq!(recorder.events().len(), 1);
    }
}

#[tokio::test]
async fn empty_stop_requires_zero_output_and_no_assembled_content() {
    for (reason, content, output, replay) in [
        ("stop", "", Some(0), true),
        ("end_turn", "", Some(0), true),
        ("length", "", Some(0), false),
        ("max_tokens", "", Some(0), false),
        ("stop", "", Some(1), false),
        ("stop", "answer", Some(0), false),
        ("stop", "", None, true),
    ] {
        let recorder = Arc::new(Recorder::default());
        let usage = output
            .map(|output| format!(r#","usage":{{"completion_tokens":{output}}}"#))
            .unwrap_or_default();
        let empty = ScriptedResponse::sse(
            200,
            vec![
                ScriptedChunk::Bytes(frame(&format!(
                    r#"{{"choices":[{{"delta":{{"content":"{content}"}},"finish_reason":"{reason}"}}]{usage}}}"#
                ))),
                ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
            ],
        );
        let provider = recording_provider(vec![empty, success_response("ok")], &recorder);
        let completion = call(&provider, request(), &Sink::default(), 5_000)
            .await
            .expect("completion retains its finish reason");
        assert_eq!(
            completion.finish_reason,
            if replay {
                rsia_extension::FinishReason::Stop
            } else if matches!(reason, "length" | "max_tokens") {
                rsia_extension::FinishReason::Length
            } else {
                rsia_extension::FinishReason::Stop
            }
        );
        assert_eq!(
            recorder.events().len(),
            if replay { 2 } else { 1 },
            "{reason}/{content}/{output:?}"
        );
    }
    let recorder = Arc::new(Recorder::default());
    let empty = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(r#"{"choices":[{"delta":{}}]}"#)),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    );
    let provider = recording_provider(vec![empty, success_response("ok")], &recorder);
    call(&provider, request(), &Sink::default(), 5_000)
        .await
        .expect("missing finish reason remains Stop");
    assert_eq!(recorder.events().len(), 2);
    for (reason, expected, replay) in [
        ("stop", rsia_extension::FinishReason::Stop, false),
        ("tool_calls", rsia_extension::FinishReason::Length, false),
    ] {
        let recorder = Arc::new(Recorder::default());
        let empty = ScriptedResponse::sse(
            200,
            vec![
                ScriptedChunk::Bytes(frame(&format!(
                    r#"{{"choices":[{{"delta":{{"tool_calls":[{{"index":0,"id":"a","function":{{"name":"","arguments":""}}}}]}},"finish_reason":"{reason}"}}]}}"#
                ))),
                ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
            ],
        );
        let provider = recording_provider(vec![empty, success_response("unused")], &recorder);
        let completion = call(&provider, request(), &Sink::default(), 5_000)
            .await
            .expect("malformed call keeps its finish reason");
        assert_eq!(completion.finish_reason, expected);
        assert_eq!(recorder.events().len(), if replay { 2 } else { 1 });
    }
}

#[tokio::test]
async fn a_role_only_frame_before_a_reset_still_replays() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![
            ScriptedResponse::sse(
                200,
                vec![
                    ScriptedChunk::Bytes(frame(r#"{"choices":[{"delta":{"role":"assistant"}}]}"#)),
                    ScriptedChunk::Error("reset".into()),
                ],
            ),
            success_response("ok"),
        ],
        &recorder,
    );
    let completion = call(&provider, request(), &Sink::default(), 5_000)
        .await
        .expect("a role frame does not close the replay window");
    assert_eq!(completion.finish_reason, rsia_extension::FinishReason::Stop);
    assert_eq!(recorder.events().len(), 2);
}

#[tokio::test]
async fn ac2_any_text_delta_blocks_the_replay() {
    for delta in [r#"{"choices":[{"delta":{"content":"hi"}}]}"#] {
        let recorder = Arc::new(Recorder::default());
        let provider = recording_provider(
            vec![
                ScriptedResponse::sse(
                    200,
                    vec![
                        ScriptedChunk::Bytes(frame(delta)),
                        ScriptedChunk::Error("reset".into()),
                    ],
                ),
                success_response("unused"),
            ],
            &recorder,
        );
        let error = call(&provider, request(), &Sink::default(), 5_000)
            .await
            .unwrap_err();
        assert_eq!(error, ProviderError::StreamInterrupted, "{delta}");
        assert_eq!(recorder.events().len(), 1, "{delta}");
    }
}

#[tokio::test]
async fn ac3_a_tool_call_delta_blocks_the_replay() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![
            ScriptedResponse::sse(
                200,
                vec![
                    ScriptedChunk::Bytes(frame(
                        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":""}}]}}]}"#,
                    )),
                    ScriptedChunk::Error("reset".into()),
                ],
            ),
            success_response("unused"),
        ],
        &recorder,
    );
    let error = call(&provider, request(), &Sink::default(), 5_000)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::StreamInterrupted);
    assert_eq!(recorder.events().len(), 1);
}

#[tokio::test]
async fn ac4_a_decode_failure_never_replays() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![
            ScriptedResponse::sse(
                200,
                vec![
                    ScriptedChunk::Bytes(b"data: not json\n\n".to_vec()),
                    ScriptedChunk::Bytes(b"data: not json\n\n".to_vec()),
                    ScriptedChunk::Bytes(b"data: not json\n\n".to_vec()),
                ],
            ),
            success_response("unused"),
        ],
        &recorder,
    );
    let error = call(&provider, request(), &Sink::default(), 5_000)
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::DecodeError);
    assert_eq!(recorder.events().len(), 1);
}

#[tokio::test]
async fn ac4_an_unemitted_upstream_error_frame_replays() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![
            ScriptedResponse::sse(
                200,
                vec![ScriptedChunk::Bytes(frame(
                    r#"{"error":{"message":"boom"}}"#,
                ))],
            ),
            success_response("ok"),
        ],
        &recorder,
    );
    call(&provider, request(), &Sink::default(), 5_000)
        .await
        .expect("p286 permits replay before emitted content");
    assert_eq!(recorder.events().len(), 2);
    assert_eq!(
        recorder.events()[0].outcome,
        DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderStreamError
        }
    );
}

#[tokio::test]
async fn a_dropped_tool_call_reaches_the_diagnostic_count() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![ScriptedResponse::sse(
            200,
            vec![ScriptedChunk::Bytes(
                b"data: {\"choices\":[{\"delta\":{\"content\":\"done\"}}]}\n\n\
              data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"a\",\"function\":{\"arguments\":\"{}\"}}]}}]}\n\n\
              data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n\
              data: [DONE]\n\n"
                    .to_vec(),
            )],
        )],
        &recorder,
    );
    let sink = Sink::default();
    let completion = call(&provider, request(), &sink, 5_000)
        .await
        .expect("a malformed call no longer fails the call");
    assert_eq!(
        completion.finish_reason,
        rsia_extension::FinishReason::Length
    );
    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].dropped_tool_calls, 1);
    assert_eq!(events[0].outcome, DiagnosticOutcome::Ok);
    // The success line records the normalized reason, so `dropped=1` and
    // `finish_reason=length` sit side by side and the downgrade is auditable.
    assert_eq!(events[0].finish_reason.as_deref(), Some("length"));
}

#[tokio::test]
async fn a_closed_sink_still_reports_the_calls_it_dropped() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(
        vec![ScriptedResponse::sse(
            200,
            vec![ScriptedChunk::Bytes(
                b"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"a\",\"function\":{\"name\":\"read\",\"arguments\":\"{}\"}},{\"index\":1,\"id\":\"b\",\"function\":{\"arguments\":\"{}\"}}]}}]}\n\n"
                    .to_vec(),
            )],
        )],
        &recorder,
    );
    let completion = call(
        &provider,
        request(),
        &Sink::closed(SinkClosed::Closed),
        5_000,
    )
    .await
    .expect("a closed sink still yields the partial message");
    assert_eq!(
        completion.finish_reason,
        rsia_extension::FinishReason::Cancelled
    );
    assert_eq!(
        completion.message.content.len(),
        1,
        "only the named call survives"
    );
    // A sink that closes mid-stream is a normal return, so the diagnostic says
    // `Ok` while the completion itself says `Cancelled`. The dropped count must
    // still be there: it is the only record that a call was thrown away.
    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].dropped_tool_calls, 1);
    assert_eq!(events[0].outcome, DiagnosticOutcome::Ok);
}

#[tokio::test]
async fn success_diagnostics_carry_the_request_shape() {
    let recorder = Arc::new(Recorder::default());
    let transport = Arc::new(ScriptedTransport::new(vec![success_response("hi")]));
    let provider = OpenAiCompatibleProvider::new(
        Arc::new(config()),
        Arc::clone(&transport) as Arc<dyn Transport>,
        Arc::<Recorder>::clone(&recorder) as Arc<dyn ProviderDiagnostics>,
    )
    .expect("known kind");
    call(&provider, request(), &Sink::default(), 1_000)
        .await
        .expect("the stream completes");
    let event = &recorder.events()[0];
    let shape = event.request_shape.as_ref().expect("shape");
    assert_eq!(
        shape.dialect,
        rsia_core::config::ReasoningFormat::OpenRouter
    );
    assert_eq!(shape.effort, None);
    assert_eq!(
        shape.fields,
        vec![
            RequestField::MaxTokens,
            RequestField::StreamOptionsIncludeUsage,
        ]
    );
    assert_eq!(
        shape.body_bytes,
        u64::try_from(transport.requests()[0].body.len()).expect("fits")
    );
}

#[tokio::test]
async fn a_failure_before_the_body_has_no_shape() {
    let recorder = Arc::new(Recorder::default());
    let provider = recording_provider(Vec::new(), &recorder);
    let request = CompletionRequest::new("m", vec![], vec![], 64);
    assert_eq!(
        call(&provider, request, &Sink::default(), 1_000).await,
        Err(ProviderError::InternalError)
    );
    assert_eq!(recorder.events()[0].request_shape, None);
}

#[tokio::test]
async fn a_replayed_stream_failure_records_one_retry() {
    let log = RetryLog::default();
    let (provider, transport) = provider(
        config(),
        vec![
            ScriptedResponse::sse(200, vec![ScriptedChunk::Error("reset".into())]),
            success_response("ok"),
        ],
    );
    call_with_retries(provider.as_ref(), request(), &Sink::default(), &log)
        .await
        .expect("the replay succeeds");
    assert_eq!(transport.request_count(), 2);
    assert_eq!(
        log.events(),
        vec![RetryRecord {
            provider_id: "p".into(),
            model: "m".into(),
            code: ErrorCode::ProviderStreamInterrupted,
            status: Some(200),
        }]
    );
}

#[tokio::test]
async fn a_committed_stream_failure_records_no_retry() {
    let log = RetryLog::default();
    let response = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(frame(r#"{"choices":[{"delta":{"content":"hi"}}]}"#)),
            ScriptedChunk::Error("reset".into()),
        ],
    );
    let (provider, transport) = provider(config(), vec![response]);
    call_with_retries(provider.as_ref(), request(), &Sink::default(), &log)
        .await
        .expect_err("a committed stream failure is terminal");
    assert_eq!(transport.request_count(), 1);
    assert!(log.events().is_empty());
}
