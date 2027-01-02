#![allow(dead_code, unused_imports)]
//! `provider.call` shape evidence: the text line, the structured record, and
//! the guarantee that neither carries the message or the credential.

use std::sync::{Arc, Mutex};

use rsia_core::config::{
    Compat, ModelSpec, ProviderConfig, ReasoningEffort, ReasoningFormat, RetryPolicy, Timeouts,
};
use rsia_daemon::{DaemonDiagnostics, DaemonLog};
use rsia_extension::{
    CallCtx, CancelToken, CompletionRequest, CredentialHandle, DeltaSink, Limits, Provider,
    SinkClosed, ToolCallDelta,
};
use rsia_protocol::{
    ContentBlock, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp,
};
use rsia_provider::OpenAiCompatibleProvider;
use rsia_provider::diagnostics::{DiagnosticEvent, DiagnosticOutcome, ProviderDiagnostics};
use rsia_provider::request::{RequestField, RequestShape};
use rsia_provider::transport::Transport;
use rsia_testkit::sse::{ScriptedResponse, ScriptedTransport};
use serde_json::Value;

/// The concatenated text of every structured record segment.
fn records_text(dir: &std::path::Path) -> String {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .map(|entry| entry.unwrap().path())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    files.sort();
    files
        .iter()
        .map(|path| std::fs::read_to_string(path).unwrap())
        .collect()
}

fn records(dir: &std::path::Path) -> Vec<Value> {
    records_text(dir)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn shaped_event() -> DiagnosticEvent {
    DiagnosticEvent {
        provider_id: "p".into(),
        model: "m".into(),
        status: Some(200),
        attempt: 0,
        elapsed_ms: 7,
        body_excerpt: None,
        parse_failures: 0,
        dropped_tool_calls: 0,
        finish_reason: Some("stop".into()),
        turn_id: None,
        outcome: DiagnosticOutcome::Ok,
        saw_done: true,
        request_shape: Some(RequestShape {
            dialect: ReasoningFormat::OpenRouter,
            effort: Some(ReasoningEffort::Medium),
            fields: vec![
                RequestField::ReasoningEffort,
                RequestField::MaxTokens,
                RequestField::StreamOptionsIncludeUsage,
            ],
            body_bytes: 1843,
        }),
    }
}

#[test]
fn the_provider_call_shape_matches_the_goldens() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(DaemonLog::open(dir.path()).unwrap());
    DaemonDiagnostics::new(Arc::clone(&log)).record(shaped_event());
    log.flush();

    let text = std::fs::read_to_string(log.path()).unwrap();
    let (_, rest) = text.split_once(' ').unwrap();
    assert_eq!(
        format!("<ts> {}", rest.trim_end()),
        include_str!("../fixtures/provider_call_shape.golden.text").trim_end()
    );

    let mut value = records(log.records_dir()).pop().unwrap();
    value["id"] = Value::from("<ulid>");
    value["ts"] = Value::from(0);
    assert_eq!(
        serde_json::to_string_pretty(&value).unwrap(),
        include_str!("../fixtures/provider_call_shape.golden.json").trim_end()
    );
}

#[derive(Default)]
struct Recorder {
    events: Mutex<Vec<DiagnosticEvent>>,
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

struct NullSink;

impl DeltaSink for NullSink {
    fn text(&self, _delta: &str) -> Result<(), SinkClosed> {
        Ok(())
    }

    fn reasoning(&self, _delta: &str) -> Result<(), SinkClosed> {
        Ok(())
    }

    fn tool_call(&self, _delta: &ToolCallDelta) -> Result<(), SinkClosed> {
        Ok(())
    }
}

fn provider_config() -> ProviderConfig {
    ProviderConfig {
        provider_id: "p".into(),
        kind: "openai_compatible".into(),
        base_url: "https://example.test/v1".into(),
        models: vec![ModelSpec {
            model: "m".into(),
            label: None,
            context_window: 4096,
            max_output_tokens: 512,
            capabilities: None,
            reasoning: None,
        }],
        secret_ref: None,
        oauth: None,
        native_compaction: None,
        compat: Compat::default(),
        timeouts: Timeouts::default(),
        retry: RetryPolicy::default(),
    }
}

#[tokio::test]
async fn request_evidence_never_carries_the_message_or_the_credential() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(DaemonLog::open(dir.path()).unwrap());
    let recorder = Arc::new(Recorder::default());
    let transport = Arc::new(ScriptedTransport::new(vec![ScriptedResponse::json(
        500, "boom",
    )]));
    let provider = OpenAiCompatibleProvider::new(
        Arc::new(provider_config()),
        Arc::clone(&transport) as Arc<dyn Transport>,
        Arc::clone(&recorder) as Arc<dyn ProviderDiagnostics>,
    )
    .expect("known kind");
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "SENTINEL-BODY".into(),
        }],
        MessageSource {
            producer: "test".into(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(0),
    )
    .expect("a user message without a tool call id is legal");
    let mut request =
        CompletionRequest::new("m", vec![message], vec![], 64).with_message_id(MessageId::new());
    request.credential = Some(CredentialHandle::new("SENTINEL-KEY"));
    let limits = Limits::new(5_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let _ = provider.complete(request, &NullSink, &ctx).await;

    let events = recorder.events();
    assert!(events.iter().any(|event| event.request_shape.is_some()));
    for event in events {
        DaemonDiagnostics::new(Arc::clone(&log)).record(event);
    }
    log.flush();

    let mut texts = vec![std::fs::read_to_string(log.path()).unwrap()];
    if let Ok(errors) = std::fs::read_to_string(log.errors_path()) {
        texts.push(errors);
    }
    texts.extend(
        records(log.records_dir())
            .iter()
            .map(|value| value.to_string()),
    );
    for text in texts {
        assert!(!text.contains("SENTINEL-BODY"), "{text}");
        assert!(!text.contains("SENTINEL-KEY"), "{text}");
    }
}
