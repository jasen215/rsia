//! A scripted provider that records its diagnostics (spec 174).

use std::sync::{Arc, Mutex};

use rsia_core::config::{Compat, ModelSpec, ProviderConfig, RetryPolicy, Timeouts};
use rsia_extension::{
    CallCtx, CancelToken, Completion, CompletionRequest, DeltaSink, Limits, Provider,
    ProviderError, SinkClosed, ToolCallDelta,
};
use rsia_protocol::MessageId;
use rsia_provider::OpenAiCompatibleProvider;
use rsia_provider::diagnostics::{DiagnosticEvent, ProviderDiagnostics};
use rsia_testkit::sse::{ScriptedResponse, ScriptedTransport};

/// One model, no credential requirement.
pub fn config() -> ProviderConfig {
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

/// A request the provider will accept.
pub fn request() -> CompletionRequest {
    CompletionRequest::new("m", vec![], vec![], 64).with_message_id(MessageId::new())
}

/// Accepts and discards every delta.
pub struct NullSink;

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

/// Diagnostics kept for assertions.
#[derive(Default)]
pub struct Recorder {
    events: Mutex<Vec<DiagnosticEvent>>,
}

impl Recorder {
    /// A copy of every event so far.
    pub fn events(&self) -> Vec<DiagnosticEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl ProviderDiagnostics for Recorder {
    fn record(&self, event: DiagnosticEvent) {
        self.events.lock().unwrap().push(event);
    }
}

/// A provider that reports every attempt to `recorder`.
pub fn recording_provider(
    responses: Vec<ScriptedResponse>,
    recorder: &Arc<Recorder>,
) -> OpenAiCompatibleProvider {
    recording_provider_with(config(), responses, recorder)
}

/// A recording provider with an explicit transport retry policy.
pub fn recording_provider_with(
    config: ProviderConfig,
    responses: Vec<ScriptedResponse>,
    recorder: &Arc<Recorder>,
) -> OpenAiCompatibleProvider {
    OpenAiCompatibleProvider::new(
        Arc::new(config),
        Arc::new(ScriptedTransport::new(responses)),
        Arc::clone(recorder) as Arc<dyn ProviderDiagnostics>,
    )
    .expect("known kind")
}

/// Runs one completion with a 5 s deadline and a 64 KiB output ceiling.
pub async fn call(
    provider: &OpenAiCompatibleProvider,
    request: CompletionRequest,
) -> Result<Completion, ProviderError> {
    let limits = Limits::new(5_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    provider.complete(request, &NullSink, &ctx).await
}
