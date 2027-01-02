#![allow(dead_code, unused_imports)]
//! One real endpoint probe, run outside the network sandbox (spec 32 AC-2).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rsia_core::config::{Compat, ModelSpec, ProviderConfig, RetryPolicy, Timeouts};
use rsia_extension::{CallCtx, CancelToken, CompletionRequest, DeltaSink, Limits, Provider};
use rsia_protocol::{
    ContentBlock, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp,
};
use rsia_provider::OpenAiCompatibleProvider;
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::reqwest_transport::ReqwestTransport;
use rsia_provider::secret::SecretStore as _;

struct NullSink;

impl DeltaSink for NullSink {
    fn text(&self, _delta: &str) -> Result<(), rsia_extension::SinkClosed> {
        Ok(())
    }

    fn reasoning(&self, _delta: &str) -> Result<(), rsia_extension::SinkClosed> {
        Ok(())
    }

    fn tool_call(
        &self,
        _delta: &rsia_extension::ToolCallDelta,
    ) -> Result<(), rsia_extension::SinkClosed> {
        Ok(())
    }
}

#[tokio::test]
#[ignore = "needs a real endpoint; run with just provider-smoke"]
async fn a_real_endpoint_answers_a_short_request() {
    let Ok(base_url) = std::env::var("RSIA_REAL_PROVIDER_BASE_URL") else {
        eprintln!("skipped: RSIA_REAL_PROVIDER_BASE_URL is not set");
        return;
    };
    let Ok(model) = std::env::var("RSIA_REAL_PROVIDER_MODEL") else {
        eprintln!("skipped: RSIA_REAL_PROVIDER_MODEL is not set");
        return;
    };
    let Ok(api_key) = std::env::var("RSIA_REAL_PROVIDER_API_KEY") else {
        eprintln!("skipped: RSIA_REAL_PROVIDER_API_KEY is not set");
        return;
    };
    let root = tempfile::tempdir().expect("store root");
    let provider_id = "real";
    let source = rsia_provider::secret::SecretSource::Store {
        entry_id: format!("providers/{provider_id}"),
    };
    rsia_provider::secret::SystemSecretStore::new(root.path())
        .put(&source, rsia_extension::SecretValue::new(api_key))
        .expect("store the real endpoint key");
    let secret_ref = Some(source.ref_string());
    let config = ProviderConfig {
        provider_id: provider_id.into(),
        kind: "openai_compatible".into(),
        base_url,
        models: vec![ModelSpec {
            model: model.clone(),
            label: None,
            context_window: 4096,
            max_output_tokens: 64,
            capabilities: None,
            reasoning: None,
        }],
        secret_ref,
        oauth: None,
        native_compaction: None,
        compat: Compat::default(),
        timeouts: Timeouts {
            total_ms: 30_000,
            ..Timeouts::default()
        },
        retry: RetryPolicy {
            max_retries: 0,
            ..RetryPolicy::default()
        },
    };
    let store = std::sync::Arc::new(rsia_provider::secret::SystemSecretStore::new(root.path()));
    let credential = rsia_provider::config::resolve_credential(
        &config,
        store,
        &rsia_provider::secret::SecretScrubber::new(),
        None,
    )
    .await
    .expect("the store holds the credential");
    let provider = OpenAiCompatibleProvider::new(
        Arc::new(config),
        Arc::new(ReqwestTransport::new().unwrap()),
        Arc::new(NoDiagnostics),
    )
    .unwrap();
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0);
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "ping".into(),
        }],
        MessageSource {
            producer: "provider-smoke".into(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(millis),
    )
    .unwrap();
    let mut request = CompletionRequest::new(model, vec![message], Vec::new(), 16)
        .with_message_id(rsia_protocol::MessageId::new());
    request.credential = credential;
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let completion = provider
        .complete(request, &NullSink, &ctx)
        .await
        .unwrap_or_else(|error| panic!("real endpoint failed: {error:?}"));
    let text: String = completion
        .message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    let ok = !text.is_empty()
        || matches!(
            completion.finish_reason,
            rsia_extension::FinishReason::Stop | rsia_extension::FinishReason::Length
        );
    assert!(ok, "expected text or a stop/length finish");
}
