//! Scripted provider fixtures for the retry tests.
//!
//! These build the smallest real adapter configuration and a successful SSE
//! body, so a test can drive retries without repeating the wire shape.

use rsia_core::config::{Compat, ModelSpec, ProviderConfig, RetryPolicy, Timeouts};
use rsia_protocol::{Event, PROVIDER_RETRY_KIND, ProviderRetryPayload, SessionEvent};
use rsia_testkit::sse::{ScriptedChunk, ScriptedResponse};

/// A one-model provider configuration that drives the real adapter.
pub fn scripted_config() -> ProviderConfig {
    ProviderConfig {
        provider_id: "scripted".into(),
        kind: "openai_compatible".into(),
        base_url: "https://example.test/v1".into(),
        models: vec![ModelSpec {
            model: "scripted-model".into(),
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

/// A retry policy that retries three times without waiting.
pub fn fast_retry() -> RetryPolicy {
    RetryPolicy {
        max_retries: 3,
        base_delay_ms: 0,
        max_delay_ms: 0,
        jitter_ratio: 0.0,
        ..RetryPolicy::default()
    }
}

/// A successful SSE response carrying `text` and a stop finish reason.
pub fn success_sse(text: &str) -> ScriptedResponse {
    ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(
                format!(
                    "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{text}\"}},\"finish_reason\":\"stop\"}}]}}\n\n"
                )
                .into_bytes(),
            ),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    )
}

/// Every `provider.retry` payload in `events`, in write order.
pub fn retry_payloads(events: &[Event]) -> Vec<ProviderRetryPayload> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == PROVIDER_RETRY_KIND => {
                Some(serde_json::from_value(payload.clone()).expect("a provider.retry payload"))
            }
            _ => None,
        })
        .collect()
}
