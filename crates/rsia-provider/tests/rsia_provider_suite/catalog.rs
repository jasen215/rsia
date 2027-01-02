#![allow(dead_code, unused_imports)]
//! The provider model catalog seam (spec 32.1 §3.4).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_core::config::{CatalogCapabilities, ProviderConfig};
use rsia_core::context::model_limits::CatalogModelLimits;
use rsia_extension::{CredentialHandle, SeamFuture};
use rsia_provider::attribution::{SITE_URL, user_agent};
use rsia_provider::catalog::{
    CatalogOutcome, HttpModelCatalog, ModelCatalog, parse_models_capabilities,
    parse_models_catalog, parse_ollama_capabilities, parse_ollama_ps, parse_ollama_show,
};
use rsia_provider::transport::{HttpRequest, HttpResponse, Transport, TransportError};

use crate::support;

use support::{carries_attribution, header_value};

#[test]
fn an_openai_catalog_reads_the_candidate_fields() {
    let body = br#"{"data":[{"id":"m","context_length":131072,"max_input_tokens":120000,"max_completion_tokens":8192}]}"#;
    let parsed = parse_models_catalog(body, "m").expect("model entry");
    assert_eq!(
        parsed,
        CatalogModelLimits {
            context_window: Some(131_072),
            max_input_tokens: Some(120_000),
            max_completion_tokens: Some(8192),
        }
    );
}

#[test]
fn the_remaining_candidate_paths_are_read_in_order() {
    let body = br#"{"data":[
        {"id":"nested","limits":{"context_window":200000,"max_input_tokens":190000,"max_output_tokens":4096}},
        {"id":"top","top_provider":{"context_length":64000,"max_completion_tokens":2048}},
        {"id":"zero","context_length":0,"max_input_tokens":0},
        {"id":"other","context_length":4096}
    ]}"#;
    assert_eq!(
        parse_models_catalog(body, "nested"),
        Some(CatalogModelLimits {
            context_window: Some(200_000),
            max_input_tokens: Some(190_000),
            max_completion_tokens: Some(4096),
        })
    );
    assert_eq!(
        parse_models_catalog(body, "top"),
        Some(CatalogModelLimits {
            context_window: Some(64_000),
            max_input_tokens: None,
            max_completion_tokens: Some(2048),
        })
    );
    assert_eq!(parse_models_catalog(body, "zero"), None);
    assert_eq!(parse_models_catalog(body, "missing"), None);
    assert_eq!(parse_models_catalog(b"not json", "nested"), None);
}

#[test]
fn ollama_show_and_ps_supply_the_serving_context() {
    let show = br#"{"model_info":{"llama.context_length":8192}}"#;
    assert_eq!(parse_ollama_show(show), Some(8192));
    let ps = br#"{"models":[{"name":"m","context_length":4096}]}"#;
    assert_eq!(parse_ollama_ps(ps, "m"), Some(4096));
}

#[test]
fn ollama_show_falls_back_to_num_ctx_and_rejects_zero() {
    let show =
        br#"{"model_info":{"llama.context_length":0},"parameters":"stop \"x\"\nnum_ctx 2048"}"#;
    assert_eq!(parse_ollama_show(show), Some(2048));
    assert_eq!(
        parse_ollama_show(br#"{"model_info":{"llama.context_length":0}}"#),
        None
    );
}

#[tokio::test]
async fn a_404_is_no_fields_not_a_turn_failure() {
    let outcome = fetch_status(404, b"").await;
    assert!(matches!(outcome, CatalogOutcome::NoFields));
}

#[tokio::test]
async fn a_401_is_unauthorized_and_a_500_is_unavailable() {
    assert!(matches!(
        fetch_status(401, b"").await,
        CatalogOutcome::Unauthorized
    ));
    assert!(matches!(
        fetch_status(403, b"").await,
        CatalogOutcome::Unauthorized
    ));
    assert!(matches!(
        fetch_status(500, b"").await,
        CatalogOutcome::Unavailable
    ));
}

#[tokio::test]
async fn a_304_is_not_modified() {
    assert!(matches!(
        fetch_status(304, b"").await,
        CatalogOutcome::NotModified
    ));
}

#[tokio::test]
async fn a_successful_catalog_copies_the_etag() {
    let body = br#"{"data":[{"id":"m","context_length":65536}]}"#;
    let transport =
        RecordingTransport::new(200, vec![("ETag".into(), "\"v2\"".into())], body.to_vec());
    let catalog = HttpModelCatalog::new(Arc::new(transport));
    let outcome = catalog.fetch(&provider(), "m", None, None).await;
    assert_eq!(
        outcome,
        CatalogOutcome::Updated {
            limits: CatalogModelLimits {
                context_window: Some(65_536),
                max_input_tokens: None,
                max_completion_tokens: None,
            },
            capabilities: CatalogCapabilities::default(),
            etag: Some("\"v2\"".into()),
        }
    );
}

#[test]
fn an_etag_is_sent_as_if_none_match() {
    let (transport, catalog) = recording_catalog(304, vec![], b"");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime");
    let outcome = runtime.block_on(catalog.fetch(&provider(), "m", Some("\"abc\""), None));
    assert!(matches!(outcome, CatalogOutcome::NotModified));
    assert!(
        transport
            .last_request()
            .headers
            .iter()
            .any(|(name, value)| {
                name.eq_ignore_ascii_case("if-none-match") && value == "\"abc\""
            })
    );
}

#[tokio::test]
async fn an_authorization_header_appears_only_with_a_credential() {
    let (transport, catalog) = recording_catalog(304, vec![], b"");
    let credential = CredentialHandle::new("sentinel");
    let _ = catalog
        .fetch(&provider(), "m", None, Some(&credential))
        .await;
    let request = transport.last_request();
    assert!(request.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("authorization") && value == "Bearer sentinel"
    }));

    let (transport, catalog) = recording_catalog(304, vec![], b"");
    let _ = catalog.fetch(&provider(), "m", None, None).await;
    assert!(
        !transport
            .last_request()
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("authorization"))
    );
}

#[tokio::test]
async fn the_catalog_url_is_the_base_url_plus_models() {
    let (transport, catalog) = recording_catalog(304, vec![], b"");
    let _ = catalog.fetch(&provider(), "m", None, None).await;
    assert_eq!(
        transport.last_request().url,
        "https://api.example.com/v1/models"
    );
}

#[tokio::test]
async fn the_catalog_agent_comes_from_the_shared_constructor() {
    // 32.5 AC-2 single source: the catalog path reads
    // `attribution::user_agent`, so the comment can never appear on one path
    // and not the other. While SITE_URL is None this passes against the old
    // literal too — it is a pin, and it gains its teeth in the commit that
    // sets SITE_URL.
    let (transport, catalog) = recording_catalog(304, vec![], b"");
    let _ = catalog.fetch(&provider(), "m", None, None).await;
    let request = transport.last_request();
    let agent = header_value(&request.headers, "user-agent");
    assert_eq!(agent, Some(user_agent(SITE_URL).as_str()));
}

#[tokio::test]
async fn an_openrouter_catalog_read_carries_no_attribution_yet() {
    // 32.5 AC-1 on the catalog path, with the host that would trigger it.
    let (transport, catalog) = recording_catalog(304, vec![], b"");
    let mut openrouter = provider();
    openrouter.base_url = "https://openrouter.ai/api/v1".into();
    let _ = catalog.fetch(&openrouter, "m", None, None).await;
    let request = transport.last_request();
    assert_eq!(request.url, "https://openrouter.ai/api/v1/models");
    assert!(
        !carries_attribution(&request.headers),
        "{:?}",
        request.headers
    );
}

#[tokio::test]
async fn ollama_tries_ps_then_show_and_uses_the_serving_context() {
    let transport = RecordingTransport::new(200, vec![], br#"{"models":[]}"#.to_vec());
    transport.push_response(
        200,
        vec![],
        br#"{"model_info":{"qwen.context_length":32768}}"#.to_vec(),
    );
    let catalog = HttpModelCatalog::new(Arc::new(transport.clone()));
    let outcome = catalog.fetch(&ollama_provider(), "qwen", None, None).await;
    assert_eq!(
        outcome,
        CatalogOutcome::Updated {
            limits: CatalogModelLimits {
                context_window: Some(32_768),
                max_input_tokens: None,
                max_completion_tokens: None,
            },
            capabilities: CatalogCapabilities::default(),
            etag: None,
        }
    );
    let requests = transport.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, "GET");
    assert_eq!(requests[0].url, "http://127.0.0.1:11434/api/ps");
    assert_eq!(requests[1].method, "POST");
    assert_eq!(requests[1].url, "http://127.0.0.1:11434/api/show");
    let body: serde_json::Value = serde_json::from_slice(&requests[1].body).expect("json body");
    assert_eq!(body["model"], "qwen");
}

#[tokio::test]
async fn ollama_ps_context_short_circuits_show() {
    let (transport, catalog) = recording_catalog(
        200,
        vec![],
        br#"{"models":[{"model":"qwen","context_length":16384}]}"#,
    );
    let outcome = catalog.fetch(&ollama_provider(), "qwen", None, None).await;
    assert!(matches!(
        outcome,
        CatalogOutcome::Updated {
            limits: CatalogModelLimits {
                context_window: Some(16_384),
                ..
            },
            ..
        }
    ));
    assert_eq!(transport.request_count(), 1);
}

#[tokio::test]
async fn a_timeout_is_unavailable() {
    let transport = RecordingTransport::new(200, vec![], br#"{"data":[]}"#.to_vec());
    transport.delay(Duration::from_millis(200));
    let catalog =
        HttpModelCatalog::new(Arc::new(transport)).with_timeout(Duration::from_millis(20));
    let outcome = catalog.fetch(&provider(), "m", None, None).await;
    assert!(matches!(outcome, CatalogOutcome::Unavailable));
}

#[tokio::test]
async fn a_body_past_the_byte_ceiling_is_not_parsed() {
    let mut body = vec![b' '; 1_048_576 + 1];
    body.extend_from_slice(br#"{"data":[{"id":"m","context_length":4096}]}"#);
    let (_, catalog) = recording_catalog(200, vec![], &body);
    let outcome = catalog.fetch(&provider(), "m", None, None).await;
    assert!(matches!(outcome, CatalogOutcome::NoFields));
}

#[test]
fn a_wrong_typed_modality_field_is_ignored() {
    let body = br#"{"data":[{"id":"m","context_length":4096,"input_modalities":"image"}]}"#;
    assert_eq!(
        parse_models_capabilities(body, "m"),
        CatalogCapabilities::default()
    );
    let nested = br#"{"data":[{"id":"m","architecture":{"input_modalities":{"image":true}}}]}"#;
    assert_eq!(
        parse_models_capabilities(nested, "m"),
        CatalogCapabilities::default()
    );
}

#[test]
fn an_openrouter_modality_list_reports_vision() {
    let body = br#"{"data":[{"id":"m","architecture":{"input_modalities":["text","image"]}}]}"#;
    assert_eq!(
        parse_models_capabilities(body, "m"),
        CatalogCapabilities { vision: Some(true) }
    );
    let text = br#"{"data":[{"id":"m","input_modalities":["text"]}]}"#;
    assert_eq!(
        parse_models_capabilities(text, "m"),
        CatalogCapabilities {
            vision: Some(false)
        }
    );
}

#[test]
fn ollama_capabilities_come_from_show() {
    assert_eq!(
        parse_ollama_capabilities(br#"{"capabilities":["completion","vision"]}"#),
        CatalogCapabilities { vision: Some(true) }
    );
    assert_eq!(
        parse_ollama_capabilities(br#"{"capabilities":["completion"]}"#),
        CatalogCapabilities {
            vision: Some(false)
        }
    );
    assert_eq!(
        parse_ollama_capabilities(b"not json"),
        CatalogCapabilities::default()
    );
}

#[tokio::test]
async fn one_models_request_yields_window_and_capabilities() {
    let body = br#"{"data":[{"id":"m","context_length":65536,"architecture":{"input_modalities":["text","image"]}}]}"#;
    let (transport, catalog) = recording_catalog(200, vec![], body);
    let outcome = catalog.fetch(&provider(), "m", None, None).await;
    assert_eq!(
        outcome,
        CatalogOutcome::Updated {
            limits: CatalogModelLimits {
                context_window: Some(65_536),
                max_input_tokens: None,
                max_completion_tokens: None,
            },
            capabilities: CatalogCapabilities { vision: Some(true) },
            etag: None,
        }
    );
    assert_eq!(transport.request_count(), 1);
}

#[tokio::test]
async fn ollama_capabilities_without_a_window_are_still_an_entry() {
    let transport = RecordingTransport::new(200, vec![], br#"{"models":[]}"#.to_vec());
    transport.push_response(
        200,
        vec![],
        br#"{"capabilities":["completion","vision"]}"#.to_vec(),
    );
    let catalog = HttpModelCatalog::new(Arc::new(transport));
    let outcome = catalog.fetch(&ollama_provider(), "qwen", None, None).await;
    assert_eq!(
        outcome,
        CatalogOutcome::Updated {
            limits: CatalogModelLimits::default(),
            capabilities: CatalogCapabilities { vision: Some(true) },
            etag: None,
        }
    );
}

async fn fetch_status(status: u16, body: &[u8]) -> CatalogOutcome {
    let (_, catalog) = recording_catalog(status, vec![], body);
    catalog.fetch(&provider(), "m", None, None).await
}

fn provider() -> ProviderConfig {
    ProviderConfig {
        provider_id: "p".into(),
        kind: "openai_compatible".into(),
        base_url: "https://api.example.com/v1".into(),
        models: Vec::new(),
        secret_ref: None,
        oauth: None,
        native_compaction: None,
        compat: Default::default(),
        timeouts: Default::default(),
        retry: Default::default(),
    }
}

fn ollama_provider() -> ProviderConfig {
    ProviderConfig {
        base_url: "http://127.0.0.1:11434/v1".into(),
        ..provider()
    }
}

fn recording_catalog(
    status: u16,
    headers: Vec<(String, String)>,
    body: &[u8],
) -> (RecordingTransport, HttpModelCatalog) {
    let transport = RecordingTransport::new(status, headers, body.to_vec());
    let catalog = HttpModelCatalog::new(Arc::new(transport.clone()));
    (transport, catalog)
}

struct RecordedResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct RecordingState {
    responses: VecDeque<RecordedResponse>,
    requests: Vec<HttpRequest>,
    delay: Option<Duration>,
}

#[derive(Clone)]
struct RecordingTransport {
    state: Arc<Mutex<RecordingState>>,
}

impl RecordingTransport {
    fn new(status: u16, headers: Vec<(String, String)>, body: Vec<u8>) -> Self {
        Self {
            state: Arc::new(Mutex::new(RecordingState {
                responses: VecDeque::from([RecordedResponse {
                    status,
                    headers,
                    body,
                }]),
                requests: Vec::new(),
                delay: None,
            })),
        }
    }

    fn push_response(&self, status: u16, headers: Vec<(String, String)>, body: Vec<u8>) {
        self.state
            .lock()
            .expect("recording transport lock")
            .responses
            .push_back(RecordedResponse {
                status,
                headers,
                body,
            });
    }

    fn delay(&self, delay: Duration) {
        self.state.lock().expect("recording transport lock").delay = Some(delay);
    }

    fn request_count(&self) -> usize {
        self.state
            .lock()
            .expect("recording transport lock")
            .requests
            .len()
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.state
            .lock()
            .expect("recording transport lock")
            .requests
            .clone()
    }

    fn last_request(&self) -> HttpRequest {
        self.requests().pop().expect("one recorded request")
    }
}

impl Transport for RecordingTransport {
    fn send<'a>(
        &'a self,
        request: HttpRequest,
    ) -> SeamFuture<'a, Result<HttpResponse, TransportError>> {
        let (response, delay) = {
            let mut state = self.state.lock().expect("recording transport lock");
            state.requests.push(request);
            (state.responses.pop_front(), state.delay)
        };
        Box::pin(async move {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            let Some(response) = response else {
                return Err(TransportError {
                    message: "recording exhausted".into(),
                });
            };
            let body = response.body;
            let stream = futures_util::stream::once(async move { Ok(bytes::Bytes::from(body)) });
            Ok(HttpResponse {
                status: response.status,
                headers: response.headers,
                body: Box::pin(stream),
            })
        })
    }
}
