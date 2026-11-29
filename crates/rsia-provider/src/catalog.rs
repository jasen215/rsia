//! The optional provider model-catalog seam (spec 32.1 §3.4).
//!
//! A catalog is a metadata read, never an inference probe. Every failure is
//! reduced to a [`CatalogOutcome`] the cache can classify; a missing catalog
//! is not a failed turn. The transport is injected so the seam is testable
//! without a socket.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use rsia_core::config::{CatalogCapabilities, ProviderConfig};
use rsia_core::context::model_limits::{CatalogModelLimits, EndpointFamily, classify_endpoint};
use rsia_extension::{CredentialHandle, SeamFuture};
use serde_json::Value;

use crate::attribution::{SITE_URL, attribution_headers, user_agent};
use crate::transport::{HttpRequest, Transport};

/// The default deadline for one catalog read.
pub const DEFAULT_CATALOG_TIMEOUT: Duration = Duration::from_secs(2);

/// The most response bytes a catalog read will consume.
pub const MAX_CATALOG_BYTES: usize = 1_048_576;

/// The catalog candidate paths for a context window, in precedence order.
const CONTEXT_WINDOW_PATHS: &[&[&str]] = &[
    &["context_length"],
    &["max_context_length"],
    &["max_model_len"],
    &["context_window"],
    &["input_token_limit"],
    &["limits", "context_window"],
    &["top_provider", "context_length"],
];

/// The catalog candidate paths for an input-token cap, in precedence order.
const MAX_INPUT_PATHS: &[&[&str]] = &[&["max_input_tokens"], &["limits", "max_input_tokens"]];

/// The catalog candidate paths for an output-token cap, in precedence order.
const MAX_COMPLETION_PATHS: &[&[&str]] = &[
    &["max_completion_tokens"],
    &["max_output_tokens"],
    &["limits", "max_output_tokens"],
    &["top_provider", "max_completion_tokens"],
];

/// Reads provider-declared model limits without failing a turn.
pub trait ModelCatalog: Send + Sync {
    /// Reads the limits for one model, sending `etag` as `If-None-Match` when
    /// the caller holds one.
    fn fetch<'a>(
        &'a self,
        provider: &'a ProviderConfig,
        model: &'a str,
        etag: Option<&'a str>,
        credential: Option<&'a CredentialHandle>,
    ) -> SeamFuture<'a, CatalogOutcome>;
}

/// What one catalog read learned, in the terms the cache persists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogOutcome {
    /// A parsed entry, with the response `etag` when the provider sent one.
    Updated {
        /// The window fields the entry declared; empty when the response
        /// carried only capabilities.
        limits: CatalogModelLimits,
        /// The capabilities the entry declared, empty when it named none.
        capabilities: CatalogCapabilities,
        /// The opaque validator for the next conditional request.
        etag: Option<String>,
    },
    /// The provider answered `304`; the cached value still holds.
    NotModified,
    /// The endpoint does not offer a readable catalog entry.
    NoFields,
    /// The provider rejected the credential.
    Unauthorized,
    /// A timeout, transport failure, or server error.
    Unavailable,
}

/// A [`ModelCatalog`] over the shared HTTP transport.
pub struct HttpModelCatalog {
    transport: Arc<dyn Transport>,
    timeout: Duration,
}

impl HttpModelCatalog {
    /// Builds a catalog over the given transport with the default 2 s timeout.
    #[must_use]
    pub fn new(transport: Arc<dyn Transport>) -> Self {
        Self {
            transport,
            timeout: DEFAULT_CATALOG_TIMEOUT,
        }
    }

    /// Replaces the deadline; tests use a short one.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Reads one catalog and maps every failure class.
    async fn read<'a>(
        &'a self,
        provider: &'a ProviderConfig,
        model: &'a str,
        etag: Option<&'a str>,
        credential: Option<&'a CredentialHandle>,
    ) -> CatalogOutcome {
        match classify_endpoint(&provider.base_url) {
            EndpointFamily::Ollama => self.read_ollama(provider, model, etag, credential).await,
            EndpointFamily::Remote | EndpointFamily::LocalOpenAiCompatible => {
                self.read_models(provider, model, etag, credential).await
            }
        }
    }

    /// `GET <base_url>/models` for every non-Ollama endpoint.
    async fn read_models<'a>(
        &'a self,
        provider: &'a ProviderConfig,
        model: &'a str,
        etag: Option<&'a str>,
        credential: Option<&'a CredentialHandle>,
    ) -> CatalogOutcome {
        let url = format!("{}/models", provider.base_url.trim_end_matches('/'));
        let request = request(&provider.base_url, "GET", url, Vec::new(), etag, credential);
        let Some(response) = self.exchange(request).await else {
            return CatalogOutcome::Unavailable;
        };
        if let Some(outcome) = status_outcome(response.status) {
            return outcome;
        }
        if !(200..300).contains(&response.status) {
            return CatalogOutcome::NoFields;
        }
        let Some(entry) = parse_models_entry(&response.body, model) else {
            return CatalogOutcome::NoFields;
        };
        if entry.limits == CatalogModelLimits::default() && entry.capabilities.is_empty() {
            return CatalogOutcome::NoFields;
        }
        CatalogOutcome::Updated {
            limits: entry.limits,
            capabilities: entry.capabilities,
            etag: header(&response, "etag"),
        }
    }

    /// `GET <root>/api/ps`, then `POST <root>/api/show` when `/api/ps` is silent.
    async fn read_ollama<'a>(
        &'a self,
        provider: &'a ProviderConfig,
        model: &'a str,
        etag: Option<&'a str>,
        credential: Option<&'a CredentialHandle>,
    ) -> CatalogOutcome {
        let root = ollama_root(&provider.base_url);

        let ps_url = format!("{root}/api/ps");
        let ps_request = request(
            &provider.base_url,
            "GET",
            ps_url,
            Vec::new(),
            etag,
            credential,
        );
        if let Some(response) = self.exchange(ps_request).await {
            match response.status {
                304 => return CatalogOutcome::NotModified,
                401 | 403 => return CatalogOutcome::Unauthorized,
                408 | 429 | 500..=599 => return CatalogOutcome::Unavailable,
                _ => {}
            }
            if (200..300).contains(&response.status)
                && let Some(window) = parse_ollama_ps(&response.body, model)
            {
                return CatalogOutcome::Updated {
                    limits: CatalogModelLimits {
                        context_window: Some(window),
                        ..CatalogModelLimits::default()
                    },
                    // `/api/ps` names no capabilities; only `/api/show` does.
                    capabilities: CatalogCapabilities::default(),
                    etag: header(&response, "etag"),
                };
            }
        }

        let show_url = format!("{root}/api/show");
        let body = match serde_json::to_vec(&serde_json::json!({ "model": model })) {
            Ok(body) => body,
            Err(_) => return CatalogOutcome::NoFields,
        };
        let show_request = request(&provider.base_url, "POST", show_url, body, etag, credential);
        let Some(response) = self.exchange(show_request).await else {
            return CatalogOutcome::Unavailable;
        };
        if let Some(outcome) = status_outcome(response.status) {
            return outcome;
        }
        if !(200..300).contains(&response.status) {
            return CatalogOutcome::NoFields;
        }
        let Ok(value) = serde_json::from_slice::<Value>(&response.body) else {
            return CatalogOutcome::NoFields;
        };
        let (window, capabilities) = ollama_show_facts(&value);
        if window.is_none() && capabilities.is_empty() {
            return CatalogOutcome::NoFields;
        }
        CatalogOutcome::Updated {
            limits: CatalogModelLimits {
                context_window: window,
                ..CatalogModelLimits::default()
            },
            capabilities,
            etag: header(&response, "etag"),
        }
    }

    /// Sends one request and reads a bounded body.
    ///
    /// `None` carries no detail: every transport failure maps to
    /// [`CatalogOutcome::Unavailable`] at the call site.
    async fn exchange(&self, request: HttpRequest) -> Option<CatalogResponse> {
        let mut response = self.transport.send(request).await.ok()?;
        let status = response.status;
        let headers = std::mem::take(&mut response.headers);
        let mut body = Vec::new();
        while let Some(chunk) = response.body.next().await {
            let chunk = chunk.ok()?;
            let remaining = MAX_CATALOG_BYTES.saturating_sub(body.len());
            if chunk.len() > remaining {
                body.extend_from_slice(&chunk[..remaining]);
                break;
            }
            body.extend_from_slice(&chunk);
        }
        Some(CatalogResponse {
            status,
            headers,
            body,
        })
    }
}

impl ModelCatalog for HttpModelCatalog {
    fn fetch<'a>(
        &'a self,
        provider: &'a ProviderConfig,
        model: &'a str,
        etag: Option<&'a str>,
        credential: Option<&'a CredentialHandle>,
    ) -> SeamFuture<'a, CatalogOutcome> {
        Box::pin(async move {
            match tokio::time::timeout(self.timeout, self.read(provider, model, etag, credential))
                .await
            {
                Ok(outcome) => outcome,
                Err(_) => CatalogOutcome::Unavailable,
            }
        })
    }
}

/// One response with its body already read, capped at [`MAX_CATALOG_BYTES`].
struct CatalogResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Builds a request with the catalog headers. `url` is the call site's full
/// route; `base_url` supplies the host the app-attribution headers key on.
fn request(
    base_url: &str,
    method: &'static str,
    url: String,
    body: Vec<u8>,
    etag: Option<&str>,
    credential: Option<&CredentialHandle>,
) -> HttpRequest {
    let mut headers = vec![
        ("Accept".to_string(), "application/json".to_string()),
        ("User-Agent".to_string(), user_agent(SITE_URL)),
    ];
    if !body.is_empty() {
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
    }
    if let Some(credential) = credential {
        headers.push((
            "Authorization".to_string(),
            format!("Bearer {}", credential.expose()),
        ));
    }
    if let Some(etag) = etag {
        headers.push(("If-None-Match".to_string(), etag.to_string()));
    }
    headers.extend(attribution_headers(base_url, SITE_URL));
    HttpRequest {
        method,
        url,
        headers,
        body,
    }
}

/// Maps the statuses that end a read before parsing.
fn status_outcome(status: u16) -> Option<CatalogOutcome> {
    match status {
        304 => Some(CatalogOutcome::NotModified),
        401 | 403 => Some(CatalogOutcome::Unauthorized),
        404 => Some(CatalogOutcome::NoFields),
        408 | 429 | 500..=599 => Some(CatalogOutcome::Unavailable),
        _ => None,
    }
}

/// Returns the named header, case-insensitively, when it is non-empty.
fn header(response: &CatalogResponse, name: &str) -> Option<String> {
    response
        .headers
        .iter()
        .find(|(header_name, _)| header_name.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
        .filter(|value| !value.is_empty())
}

/// Strips a trailing `/v1` and slash so Ollama's native routes sit at the root.
fn ollama_root(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    trimmed.strip_suffix("/v1").unwrap_or(trimmed).to_string()
}

/// Finds the `data[]` entry whose `id` equals `model` and reads its limits.
///
/// Returns `None` for a non-JSON body, a missing entry, or an entry with no
/// usable field. Zero values are absent and the next candidate is tried.
#[must_use]
pub fn parse_models_catalog(body: &[u8], model: &str) -> Option<CatalogModelLimits> {
    let entry = parse_models_entry(body, model)?;
    (entry.limits != CatalogModelLimits::default()).then_some(entry.limits)
}

/// Reads the capability fields of one `/models` entry.
///
/// A body that is not JSON, names no matching entry, or carries no modality
/// field returns the empty value ("the catalog offered nothing"). A wrong
/// type is treated the same as an absent field.
#[must_use]
pub fn parse_models_capabilities(body: &[u8], model: &str) -> CatalogCapabilities {
    parse_models_entry(body, model)
        .map_or(CatalogCapabilities::default(), |entry| entry.capabilities)
}

/// One entry parsed from a `/models` response.
struct ModelsEntry {
    limits: CatalogModelLimits,
    capabilities: CatalogCapabilities,
}

/// Parses one `/models` entry once, producing both facts.
fn parse_models_entry(body: &[u8], model: &str) -> Option<ModelsEntry> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let entry = value
        .get("data")?
        .as_array()?
        .iter()
        .find(|entry| entry.get("id").and_then(Value::as_str) == Some(model))?;
    Some(ModelsEntry {
        limits: CatalogModelLimits {
            context_window: first_positive(entry, CONTEXT_WINDOW_PATHS),
            max_input_tokens: first_positive(entry, MAX_INPUT_PATHS),
            max_completion_tokens: first_positive(entry, MAX_COMPLETION_PATHS),
        },
        capabilities: CatalogCapabilities {
            vision: modality_vision(entry),
        },
    })
}

/// The candidate paths for an input-modality list, in precedence order.
///
/// The union is deliberate: OpenRouter publishes
/// `architecture.input_modalities`, other OpenAI-compatible endpoints publish
/// a top-level `input_modalities`. Accepting both everywhere costs nothing and
/// keeps one list instead of one per endpoint family.
const INPUT_MODALITY_PATHS: &[&[&str]] =
    &[&["input_modalities"], &["architecture", "input_modalities"]];

/// Whether a modality list declares `"image"`.
///
/// Only an array is a declaration: any other type is treated as absent, so a
/// string or object never turns into a truthy capability.
fn modality_vision(entry: &Value) -> Option<bool> {
    INPUT_MODALITY_PATHS.iter().find_map(|path| {
        let modalities = at_path(entry, path)?.as_array()?;
        Some(
            modalities
                .iter()
                .any(|modality| modality.as_str() == Some("image")),
        )
    })
}

/// Reads the serving context from Ollama's `/api/show` response.
///
/// `model_info` keys ending in `.context_length` win; `parameters` containing
/// `num_ctx N` is the fallback. Zero is absent, so the fallback still applies.
#[must_use]
pub fn parse_ollama_show(body: &[u8]) -> Option<u32> {
    let value: Value = serde_json::from_slice(body).ok()?;
    ollama_show_window(&value)
}

/// Reads the window and capabilities of one `/api/show` body.
fn ollama_show_facts(value: &Value) -> (Option<u32>, CatalogCapabilities) {
    (ollama_show_window(value), ollama_show_capabilities(value))
}

/// The serving context declared by `/api/show`.
fn ollama_show_window(value: &Value) -> Option<u32> {
    if let Some(model_info) = value.get("model_info").and_then(Value::as_object) {
        for (key, field) in model_info {
            if key.ends_with(".context_length")
                && let Some(window) = positive_u32(field)
            {
                return Some(window);
            }
        }
    }
    scan_parameters(value.get("parameters")?)
}

/// Reads the capability array of Ollama's `/api/show` response.
///
/// The array is the only source: a present array without `"vision"` is an
/// explicit `false`, while an absent or wrong-typed field offers nothing.
#[must_use]
pub fn parse_ollama_capabilities(body: &[u8]) -> CatalogCapabilities {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return CatalogCapabilities::default();
    };
    ollama_show_capabilities(&value)
}

/// The capability array of one parsed `/api/show` body.
fn ollama_show_capabilities(value: &Value) -> CatalogCapabilities {
    let Some(capabilities) = value.get("capabilities").and_then(Value::as_array) else {
        return CatalogCapabilities::default();
    };
    CatalogCapabilities {
        vision: Some(
            capabilities
                .iter()
                .any(|capability| capability.as_str() == Some("vision")),
        ),
    }
}

/// Reads the loaded model's `context_length` from Ollama's `/api/ps`.
///
/// An entry matches on `name` or `model`; the first matching entry with a
/// positive `context_length` wins.
#[must_use]
pub fn parse_ollama_ps(body: &[u8], model: &str) -> Option<u32> {
    let value: Value = serde_json::from_slice(body).ok()?;
    value
        .get("models")?
        .as_array()?
        .iter()
        .filter(|entry| {
            entry.get("name").and_then(Value::as_str) == Some(model)
                || entry.get("model").and_then(Value::as_str) == Some(model)
        })
        .find_map(|entry| positive_u32(entry.get("context_length")?))
}

/// Returns the first positive value among the candidate paths.
fn first_positive(entry: &Value, paths: &[&[&str]]) -> Option<u32> {
    paths
        .iter()
        .find_map(|path| positive_u32(at_path(entry, path)?))
}

/// Walks a nested object path, returning the value at its end.
fn at_path<'a>(entry: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter()
        .try_fold(entry, |current, key| current.get(*key))
}

/// A JSON number or numeric string, when positive and representable as `u32`.
fn positive_u32(value: &Value) -> Option<u32> {
    let number = match value {
        Value::Number(number) => number.as_u64()?,
        Value::String(text) => text.parse::<u64>().ok()?,
        _ => return None,
    };
    u32::try_from(number).ok().filter(|window| *window > 0)
}

/// Scans Ollama's `parameters` field, which is a string or an array of lines.
fn scan_parameters(value: &Value) -> Option<u32> {
    match value {
        Value::String(text) => scan_num_ctx(text),
        Value::Array(items) => items.iter().find_map(scan_parameters),
        _ => None,
    }
}

/// Finds `num_ctx N` or `num_ctx=N`, returning the first positive value.
fn scan_num_ctx(text: &str) -> Option<u32> {
    let mut tokens = text.split_whitespace();
    while let Some(token) = tokens.next() {
        if token == "num_ctx" {
            if let Some(window) = tokens.next().and_then(parse_positive) {
                return Some(window);
            }
        } else if let Some(rest) = token.strip_prefix("num_ctx=")
            && let Some(window) = parse_positive(rest)
        {
            return Some(window);
        }
    }
    None
}

/// Parses a positive decimal window.
fn parse_positive(text: &str) -> Option<u32> {
    text.parse::<u32>().ok().filter(|window| *window > 0)
}
