//! OpenAI chat-completions request mapping (spec 32 §4.1).

use rsia_core::config::{
    MaxTokensField, ModelSpec, ProviderConfig, ReasoningEffort, ReasoningFormat,
};
use rsia_extension::{CompletionRequest, CredentialHandle, ProviderError};
use serde_json::{Value, json};

use crate::attribution::{SITE_URL, attribution_headers, user_agent};

pub use rsia_core::context::wire::map_messages;

/// The smaller of the caller's ceiling and the model's ceiling.
pub fn effective_max_tokens(requested: u64, model_max: u32) -> Result<u64, ProviderError> {
    let value = requested.min(u64::from(model_max));
    if value == 0 {
        return Err(ProviderError::InternalError);
    }
    Ok(value)
}

/// Build the JSON body for one streaming request.
pub fn build_request_body(
    config: &ProviderConfig,
    spec: &ModelSpec,
    request: &CompletionRequest,
) -> Result<Value, ProviderError> {
    let max_tokens = effective_max_tokens(request.max_output_tokens, spec.max_output_tokens)?;
    let mut body = json!({
        "model": request.model,
        "messages": map_messages(&request.messages, config.compat.reasoning_format, &request.images),
        "stream": true,
    });
    let field = match config.compat.max_tokens_field {
        MaxTokensField::MaxTokens => "max_tokens",
        MaxTokensField::MaxCompletionTokens => "max_completion_tokens",
    };
    body[field] = json!(max_tokens);
    if config.compat.stream_usage {
        body["stream_options"] = json!({"include_usage": true});
    }
    let effort = request
        .reasoning_effort
        .as_deref()
        .and_then(ReasoningEffort::parse)
        .or_else(|| spec.reasoning.as_ref().map(|reasoning| reasoning.effort));
    apply_reasoning(&mut body, effort, config.compat.reasoning_format);
    if !request.tools.is_empty() {
        let tools: Vec<Value> = request
            .tools
            .iter()
            .map(rsia_core::tools::provider_tool_json)
            .collect();
        body["tools"] = Value::Array(tools);
    }
    Ok(body)
}

/// Write the dialect shape for one configured effort.
fn apply_reasoning(
    body: &mut Value,
    effort: Option<ReasoningEffort>,
    reasoning_format: ReasoningFormat,
) {
    let Some(effort) = effort else {
        return;
    };
    match reasoning_format {
        ReasoningFormat::OpenRouter => {
            let wire = match effort {
                ReasoningEffort::Off => "none",
                ReasoningEffort::Low | ReasoningEffort::Medium | ReasoningEffort::High => {
                    effort.as_str()
                }
            };
            body["reasoning"] = json!({"effort": wire});
        }
        ReasoningFormat::DeepSeek => match effort {
            ReasoningEffort::Off => {
                body["thinking"] = json!({"type": "disabled"});
            }
            ReasoningEffort::Low | ReasoningEffort::Medium | ReasoningEffort::High => {
                body["thinking"] = json!({"type": "enabled"});
                body["reasoning_effort"] = json!(effort.as_str());
            }
        },
    }
}

/// Request headers; `Authorization` appears only when a credential exists and
/// the app-attribution headers come last, only for an OpenRouter endpoint while
/// a site URL exists.
pub fn build_headers(
    credential: Option<&CredentialHandle>,
    base_url: &str,
) -> Vec<(String, String)> {
    let mut headers = vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Accept".to_string(), "text/event-stream".to_string()),
        ("User-Agent".to_string(), user_agent(SITE_URL)),
    ];
    if let Some(credential) = credential {
        headers.push((
            "Authorization".to_string(),
            format!("Bearer {}", credential.expose()),
        ));
    }
    headers.extend(attribution_headers(base_url, SITE_URL));
    headers
}

/// `base_url` plus the chat-completions route, without a double slash.
pub fn endpoint_url(base_url: &str) -> String {
    format!("{}/chat/completions", base_url.trim_end_matches('/'))
}
