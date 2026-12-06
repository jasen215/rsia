//! OpenAI chat-completions request mapping (spec 32 §4.1).

use std::fmt::Write as _;

use rsia_core::config::{
    MaxTokensField, ModelSpec, ProviderConfig, ReasoningEffort, ReasoningFormat,
};
use rsia_extension::{CompletionRequest, CredentialHandle, ProviderError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::attribution::{SITE_URL, attribution_headers, user_agent};

pub use rsia_core::context::wire::map_messages;

/// The OpenRouter spelling for `effort = off`.
const OPENROUTER_OFF_EFFORT: &str = "none";
/// The DeepSeek thinking-type spellings.
const THINKING_DISABLED: &str = "disabled";
const THINKING_ENABLED: &str = "enabled";

/// The smaller of the caller's ceiling and the model's ceiling.
///
/// A zero model ceiling means the field was unset; the frozen request value is
/// then the only ceiling. A zero request is still an internal error.
pub fn effective_max_tokens(requested: u64, model_max: u32) -> Result<u64, ProviderError> {
    let value = if model_max == 0 {
        requested
    } else {
        requested.min(u64::from(model_max))
    };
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
                ReasoningEffort::Off => OPENROUTER_OFF_EFFORT,
                ReasoningEffort::Low | ReasoningEffort::Medium | ReasoningEffort::High => {
                    effort.as_str()
                }
            };
            body["reasoning"] = json!({"effort": wire});
        }
        ReasoningFormat::DeepSeek => match effort {
            ReasoningEffort::Off => {
                body["thinking"] = json!({"type": THINKING_DISABLED});
            }
            ReasoningEffort::Low | ReasoningEffort::Medium | ReasoningEffort::High => {
                body["thinking"] = json!({"type": THINKING_ENABLED});
                body["reasoning_effort"] = json!(effort.as_str());
            }
        },
    }
}

/// One constructed request body's compat-sensitive shape; it carries no
/// content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestShape {
    /// The configured dialect that decided the reasoning fields.
    pub dialect: ReasoningFormat,
    /// The effort read back from the body; `None` when no reasoning field was sent.
    pub effort: Option<ReasoningEffort>,
    /// The compat field paths present in the body, in a fixed order.
    pub fields: Vec<RequestField>,
    /// The serialized request-body byte count.
    pub body_bytes: u64,
}

/// Shape vocabulary; the serde name is the JSON path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestField {
    /// `reasoning.effort`.
    #[serde(rename = "reasoning.effort")]
    ReasoningEffort,
    /// `thinking.type`.
    #[serde(rename = "thinking.type")]
    ThinkingType,
    /// `reasoning_effort`.
    #[serde(rename = "reasoning_effort")]
    ReasoningEffortFlat,
    /// `max_tokens`.
    #[serde(rename = "max_tokens")]
    MaxTokens,
    /// `max_completion_tokens`.
    #[serde(rename = "max_completion_tokens")]
    MaxCompletionTokens,
    /// `stream_options.include_usage`.
    #[serde(rename = "stream_options.include_usage")]
    StreamOptionsIncludeUsage,
    /// `tools`.
    #[serde(rename = "tools")]
    Tools,
}

impl RequestField {
    /// The text-line spelling, identical to the serde name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReasoningEffort => "reasoning.effort",
            Self::ThinkingType => "thinking.type",
            Self::ReasoningEffortFlat => "reasoning_effort",
            Self::MaxTokens => "max_tokens",
            Self::MaxCompletionTokens => "max_completion_tokens",
            Self::StreamOptionsIncludeUsage => "stream_options.include_usage",
            Self::Tools => "tools",
        }
    }
}

impl RequestShape {
    /// Read the shape back from the actual body.
    ///
    /// A path with an unknown spelling or an unexpected type counts as absent;
    /// this function never fails and never modifies the body.
    #[must_use]
    pub fn from_body(body: &Value, dialect: ReasoningFormat, body_bytes: u64) -> Self {
        let reasoning_effort = body
            .pointer("/reasoning/effort")
            .and_then(Value::as_str)
            .and_then(effort_from_wire);
        let thinking_type = body.pointer("/thinking/type").and_then(Value::as_str);
        let flat_effort = body
            .pointer("/reasoning_effort")
            .and_then(Value::as_str)
            .and_then(ReasoningEffort::parse);
        let thinking_disabled = thinking_type == Some(THINKING_DISABLED);
        let thinking_enabled_with_effort =
            thinking_type == Some(THINKING_ENABLED) && flat_effort.is_some();
        let flat_applies = flat_effort.is_some()
            && (thinking_type.is_none() || thinking_type == Some(THINKING_ENABLED));
        let effort = reasoning_effort.or({
            if thinking_disabled {
                Some(ReasoningEffort::Off)
            } else if flat_applies {
                flat_effort
            } else {
                None
            }
        });

        let mut fields = Vec::new();
        if reasoning_effort.is_some() {
            fields.push(RequestField::ReasoningEffort);
        }
        if thinking_disabled || thinking_enabled_with_effort {
            fields.push(RequestField::ThinkingType);
        }
        if flat_applies {
            fields.push(RequestField::ReasoningEffortFlat);
        }
        if body.get("max_tokens").is_some() {
            fields.push(RequestField::MaxTokens);
        }
        if body.get("max_completion_tokens").is_some() {
            fields.push(RequestField::MaxCompletionTokens);
        }
        if matches!(
            body.get("stream_options")
                .and_then(|options| options.get("include_usage")),
            Some(Value::Bool(true))
        ) {
            fields.push(RequestField::StreamOptionsIncludeUsage);
        }
        if body
            .get("tools")
            .and_then(Value::as_array)
            .is_some_and(|tools| !tools.is_empty())
        {
            fields.push(RequestField::Tools);
        }

        Self {
            dialect,
            effort,
            fields,
            body_bytes,
        }
    }
}

/// Append the four shape tokens shared by the daemon text line and the CLI.
///
/// `fields` are the wire paths in [`RequestField`] order.
pub fn write_shape_tokens(
    out: &mut String,
    dialect: &str,
    effort: Option<&str>,
    fields: &[String],
    body_bytes: u64,
) {
    write!(
        out,
        " dialect={dialect} effort={} request_fields=",
        effort.unwrap_or("none")
    )
    .expect("writing to a String cannot fail");
    if fields.is_empty() {
        out.push_str("none");
    } else {
        for (index, field) in fields.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(field);
        }
    }
    write!(out, " request_bytes={body_bytes}").expect("writing to a String cannot fail");
}

/// Maps the one OpenRouter off-spelling, then the shared effort vocabulary.
fn effort_from_wire(value: &str) -> Option<ReasoningEffort> {
    if value == OPENROUTER_OFF_EFFORT {
        Some(ReasoningEffort::Off)
    } else {
        ReasoningEffort::parse(value)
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

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_core::config::{Compat, ReasoningConfig, RetryPolicy, Timeouts};
    use rsia_extension::{ToolId, ToolSource, ToolSpec};

    fn model(effort: Option<ReasoningEffort>) -> ModelSpec {
        ModelSpec {
            model: "m".into(),
            label: None,
            context_window: 4096,
            max_output_tokens: 512,
            capabilities: None,
            reasoning: effort.map(|effort| ReasoningConfig {
                effort,
                supported: None,
            }),
        }
    }

    fn config(
        reasoning_format: ReasoningFormat,
        max_tokens_field: MaxTokensField,
        stream_usage: bool,
    ) -> ProviderConfig {
        ProviderConfig {
            provider_id: "p".into(),
            kind: "openai_compatible".into(),
            base_url: "https://example.test/v1".into(),
            models: Vec::new(),
            secret_ref: None,
            oauth: None,
            native_compaction: None,
            compat: Compat {
                reasoning_format,
                max_tokens_field,
                stream_usage,
                ..Compat::default()
            },
            timeouts: Timeouts::default(),
            retry: RetryPolicy::default(),
        }
    }

    fn tool() -> ToolSpec {
        ToolSpec::new(
            ToolId::new("read").unwrap(),
            "read",
            "",
            serde_json::json!({"type": "object"}),
            ToolSource::Builtin,
        )
    }

    fn body_with(
        reasoning_format: ReasoningFormat,
        effort: Option<ReasoningEffort>,
        max_tokens_field: MaxTokensField,
        stream_usage: bool,
        with_tools: bool,
    ) -> Value {
        let config = config(reasoning_format, max_tokens_field, stream_usage);
        let spec = model(effort);
        let mut request = CompletionRequest::new("m", vec![], vec![], 64);
        if with_tools {
            request.tools = vec![tool()];
        }
        build_request_body(&config, &spec, &request).expect("the body builds")
    }

    fn bytes(body: &Value) -> u64 {
        u64::try_from(serde_json::to_vec(body).expect("serializes").len()).expect("fits")
    }

    const ALLOWED_BODY_KEYS: [&str; 10] = [
        "model",
        "messages",
        "stream",
        "max_tokens",
        "max_completion_tokens",
        "stream_options",
        "reasoning",
        "thinking",
        "reasoning_effort",
        "tools",
    ];

    fn assert_body_keys_are_known(body: &Value) {
        for key in body.as_object().expect("a request body object").keys() {
            assert!(
                ALLOWED_BODY_KEYS.contains(&key.as_str()),
                "unlisted request key {key}"
            );
        }
    }

    #[test]
    fn from_body_matches_the_built_body() {
        for reasoning_format in [ReasoningFormat::OpenRouter, ReasoningFormat::DeepSeek] {
            for effort in [
                None,
                Some(ReasoningEffort::Off),
                Some(ReasoningEffort::Low),
                Some(ReasoningEffort::Medium),
                Some(ReasoningEffort::High),
            ] {
                for max_tokens_field in [
                    MaxTokensField::MaxTokens,
                    MaxTokensField::MaxCompletionTokens,
                ] {
                    for stream_usage in [false, true] {
                        for with_tools in [false, true] {
                            let body = body_with(
                                reasoning_format,
                                effort,
                                max_tokens_field,
                                stream_usage,
                                with_tools,
                            );
                            assert_body_keys_are_known(&body);
                            let expected_bytes = bytes(&body);
                            let shape =
                                RequestShape::from_body(&body, reasoning_format, expected_bytes);

                            let mut expected_fields = Vec::new();
                            if effort.is_some() {
                                match reasoning_format {
                                    ReasoningFormat::OpenRouter => {
                                        expected_fields.push(RequestField::ReasoningEffort);
                                    }
                                    ReasoningFormat::DeepSeek => {
                                        expected_fields.push(RequestField::ThinkingType);
                                        if effort != Some(ReasoningEffort::Off) {
                                            expected_fields.push(RequestField::ReasoningEffortFlat);
                                        }
                                    }
                                }
                            }
                            expected_fields.push(match max_tokens_field {
                                MaxTokensField::MaxTokens => RequestField::MaxTokens,
                                MaxTokensField::MaxCompletionTokens => {
                                    RequestField::MaxCompletionTokens
                                }
                            });
                            if stream_usage {
                                expected_fields.push(RequestField::StreamOptionsIncludeUsage);
                            }
                            if with_tools {
                                expected_fields.push(RequestField::Tools);
                            }

                            assert_eq!(shape.dialect, reasoning_format);
                            assert_eq!(shape.body_bytes, expected_bytes);
                            assert_eq!(shape.fields, expected_fields);
                            assert_eq!(shape.effort, effort);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn from_body_treats_malformed_values_as_absent() {
        let body = serde_json::json!({
            "reasoning": {"effort": 42},
            "thinking": {"type": "weird"},
            "reasoning_effort": "nope",
            "max_tokens": null,
            "stream_options": {"include_usage": false},
            "tools": []
        });
        let shape = RequestShape::from_body(&body, ReasoningFormat::DeepSeek, 0);
        assert_eq!(shape.fields, vec![RequestField::MaxTokens]);
        assert_eq!(shape.effort, None);
    }

    #[test]
    fn from_body_reports_tools_only_when_the_array_is_not_empty() {
        let with_one = body_with(
            ReasoningFormat::OpenRouter,
            None,
            MaxTokensField::MaxTokens,
            false,
            true,
        );
        assert_eq!(
            RequestShape::from_body(&with_one, ReasoningFormat::OpenRouter, 0)
                .fields
                .last(),
            Some(&RequestField::Tools)
        );
        let with_none = body_with(
            ReasoningFormat::OpenRouter,
            None,
            MaxTokensField::MaxTokens,
            false,
            false,
        );
        assert!(
            !RequestShape::from_body(&with_none, ReasoningFormat::OpenRouter, 0)
                .fields
                .contains(&RequestField::Tools)
        );
    }

    #[test]
    fn from_body_does_not_mutate_the_body() {
        let body = body_with(
            ReasoningFormat::DeepSeek,
            Some(ReasoningEffort::High),
            MaxTokensField::MaxTokens,
            true,
            true,
        );
        let before = body.clone();
        let _ = RequestShape::from_body(&body, ReasoningFormat::DeepSeek, 0);
        assert_eq!(body, before);
    }

    #[test]
    fn request_field_serde_names_match_as_str() {
        for field in [
            RequestField::ReasoningEffort,
            RequestField::ThinkingType,
            RequestField::ReasoningEffortFlat,
            RequestField::MaxTokens,
            RequestField::MaxCompletionTokens,
            RequestField::StreamOptionsIncludeUsage,
            RequestField::Tools,
        ] {
            let name = field.as_str();
            assert_eq!(
                serde_json::to_value(field).expect("serializes"),
                json!(name)
            );
            assert_eq!(
                serde_json::from_value::<RequestField>(json!(name)).expect("deserializes"),
                field
            );
        }
    }

    #[test]
    fn request_shape_serde_round_trips() {
        let shape = RequestShape {
            dialect: ReasoningFormat::OpenRouter,
            effort: Some(ReasoningEffort::Medium),
            fields: vec![RequestField::ReasoningEffort, RequestField::MaxTokens],
            body_bytes: 42,
        };
        let value = serde_json::to_value(&shape).expect("serializes");
        assert_eq!(
            value,
            json!({
                "dialect": "openrouter",
                "effort": "medium",
                "fields": ["reasoning.effort", "max_tokens"],
                "body_bytes": 42
            })
        );
        assert_eq!(
            serde_json::from_value::<RequestShape>(value).expect("deserializes"),
            shape
        );
    }

    #[test]
    fn request_field_names_are_the_wire_paths() {
        assert_eq!(RequestField::ReasoningEffort.as_str(), "reasoning.effort");
        assert_eq!(RequestField::ThinkingType.as_str(), "thinking.type");
        assert_eq!(
            RequestField::ReasoningEffortFlat.as_str(),
            "reasoning_effort"
        );
        assert_eq!(RequestField::MaxTokens.as_str(), "max_tokens");
        assert_eq!(
            RequestField::MaxCompletionTokens.as_str(),
            "max_completion_tokens"
        );
        assert_eq!(
            RequestField::StreamOptionsIncludeUsage.as_str(),
            "stream_options.include_usage"
        );
        assert_eq!(RequestField::Tools.as_str(), "tools");
    }
}
