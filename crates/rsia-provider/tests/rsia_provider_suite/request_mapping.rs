#![allow(dead_code, unused_imports)]
//! OpenAI chat request mapping (spec 32 §4.1; AC-16, AC-21).

use std::collections::BTreeMap;

use rsia_core::config::{
    Compat, MaxTokensField, ModelSpec, ProviderConfig, ReasoningConfig, ReasoningEffort,
    ReasoningFormat, RetryPolicy, Timeouts,
};
use rsia_extension::{
    CompletionRequest, CredentialHandle, ProviderError, ToolId, ToolSource, ToolSpec,
};
use rsia_protocol::{
    BlobRef, ContentBlock, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp,
    ToolCallId,
};
use rsia_provider::attribution::{SITE_URL, user_agent};
use rsia_provider::request::{
    build_headers, build_request_body, effective_max_tokens, endpoint_url, map_messages,
};

use serde_json::{Value, json};

use crate::support;

use support::{carries_attribution, header_value};

fn blob() -> BlobRef {
    BlobRef::parse(&"a".repeat(64)).unwrap()
}

fn source() -> MessageSource {
    MessageSource {
        producer: "test".into(),
        form: None,
    }
}

fn msg(role: MessageRole, content: Vec<ContentBlock>) -> SessionMessage {
    SessionMessage::new(
        MessageId::new(),
        role,
        content,
        source(),
        None,
        false,
        Timestamp(0),
    )
    .unwrap()
}

fn user(text: &str) -> SessionMessage {
    msg(
        MessageRole::User,
        vec![ContentBlock::Text { text: text.into() }],
    )
}

fn system(text: &str) -> SessionMessage {
    msg(
        MessageRole::System,
        vec![ContentBlock::Text { text: text.into() }],
    )
}

fn developer(text: &str) -> SessionMessage {
    msg(
        MessageRole::Developer,
        vec![ContentBlock::Text { text: text.into() }],
    )
}

fn assistant(content: Vec<ContentBlock>) -> SessionMessage {
    msg(MessageRole::Assistant, content)
}

fn tool(id: ToolCallId, text: &str) -> SessionMessage {
    SessionMessage::new(
        MessageId::new(),
        MessageRole::Tool,
        vec![ContentBlock::Text { text: text.into() }],
        source(),
        Some(id),
        false,
        Timestamp(0),
    )
    .unwrap()
}

fn spec(model: &str) -> ModelSpec {
    ModelSpec {
        model: model.into(),
        label: None,
        context_window: 4096,
        max_output_tokens: 512,
        capabilities: None,
        reasoning: None,
    }
}

fn provider() -> ProviderConfig {
    ProviderConfig {
        provider_id: "p".into(),
        kind: "openai_compatible".into(),
        base_url: "https://example.test/v1".into(),
        models: vec![spec("m")],
        secret_ref: None,
        oauth: None,
        native_compaction: None,
        compat: Compat::default(),
        timeouts: Timeouts::default(),
        retry: RetryPolicy::default(),
    }
}

fn body_with(apply: impl FnOnce(&mut ProviderConfig, &mut ModelSpec)) -> Value {
    let mut config = provider();
    let mut spec = spec("m");
    apply(&mut config, &mut spec);
    let request = CompletionRequest::new("m", vec![user("hi")], vec![], 64);
    build_request_body(&config, &spec, &request).unwrap()
}

fn tool_spec() -> ToolSpec {
    ToolSpec::new(
        ToolId::new("read").unwrap(),
        "read",
        "Read a file",
        json!({"type": "object"}),
        ToolSource::Builtin,
    )
}

#[test]
fn developer_and_system_both_become_system() {
    let messages = map_messages(
        &[system("a"), developer("b")],
        ReasoningFormat::OpenRouter,
        &BTreeMap::new(),
    );
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[0]["content"], "a");
    assert_eq!(messages[1], json!({"role": "system", "content": "b"}));
}

#[test]
fn image_and_file_become_placeholders() {
    let blocks = vec![
        ContentBlock::Image {
            mime: "image/png".into(),
            blob: blob(),
        },
        ContentBlock::File {
            name: "a.pdf".into(),
            mime: "application/pdf".into(),
            blob: blob(),
        },
    ];
    let messages = map_messages(
        &[msg(MessageRole::User, blocks)],
        ReasoningFormat::OpenRouter,
        &BTreeMap::new(),
    );
    assert_eq!(
        messages[0]["content"],
        "[image omitted: image/png]\n[file omitted: a.pdf]"
    );
}

#[test]
fn a_mapped_image_renders_as_an_image_url_part_in_block_order() {
    let blob = blob();
    let mut images = BTreeMap::new();
    images.insert(blob.clone(), "data:image/png;base64,AAA".to_string());
    let messages = map_messages(
        &[msg(
            MessageRole::User,
            vec![
                ContentBlock::Text {
                    text: "see this".into(),
                },
                ContentBlock::Image {
                    mime: "image/png".into(),
                    blob,
                },
            ],
        )],
        ReasoningFormat::OpenRouter,
        &images,
    );
    assert_eq!(
        messages[0]["content"],
        json!([
            {"type": "text", "text": "see this"},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAA"}}
        ])
    );
}

#[test]
fn an_unreadable_image_degrades_to_todays_string_shape() {
    let blocks = vec![
        ContentBlock::Text {
            text: "see this".into(),
        },
        ContentBlock::Image {
            mime: "image/png".into(),
            blob: blob(),
        },
    ];
    // The map is empty: the blob was unreadable, so the whole message keeps
    // today's string form with the placeholder (spec 70.2 §3 rule 2).
    let messages = map_messages(
        &[msg(MessageRole::User, blocks)],
        ReasoningFormat::OpenRouter,
        &BTreeMap::new(),
    );
    assert_eq!(
        messages[0]["content"],
        "see this\n[image omitted: image/png]"
    );
}

#[test]
fn a_user_message_without_inlined_images_keeps_the_string_shape() {
    let messages = map_messages(
        &[user("hello")],
        ReasoningFormat::OpenRouter,
        &BTreeMap::new(),
    );
    assert_eq!(messages[0]["content"], "hello");
}

#[test]
fn an_assistant_with_only_tool_calls_has_null_content() {
    let messages = map_messages(
        &[assistant(vec![ContentBlock::ToolCall {
            id: ToolCallId::new(),
            name: "read".into(),
            args: json!({"p": 1}),
        }])],
        ReasoningFormat::OpenRouter,
        &BTreeMap::new(),
    );
    assert!(messages[0]["content"].is_null());
    assert_eq!(
        messages[0]["tool_calls"][0]["function"]["arguments"],
        "{\"p\":1}"
    );
}

#[test]
fn a_tool_message_uses_its_tool_call_id() {
    let id = ToolCallId::new();
    let messages = map_messages(
        &[tool(id, "ok")],
        ReasoningFormat::OpenRouter,
        &BTreeMap::new(),
    );
    assert_eq!(messages[0]["role"], "tool");
    assert_eq!(messages[0]["tool_call_id"], id.to_string());
}

#[test]
fn deepseek_replays_reasoning_content_even_when_empty() {
    let with = assistant(vec![
        ContentBlock::Reasoning {
            text: "think".into(),
            signature: None,
        },
        ContentBlock::Text { text: "hi".into() },
    ]);
    let without = assistant(vec![ContentBlock::Text { text: "hi".into() }]);
    let messages = map_messages(
        &[with, without],
        ReasoningFormat::DeepSeek,
        &BTreeMap::new(),
    );
    assert_eq!(messages[0]["reasoning_content"], "think");
    assert_eq!(messages[1]["reasoning_content"], "");
    let openrouter = map_messages(
        &[assistant(vec![
            ContentBlock::Reasoning {
                text: "think".into(),
                signature: None,
            },
            ContentBlock::Text { text: "hi".into() },
        ])],
        ReasoningFormat::OpenRouter,
        &BTreeMap::new(),
    );
    assert!(openrouter[0].get("reasoning_content").is_none());
}

#[test]
fn text_blocks_join_with_newlines_and_unsendable_messages_are_omitted() {
    let messages = map_messages(
        &[
            user("a"),
            msg(
                MessageRole::User,
                vec![
                    ContentBlock::Text { text: "b".into() },
                    ContentBlock::Text { text: "c".into() },
                ],
            ),
            assistant(vec![ContentBlock::Reasoning {
                text: "only".into(),
                signature: None,
            }]),
        ],
        ReasoningFormat::OpenRouter,
        &BTreeMap::new(),
    );
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[1]["content"], "b\nc");
}

#[test]
fn assistant_text_blocks_concatenate_without_a_separator() {
    let messages = map_messages(
        &[assistant(vec![
            ContentBlock::Reasoning {
                text: "Let me look".into(),
                signature: None,
            },
            ContentBlock::Text { text: "RS".into() },
            ContentBlock::Reasoning {
                text: ".".into(),
                signature: None,
            },
            ContentBlock::Text {
                text: "IA GLOBAL".into(),
            },
        ])],
        ReasoningFormat::DeepSeek,
        &BTreeMap::new(),
    );
    assert_eq!(messages[0]["content"], "RSIA GLOBAL");
    assert_eq!(messages[0]["reasoning_content"], "Let me look.");
}

#[test]
fn a_reasoning_signature_stays_off_the_openai_wire() {
    let blocks = |signature: Option<&str>| {
        vec![
            ContentBlock::Reasoning {
                text: "think".into(),
                signature: signature.map(str::to_string),
            },
            ContentBlock::Text { text: "hi".into() },
        ]
    };
    let signed = map_messages(
        &[assistant(blocks(Some("sig-abc")))],
        ReasoningFormat::DeepSeek,
        &BTreeMap::new(),
    );
    let unsigned = map_messages(
        &[assistant(blocks(None))],
        ReasoningFormat::DeepSeek,
        &BTreeMap::new(),
    );
    assert_eq!(signed, unsigned, "a signature must not reach the wire");
    assert_eq!(signed[0]["reasoning_content"], "think");
}

#[test]
fn the_endpoint_is_chat_completions_without_double_slash() {
    assert_eq!(
        endpoint_url("https://x/v1"),
        "https://x/v1/chat/completions"
    );
    assert_eq!(
        endpoint_url("https://x/v1/"),
        "https://x/v1/chat/completions"
    );
}

#[test]
fn max_tokens_field_and_stream_options_follow_compat() {
    let body = body_with(|config, spec| {
        config.compat.max_tokens_field = MaxTokensField::MaxCompletionTokens;
        config.compat.stream_usage = true;
        spec.max_output_tokens = 100;
    });
    assert_eq!(body["max_completion_tokens"], 64);
    assert_eq!(body["stream_options"], json!({"include_usage": true}));
    let body = body_with(|config, _| config.compat.stream_usage = false);
    assert_eq!(body["max_tokens"], 64);
    assert!(body.get("stream_options").is_none());
}

#[test]
fn reasoning_shapes_follow_the_format_and_effort() {
    let none = body_with(|_, spec| spec.reasoning = None);
    assert!(none.get("reasoning").is_none());
    assert!(none.get("thinking").is_none());
    assert!(none.get("reasoning_effort").is_none());
    for (effort, wire) in [
        (ReasoningEffort::Low, "low"),
        (ReasoningEffort::Medium, "medium"),
        (ReasoningEffort::High, "high"),
    ] {
        let open = body_with(|config, spec| {
            config.compat.reasoning_format = ReasoningFormat::OpenRouter;
            spec.reasoning = Some(ReasoningConfig {
                effort,
                supported: None,
            });
        });
        assert_eq!(open["reasoning"], json!({"effort": wire}));
        assert!(open.get("thinking").is_none());
        let deep = body_with(|config, spec| {
            config.compat.reasoning_format = ReasoningFormat::DeepSeek;
            spec.reasoning = Some(ReasoningConfig {
                effort,
                supported: None,
            });
        });
        assert_eq!(deep["thinking"], json!({"type": "enabled"}));
        assert_eq!(deep["reasoning_effort"], wire);
    }
}

#[test]
fn reasoning_off_openrouter_sends_effort_none() {
    let body = body_with(|config, spec| {
        config.compat.reasoning_format = ReasoningFormat::OpenRouter;
        spec.reasoning = Some(ReasoningConfig {
            effort: ReasoningEffort::Off,
            supported: None,
        });
    });
    assert_eq!(body["reasoning"], json!({"effort": "none"}));
    assert!(body.get("thinking").is_none());
    assert!(body.get("reasoning_effort").is_none());
    let text = body.to_string();
    assert!(!text.contains("\"off\""), "{text}");
    assert!(!text.contains("\"enabled\""), "{text}");
}

#[test]
fn reasoning_off_deepseek_disables_thinking_without_an_effort() {
    let body = body_with(|config, spec| {
        config.compat.reasoning_format = ReasoningFormat::DeepSeek;
        spec.reasoning = Some(ReasoningConfig {
            effort: ReasoningEffort::Off,
            supported: None,
        });
    });
    assert_eq!(body["thinking"], json!({"type": "disabled"}));
    assert!(body.get("reasoning_effort").is_none());
    assert!(body.get("reasoning").is_none());
    assert!(!body.to_string().contains("\"off\""), "{body}");
}

#[test]
fn tools_send_only_name_description_and_parameters() {
    let config = provider();
    let spec = spec("m");
    let request = CompletionRequest::new("m", vec![user("hi")], vec![tool_spec()], 64);
    let body = build_request_body(&config, &spec, &request).unwrap();
    assert_eq!(body["tools"][0]["type"], "function");
    assert_eq!(body["tools"][0]["function"]["name"], "read");
    assert!(body["tools"][0]["function"].get("id").is_none());
    assert!(body["tools"][0]["function"].get("timeout_ms").is_none());
}

#[test]
fn request_tools_use_the_shared_function_shape() {
    let spec = rsia_extension::ToolSpec::new(
        rsia_extension::ToolId::new("skill.manage").unwrap(),
        "skill_manage",
        "Load a skill.",
        serde_json::json!({"type": "object", "properties": {}}),
        rsia_extension::ToolSource::Builtin,
    );
    let entry = rsia_core::tools::provider_tool_json(&spec);
    assert_eq!(entry["function"]["name"], "skill_manage");
    assert!(entry["function"].get("id").is_none());
    let text = serde_json::to_string(&entry).unwrap();
    assert!(!text.contains("skill.manage"));
}

#[test]
fn the_effective_limit_takes_the_minimum_and_treats_zero_as_unset() {
    assert_eq!(effective_max_tokens(64, 8_192).unwrap(), 64);
    assert_eq!(effective_max_tokens(9_999, 8_192).unwrap(), 8_192);
    assert_eq!(effective_max_tokens(65_536, 32_768).unwrap(), 32_768);
    assert_eq!(effective_max_tokens(8_192, 0).unwrap(), 8_192);
    assert!(matches!(
        effective_max_tokens(0, 8_192),
        Err(ProviderError::InternalError)
    ));
    assert!(matches!(
        effective_max_tokens(0, 0),
        Err(ProviderError::InternalError)
    ));
}

#[test]
fn a_zero_model_output_ceiling_uses_the_frozen_request_value() {
    let body = body_with(|_, spec| spec.max_output_tokens = 0);
    assert_eq!(body["max_tokens"], 64);
}

#[test]
fn authorization_is_sent_only_when_a_credential_is_present() {
    let headers = build_headers(None, "https://api.deepseek.com/v1");
    assert!(
        headers
            .iter()
            .all(|(name, _)| !name.eq_ignore_ascii_case("authorization"))
    );
    let handle = CredentialHandle::new("sentinel");
    let headers = build_headers(Some(&handle), "https://api.deepseek.com/v1");
    assert!(headers.contains(&("Authorization".into(), "Bearer sentinel".into())));
    assert!(
        headers
            .iter()
            .any(|(name, value)| name == "Accept" && value == "text/event-stream")
    );
    assert!(
        headers
            .iter()
            .any(|(name, value)| name == "Content-Type" && value == "application/json")
    );
}

#[test]
fn while_no_site_url_is_configured_the_wire_is_unchanged() {
    // 32.5 AC-1. When SITE_URL becomes Some this test becomes 32.5 AC-2 and
    // AC-3: the agent gains the ` (+url)` comment and an OpenRouter endpoint
    // gains the three attribution headers. Update it in that same commit.
    let expected = user_agent(SITE_URL);
    let headers = build_headers(None, "https://openrouter.ai/api/v1");
    assert_eq!(
        header_value(&headers, "User-Agent"),
        Some(expected.as_str())
    );
    assert!(!carries_attribution(&headers), "{headers:?}");
}

#[test]
fn a_non_openrouter_endpoint_never_carries_attribution() {
    // 32.5 AC-4: the vendor-specific headers must not leak to another platform.
    let expected = user_agent(SITE_URL);
    for base_url in ["https://api.deepseek.com/v1", "http://127.0.0.1:11434/v1"] {
        let headers = build_headers(None, base_url);
        assert!(!carries_attribution(&headers), "{base_url}: {headers:?}");
        assert_eq!(
            header_value(&headers, "User-Agent"),
            Some(expected.as_str()),
            "{base_url}"
        );
    }
}

#[test]
fn a_request_level_effort_wins_over_the_spec_effort() {
    let mut config = provider();
    config.compat.reasoning_format = ReasoningFormat::OpenRouter;
    let mut spec = spec("m");
    spec.reasoning = Some(ReasoningConfig {
        effort: ReasoningEffort::Low,
        supported: None,
    });
    let request =
        CompletionRequest::new("m", vec![user("hi")], vec![], 64).with_reasoning_effort("high");
    let body = build_request_body(&config, &spec, &request).unwrap();
    assert_eq!(body["reasoning"], json!({"effort": "high"}));
}

#[test]
fn no_request_level_effort_keeps_the_spec_effort() {
    let mut config = provider();
    config.compat.reasoning_format = ReasoningFormat::DeepSeek;
    let mut spec = spec("m");
    spec.reasoning = Some(ReasoningConfig {
        effort: ReasoningEffort::High,
        supported: None,
    });
    let request = CompletionRequest::new("m", vec![user("hi")], vec![], 64);
    let body = build_request_body(&config, &spec, &request).unwrap();
    assert_eq!(body["reasoning_effort"], json!("high"));
}

#[test]
fn an_unparseable_request_effort_falls_back_to_the_spec_effort() {
    let mut config = provider();
    config.compat.reasoning_format = ReasoningFormat::OpenRouter;
    let mut spec = spec("m");
    spec.reasoning = Some(ReasoningConfig {
        effort: ReasoningEffort::Off,
        supported: None,
    });
    let request =
        CompletionRequest::new("m", vec![user("hi")], vec![], 64).with_reasoning_effort("maximum");
    let body = build_request_body(&config, &spec, &request).unwrap();
    assert_eq!(body["reasoning"], json!({"effort": "none"}));
}

#[test]
fn a_request_level_effort_applies_without_a_spec_block() {
    let mut config = provider();
    config.compat.reasoning_format = ReasoningFormat::DeepSeek;
    let spec = spec("m");
    assert!(spec.reasoning.is_none());
    let request =
        CompletionRequest::new("m", vec![user("hi")], vec![], 64).with_reasoning_effort("medium");
    let body = build_request_body(&config, &spec, &request).unwrap();
    assert_eq!(body["thinking"], json!({"type": "enabled"}));
    assert_eq!(body["reasoning_effort"], json!("medium"));
}
