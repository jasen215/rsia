//! OpenAI chat-completions wire mapping (spec 32 §4.1, spec 35.1 §3.3).
//!
//! The prefix hash must see exactly the bytes the provider sends. Both the
//! provider request builder and the prefix tracker call this one mapper, so a
//! discarded internal block cannot change a reported prefix by itself.

use std::collections::BTreeMap;

use rsia_protocol::{BlobRef, ContentBlock, MessageRole, SessionMessage};
use serde_json::{Value, json};

use crate::config::ReasoningFormat;

/// The image data URLs one model call may inline, keyed by blob reference.
///
/// The map is frozen per call in the runtime and handed to both consumers of
/// this mapper (the prefix tracker and the request body), so the prefix hash
/// always sees exactly the bytes the provider sends (spec 70.2 §3 rule 3).
pub type InlineImages = BTreeMap<BlobRef, String>;

/// Render protocol messages as OpenAI chat messages.
///
/// `images` carries the readable image payloads: a user-message image block
/// whose blob is in the map renders as an `image_url` part, everything else
/// keeps the `[image omitted]` placeholder (spec 70.2 §3 rule 2).
pub fn map_messages(
    messages: &[SessionMessage],
    format: ReasoningFormat,
    images: &InlineImages,
) -> Vec<Value> {
    let mut out = Vec::new();
    for message in messages {
        match message.role {
            MessageRole::System | MessageRole::Developer => {
                let text = join_text(&message.content);
                if !text.is_empty() {
                    out.push(json!({"role": "system", "content": text}));
                }
            }
            MessageRole::User => match user_parts(&message.content, images) {
                Some(parts) => out.push(json!({"role": "user", "content": parts})),
                None => {
                    let text = join_text(&message.content);
                    if !text.is_empty() {
                        out.push(json!({"role": "user", "content": text}));
                    }
                }
            },
            MessageRole::Assistant => {
                if let Some(value) = assistant_message(message, format) {
                    out.push(value);
                }
            }
            MessageRole::Tool => {
                let text = join_text(&message.content);
                if text.is_empty() {
                    continue;
                }
                let Some(id) = &message.tool_call_id else {
                    continue;
                };
                out.push(json!({
                    "role": "tool",
                    "tool_call_id": id.to_string(),
                    "content": text,
                }));
            }
        }
    }
    out
}

/// Renders one user message's content as OpenAI content parts, or `None` when
/// the message has no visible text (spec 70.2 §3 rule 2).
///
/// Text blocks stay text; an image block whose blob is in `images` becomes an
/// `image_url` part in block order; an unreadable image degrades to the
/// placeholder so a lost blob never fails the turn.
fn user_parts(content: &[ContentBlock], images: &InlineImages) -> Option<Value> {
    let mut parts = Vec::new();
    let mut inlined = false;
    for block in content {
        match block {
            ContentBlock::Text { text } => parts.push(json!({"type": "text", "text": text})),
            ContentBlock::Image { mime, blob } => {
                if let Some(url) = images.get(blob) {
                    inlined = true;
                    parts.push(json!({
                        "type": "image_url",
                        "image_url": {"url": url},
                    }));
                } else {
                    parts.push(json!({
                        "type": "text",
                        "text": format!("[image omitted: {mime}]"),
                    }));
                }
            }
            ContentBlock::File { name, .. } => {
                parts.push(json!({
                    "type": "text",
                    "text": format!("[file omitted: {name}]"),
                }));
            }
            ContentBlock::Reasoning { .. } | ContentBlock::ToolCall { .. } => {}
        }
    }
    // A message that inlined nothing keeps the plain-string shape every
    // OpenAI-compatible endpoint accepts, so the wire only changes when an
    // image actually ships (spec 70.2 §3 rule 2).
    if inlined && !parts.is_empty() {
        Some(Value::Array(parts))
    } else {
        None
    }
}

fn assistant_message(message: &SessionMessage, format: ReasoningFormat) -> Option<Value> {
    let mut text = Vec::new();
    let mut reasoning = String::new();
    let mut tool_calls = Vec::new();
    for block in &message.content {
        match block {
            ContentBlock::Text { text: block } => text.push(block.clone()),
            ContentBlock::Reasoning { text: block, .. } => reasoning.push_str(block),
            ContentBlock::ToolCall { id, name, args } => tool_calls.push(json!({
                "id": id.to_string(),
                "type": "function",
                "function": {
                    "name": name,
                    "arguments": serde_json::to_string(args).expect("JSON values serialize"),
                },
            })),
            ContentBlock::Image { mime, .. } => text.push(format!("[image omitted: {mime}]")),
            ContentBlock::File { name, .. } => text.push(format!("[file omitted: {name}]")),
        }
    }
    // Text blocks are fragments of one visible answer, never separate
    // paragraphs: a reasoning tail may land between them, and a separator here
    // would show up in the model's next copy of its own output.
    let text = text.concat();
    if text.is_empty() && tool_calls.is_empty() {
        return None;
    }
    let mut value = json!({
        "role": "assistant",
        "content": if text.is_empty() { Value::Null } else { Value::String(text) },
    });
    if !tool_calls.is_empty() {
        value["tool_calls"] = Value::Array(tool_calls);
    }
    if format == ReasoningFormat::DeepSeek {
        value["reasoning_content"] = Value::String(reasoning);
    }
    Some(value)
}

fn join_text(content: &[ContentBlock]) -> String {
    let mut parts = Vec::new();
    for block in content {
        match block {
            ContentBlock::Text { text } => parts.push(text.clone()),
            ContentBlock::Reasoning { .. } => {}
            ContentBlock::ToolCall { .. } => {}
            ContentBlock::Image { mime, .. } => {
                parts.push(format!("[image omitted: {mime}]"));
            }
            ContentBlock::File { name, .. } => {
                parts.push(format!("[file omitted: {name}]"));
            }
        }
    }
    parts.join("\n")
}
