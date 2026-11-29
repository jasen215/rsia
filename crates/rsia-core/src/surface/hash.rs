//! The one canonicalizer for the provider-visible message shape (spec 18 rule 6).

use rsia_protocol::{ContentBlock, MessageRole, SessionMessage, ToolCallId};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// The provider-visible shape of one message, in declaration order.
#[derive(Serialize)]
struct HashableMessage<'a> {
    role: MessageRole,
    content: &'a [ContentBlock],
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_call_id: Option<ToolCallId>,
    is_error: bool,
}

/// Serialize one message with no whitespace, provider-visible fields only.
pub(super) fn canonical_line(message: &SessionMessage) -> String {
    canonical_message_fields(
        message.role,
        &message.content,
        message.tool_call_id,
        message.is_error,
    )
}

/// Serialize one message's provider-visible fields with no whitespace.
///
/// `canonical_line` delegates here; the budget builder also calls it directly
/// to canonicalize a synthesized snapshot message without a full
/// [`SessionMessage`].
pub(crate) fn canonical_message_fields(
    role: MessageRole,
    content: &[ContentBlock],
    tool_call_id: Option<ToolCallId>,
    is_error: bool,
) -> String {
    serde_json::to_string(&HashableMessage {
        role,
        content,
        tool_call_id,
        is_error,
    })
    .expect("a session message is always serializable")
}

/// SHA-256 over the canonical lines joined by `\n`, as lowercase hex.
pub(super) fn projection_hash(messages: &[SessionMessage]) -> String {
    let joined = messages
        .iter()
        .map(canonical_line)
        .collect::<Vec<_>>()
        .join("\n");
    sha256_hex_parts(&[joined.as_bytes()])
}

/// SHA-256 over the concatenation of `parts`, as lowercase hex.
pub(crate) fn sha256_hex_parts(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hex_lower(&hasher.finalize())
}

/// Lowercase hexadecimal encoding of `bytes`.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").expect("writing to a string cannot fail");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::{canonical_line, projection_hash};
    use rsia_protocol::{
        ContentBlock, ContextForm, MessageId, MessageRole, MessageSource, SessionMessage,
        Timestamp, ToolCallId,
    };

    fn message(role: MessageRole, content: Vec<ContentBlock>) -> SessionMessage {
        SessionMessage::new(
            MessageId::new(),
            role,
            content,
            MessageSource {
                producer: "agent".into(),
                form: Some(ContextForm::Notice),
            },
            None,
            false,
            Timestamp::from_millis(1_793_232_000_000),
        )
        .unwrap()
    }

    fn tool_call_id() -> ToolCallId {
        ToolCallId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E").unwrap()
    }

    fn line() -> String {
        canonical_line(&message(
            MessageRole::Assistant,
            vec![
                ContentBlock::Text { text: "hi".into() },
                ContentBlock::ToolCall {
                    id: tool_call_id(),
                    name: "bash".into(),
                    args: serde_json::json!({ "b": 2, "a": 1 }),
                },
            ],
        ))
    }

    #[test]
    fn canonical_line_contains_only_provider_visible_fields() {
        assert_eq!(
            line(),
            r#"{"role":"assistant","content":[{"type":"text","text":"hi"},{"type":"tool_call","id":"01JCE7Y8Z6QK4M2N8V3T5B9X1E","name":"bash","args":{"a":1,"b":2}}],"is_error":false}"#
        );
        assert!(!line().contains("created_at"));
        assert!(!line().contains("producer"));
    }

    #[test]
    fn projection_hash_is_the_digest_of_the_newline_joined_lines() {
        let hello = message(
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "hello".into(),
            }],
        );
        assert_eq!(
            projection_hash(std::slice::from_ref(&hello)),
            "688206643a73601e8d04950242efbff7a021ab82c283a39a4cbf1b8796df5340"
        );
        assert_eq!(
            projection_hash(&[]),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let a = message(
            MessageRole::User,
            vec![ContentBlock::Text { text: "a".into() }],
        );
        let b = message(
            MessageRole::User,
            vec![ContentBlock::Text { text: "b".into() }],
        );
        assert_eq!(
            projection_hash(&[a.clone(), b.clone()]),
            projection_hash(&[a.clone(), b.clone()])
        );
        assert_ne!(
            projection_hash(std::slice::from_ref(&a)),
            projection_hash(&[a, b])
        );
    }

    #[test]
    fn identity_and_source_are_not_hashed() {
        let base = message(
            MessageRole::User,
            vec![ContentBlock::Text { text: "hi".into() }],
        );
        let mut other = base.clone();
        other.id = MessageId::new();
        other.created_at = Timestamp::from_millis(1);
        other.source = MessageSource {
            producer: "cli".into(),
            form: Some(ContextForm::Snapshot),
        };
        assert_eq!(projection_hash(&[base]), projection_hash(&[other]));
    }

    #[test]
    fn argument_object_keys_are_sorted() {
        let first = message(
            MessageRole::Assistant,
            vec![ContentBlock::ToolCall {
                id: tool_call_id(),
                name: "bash".into(),
                args: serde_json::json!({ "z": 1, "a": 2 }),
            }],
        );
        let second = message(
            MessageRole::Assistant,
            vec![ContentBlock::ToolCall {
                id: tool_call_id(),
                name: "bash".into(),
                args: serde_json::json!({ "a": 2, "z": 1 }),
            }],
        );
        assert_eq!(canonical_line(&first), canonical_line(&second));
        assert_eq!(
            canonical_line(&first),
            r#"{"role":"assistant","content":[{"type":"tool_call","id":"01JCE7Y8Z6QK4M2N8V3T5B9X1E","name":"bash","args":{"a":2,"z":1}}],"is_error":false}"#
        );
    }

    #[test]
    fn a_reasoning_signature_moves_the_projection_hash() {
        let unsigned = message(
            MessageRole::Assistant,
            vec![ContentBlock::Reasoning {
                text: "think".into(),
                signature: None,
            }],
        );
        let signed = message(
            MessageRole::Assistant,
            vec![ContentBlock::Reasoning {
                text: "think".into(),
                signature: Some("sig-a".into()),
            }],
        );
        assert_ne!(
            projection_hash(std::slice::from_ref(&unsigned)),
            projection_hash(&[signed])
        );
        assert!(!canonical_line(&unsigned).contains("signature"));
    }
}
