//! Canonical byte encodings shared by every context hash (spec 37).
//!
//! Every logical identity in a turn context is a domain-separated SHA-256 over
//! a length-prefixed buffer. Length prefixes keep concatenation unambiguous, so
//! two different sequences can never encode to the same bytes.
//!
//! The encoders are consumed by the turn-context hash builders in
//! [`super::turn_context`] and by this module's own tests.

use rsia_extension::ToolSpec;
use rsia_protocol::{BlobRef, ContentBlock, MessageRole, SessionMessage};
use serde_json::Value;

use crate::surface::sha256_hex_parts;

/// Builds a length-prefixed byte buffer and hashes it under a prefix.
pub(crate) struct CanonicalEncoder {
    buffer: Vec<u8>,
}

impl Default for CanonicalEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl CanonicalEncoder {
    pub(crate) fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    /// Append a UTF-8 string, prefixed by its byte length.
    pub(crate) fn string(&mut self, text: &str) {
        self.bytes(text.as_bytes());
    }

    /// Append raw bytes, prefixed by their length.
    pub(crate) fn bytes(&mut self, bytes: &[u8]) {
        self.u64(bytes.len() as u64);
        self.buffer.extend_from_slice(bytes);
    }

    /// Append an unsigned integer as 8 little-endian bytes.
    pub(crate) fn u64(&mut self, value: u64) {
        self.buffer.extend_from_slice(&value.to_le_bytes());
    }

    /// Append a boolean as one byte, `t` or `f` (spec 37 rule 15).
    pub(crate) fn bool(&mut self, value: bool) {
        self.buffer.push(if value { b't' } else { b'f' });
    }

    /// Append a blob reference as its 64 ASCII hex characters.
    pub(crate) fn blob(&mut self, blob: &BlobRef) {
        self.string(blob.as_str());
    }

    /// Hash `prefix` followed by the buffer, parsed as a blob reference.
    pub(crate) fn finish(self, prefix: &str) -> BlobRef {
        blob_of_parts(&[prefix.as_bytes(), &self.buffer])
    }
}

/// Recursively sort object keys and emit compact JSON, preserving array order.
pub fn canonical_json(value: &Value) -> String {
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            Value::Object(map) => {
                let mut entries: Vec<(&String, &Value)> = map.iter().collect();
                entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
                let mut ordered = serde_json::Map::new();
                for (key, item) in entries {
                    ordered.insert(key.clone(), sorted(item));
                }
                Value::Object(ordered)
            }
            scalar => scalar.clone(),
        }
    }

    serde_json::to_string(&sorted(value)).expect("a JSON value is always serializable")
}

/// Domain separator for the canonical request hash (p38.0 §3.4 rule 5).
pub const REQUEST_HASH_PREFIX: &str = "rsia.request/v1";

/// The canonical `content_hash` of one outbound request.
///
/// The bytes are `"rsia.request/v1"` followed by every message and then the
/// tool table, each field length-prefixed so no two shapes encode alike
/// (p38.0 §3.4 rule 5). Messages run in send order: the `System` prompt, the
/// rendered snapshot message when the build renders one, the truncated
/// history, and the candidate snapshot when the caller supplies one.
///
/// Tools are ordered by id, so registration order never leaks into the hash.
/// Diagnostics such as `truncated` or `deduped` are deliberately absent.
#[must_use]
pub fn request_content_hash(
    system_text: &str,
    snapshot_text: Option<&str>,
    outbound_history: &[SessionMessage],
    candidate: Option<&str>,
    tools: &[ToolSpec],
) -> String {
    let mut encoder = CanonicalEncoder::new();
    let system = [ContentBlock::Text {
        text: system_text.to_owned(),
    }];
    encode_message(&mut encoder, MessageRole::System, &system, None, false);
    if let Some(snapshot_text) = snapshot_text {
        let snapshot = [ContentBlock::Text {
            text: snapshot_text.to_owned(),
        }];
        encode_message(&mut encoder, MessageRole::User, &snapshot, None, false);
    }
    for message in outbound_history {
        encode_message(
            &mut encoder,
            message.role,
            &message.content,
            message.tool_call_id,
            message.is_error,
        );
    }
    if let Some(candidate) = candidate {
        let candidate = [ContentBlock::Text {
            text: candidate.to_owned(),
        }];
        encode_message(&mut encoder, MessageRole::User, &candidate, None, false);
    }
    encode_tools(&mut encoder, tools);
    encoder.finish(REQUEST_HASH_PREFIX).as_str().to_owned()
}

/// Encode one message: role, `tool_call_id`, `is_error`, block count, blocks.
fn encode_message(
    encoder: &mut CanonicalEncoder,
    role: MessageRole,
    content: &[ContentBlock],
    tool_call_id: Option<rsia_protocol::ToolCallId>,
    is_error: bool,
) {
    encoder.string(role.as_str());
    encoder.string(&tool_call_id.map_or_else(String::new, |id| id.to_string()));
    encoder.bool(is_error);
    encoder.u64(content.len() as u64);
    for block in content {
        match block {
            ContentBlock::Text { text } => {
                encoder.string("text");
                encoder.string(text);
            }
            ContentBlock::Reasoning { text, signature } => {
                encoder.string("reasoning");
                encoder.string(text);
                // A signature identifies which upstream produced this reasoning
                // block, so a changed signature is a different request
                // (spec 173 §9 ruling ③). An absent one writes no bytes and
                // keeps every older hash stable.
                if let Some(signature) = signature {
                    encoder.string("sg");
                    encoder.string(signature);
                }
            }
            ContentBlock::Image { mime, blob } => {
                encoder.string("image");
                encoder.string(mime);
                encoder.string(blob.as_str());
            }
            ContentBlock::File { name, mime, blob } => {
                encoder.string("file");
                encoder.string(name);
                encoder.string(mime);
                encoder.string(blob.as_str());
            }
            ContentBlock::ToolCall { id, name, args } => {
                encoder.string("tool_call");
                encoder.string(&id.to_string());
                encoder.string(name);
                encoder.string(&canonical_json(args));
            }
        }
    }
}

/// Encode the tool table in id order: `(id, name, description, schema, index)`.
fn encode_tools(encoder: &mut CanonicalEncoder, tools: &[ToolSpec]) {
    let mut ordered: Vec<&ToolSpec> = tools.iter().collect();
    ordered.sort_by(|left, right| left.id.cmp(&right.id));
    for (index, tool) in ordered.iter().enumerate() {
        encoder.string(tool.id.as_str());
        encoder.string(&tool.name);
        encoder.string(&tool.description);
        encoder.string(&canonical_json(&tool.schema));
        encoder.u64(index as u64);
    }
}

/// SHA-256 of `bytes`, as a blob reference.
pub fn blob_of(bytes: &[u8]) -> BlobRef {
    blob_of_parts(&[bytes])
}

fn blob_of_parts(parts: &[&[u8]]) -> BlobRef {
    BlobRef::parse(&sha256_hex_parts(parts)).expect("a SHA-256 hex digest is a valid blob ref")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_protocol::{MessageId, MessageSource, Timestamp};

    #[test]
    fn encoding_is_length_prefixed_and_prefix_domain_separated() {
        let mut a = CanonicalEncoder::new();
        a.string("ab");
        a.bool(true);
        a.u64(7);
        let first = a.finish("rsia.test/v1");

        let mut b = CanonicalEncoder::new();
        b.string("ab");
        b.bool(true);
        b.u64(7);
        assert_eq!(first, b.finish("rsia.test/v1"));

        let mut c = CanonicalEncoder::new();
        c.string("ab");
        c.bool(true);
        c.u64(7);
        assert_ne!(first, c.finish("rsia.other/v1"));
    }

    #[test]
    fn bool_encodes_as_a_single_t_or_f_byte() {
        let mut encoder = CanonicalEncoder::new();
        encoder.string("ab");
        encoder.bool(true);
        encoder.u64(7);
        let expected =
            blob_of(b"\x02\x00\x00\x00\x00\x00\x00\x00abt\x07\x00\x00\x00\x00\x00\x00\x00");
        assert_eq!(encoder.finish(""), expected);
    }

    /// The request hash of a lone reasoning block with no signature, captured
    /// before the signature branch existed: proof that an absent signature
    /// writes no bytes (spec 173 §9 ruling ③).
    const UNSIGNED_GOLDEN: &str =
        "0450f6df00e6dca5de31b996aefac99df7092e48f627ea1b0501f835ff8014ba";

    #[test]
    fn a_reasoning_signature_is_part_of_the_request_hash() {
        fn message(signature: Option<&str>) -> SessionMessage {
            SessionMessage::new(
                MessageId::new(),
                MessageRole::Assistant,
                vec![ContentBlock::Reasoning {
                    text: "think".into(),
                    signature: signature.map(str::to_string),
                }],
                MessageSource {
                    producer: "agent".into(),
                    form: None,
                },
                None,
                false,
                Timestamp::from_millis(1),
            )
            .expect("an assistant message without a tool call id is legal")
        }
        let hash = |signature: Option<&str>| {
            request_content_hash("", None, &[message(signature)], None, &[])
        };
        assert_eq!(
            hash(None),
            UNSIGNED_GOLDEN,
            "an absent signature writes no bytes"
        );
        assert_ne!(
            hash(None),
            hash(Some("a")),
            "a signature must move the hash"
        );
        assert_ne!(hash(Some("a")), hash(Some("b")));
    }

    #[test]
    fn canonical_json_sorts_object_keys_but_not_arrays() {
        let value = serde_json::json!({"z": [3, 1], "a": {"y": true, "b": 2}});
        assert_eq!(
            canonical_json(&value),
            r#"{"a":{"b":2,"y":true},"z":[3,1]}"#
        );
    }

    #[test]
    fn request_hash_prefix_is_frozen() {
        assert_eq!(REQUEST_HASH_PREFIX, "rsia.request/v1");
    }
}
