//! The searchable text of one message: its `Text` and `Reasoning` blocks.
//!
//! `message_fts.content_text` stores exactly this projection, so a full-text
//! hit always corresponds to something a reader sees as text. Tool calls,
//! images, and files carry no searchable prose.

use rsia_protocol::ContentBlock;

/// Concatenate the `Text` and `Reasoning` blocks of `content`, in order, with
/// a single `\n` between them. Every other block is ignored.
pub(crate) fn content_text(content: &[ContentBlock]) -> String {
    let parts: Vec<&str> = content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } | ContentBlock::Reasoning { text, .. } => {
                Some(text.as_str())
            }
            _ => None,
        })
        .collect();
    parts.join("\n")
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{BlobRef, ContentBlock, ToolCallId};

    use super::content_text;

    #[test]
    fn empty_content_has_empty_text() {
        assert_eq!(content_text(&[]), "");
    }

    #[test]
    fn text_and_reasoning_are_joined_in_order_and_other_blocks_ignored() {
        let image = ContentBlock::Image {
            mime: "image/png".into(),
            blob: BlobRef::parse(&"ab".repeat(32)).expect("blob"),
        };
        let content = vec![
            ContentBlock::Text {
                text: "first".into(),
            },
            image,
            ContentBlock::Reasoning {
                text: "second".into(),
                signature: None,
            },
            ContentBlock::ToolCall {
                id: ToolCallId::new(),
                name: "fetch".into(),
                args: serde_json::json!({}),
            },
            ContentBlock::Text {
                text: "third".into(),
            },
        ];
        assert_eq!(content_text(&content), "first\nsecond\nthird");
    }

    #[test]
    fn a_reasoning_signature_is_not_searchable_text() {
        let signed = ContentBlock::Reasoning {
            text: "second".into(),
            signature: Some("sig-must-not-be-indexed".into()),
        };
        assert_eq!(content_text(&[signed]), "second");
    }
}
