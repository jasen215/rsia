//! Text attachments become context at read time, never in the event log.
//!
//! A `File` block holds the blob reference the client sent. When the context is
//! assembled, a `text/*` payload of at most [`ATTACHMENT_TEXT_LIMIT`] bytes is
//! inlined with its file name; a larger payload is cut on a character boundary
//! and marked. Images and unreadable or non-UTF-8 payloads keep their block, so
//! a lost blob degrades to a placeholder instead of failing the turn.

use rsia_protocol::attachment::is_text_mime;
use rsia_protocol::{BlobRef, ContentBlock, SessionMessage};

/// The most text bytes one attachment may contribute to the context.
pub const ATTACHMENT_TEXT_LIMIT: usize = 32 * 1024;

/// Render one text attachment, truncating on a character boundary.
#[must_use]
pub fn rendered_text_attachment(name: &str, text: &str) -> String {
    if text.len() <= ATTACHMENT_TEXT_LIMIT {
        return format!("[attachment {name}]\n{text}");
    }
    let cut = floor_char_boundary(text, ATTACHMENT_TEXT_LIMIT);
    format!(
        "[attachment {name}]\n{}\n[attachment truncated: {name}, {cut} of {} bytes]",
        &text[..cut],
        text.len()
    )
}

/// Replace each readable `text/*` file block with an inlined text block.
///
/// The callback reads one blob; `None` keeps the original block. Message ids
/// and every other field are preserved, so callers only rebuild the content.
#[must_use]
pub fn expand_text_attachments(
    messages: &[SessionMessage],
    read: &mut dyn FnMut(&BlobRef) -> Option<Vec<u8>>,
) -> Vec<SessionMessage> {
    messages
        .iter()
        .map(|message| {
            let content = message
                .content
                .iter()
                .map(|block| match block {
                    ContentBlock::File { name, mime, blob } if is_text_mime(mime) => {
                        match read(blob).and_then(|bytes| String::from_utf8(bytes).ok()) {
                            Some(text) => ContentBlock::Text {
                                text: rendered_text_attachment(name, &text),
                            },
                            None => block.clone(),
                        }
                    }
                    other => other.clone(),
                })
                .collect();
            SessionMessage {
                content,
                ..message.clone()
            }
        })
        .collect()
}

fn floor_char_boundary(text: &str, limit: usize) -> usize {
    let mut cut = limit.min(text.len());
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    cut
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_protocol::{MessageId, MessageRole, MessageSource, Timestamp};

    fn user_file_message(name: &str, mime: &str, blob_text: &str) -> SessionMessage {
        SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            vec![
                ContentBlock::Text {
                    text: "see attached".into(),
                },
                ContentBlock::File {
                    name: name.to_owned(),
                    mime: mime.to_owned(),
                    blob: crate::context::blob_of(blob_text.as_bytes()),
                },
            ],
            MessageSource {
                producer: "test".into(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(0),
        )
        .expect("a user text message is valid")
    }

    #[test]
    fn a_text_attachment_is_inlined_with_its_name() {
        let message = user_file_message("notes.txt", "text/plain", "hello");
        let expanded = expand_text_attachments(&[message], &mut |_| Some(b"hello".to_vec()));
        let file = expanded[0]
            .content
            .iter()
            .find_map(|block| match block {
                ContentBlock::Text { text } if text.starts_with("[attachment") => Some(text),
                _ => None,
            })
            .expect("the file block became text");
        assert_eq!(file, "[attachment notes.txt]\nhello");
    }

    #[test]
    fn a_hundred_kib_text_is_truncated_and_marked() {
        let body = "a".repeat(100 * 1024);
        let message = user_file_message("big.log", "text/plain", "");
        let expanded =
            expand_text_attachments(&[message], &mut |_| Some(body.clone().into_bytes()));
        let text = expanded[0]
            .content
            .iter()
            .find_map(|block| match block {
                ContentBlock::Text { text } if text.starts_with("[attachment big.log]") => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .expect("the file block became text");
        assert!(text.starts_with("[attachment big.log]\n"));
        assert!(text.ends_with("[attachment truncated: big.log, 32768 of 102400 bytes]"));
        assert!(text.len() < 33 * 1024);
    }

    #[test]
    fn a_truncation_cut_lands_on_a_char_boundary() {
        let mut body = "a".repeat(ATTACHMENT_TEXT_LIMIT - 1);
        body.push('汉');
        let message = user_file_message("wide.txt", "text/plain", "");
        let expanded =
            expand_text_attachments(&[message], &mut |_| Some(body.clone().into_bytes()));
        let text = expanded[0]
            .content
            .iter()
            .find_map(|block| match block {
                ContentBlock::Text { text } if text.starts_with("[attachment wide.txt]") => {
                    Some(text.as_str())
                }
                _ => None,
            })
            .expect("the file block became text");
        assert!(text.is_char_boundary(text.len()));
        assert!(text.contains("32767 of"));
    }

    #[test]
    fn an_image_block_is_untouched() {
        let message = SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            vec![ContentBlock::Image {
                mime: "image/png".into(),
                blob: crate::context::blob_of(b"x"),
            }],
            MessageSource {
                producer: "test".into(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(0),
        )
        .expect("a user image message is valid");
        let expanded = expand_text_attachments(std::slice::from_ref(&message), &mut |_| {
            Some(b"hello".to_vec())
        });
        assert_eq!(expanded[0].content, message.content);
    }

    #[test]
    fn a_missing_blob_keeps_the_placeholder() {
        let message = user_file_message("notes.txt", "text/plain", "");
        let expanded = expand_text_attachments(std::slice::from_ref(&message), &mut |_| None);
        assert_eq!(expanded[0].content, message.content);
    }

    #[test]
    fn a_non_utf8_blob_keeps_the_placeholder() {
        let message = user_file_message("bad.txt", "text/plain", "");
        let expanded = expand_text_attachments(std::slice::from_ref(&message), &mut |_| {
            Some(vec![0xff, 0xfe])
        });
        assert_eq!(expanded[0].content, message.content);
    }

    #[test]
    fn a_non_text_file_block_is_untouched() {
        let message = SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            vec![ContentBlock::File {
                name: "scan.pdf".into(),
                mime: "application/pdf".into(),
                blob: crate::context::blob_of(b"pdf"),
            }],
            MessageSource {
                producer: "test".into(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(0),
        )
        .expect("a user file message is valid");
        let expanded = expand_text_attachments(std::slice::from_ref(&message), &mut |_| {
            Some(b"pdf".to_vec())
        });
        assert_eq!(expanded[0].content, message.content);
    }
}
