//! The `text/event-stream` grammar used by the streamable-HTTP transport:
//! content-type matching and the per-event JSON-RPC parser. Decoding itself is
//! `rsia_core::sse` (spec 158); the per-event byte ceiling and the event-count
//! budget are applied by `HttpTransport::read_sse`.

use serde_json::Value;

use crate::mcp::protocol::{CallFailure, TransportReason};

/// The content types this transport parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ContentKind {
    Json,
    Sse,
}

/// Lowercases the media type and drops its parameters.
pub(super) fn content_kind(value: Option<&str>) -> Option<ContentKind> {
    let base = value?.split(';').next()?.trim().to_ascii_lowercase();
    match base.as_str() {
        "application/json" => Some(ContentKind::Json),
        "text/event-stream" => Some(ContentKind::Sse),
        _ => None,
    }
}

/// Parses one SSE event's `data` as a JSON-RPC object.
pub(super) fn parse_event(data: &str) -> Result<Value, CallFailure> {
    let value: Value =
        serde_json::from_str(data).map_err(|_| CallFailure::Lost(TransportReason::Protocol))?;
    if !value.is_object() {
        return Err(CallFailure::Lost(TransportReason::Protocol));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use rsia_core::config::MAX_MCP_SSE_EVENT_BYTES;
    use rsia_core::sse::{SseDecoder, SseError};

    use super::{ContentKind, content_kind, parse_event};

    #[test]
    fn content_types_are_lowercased_and_ignore_parameters() {
        assert_eq!(
            content_kind(Some("application/json; charset=utf-8")),
            Some(ContentKind::Json)
        );
        assert_eq!(
            content_kind(Some("Text/Event-Stream")),
            Some(ContentKind::Sse)
        );
        assert_eq!(content_kind(Some("text/plain")), None);
        assert_eq!(content_kind(None), None);
    }

    #[test]
    fn an_sse_event_survives_line_and_character_chunk_boundaries() {
        let mut decoder = SseDecoder::new(MAX_MCP_SSE_EVENT_BYTES);
        let body = "data: {\"text\":\"你好\"}\n\ndata: second\n\n".as_bytes();
        let mut data = Vec::new();
        for chunk in body.chunks(3) {
            for event in decoder.push(chunk).expect("valid stream") {
                data.push(event.data);
            }
        }
        assert_eq!(
            data,
            vec!["{\"text\":\"你好\"}".to_owned(), "second".to_owned()]
        );
    }

    #[test]
    fn sse_joins_multiline_data_and_records_other_fields() {
        let mut decoder = SseDecoder::new(MAX_MCP_SSE_EVENT_BYTES);
        let events = decoder
            .push(b": comment\nevent: message\nid: 7\nretry: 100\ndata: a\r\ndata: b\r\n\r\n")
            .expect("valid stream");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "a\nb");
        assert_eq!(events[0].event.as_deref(), Some("message"));
        assert_eq!(events[0].id.as_deref(), Some("7"));
        assert_eq!(events[0].retry, Some(100));
        assert!(events[0].comment);
    }

    #[test]
    fn sse_reports_empty_data_and_rejects_an_oversized_event() {
        // Empty data is a transport decision, not a decode error.
        let mut empty = SseDecoder::new(MAX_MCP_SSE_EVENT_BYTES);
        let events = empty
            .push(b"data:\n\n")
            .expect("empty data is not a decode error");
        assert_eq!(events.len(), 1);
        assert!(events[0].has_data);
        assert!(events[0].data.is_empty());

        let mut huge = SseDecoder::new(MAX_MCP_SSE_EVENT_BYTES);
        let oversized = format!("data: {}\n\n", "a".repeat(MAX_MCP_SSE_EVENT_BYTES + 1));
        assert_eq!(
            huge.push(oversized.as_bytes()),
            Err(SseError::EventTooLarge)
        );
    }

    #[test]
    fn an_unterminated_sse_event_is_only_returned_by_finish() {
        let mut decoder = SseDecoder::new(MAX_MCP_SSE_EVENT_BYTES);
        assert!(
            decoder
                .push(b"data: {\"partial\":true}")
                .expect("valid so far")
                .is_empty()
        );
        let trailing = decoder.finish().expect("valid tail");
        assert_eq!(trailing.len(), 1);
        assert_eq!(trailing[0].data, "{\"partial\":true}");
        assert!(
            decoder
                .push(b"\n\n")
                .expect("a blank line after finish is valid")
                .is_empty()
        );

        let mut mixed = SseDecoder::new(MAX_MCP_SSE_EVENT_BYTES);
        let complete = mixed
            .push(b"data: one\n\ndata: partial")
            .expect("valid so far");
        assert_eq!(complete.len(), 1);
        assert_eq!(complete[0].data, "one");
        assert_eq!(mixed.finish().expect("valid tail")[0].data, "partial");
    }

    #[test]
    fn an_invalid_event_value_is_a_json_failure_not_a_decode_failure() {
        let mut decoder = SseDecoder::new(MAX_MCP_SSE_EVENT_BYTES);
        let events = decoder
            .push(b"data: not json\n\n")
            .expect("the decoder is syntax-only");
        assert_eq!(events.len(), 1);
        // JSON validation belongs to the transport: parse_event must reject it.
        assert!(parse_event(&events[0].data).is_err());

        // Invalid UTF-8 is replaced, then rejected by the JSON layer.
        let mut invalid = SseDecoder::new(MAX_MCP_SSE_EVENT_BYTES);
        let events = invalid
            .push(b"data: \xFF\n\n")
            .expect("invalid UTF-8 is replaced");
        assert_eq!(events[0].data, "\u{FFFD}");
        assert!(parse_event(&events[0].data).is_err());
    }
}
