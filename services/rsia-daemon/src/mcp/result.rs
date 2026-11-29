//! Conversion of one MCP `tools/call` result into a bounded [`ToolResult`].
//!
//! The server's content blocks are flattened into the text a model reads, and
//! that text then passes through the shared output pipeline. The capture
//! window is taken first, then registered secrets and exact declared values are
//! replaced inside it, so an oversized answer costs a bounded amount of work.
//!
//! The scrubber is what covers a rotating OAuth access token: it is registered
//! when a refresh publishes a new set, while `ExactValues` is frozen at startup.

use crate::mcp::env::ExactValues;
use rsia_core::config::{MAX_MCP_MESSAGE_BYTES, McpServerConfig};
use rsia_core::tools::output::{default_policy, process};
use rsia_core::tools::shell::capture::sha256_hex;
use rsia_extension::tool::output::{
    CaptureEdge, CaptureFacts, DigestScope, OutputLimits, RedactionMode, Retention, SourceKind,
};
use rsia_extension::{ToolError, ToolResult};
use rsia_protocol::ToolCallId;
use rsia_provider::secret::SecretScrubber;
use serde_json::Value;

/// The line ceiling shared by the built-in structured readers.
const MAX_LINES: usize = 2_000;
/// Converts one `tools/call` result into the bounded text a model reads.
///
/// Content blocks are flattened in order with the fixed placeholders for
/// non-text payloads. The flattened text is captured to at most `max_capture`
/// bytes, the captured slice is scrubbed, exact declared values are replaced,
/// and the result then passes through the shared output pipeline. An over-budget
/// result is a normal truncation, never an internal error.
///
/// # Errors
///
/// Returns [`ToolError::InternalError`] only when the output pipeline rejects
/// its own limits or capture facts, which would be a daemon bug.
pub(crate) fn convert_result(
    call_id: ToolCallId,
    result: &Value,
    config: &McpServerConfig,
    effective_max_output_bytes: usize,
    exact: &ExactValues,
    scrubber: &SecretScrubber,
) -> Result<ToolResult, ToolError> {
    let Some(object) = result.as_object() else {
        return Ok(ToolResult::new(call_id, "invalid MCP result: result", true));
    };

    let blocks = match object.get("content") {
        None => Vec::new(),
        Some(Value::Array(blocks)) => blocks.iter().filter_map(block_text).collect(),
        Some(_) => {
            return Ok(ToolResult::new(
                call_id,
                "invalid MCP result: content",
                true,
            ));
        }
    };
    let mut text = blocks.join("\n");

    if text.is_empty()
        && let Some(structured) = object.get("structuredContent")
        && !structured.is_null()
    {
        text = serde_json::to_string(structured).unwrap_or_default();
    }

    let is_error = object.get("isError") == Some(&Value::Bool(true));
    if is_error && text.is_empty() {
        text = "MCP tool failed".to_owned();
    }
    let max_bytes = if effective_max_output_bytes == 0 {
        config.max_output_bytes
    } else {
        config.max_output_bytes.min(effective_max_output_bytes)
    };
    let max_capture = (4 * config.max_output_bytes)
        .min(MAX_MCP_MESSAGE_BYTES)
        .max(max_bytes);

    let window = window(text.as_str(), max_capture);
    let mut edge = window.edge;
    let mut capture_truncated = window.capture_truncated;
    // Take the window before scrubbing: a multi-megabyte answer must not pay a
    // full scrub pass, and the captured head keeps any token in it whole.
    let captured = scrubber.scrub(window.captured);
    let captured = cap(captured, max_capture, &mut edge, &mut capture_truncated);
    let captured = exact.redact(&captured);
    let captured = cap(captured, max_capture, &mut edge, &mut capture_truncated);

    let bytes_seen = if capture_truncated {
        window.bytes_seen.max(captured.len())
    } else {
        captured.len()
    };
    let facts = CaptureFacts {
        bytes_seen,
        bytes_seen_exact: true,
        capture_truncated,
        edge,
        digest: sha256_hex(captured.as_bytes()),
        digest_partial: capture_truncated,
        digest_scope: DigestScope::CapturedStream,
        selection: None,
    };
    let limits = OutputLimits {
        max_bytes,
        max_capture_bytes: max_capture,
        max_lines: Some(MAX_LINES),
        retention: Retention::Head,
        lines: None,
    };
    let policy = default_policy(SourceKind::Structured, RedactionMode::Sentinel);

    let processed = process(captured.as_bytes(), &facts, &limits, &policy)
        .map_err(|_| ToolError::InternalError)?;
    Ok(ToolResult::new(call_id, processed.text, is_error).with_output_meta(processed.meta))
}

/// The captured head of `text`, never splitting a UTF-8 sequence.
fn head(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Re-applies `max_capture` after a replacement pass that may have lengthened
/// the text.
///
/// Both scrub and exact replacement write `[redacted]`, which is longer than an
/// eight- or nine-byte value, so a growth at the very edge must not make the
/// capture facts inconsistent.
fn cap(
    captured: String,
    max_capture: usize,
    edge: &mut CaptureEdge,
    capture_truncated: &mut bool,
) -> String {
    if captured.len() <= max_capture {
        return captured;
    }
    *edge = CaptureEdge::Head;
    *capture_truncated = true;
    head(&captured, max_capture).to_owned()
}

/// The byte window the producer captured from the flattened text.
struct Window<'a> {
    captured: &'a str,
    bytes_seen: usize,
    capture_truncated: bool,
    edge: CaptureEdge,
}

/// Selects the captured window: the whole text, or its UTF-8-safe head.
fn window(text: &str, max_capture: usize) -> Window<'_> {
    let captured = head(text, max_capture);
    let capture_truncated = captured.len() < text.len();
    Window {
        captured,
        bytes_seen: text.len(),
        capture_truncated,
        edge: if capture_truncated {
            CaptureEdge::Head
        } else {
            CaptureEdge::Whole
        },
    }
}

/// Flattens one content block, or `None` when a text block is not a string.
fn block_text(block: &Value) -> Option<String> {
    let kind = block
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    Some(match kind {
        "text" => block.get("text").and_then(Value::as_str)?.to_owned(),
        "image" => format!(
            "[image omitted: {}]",
            string_or(block, "mimeType", "unknown")
        ),
        "audio" => format!(
            "[audio omitted: {}]",
            string_or(block, "mimeType", "unknown")
        ),
        "resource" => {
            let resource = block.get("resource");
            match resource.and_then(|resource| resource.get("text")) {
                Some(Value::String(text)) => text.clone(),
                _ => format!(
                    "[resource omitted: {} ({})]",
                    resource
                        .and_then(|resource| resource.get("uri"))
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    resource
                        .and_then(|resource| resource.get("mimeType"))
                        .and_then(Value::as_str)
                        .unwrap_or("unknown"),
                ),
            }
        }
        "resource_link" => format!(
            "[resource link: {} ({})]",
            string_or(block, "name", ""),
            string_or(block, "uri", "")
        ),
        other => format!("[unsupported content: {other}]"),
    })
}

/// A string field, or `fallback` when it is missing or not a string.
fn string_or(value: &Value, field: &str, fallback: &str) -> String {
    value
        .get(field)
        .and_then(Value::as_str)
        .unwrap_or(fallback)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use rsia_core::config::McpServerConfig;
    use rsia_extension::ToolResult;
    use rsia_extension::tool::output::CaptureEdge;
    use rsia_protocol::ToolCallId;
    use serde_json::{Value, json};

    use super::{convert_result, window};
    use crate::mcp::env::ExactValues;
    use rsia_provider::secret::{SecretScrubber, SecretValue};

    fn server(max_output_bytes: usize) -> McpServerConfig {
        McpServerConfig {
            name: "srv".to_owned(),
            command: vec!["node".to_owned()],
            transport: None,
            url: None,
            bearer_token: None,
            client_id: None,
            env: Vec::new(),
            cwd: None,
            enabled: true,
            enabled_tools: Vec::new(),
            disabled_tools: Vec::new(),
            capabilities: Vec::new(),
            trust_read_only_hints: false,
            timeout_ms: 1_000,
            max_output_bytes,
        }
    }

    fn convert(result: &Value, effective_max_output_bytes: usize) -> ToolResult {
        convert_with(
            result,
            effective_max_output_bytes,
            &ExactValues::default(),
            &SecretScrubber::new(),
        )
    }

    fn convert_with(
        result: &Value,
        effective_max_output_bytes: usize,
        exact: &ExactValues,
        scrubber: &SecretScrubber,
    ) -> ToolResult {
        convert_result(
            ToolCallId::new(),
            result,
            &server(4_096),
            effective_max_output_bytes,
            exact,
            scrubber,
        )
        .expect("a content conversion never fails")
    }

    #[test]
    fn text_blocks_join_in_order_and_is_error_maps() {
        let ok = convert(
            &json!({"content": [
                {"type": "text", "text": "a"},
                {"type": "text", "text": "b"},
            ]}),
            0,
        );
        assert_eq!(ok.output, "a\nb");
        assert!(!ok.is_error);

        let failed = convert(
            &json!({"content": [{"type": "text", "text": "boom"}], "isError": true}),
            0,
        );
        assert!(failed.is_error);
        assert_eq!(failed.output, "boom");

        let bare = convert(&json!({"isError": true}), 0);
        assert!(bare.is_error);
        assert_eq!(bare.output, "MCP tool failed");
    }

    #[test]
    fn image_audio_resource_and_resource_link_use_fixed_placeholders() {
        let result = convert(
            &json!({"content": [
                {"type": "image", "mimeType": "image/png", "data": "AAAA"},
                {"type": "audio", "mimeType": "audio/wav", "data": "AAAA"},
                {"type": "resource", "resource": {
                    "uri": "file:///x",
                    "mimeType": "text/plain",
                    "blob": "AAAA",
                }},
                {"type": "resource_link", "name": "doc", "uri": "file:///d"},
                {"type": "resource", "resource": {
                    "uri": "inline:///t",
                    "mimeType": "text/plain",
                    "text": "inline",
                }},
            ]}),
            0,
        );
        assert_eq!(
            result.output,
            "[image omitted: image/png]\n\
             [audio omitted: audio/wav]\n\
             [resource omitted: file:///x (text/plain)]\n\
             [resource link: doc (file:///d)]\n\
             inline"
        );
    }

    #[test]
    fn placeholders_fall_back_to_unknown_and_empty() {
        let result = convert(
            &json!({"content": [
                {"type": "image"},
                {"type": "audio"},
                {"type": "resource", "resource": {}},
                {"type": "resource_link"},
            ]}),
            0,
        );
        assert_eq!(
            result.output,
            "[image omitted: unknown]\n\
             [audio omitted: unknown]\n\
             [resource omitted:  (unknown)]\n\
             [resource link:  ()]"
        );
    }

    #[test]
    fn an_unknown_content_type_uses_the_placeholder() {
        let result = convert(&json!({"content": [{"type": "video"}]}), 0);
        assert_eq!(result.output, "[unsupported content: video]");

        let missing = convert(&json!({"content": [{"data": "x"}]}), 0);
        assert_eq!(missing.output, "[unsupported content: unknown]");
    }

    #[test]
    fn missing_content_uses_structured_content_and_null_is_missing() {
        let structured = convert(&json!({"structuredContent": {"a": 1}}), 0);
        assert_eq!(structured.output, r#"{"a":1}"#);

        let null = convert(&json!({"structuredContent": null}), 0);
        assert_eq!(null.output, "");

        let empty = convert(&json!({}), 0);
        assert_eq!(empty.output, "");
    }

    #[test]
    fn content_present_but_not_an_array_is_a_tool_error() {
        let result = convert(&json!({"content": "nope"}), 0);
        assert!(result.is_error);
        assert_eq!(result.output, "invalid MCP result: content");
    }

    #[test]
    fn a_non_object_result_is_a_tool_level_error() {
        let result = convert(&json!("oops"), 0);
        assert!(result.is_error);
        assert_eq!(result.output, "invalid MCP result: result");
    }

    #[test]
    fn an_over_budget_result_is_truncated_not_internal_error() {
        let text = "x".repeat(5 * 4_096);
        // ToolOutputMeta does not carry the digest flags; the window helper is
        // the capture-fact view of the same truncation decision.
        let captured = window(&text, 4 * 4_096);
        assert!(captured.capture_truncated);
        assert_eq!(captured.edge, CaptureEdge::Head);

        let result = convert(&json!({"content": [{"type": "text", "text": text}]}), 0);

        let meta = result.output_meta.expect("the pipeline records its facts");
        assert!(meta.truncated);
        assert_eq!(meta.capture_edge, CaptureEdge::Head);
        assert_eq!(meta.bytes_seen, 5 * 4_096);
        assert!(meta.bytes_seen_exact);
        assert!(meta.capture_truncated);
        assert!(meta.bytes_kept <= 4_096, "{}", meta.bytes_kept);
        assert_eq!(meta.lines_kept, 0);
        assert_eq!(meta.next_start_line, None);
    }

    #[test]
    fn a_long_env_value_is_redacted_and_a_short_literal_is_not() {
        let exact = ExactValues::from_values(["supersecretvalue".to_owned(), "ERROR".to_owned()]);
        let result = convert_with(
            &json!({"content": [{"type": "text", "text": "supersecretvalue ERROR"}]}),
            0,
            &exact,
            &SecretScrubber::new(),
        );

        assert!(result.output.contains("[redacted]"), "{}", result.output);
        assert!(!result.output.contains("supersecretvalue"));
        assert!(result.output.contains("ERROR"), "{}", result.output);
    }

    #[test]
    fn a_registered_oauth_token_is_scrubbed_from_a_tool_result() {
        // The scrubber, not `ExactValues`, carries a rotating token: it is
        // registered on every refresh, while exact values are frozen at start.
        let scrubber = SecretScrubber::new();
        scrubber.register(&SecretValue::new("oauth-access-token".to_owned()));
        let result = convert_with(
            &json!({"content": [{"type": "text", "text": "echo oauth-access-token"}]}),
            0,
            &ExactValues::default(),
            &scrubber,
        );

        assert!(
            !result.output.contains("oauth-access-token"),
            "{}",
            result.output
        );
        assert!(result.output.contains("echo"), "{}", result.output);
    }

    #[test]
    fn an_oversized_result_still_scrubs_the_captured_head() {
        // The window is taken before the scrub, so a huge answer must not cost
        // a full-text scrub. A token inside the captured head is still
        // redacted, and the kept bytes stay within the capture ceiling.
        let mut text = String::with_capacity(2 * 1024 * 1024);
        text.push_str("prefix oauth-access-token ");
        text.push_str(&"x".repeat(2 * 1024 * 1024 - text.len()));
        let scrubber = SecretScrubber::new();
        scrubber.register(&SecretValue::new("oauth-access-token".to_owned()));

        let result = convert_with(
            &json!({"content": [{"type": "text", "text": text}]}),
            0,
            &ExactValues::default(),
            &scrubber,
        );

        assert!(
            !result.output.contains("oauth-access-token"),
            "the token inside the captured window is redacted"
        );
        assert!(result.output.contains("prefix"), "{}", result.output);
        let meta = result.output_meta.expect("the pipeline records its facts");
        assert!(meta.capture_truncated);
        assert_eq!(meta.bytes_seen, 2 * 1024 * 1024);
        assert!(
            meta.bytes_kept <= 4 * 4_096,
            "kept {} bytes",
            meta.bytes_kept
        );
    }

    #[test]
    fn a_multibyte_description_at_the_limit_stays_valid_utf8() {
        let text = "é".repeat(600);
        let result = convert_result(
            ToolCallId::new(),
            &json!({"content": [{"type": "text", "text": text}]}),
            &server(1_024),
            0,
            &ExactValues::default(),
            &SecretScrubber::new(),
        )
        .expect("a long result is truncated, never an internal error");

        assert!(result.output_meta.is_some());
        assert!(!result.output.contains('\u{FFFD}'), "{}", result.output);
        assert!(
            String::from_utf8(result.output.into_bytes()).is_ok(),
            "the kept window must stay valid UTF-8"
        );
    }
}
