#![allow(dead_code, unused_imports)]
//! One processed view: the result text and its structured accounting (p46).

use rsia_core::tools::output::{default_policy, process};
use rsia_extension::ToolResult;
use rsia_extension::tool::output::*;
use rsia_protocol::ToolCallId;
use serde_json::Value;

const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn tool_result_carries_meta_without_carrying_the_body() {
    let raw = b"sk-abcdefghijklmnop\n";
    let capture = CaptureFacts {
        bytes_seen: raw.len(),
        bytes_seen_exact: true,
        capture_truncated: false,
        edge: CaptureEdge::Whole,
        digest: ZERO_DIGEST.into(),
        digest_partial: false,
        digest_scope: DigestScope::CapturedStream,
        selection: None,
    };
    let limits = OutputLimits {
        max_bytes: 8,
        max_capture_bytes: 64,
        max_lines: None,
        retention: Retention::Head,
        lines: None,
    };
    let policy = default_policy(SourceKind::Terminal, RedactionMode::Mask);
    let processed = process(raw, &capture, &limits, &policy).unwrap();
    let result = ToolResult::new(ToolCallId::new(), processed.text.clone(), false)
        .with_output_meta(processed.meta.clone());

    let json = serde_json::to_value(&result).unwrap();
    let meta = json.get("output_meta").unwrap();
    assert!(meta.get("bytes_seen").is_some());
    assert!(meta.get("bytes_seen_exact").is_some());
    assert!(meta.get("truncated_by").is_some());
    assert!(meta.get("lossy").is_some());
    assert!(meta.get("capture_edge").is_some());
    assert!(meta.get("selection").is_some());
    assert!(meta.get("first_line_partial").is_some());
    assert!(meta.get("policy_version").is_some());
    assert!(meta.get("text").is_none());
    assert_eq!(json["output"], Value::String(processed.text));
}
