//! Contract for the tool output metadata carried on `ToolResult` (feature 46).

use rsia_extension::{
    ToolResult,
    tool::output::{
        CaptureEdge, DigestScope, OutputLimits, ProcessError, RedactionHit, RedactionKind,
        RedactionMode, SelectionFacts, ToolOutputMeta, TruncatedBy,
    },
};
use rsia_protocol::ToolCallId;

fn sample_meta() -> ToolOutputMeta {
    ToolOutputMeta {
        bytes_seen: 10,
        bytes_seen_exact: true,
        bytes_kept_raw: 4,
        bytes_omitted: 6,
        bytes_kept: 4,
        bytes_returned: 50,
        bytes_marker: 46,
        truncated: true,
        truncated_by: Some(TruncatedBy::Bytes),
        lossy: false,
        capture_truncated: false,
        capture_edge: CaptureEdge::Whole,
        selection: Some(SelectionFacts {
            start_line: 2,
            end_line: 3,
            total_lines: 9,
            file_bytes: 100,
        }),
        first_line_partial: false,
        redactions: vec![RedactionHit {
            rule_id: "prefix.openai".into(),
            kind: RedactionKind::Prefix,
            mode: RedactionMode::Mask,
            count: 1,
        }],
        policy_version: "1".into(),
        lines_kept: 0,
        next_start_line: None,
    }
}

#[test]
fn output_limits_without_lines_deserializes_to_none() {
    let value = serde_json::json!({
        "max_bytes": 8,
        "max_capture_bytes": 64,
        "max_lines": null,
        "retention": "Head"
    });
    let limits: OutputLimits = serde_json::from_value(value).unwrap();
    assert_eq!(limits.lines, None);
}

#[test]
fn output_meta_without_paging_fields_uses_zero_and_none() {
    let mut value = serde_json::to_value(sample_meta()).unwrap();
    let object = value.as_object_mut().unwrap();
    object.remove("lines_kept");
    object.remove("next_start_line");
    let meta: ToolOutputMeta = serde_json::from_value(value).unwrap();
    assert_eq!(meta.lines_kept, 0);
    assert_eq!(meta.next_start_line, None);
}

#[test]
fn new_result_has_no_output_meta() {
    let result = ToolResult::new(ToolCallId::new(), "out", false);
    assert!(result.output_meta.is_none());
}

#[test]
fn output_meta_round_trips_through_serde() {
    let result = ToolResult::new(ToolCallId::new(), "out", false).with_output_meta(sample_meta());
    assert_eq!(result.output_meta.as_ref(), Some(&sample_meta()));
    let json = serde_json::to_value(&result).unwrap();
    assert!(json.get("output_meta").is_some());
    assert_eq!(serde_json::from_value::<ToolResult>(json).unwrap(), result);
}

#[test]
fn process_errors_are_distinct_and_displayable() {
    assert_ne!(
        ProcessError::CaptureInconsistent,
        ProcessError::LimitInvalid
    );
    assert!(!ProcessError::PolicyInvalid.to_string().is_empty());
}

#[test]
fn defaults_match_the_spec() {
    use rsia_extension::tool::output::{
        DEFAULT_HEAD_RATIO_BP, DEFAULT_MAX_BYTES, DEFAULT_MAX_CAPTURE_BYTES, DEFAULT_MAX_LINES,
        LINE_SNAP_BYTES,
    };
    assert_eq!(DEFAULT_MAX_BYTES, 65_536);
    assert_eq!(DEFAULT_MAX_CAPTURE_BYTES, 262_144);
    assert_eq!(DEFAULT_MAX_LINES, 2_000);
    assert_eq!(LINE_SNAP_BYTES, 256);
    assert_eq!(DEFAULT_HEAD_RATIO_BP, 7_000);
}

#[test]
fn digest_scope_and_redaction_variants_are_comparable() {
    assert_ne!(DigestScope::CapturedStream, DigestScope::WholeFile);
    assert_ne!(RedactionMode::Mask, RedactionMode::Sentinel);
    assert_ne!(CaptureEdge::Head, CaptureEdge::Tail);
    assert_ne!(TruncatedBy::Bytes, TruncatedBy::Multiple);
}
