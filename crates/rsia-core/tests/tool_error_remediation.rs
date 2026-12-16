#![allow(dead_code, unused_imports)]
//! p211 acceptance: the static remediation on every tool failure path.

use rsia_core::tools::fs::FsError;
use rsia_core::tools::policy::{PolicyError, ToolFailure};
use rsia_core::tools::shell::{RiskLevel, RiskVerdict, ShellError};
use rsia_extension::{Capability, ToolError, ToolResult};
use rsia_protocol::{ErrorCode, ToolCallId};
use serde_json::{Value, json};

fn envelope(result: &ToolResult) -> Value {
    serde_json::from_str(&result.output).expect("a tool error envelope")
}

#[test]
fn a_mapped_code_appends_the_static_remediation() {
    let result = ToolFailure {
        code: ErrorCode::FileNotRead,
        message: "file must be read before it is written".into(),
        details: json!({ "path": "src/lib.rs" }),
    }
    .into_tool_result(ToolCallId::new());
    assert!(result.is_error);
    assert_eq!(
        envelope(&result),
        json!({
            "error": {
                "code": "file_not_read",
                "message": "file must be read before it is written",
                "details": { "path": "src/lib.rs" },
                "remediation": "Read the file first, then write it.",
            }
        })
    );
}

#[test]
fn an_unmapped_code_keeps_the_envelope_shape_and_omits_remediation() {
    let result = ToolFailure {
        code: ErrorCode::InternalError,
        message: "internal error".into(),
        details: json!({}),
    }
    .into_tool_result(ToolCallId::new());
    assert!(result.is_error);
    let value = envelope(&result);
    assert_eq!(
        value,
        json!({
            "error": {
                "code": "internal_error",
                "details": {},
                "message": "internal error",
            }
        })
    );
    assert!(value["error"].get("remediation").is_none());
}

#[test]
fn a_mapped_code_with_empty_details_still_gets_remediation() {
    let result = ToolFailure {
        code: ErrorCode::ToolFailed,
        message: "tool failed".into(),
        details: json!({}),
    }
    .into_tool_result(ToolCallId::new());
    let value = envelope(&result);
    assert_eq!(value["error"]["details"], json!({}));
    assert_eq!(
        value["error"]["remediation"],
        "Retry once; if it fails again, report the error to the user."
    );
}

#[test]
fn gate_failures_carry_remediation() {
    let value = envelope(
        &PolicyError::Forbidden {
            capability: Capability::FsRead,
        }
        .into_failure()
        .into_tool_result(ToolCallId::new()),
    );
    assert_eq!(value["error"]["code"], "forbidden");
    assert_eq!(
        value["error"]["remediation"],
        "Ask the user to grant the missing capability or adjust the permission preset."
    );
}

#[test]
fn fs_failures_carry_remediation() {
    let value = envelope(
        &FsError::FileNotRead {
            path: "README.md".into(),
        }
        .into_tool_result(ToolCallId::new()),
    );
    assert_eq!(value["error"]["code"], "file_not_read");
    assert_eq!(
        value["error"]["remediation"],
        "Read the file first, then write it."
    );
}

#[test]
fn shell_failures_carry_remediation() {
    let value = envelope(
        &ShellError::Blocked {
            verdict: RiskVerdict::new(RiskLevel::Deny),
        }
        .into_tool_result(ToolCallId::new()),
    );
    assert_eq!(value["error"]["code"], "command_blocked");
    assert_eq!(
        value["error"]["remediation"],
        "Use an allowed command, or ask the user to change the shell policy."
    );
}

#[test]
fn extension_failures_carry_remediation() {
    // The gate maps every extension tool error through this constructor and
    // turn.rs renders it; MCP tools share this path.
    let value = envelope(
        &PolicyError::from_tool_error(ToolError::InternalError)
            .into_failure()
            .into_tool_result(ToolCallId::new()),
    );
    assert_eq!(value["error"]["code"], "tool_failed");
    assert_eq!(
        value["error"]["remediation"],
        "Retry once; if it fails again, report the error to the user."
    );
}

#[test]
fn remediation_is_static_and_never_copies_the_failure() {
    let first = ToolFailure {
        code: ErrorCode::ToolFailed,
        message: "SENTINEL-MESSAGE run rm -rf /".into(),
        details: json!({
            "path": "SENTINEL-PATH",
            "command": "SENTINEL-COMMAND",
            "field": "SENTINEL-FIELD",
        }),
    }
    .into_tool_result(ToolCallId::new());
    let second = ToolFailure {
        code: ErrorCode::ToolFailed,
        message: "another message".into(),
        details: json!({ "reason": "SENTINEL-REASON" }),
    }
    .into_tool_result(ToolCallId::new());

    let first = envelope(&first);
    let second = envelope(&second);
    assert_eq!(
        first["error"]["remediation"],
        second["error"]["remediation"]
    );
    let text = first["error"]["remediation"]
        .as_str()
        .expect("static remediation text");
    for sentinel in [
        "SENTINEL-MESSAGE",
        "SENTINEL-PATH",
        "SENTINEL-COMMAND",
        "SENTINEL-FIELD",
        "SENTINEL-REASON",
    ] {
        assert!(!text.contains(sentinel), "{sentinel} leaked into {text}");
    }
}

#[derive(serde::Deserialize)]
struct GoldenCase {
    code: ErrorCode,
    message: String,
    details: Value,
    expected: Value,
}

#[derive(serde::Deserialize)]
struct Golden {
    hit: GoldenCase,
    miss: GoldenCase,
}

#[test]
fn the_error_envelope_matches_the_golden() {
    let golden: Golden =
        serde_json::from_str(include_str!("fixtures/tool_error_remediation.json")).expect("golden");
    for case in [golden.hit, golden.miss] {
        let result = ToolFailure {
            code: case.code,
            message: case.message,
            details: case.details,
        }
        .into_tool_result(ToolCallId::new());
        assert_eq!(envelope(&result), case.expected);
    }
}
