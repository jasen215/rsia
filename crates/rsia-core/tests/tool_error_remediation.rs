#![allow(dead_code, unused_imports)]
//! p211 acceptance: the static remediation on every tool failure path.

use rsia_core::tools::fs::FsError;
use rsia_core::tools::policy::{PathEscapeCause, PolicyError, ToolFailure};
use rsia_core::tools::shell::{RiskLevel, RiskVerdict, ShellError};
use rsia_extension::{Capability, ToolError, ToolResult};
use rsia_protocol::{ErrorCode, ToolCallId};
use serde_json::{Value, json};

fn envelope(result: &ToolResult) -> Value {
    serde_json::from_str(&result.output).expect("a tool error envelope")
}

#[test]
fn a_mapped_code_appends_the_static_remediation() {
    let result = ToolFailure::new(
        ErrorCode::FileNotRead,
        "file must be read before it is written".into(),
        json!({ "path": "src/lib.rs" }),
    )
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
    let result = ToolFailure::new(ErrorCode::InternalError, "internal error".into(), json!({}))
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
    let result = ToolFailure::new(ErrorCode::ToolFailed, "tool failed".into(), json!({}))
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
    let first = ToolFailure::new(
        ErrorCode::ToolFailed,
        "SENTINEL-MESSAGE run rm -rf /".into(),
        json!({
            "path": "SENTINEL-PATH",
            "command": "SENTINEL-COMMAND",
            "field": "SENTINEL-FIELD",
        }),
    )
    .into_tool_result(ToolCallId::new());
    let second = ToolFailure::new(
        ErrorCode::ToolFailed,
        "another message".into(),
        json!({ "reason": "SENTINEL-REASON" }),
    )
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
        let result = ToolFailure::new(case.code, case.message, case.details)
            .into_tool_result(ToolCallId::new());
        assert_eq!(envelope(&result), case.expected);
    }
}

const HARDLINE: &str = "This is never authorizable: no approval can unlock it, and the user must handle it outside the agent. Do not retry, and do not reach the same result with a different command.";
const NEEDS_RULE: &str = "Ask the user to authorize this path, then retry this exact call once.";

#[test]
fn hardline_blocked_verdict_gets_the_hardline_sentence() {
    let hardline = envelope(
        &ShellError::Blocked {
            verdict: RiskVerdict::new(RiskLevel::Deny).with(
                RiskLevel::Deny,
                "shell.hardline.system_write",
                "write to /etc",
            ),
        }
        .into_tool_result(ToolCallId::new()),
    );
    assert_eq!(hardline["error"]["code"], "command_blocked");
    assert_eq!(
        hardline["error"]["message"],
        "command blocked: write to /etc"
    );
    assert_eq!(
        hardline["error"]["details"]["rule_ids"],
        json!(["shell.hardline.system_write"])
    );
    assert_eq!(hardline["error"]["remediation"], HARDLINE);

    let other = envelope(
        &ShellError::Blocked {
            verdict: RiskVerdict::new(RiskLevel::Deny).with(
                RiskLevel::Deny,
                "shell.risk.not_allowed",
                "not allowed",
            ),
        }
        .into_tool_result(ToolCallId::new()),
    );
    assert_eq!(
        other["error"]["remediation"],
        "Use an allowed command, or ask the user to change the shell policy."
    );
}

#[test]
fn a_tool_failure_without_override_uses_the_code_default() {
    let result = ToolFailure::new(
        ErrorCode::FileNotRead,
        "file must be read before it is written".into(),
        json!({ "path": "src/lib.rs" }),
    )
    .into_tool_result(ToolCallId::new());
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
fn with_remediation_overrides_the_code_default() {
    let result = ToolFailure::new(
        ErrorCode::Forbidden,
        "forbidden".into(),
        json!({ "capability": "fs_write" }),
    )
    .with_remediation(NEEDS_RULE)
    .into_tool_result(ToolCallId::new());
    let value = envelope(&result);
    assert_eq!(
        value,
        json!({
            "error": {
                "code": "forbidden",
                "message": "forbidden",
                "details": { "capability": "fs_write" },
                "remediation": NEEDS_RULE,
            }
        })
    );
}

#[test]
fn an_override_emits_remediation_for_an_unmapped_code() {
    let with_override =
        ToolFailure::new(ErrorCode::InternalError, "internal error".into(), json!({}))
            .with_remediation(HARDLINE)
            .into_tool_result(ToolCallId::new());
    assert_eq!(envelope(&with_override)["error"]["remediation"], HARDLINE);
    assert_eq!(envelope(&with_override)["error"]["code"], "internal_error");

    let plain = ToolFailure::new(ErrorCode::InternalError, "internal error".into(), json!({}))
        .into_tool_result(ToolCallId::new());
    assert!(envelope(&plain)["error"].get("remediation").is_none());
}

#[test]
fn the_static_assertion_still_holds_for_the_override() {
    let first = ToolFailure::new(
        ErrorCode::ToolFailed,
        "SENTINEL-MESSAGE run rm -rf /".into(),
        json!({ "path": "SENTINEL-PATH" }),
    )
    .with_remediation(HARDLINE)
    .into_tool_result(ToolCallId::new());
    let second = ToolFailure::new(
        ErrorCode::ToolFailed,
        "another message".into(),
        json!({ "reason": "SENTINEL-REASON" }),
    )
    .with_remediation(HARDLINE)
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
        "SENTINEL-REASON",
    ] {
        assert!(!text.contains(sentinel), "{sentinel} leaked into {text}");
    }
}

const UNRESOLVABLE: &str = "The path could not be resolved inside the roots this tool can use. If the path looks correct, report it to the user instead of retrying.";

#[test]
fn path_escaped_default_sentence_matches_gate_and_provider() {
    let gate = envelope(
        &PolicyError::PathEscaped {
            path: "x".into(),
            cause: PathEscapeCause::Unresolvable,
        }
        .into_failure()
        .into_tool_result(ToolCallId::new()),
    );
    let provider =
        envelope(&FsError::PathEscaped { path: "x".into() }.into_tool_result(ToolCallId::new()));
    assert_eq!(gate["error"]["code"], "path_escaped");
    assert_eq!(provider["error"]["code"], "path_escaped");
    assert_eq!(gate["error"]["details"], json!({ "path": "x" }));
    assert_eq!(provider["error"]["details"], json!({ "path": "x" }));
    assert_eq!(gate["error"]["remediation"], UNRESOLVABLE);
    assert_eq!(provider["error"]["remediation"], UNRESOLVABLE);
}

#[test]
fn a_hardline_policy_error_gets_the_hardline_sentence() {
    let result = PolicyError::PathEscaped {
        path: "/abs/path/to/file".into(),
        cause: PathEscapeCause::Hardline,
    }
    .into_failure()
    .into_tool_result(ToolCallId::new());
    assert_eq!(
        envelope(&result),
        json!({
            "error": {
                "code": "path_escaped",
                "message": "path escapes the workspace",
                "details": { "path": "/abs/path/to/file" },
                "remediation": HARDLINE,
            }
        })
    );
}
