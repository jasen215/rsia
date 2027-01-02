#![allow(dead_code, unused_imports)]
//! Wire shapes of write/edit outcomes and normalized write failures (spec 50 §5).

use rsia_core::tools::fs::{FsError, WriteOperation, WriteOutcome};
use rsia_protocol::ToolCallId;

#[test]
fn write_outcome_serializes_with_snake_case_operations() {
    let outcome = WriteOutcome {
        path: "/ws/a.txt".into(),
        operation: WriteOperation::Unchanged,
        old_hash: Some("a".repeat(64)),
        new_hash: "a".repeat(64),
        bytes_written: 0,
        changed: false,
        baseline_updated: true,
        durability_degraded: false,
    };
    let value: serde_json::Value = serde_json::to_value(&outcome).unwrap();
    assert_eq!(value["operation"], "unchanged");
    assert_eq!(value["bytes_written"], 0);
    assert_eq!(value["old_hash"], "a".repeat(64));
}

#[test]
fn read_incomplete_is_tool_failed_with_its_flags() {
    let result = FsError::ReadIncomplete {
        path: "/ws/a.txt".into(),
        ranges: vec![(1, 2)],
        total_lines: 10,
        redacted: false,
        lossy: true,
    }
    .into_tool_result(ToolCallId::new());
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(value["error"]["code"], "tool_failed");
    assert_eq!(value["error"]["details"]["reason"], "read_incomplete");
    assert_eq!(
        value["error"]["details"]["ranges"],
        serde_json::json!([[1, 2]])
    );
    assert_eq!(value["error"]["details"]["total_lines"], 10);
    assert_eq!(value["error"]["details"]["lossy"], true);
}

#[test]
fn write_errors_carry_the_frozen_codes_and_details() {
    let cases = [
        (FsError::FileNotRead { path: "a".into() }, "file_not_read"),
        (
            FsError::StaleRead {
                path: "a".into(),
                current_hash: Some("b".repeat(64)),
            },
            "stale_read",
        ),
        (FsError::AlreadyExists { path: "a".into() }, "conflict"),
        (FsError::TargetBusy { path: "a".into() }, "conflict"),
        (
            FsError::WorkspaceBusy {
                holder_session_id: None,
                expires_at: None,
                checkout_root: None,
            },
            "workspace_busy",
        ),
        (FsError::StorageFull { path: "a".into() }, "storage_full"),
        (
            FsError::WriteFailed {
                path: "a".into(),
                phase: "temp_fsync".into(),
            },
            "tool_failed",
        ),
    ];
    for (error, code) in cases {
        let result = error.into_tool_result(ToolCallId::new());
        let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(value["error"]["code"], code);
    }
}

#[test]
fn stale_read_carries_the_current_hash_only_when_known() {
    let known = FsError::StaleRead {
        path: "a".into(),
        current_hash: Some("c".repeat(64)),
    };
    assert_eq!(known.details()["current_hash"], "c".repeat(64));
    let unknown = FsError::StaleRead {
        path: "a".into(),
        current_hash: None,
    };
    assert!(unknown.details().get("current_hash").is_none());
}
