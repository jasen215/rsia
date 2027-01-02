#![allow(dead_code, unused_imports)]
//! 87.2 child completion (spec 87.2 §3.5; AC-8, AC-13).

use rsia_core::delegation::{
    DelegationErrorCode, Evidence, EvidenceKind, ResultEnvelope, TaskBudget, TaskStatus,
};
use rsia_daemon::subagent::{CompletionSink, complete_tool_call};
use rsia_protocol::ToolCallId;

fn completed() -> ResultEnvelope {
    ResultEnvelope {
        status: TaskStatus::Completed,
        summary: "done".into(),
        artifacts: Vec::new(),
        evidence: vec![Evidence {
            kind: EvidenceKind::Test,
            detail: "cargo nextest run".into(),
        }],
        open_questions: Vec::new(),
        budget_used: TaskBudget::default(),
        reason: None,
    }
}

#[test]
fn the_first_completion_wins_and_a_second_is_conflict() {
    let sink = CompletionSink::new();
    sink.complete(completed()).expect("first");
    let error = sink.complete(completed()).expect_err("second");
    assert_eq!(error.code, DelegationErrorCode::Conflict);
    assert_eq!(sink.take().expect("stored").summary, "done");
    assert!(sink.take().is_none());
}

#[test]
fn a_completed_result_requires_summary_and_evidence() {
    let mut envelope = completed();
    envelope.evidence.clear();
    let sink = CompletionSink::new();
    assert_eq!(
        sink.complete(envelope).unwrap_err().code,
        DelegationErrorCode::Validation
    );
    assert!(!sink.is_completed());
}

#[test]
fn a_failed_result_requires_a_reason() {
    let mut envelope = completed();
    envelope.status = TaskStatus::Failed;
    envelope.reason = None;
    let sink = CompletionSink::new();
    assert_eq!(
        sink.complete(envelope).unwrap_err().code,
        DelegationErrorCode::Validation
    );
}

#[test]
fn an_oversized_result_is_rejected() {
    let mut envelope = completed();
    envelope.summary = "x".repeat(40 * 1024);
    let sink = CompletionSink::new();
    assert_eq!(
        sink.complete(envelope).unwrap_err().code,
        DelegationErrorCode::Validation
    );
}

#[test]
fn the_tool_call_returns_an_accepted_result_and_a_structured_error() {
    let sink = CompletionSink::new();
    let call = ToolCallId::new();
    let result = complete_tool_call(&sink, call, serde_json::to_value(completed()).unwrap())
        .expect("tool result");
    assert!(!result.is_error);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&result.output).unwrap(),
        serde_json::json!({ "accepted": true })
    );

    let second =
        complete_tool_call(&sink, call, serde_json::to_value(completed()).unwrap()).unwrap();
    assert!(second.is_error);
    let error: serde_json::Value = serde_json::from_str(&second.output).unwrap();
    assert_eq!(error["error"]["code"], "conflict");
}
