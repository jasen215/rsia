#![allow(dead_code, unused_imports)]
//! 87.2 task and result contracts (spec 87.2 §3.2, §3.5, 87.1 §3.4).

use rsia_core::delegation::{
    Artifact, DelegationErrorCode, Evidence, EvidenceKind, MAX_RESULT_BYTES, ResultEnvelope,
    TaskBudget, TaskDelegateArgs, TaskEnvelope, TaskInput, TaskStatus,
};

fn args() -> TaskDelegateArgs {
    TaskDelegateArgs {
        objective: "Summarize the build output".into(),
        inputs: vec![TaskInput::Path {
            reference: "target/build.log".into(),
        }],
        constraints: vec!["Do not edit sources".into()],
        acceptance: vec!["List every failing test".into()],
        preset_id: None,
    }
}

fn completed() -> ResultEnvelope {
    ResultEnvelope {
        status: TaskStatus::Completed,
        summary: "Found two failures".into(),
        artifacts: vec![Artifact {
            kind: "path".into(),
            reference: "reports/failures.md".into(),
        }],
        evidence: vec![Evidence {
            kind: EvidenceKind::Command,
            detail: "cargo nextest run -E 'test(build)'".into(),
        }],
        open_questions: Vec::new(),
        budget_used: TaskBudget::default(),
        reason: None,
    }
}

#[test]
fn the_task_envelope_renders_the_frozen_layout() {
    let envelope = TaskEnvelope::from_args(args()).expect("valid args");
    assert_eq!(
        envelope.render(),
        "# Delegated task\n\n\
         ## Objective\n\
         Summarize the build output\n\n\
         ## Inputs\n\
         - target/build.log\n\n\
         ## Constraints\n\
         - Do not edit sources\n\n\
         ## Acceptance criteria\n\
         - List every failing test\n\n\
         ## Delegation\n\
         - Allowed: no\n\
         - Remaining depth: 0\n\n\
         ## Return\n\
         - Call task.complete with a ResultEnvelope."
    );
}

#[test]
fn empty_inputs_and_constraints_are_omitted() {
    let mut args = args();
    args.inputs.clear();
    args.constraints.clear();
    let text = TaskEnvelope::from_args(args).unwrap().render();
    assert!(!text.contains("## Inputs"));
    assert!(!text.contains("## Constraints"));
    assert!(text.contains("## Acceptance criteria"));
}

#[test]
fn an_empty_objective_or_acceptance_is_rejected() {
    let mut empty_objective = args();
    empty_objective.objective = "  ".into();
    assert!(TaskEnvelope::from_args(empty_objective).is_err());

    let mut empty_acceptance = args();
    empty_acceptance.acceptance.clear();
    assert!(TaskEnvelope::from_args(empty_acceptance).is_err());
}

#[test]
fn completed_requires_summary_and_evidence() {
    let mut envelope = completed();
    envelope.evidence.clear();
    assert_eq!(
        envelope.validate().unwrap_err().code,
        DelegationErrorCode::Validation
    );

    let mut envelope = completed();
    envelope.summary.clear();
    assert!(envelope.validate().is_err());
}

#[test]
fn failed_and_blocked_require_a_reason() {
    for status in [TaskStatus::Failed, TaskStatus::Blocked] {
        let mut envelope = completed();
        envelope.status = status;
        envelope.reason = None;
        assert!(envelope.validate().is_err(), "{status:?} without a reason");
        envelope.reason = Some("blocked by policy".into());
        assert!(envelope.validate().is_ok(), "{status:?} with a reason");
    }
}

#[test]
fn a_blocked_result_with_an_empty_summary_and_a_reason_validates() {
    let mut envelope = completed();
    envelope.status = TaskStatus::Blocked;
    envelope.summary.clear();
    envelope.reason = Some("budget_exceeded".into());
    assert!(envelope.validate().is_ok());
}

#[test]
fn a_failed_result_with_an_empty_summary_and_a_reason_validates() {
    let mut envelope = completed();
    envelope.status = TaskStatus::Failed;
    envelope.summary.clear();
    envelope.reason = Some("no result".into());
    assert!(envelope.validate().is_ok());
}

#[test]
fn a_completed_result_with_an_empty_summary_still_fails() {
    let mut envelope = completed();
    envelope.summary.clear();
    assert_eq!(
        envelope.validate().unwrap_err().code,
        DelegationErrorCode::Validation
    );
}

#[test]
fn a_file_evidence_detail_is_a_workspace_relative_path_with_a_line() {
    let mut envelope = completed();
    envelope.evidence = vec![Evidence {
        kind: EvidenceKind::File,
        detail: "src/lib.rs:42".into(),
    }];
    assert!(envelope.validate().is_ok());

    envelope.evidence = vec![Evidence {
        kind: EvidenceKind::File,
        detail: "/abs/src/lib.rs:42".into(),
    }];
    assert!(envelope.validate().is_err());

    envelope.evidence = vec![Evidence {
        kind: EvidenceKind::File,
        detail: "src/lib.rs".into(),
    }];
    assert!(envelope.validate().is_err());

    envelope.evidence = vec![Evidence {
        kind: EvidenceKind::File,
        detail: ":42".into(),
    }];
    assert!(envelope.validate().is_err());
}

#[test]
fn an_artifact_reference_is_never_absolute() {
    let mut envelope = completed();
    envelope.artifacts = vec![Artifact {
        kind: "path".into(),
        reference: "/etc/passwd".into(),
    }];
    assert!(envelope.validate().is_err());

    envelope.artifacts = vec![Artifact {
        kind: "path".into(),
        reference: "   ".into(),
    }];
    assert!(envelope.validate().is_err());
}

#[test]
fn a_result_over_32_kib_is_rejected_but_exactly_at_the_cap_is_accepted() {
    let mut envelope = completed();
    envelope.summary = "x".repeat(MAX_RESULT_BYTES);
    assert!(envelope.encoded_len() > MAX_RESULT_BYTES);
    assert_eq!(
        envelope.validate().unwrap_err().code,
        DelegationErrorCode::Validation
    );

    let base = completed().encoded_len();
    envelope.summary = "x".repeat(MAX_RESULT_BYTES - base);
    assert!(envelope.encoded_len() <= MAX_RESULT_BYTES);
    assert!(envelope.validate().is_ok());
}
