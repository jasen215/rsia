#![allow(dead_code, unused_imports)]
//! The frozen pre-approval continuation (spec 44.4 §4.1, AC-6).
//!
//! A concurrent segment evaluates `pre_approval` once at admission and hands
//! the frozen result to `invoke_admitted`, so the rule snapshot is read once
//! and a call writes at most one `allowed` line.

use crate::support;

use std::path::Path;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::{
    PathAccess, PermissionDefaults, PermissionEffect, PermissionMatcher, PermissionRule,
    PermissionScope, PermissionSnapshot, RuleAuthor,
};
use rsia_core::tools::policy::{
    ApprovalRequirement, OverlapAdmission, OverlapReason, ToolGateOutcome, ToolInvocation,
};
use rsia_core::turn::AbortCell;
use rsia_extension::Capability;
use rsia_protocol::{ApprovalDecision, ApprovalPolicy, PermissionRuleId, RootMode, Timestamp};
use serde_json::json;
use support::gate_fixtures::{
    FixedPermissions, fake_deps_with_hook, fake_deps_with_hook_calls, fake_deps_with_paths,
    invocation_with_args, invocation_with_caps,
};

/// An always-exempt builtin call, so pre-approval never prompts.
fn exempt_invocation() -> ToolInvocation<'static> {
    invocation_with_args(
        "skill.manage",
        Vec::new(),
        ApprovalPolicy::Never,
        json!({ "action": "list" }),
    )
}

fn workspace_root(path: &Path) -> WorkspaceRoot {
    WorkspaceRoot {
        path: path.to_path_buf(),
        mode: RootMode::Rw,
        primary: true,
    }
}

fn allow_read_rule(path: &Path) -> PermissionRule {
    PermissionRule {
        id: PermissionRuleId::new(),
        effect: PermissionEffect::Allow,
        matcher: PermissionMatcher::Path {
            path: path.to_path_buf(),
            access: PathAccess::Read,
        },
        scope: PermissionScope::Project,
        created_at: Timestamp::from_millis(1),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

fn snapshot_with(rule: PermissionRule) -> PermissionSnapshot {
    PermissionSnapshot {
        generation: 1,
        user: Vec::new(),
        project: vec![rule],
        errors: Vec::new(),
        warnings: Vec::new(),
    }
}

#[test]
fn a_frozen_pre_approval_executes_without_re_evaluating_the_gate() {
    let deps = fake_deps_with_hook_calls();
    let abort = AbortCell::new();
    let inv = exempt_invocation();

    let pre = deps
        .pre_approval(&inv, &abort)
        .expect("the exempt call passes pre-approval");
    assert_eq!(
        deps.snapshot_reads(),
        1,
        "admission reads the snapshot once"
    );
    assert_eq!(deps.hook_fact_calls(), 1, "admission calls the hook once");

    let outcome = deps.invoke_admitted(&inv, &pre, &abort);
    assert!(matches!(outcome, ToolGateOutcome::Executed(_)));
    assert_eq!(deps.dispatch.calls(), 1);
    assert_eq!(
        deps.snapshot_reads(),
        1,
        "the continuation reuses the frozen rule snapshot"
    );
    assert_eq!(
        deps.hook_fact_calls(),
        1,
        "the continuation reuses the frozen hook verdict"
    );
}

#[test]
fn a_frozen_allow_rule_emits_exactly_one_allowed_line() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let outside = std::fs::canonicalize(dir.path()).expect("a canonical directory");
    let note = outside.join("note.txt");
    std::fs::write(&note, "outside\n").expect("the external file");
    let work = outside.join("work");
    std::fs::create_dir_all(&work).expect("a workspace root");

    let deps = fake_deps_with_paths(vec![workspace_root(&work)]).with_permissions(Box::new(
        FixedPermissions::new(
            snapshot_with(allow_read_rule(&outside)),
            PermissionDefaults::default(),
        ),
    ));
    let abort = AbortCell::new();
    let inv = invocation_with_args(
        "fs.read",
        vec![Capability::FsRead],
        ApprovalPolicy::Ask,
        json!({ "path": note.to_str().expect("a UTF-8 test path") }),
    );

    let pre = deps
        .pre_approval(&inv, &abort)
        .expect("the rule-covered read passes pre-approval");
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::NotRequired { .. }
    ));
    assert_eq!(
        deps.observer.allowed_lines().len(),
        1,
        "the admission evaluation writes the call's one allowed line"
    );

    let outcome = deps.invoke_admitted(&inv, &pre, &abort);
    assert!(matches!(outcome, ToolGateOutcome::Executed(_)));
    assert_eq!(
        deps.observer.allowed_lines().len(),
        1,
        "the continuation writes no second allowed line"
    );
    assert!(deps.sender.requests.lock().unwrap().is_empty());
    assert_eq!(deps.dispatch.calls(), 1);
}

#[test]
fn a_required_call_re_evaluated_through_invoke_emits_no_allowed_line() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let work = std::fs::canonicalize(dir.path()).expect("a canonical directory");
    let target = work.join("note.txt");
    std::fs::write(&target, "before\n").expect("the workspace file");

    let deps = fake_deps_with_paths(vec![workspace_root(&work)]);
    let abort = AbortCell::new();
    let inv = invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
        json!({
            "path": target.to_str().expect("a UTF-8 test path"),
            "content": "after\n",
            "force_write": true
        }),
    );

    let pre = deps
        .pre_approval(&inv, &abort)
        .expect("pre-approval passes and asks");
    assert!(matches!(
        pre.requirement,
        ApprovalRequirement::Required { .. }
    ));
    assert!(deps.observer.allowed_lines().is_empty());

    deps.sender.answer_next(ApprovalDecision::Allow, false);
    let outcome = deps.invoke(inv, &abort);
    assert!(matches!(outcome, ToolGateOutcome::Executed(_)));
    assert!(
        deps.observer.allowed_lines().is_empty(),
        "the barrier path re-evaluates the call without writing an allowed line"
    );
    assert_eq!(deps.sender.requests.lock().unwrap().len(), 1);
}

#[test]
fn invoke_evaluates_pre_approval_once() {
    let deps = fake_deps_with_hook_calls();
    let outcome = deps.invoke(exempt_invocation(), &AbortCell::new());
    assert!(matches!(outcome, ToolGateOutcome::Executed(_)));
    assert_eq!(deps.snapshot_reads(), 1, "invoke reads the snapshot once");
    assert_eq!(deps.hook_fact_calls(), 1, "invoke calls the hook once");
}

#[test]
fn f05_the_frozen_pre_approval_carries_the_default_overlap_fact() {
    let deps = fake_deps_with_hook_calls();
    let abort = AbortCell::new();
    let inv = exempt_invocation();
    let pre = deps
        .pre_approval(&inv, &abort)
        .expect("the exempt call passes pre-approval");
    assert_eq!(
        pre.overlap,
        OverlapAdmission::Barrier(OverlapReason::FactsMissing)
    );
}

#[test]
fn f06_a_shell_pre_approval_carries_the_hook_overlap_fact() {
    use rsia_core::tools::shell::{
        ExecutionBackend, ShellPolicyHook, ShellToolConfig, UnavailableRebinder,
    };
    use rsia_protocol::SandboxMode;
    use std::sync::Arc;
    use support::shell::{RecordingAudit, RecordingExecutor, fixture, redaction};

    let fixture = fixture();
    let mut policy = fixture.policy.clone();
    policy.execution = ExecutionBackend::Process;
    policy.sandbox_mode = SandboxMode::WorkspaceWrite;
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        policy,
        cwd: fixture.rw.clone(),
        executor: Arc::new(RecordingExecutor::new(b"", b"")),
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: ExecutionBackend::Process,
        policy_integrity: None,
        sessions: None,
        foreground_budget_ms: None,
        spill_dir: None,
    };
    let deps = fake_deps_with_hook(Box::new(ShellPolicyHook::from_config(&config)));
    let abort = AbortCell::new();
    let pre_for = |args: serde_json::Value| {
        let inv = invocation_with_caps(
            "shell.exec",
            vec![Capability::CodeExecute],
            vec![Capability::CodeExecute],
            ApprovalPolicy::Never,
            args,
        );
        deps.pre_approval(&inv, &abort)
            .expect("the shell call passes pre-approval")
            .overlap
    };
    assert_eq!(pre_for(json!({"argv": ["ls"]})), OverlapAdmission::Allow);
    assert_eq!(
        pre_for(json!({"argv": ["rm", "-rf", "x"]})),
        OverlapAdmission::Barrier(OverlapReason::NotSafe)
    );
    assert_eq!(
        pre_for(json!({"argv": ["ls"], "wait_for_previous": true})),
        OverlapAdmission::Barrier(OverlapReason::Dependency)
    );
}
