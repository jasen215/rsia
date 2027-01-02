#![allow(dead_code, unused_imports)]
//! The `Deny` precondition and `Confirm` approval hook (spec 52 rules 10-11,
//! 14, 20).

use crate::support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::{
    ExternalDefault, PathAccess, PermissionDefaults, PermissionEffect, PermissionMatcher,
    PermissionRule, PermissionScope, PermissionSnapshot, RuleAuthor, SessionGrant, SessionGrantKey,
};
use rsia_core::sandbox::SandboxBackend;
use rsia_core::sandbox::writable::{EffectiveWritableRoots, PrivateTempRoot};
use rsia_core::tools::policy::{
    Access, ApprovalBroker, ApprovalCache, ApprovalDenyReason, ApprovalGrant, ApprovalNeed,
    ApprovalNotice, ApprovalRouter, DenialBreaker, GateDeps, PathCheck, PathDenySet, PathGuard,
    PolicyError, PolicyObserver, PreExecutionPolicy, RootsGuard, ToolDispatch, ToolGate,
    ToolGateOutcome, ToolInvocation, ToolPolicyHook, WorkspaceRoots, approval_key,
};
use rsia_core::tools::shell::{
    RiskLevel, SandboxCapabilities, ShellError, ShellPolicyHook, ShellPreExecution, ShellRequest,
    ShellToolConfig, approval_summary, shell_exec_spec,
};
use rsia_core::turn::AbortCell;
use rsia_extension::{
    CallCtx, Limits, SeamFuture, ToolCall, ToolError, ToolId, ToolResult, ToolSpec,
};
use rsia_protocol::{
    ApprovalAction, ApprovalDisplayView, ApprovalPolicy, ErrorCode, PermissionMatcherView,
    PermissionRuleId, RootMode, SandboxMode, Timestamp, ToolCallId, WorkspaceId,
};
use serde_json::json;
use support::fs::FixedClock;
use support::gate_fixtures::{FakeDispatch, FixedPermissions, RecordingObserver};
use support::policy::{
    RecordingSender, context_with_generation, context_with_session, policy, policy_at, turn_context,
};
use support::policy_clock::ManualClock;
use support::shell::{RecordingAudit, RecordingExecutor, fixture, redaction};

fn config() -> (ShellToolConfig, tempfile::TempDir) {
    let fixture = fixture();
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy,
        cwd: fixture.rw,
        executor: Arc::new(RecordingExecutor::new(b"", b"")),
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(rsia_core::tools::shell::UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    (config, fixture.temp)
}

fn call(args: serde_json::Value) -> ToolCall {
    ToolCall::new(ToolCallId::new(), ToolId::new("shell.exec").unwrap(), args)
}

fn spec() -> ToolSpec {
    shell_exec_spec()
}

#[test]
fn deny_is_returned_before_approval() {
    let audit = Arc::new(RecordingAudit::default());
    let fixture = fixture();
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy,
        cwd: fixture.rw,
        executor: Arc::new(RecordingExecutor::new(b"", b"")),
        audit: audit.clone(),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(rsia_core::tools::shell::UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    let precondition = ShellPreExecution::from_config(&config);
    let error = precondition
        .check(
            &call(json!({"command": "echo x > /dev/sda"})),
            &spec(),
            &turn_context(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::CommandBlocked);
    let events = audit.take();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].kind,
        rsia_core::tools::shell::ShellAuditKind::Blocked
    );
}

#[test]
fn a_confirm_command_asks_for_approval() {
    let (bounded, _temp) = config();
    let hook = ShellPolicyHook::from_config(&bounded);
    let need = hook.approval_need(
        &call(json!({"argv": ["rm", "-rf", "build"]})),
        &turn_context(),
    );
    let ApprovalNeed::Required {
        reason,
        rememberable,
    } = need
    else {
        panic!("rm must ask")
    };
    assert_eq!(reason.code, "shell_risk");
    assert!(!rememberable);
}

#[test]
fn a_safe_command_does_not_ask() {
    let (config, _temp) = config();
    let hook = ShellPolicyHook::from_config(&config);
    assert_eq!(
        hook.approval_need(&call(json!({"argv": ["ls"]})), &turn_context()),
        ApprovalNeed::NotRequired
    );
}

#[test]
fn an_enforced_inline_interpreter_does_not_prompt() {
    let (mut config, _temp) = config();
    config.policy.capabilities = SandboxCapabilities::enforced();
    let hook = ShellPolicyHook::from_config(&config);
    assert_eq!(
        hook.approval_need(
            &call(json!({"argv": ["python3", "-c", "print(1)"]})),
            &turn_context()
        ),
        ApprovalNeed::NotRequired
    );
}

#[test]
fn a_files_only_inline_interpreter_does_not_prompt() {
    let (mut config, _temp) = config();
    config.policy.capabilities = SandboxCapabilities::files_only_allow();
    let hook = ShellPolicyHook::from_config(&config);
    assert_eq!(
        hook.approval_need(
            &call(json!({"argv": ["python3", "-c", "print(1)"]})),
            &turn_context()
        ),
        ApprovalNeed::NotRequired
    );
}

#[test]
fn a_host_interpreter_still_requires_approval() {
    let (mut config, _temp) = config();
    config.policy.capabilities = SandboxCapabilities::host();
    let hook = ShellPolicyHook::from_config(&config);
    assert!(matches!(
        hook.approval_need(
            &call(json!({"argv": ["python3", "-c", "print(1)"]})),
            &turn_context()
        ),
        ApprovalNeed::Required { .. }
    ));
}

#[test]
fn the_hook_uses_the_same_per_call_policy_and_fingerprint() {
    let (mut config, temp) = config();
    let data = temp.path().join("data");
    let roots = [WorkspaceRoot {
        path: config.cwd.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let writable = EffectiveWritableRoots::resolve(
        &roots,
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        PrivateTempRoot::for_backend(SandboxBackend::Seatbelt, &data),
    );
    let private = writable.private_temp.clone().expect("a private temp");
    config.policy = config.policy.with_writable(writable);
    let hook = ShellPolicyHook::from_config(&config);
    let id_a = ToolCallId::new();
    let id_b = ToolCallId::new();
    let call_a = ToolCall::new(
        id_a,
        ToolId::new("shell.exec").unwrap(),
        json!({"argv": ["python3", "-c", "print(1)"]}),
    );
    let call_b = ToolCall::new(
        id_b,
        ToolId::new("shell.exec").unwrap(),
        json!({"argv": ["python3", "-c", "print(1)"]}),
    );
    let facts_a = hook.hook_facts(
        &call_a,
        &turn_context(),
        &rsia_core::permissions::EffectiveRoots::default(),
    );
    let facts_b = hook.hook_facts(
        &call_b,
        &turn_context(),
        &rsia_core::permissions::EffectiveRoots::default(),
    );
    assert_ne!(
        facts_a.containment.unwrap().fingerprint,
        facts_b.containment.unwrap().fingerprint,
        "each call's private temp enters the audit fingerprint"
    );

    let policy_a = config.policy.for_call(Some(&id_a));
    let host_a = private.host_for(Some(&id_a));
    let host_b = private.host_for(Some(&id_b));
    assert!(policy_a.write_roots.contains(&host_a));
    assert!(!policy_a.write_roots.contains(&host_b));
    assert_eq!(policy_a.temp_roots, vec![host_a]);
}

#[test]
fn an_enforced_contained_verdict_reports_a_suppressed_prompt() {
    let (mut config, _temp) = config();
    config.policy.capabilities = SandboxCapabilities::enforced();
    let hook = ShellPolicyHook::from_config(&config);
    let facts = hook.hook_facts(
        &call(json!({"argv": ["python3", "-c", "print(1)"]})),
        &turn_context(),
        &rsia_core::permissions::EffectiveRoots::default(),
    );
    let containment = facts.containment.expect("an enforced containment fact");
    assert_eq!(containment.promise, "enforced");
    assert_eq!(containment.capabilities, "files:full,network:isolated");
    assert!(containment.suppressed);
}

#[test]
fn write_approval_all_keeps_the_containment_fact_unsuppressed() {
    let (mut config, _temp) = config();
    config.policy.capabilities = SandboxCapabilities::enforced();
    config.policy.write_approval = rsia_core::tools::shell::WriteApproval::All;
    let hook = ShellPolicyHook::from_config(&config);
    let facts = hook.hook_facts(
        &call(json!({"argv": ["python3", "-c", "print(1)"]})),
        &turn_context(),
        &rsia_core::permissions::EffectiveRoots::default(),
    );
    let containment = facts.containment.expect("an enforced containment fact");
    assert_eq!(containment.promise, "enforced");
    assert_eq!(containment.capabilities, "files:full,network:isolated");
    assert!(!containment.suppressed, "the gate still prompts");
}

#[test]
fn low_is_approved_only_under_write_approval_all() {
    let (bounded, _temp) = config();
    let hook = ShellPolicyHook::from_config(&bounded);
    assert_eq!(
        hook.approval_need(&call(json!({"argv": ["touch", "a"]})), &turn_context()),
        ApprovalNeed::NotRequired
    );
    assert_eq!(
        hook.approval_need(
            &call(json!({"argv": ["tree", "-o", "out.txt", "."]})),
            &turn_context()
        ),
        ApprovalNeed::NotRequired
    );

    let (mut all, _temp2) = config();
    all.policy.write_approval = rsia_core::tools::shell::WriteApproval::All;
    let hook = ShellPolicyHook::from_config(&all);
    let need = hook.approval_need(&call(json!({"argv": ["touch", "a"]})), &turn_context());
    assert!(matches!(need, ApprovalNeed::Required { .. }));
    let need = hook.approval_need(
        &call(json!({"argv": ["tree", "-o", "out.txt", "."]})),
        &turn_context(),
    );
    assert!(matches!(need, ApprovalNeed::Required { .. }));
}

#[test]
fn the_approval_summary_carries_level_ruleset_and_rule_ids() {
    let (config, _temp) = config();
    let request = ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: Some(vec!["rm".into(), "-rf".into(), "build".into()]),
        command: None,
        cwd: None,
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
    };
    let plan =
        rsia_core::tools::shell::evaluate(&request, &config.policy, &config.cwd, None).unwrap();
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
    let summary = approval_summary(
        &plan.verdict,
        &request,
        &config.cwd,
        &config.policy.writable_fingerprint(),
    );
    assert!(summary.contains("level=confirm"));
    assert!(summary.contains("rsia.shell.risk.v7"));
    assert!(summary.contains("shell.risk.destructive"));
}

#[test]
fn approval_is_bound_to_the_exact_command_and_turn() {
    let ctx = turn_context();
    let tool_policy = policy(ApprovalPolicy::Ask, vec![]);
    let id = ToolId::new("shell.exec").unwrap();
    let build = json!({"argv": ["rm", "-rf", "build"]});
    let src = json!({"argv": ["rm", "-rf", "src"]});
    let key = |args: &serde_json::Value| approval_key(&ctx, &tool_policy, &id, args);
    assert_ne!(key(&build), key(&src));

    let other = context_with_session(rsia_protocol::SessionId::new());
    let other_policy = policy_at(
        other.session_id(),
        other.tool_policy_hash().clone(),
        ApprovalPolicy::Ask,
    );
    let other_key = approval_key(&other, &other_policy, &id, &build);
    assert_ne!(key(&build), other_key);

    let regenerated = context_with_generation(99);
    let regenerated_key = approval_key(&regenerated, &tool_policy, &id, &build);
    assert_ne!(key(&build), regenerated_key);
}

#[derive(Default)]
struct CountingDispatch {
    calls: AtomicUsize,
}

impl ToolDispatch for CountingDispatch {
    fn invoke<'a>(
        &'a self,
        call: ToolCall,
        _ctx: &'a CallCtx<'_>,
        _roots: &'a rsia_core::permissions::EffectiveRoots,
    ) -> SeamFuture<'a, Result<ToolResult, ToolError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Ok(ToolResult::new(call.id, "ran", false)) })
    }
}

struct NoopObserver;

impl PolicyObserver for NoopObserver {}

fn run_gate(args: serde_json::Value) -> (ToolGateOutcome, usize) {
    run_gate_with_policy(args, ApprovalPolicy::Ask)
}

fn run_gate_with_policy(
    args: serde_json::Value,
    approval_policy: ApprovalPolicy,
) -> (ToolGateOutcome, usize) {
    let fixture = fixture();
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy,
        cwd: fixture.rw,
        executor: Arc::new(RecordingExecutor::new(b"", b"")),
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(rsia_core::tools::shell::UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    let hook = ShellPolicyHook::from_config(&config);
    let precondition = ShellPreExecution::from_config(&config);
    let paths = RootsGuard::new(WorkspaceRoots::default());
    let dispatch = CountingDispatch::default();
    let clock = FixedClock;
    let observer = NoopObserver;
    let sender = Arc::new(RecordingSender::new());
    let router = Arc::new(ApprovalRouter::new());
    let broker = Arc::new(ApprovalBroker::new(router, sender));
    let gate = ToolGate::with_parts(
        Arc::new(ApprovalCache::new()),
        broker,
        Arc::new(DenialBreaker::new()),
    );
    let deps = GateDeps {
        hook: &hook,
        paths: &paths,
        preconditions: &precondition,
        dispatch: &dispatch,
        clock: &clock,
        observer: &observer,
        dispatch_budget: None,
        permissions: None,
        workspace_roots: &[],
        add_dirs: &[],
        full_disk_read: false,
    };
    let ctx = turn_context();
    let spec = spec();
    let tool_policy = rsia_core::tools::policy::ToolPolicy::new(
        rsia_protocol::PresetId::new(),
        1,
        vec![rsia_extension::Capability::CodeExecute],
        approval_policy,
        Vec::new(),
        rsia_core::tools::policy::ApprovalRoute::Connection,
        60_000,
        ctx.session_id(),
        None,
        ctx.tool_policy_hash().clone(),
        None,
        rsia_core::tools::shell::ExecutionBackend::Process,
    );
    let inv = ToolInvocation {
        call: call(args),
        spec: &spec,
        policy: &tool_policy,
        turn_limits: Limits::new(u64::MAX, 0),
        request_limits: None,
        ctx: &ctx,
        notice: ApprovalNotice {
            session_id: ctx.session_id(),
            seq: 1,
            created_at: Timestamp::from_millis(1),
        },
    };
    let abort = AbortCell::new();
    let mut future = gate.invoke(&inv, &deps, &abort);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let outcome = match future.as_mut().poll(&mut cx) {
        Poll::Ready(outcome) => outcome,
        Poll::Pending => panic!("gate did not resolve synchronously"),
    };
    (outcome, dispatch.calls.load(Ordering::SeqCst))
}

/// The same gate wiring as [`run_gate_with_policy`], with the rule layer
/// installed and the approver router left empty.
fn run_gate_with_rule_layer(
    args: serde_json::Value,
    defaults: PermissionDefaults,
) -> (ToolGateOutcome, usize) {
    let fixture = fixture();
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy,
        cwd: fixture.rw,
        executor: Arc::new(RecordingExecutor::new(b"", b"")),
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(rsia_core::tools::shell::UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    let hook = ShellPolicyHook::from_config(&config);
    let precondition = ShellPreExecution::from_config(&config);
    let paths = RootsGuard::new(WorkspaceRoots::default());
    let dispatch = CountingDispatch::default();
    let clock = FixedClock;
    let observer = NoopObserver;
    let sender = Arc::new(RecordingSender::new());
    let router = Arc::new(ApprovalRouter::new());
    let permissions = FixedPermissions::from_defaults(defaults);
    let broker = Arc::new(ApprovalBroker::new(router, sender));
    let gate = ToolGate::with_parts(
        Arc::new(ApprovalCache::new()),
        broker,
        Arc::new(DenialBreaker::new()),
    );
    let deps = GateDeps {
        hook: &hook,
        paths: &paths,
        preconditions: &precondition,
        dispatch: &dispatch,
        clock: &clock,
        observer: &observer,
        dispatch_budget: None,
        permissions: Some(&permissions),
        workspace_roots: &[],
        add_dirs: &[],
        full_disk_read: false,
    };
    let ctx = turn_context();
    let spec = spec();
    let tool_policy = rsia_core::tools::policy::ToolPolicy::new(
        rsia_protocol::PresetId::new(),
        1,
        vec![rsia_extension::Capability::CodeExecute],
        ApprovalPolicy::Ask,
        Vec::new(),
        rsia_core::tools::policy::ApprovalRoute::Connection,
        60_000,
        ctx.session_id(),
        None,
        ctx.tool_policy_hash().clone(),
        None,
        rsia_core::tools::shell::ExecutionBackend::Process,
    );
    let inv = ToolInvocation {
        call: call(args),
        spec: &spec,
        policy: &tool_policy,
        turn_limits: Limits::new(u64::MAX, 0),
        request_limits: None,
        ctx: &ctx,
        notice: ApprovalNotice {
            session_id: ctx.session_id(),
            seq: 1,
            created_at: Timestamp::from_millis(1),
        },
    };
    let abort = AbortCell::new();
    let mut future = gate.invoke(&inv, &deps, &abort);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let outcome = match future.as_mut().poll(&mut cx) {
        Poll::Ready(outcome) => outcome,
        Poll::Pending => panic!("gate did not resolve synchronously"),
    };
    (outcome, dispatch.calls.load(Ordering::SeqCst))
}

/// The frozen denial reason a refused outcome carries, if any.
fn denial_reason(outcome: &ToolGateOutcome) -> Option<ApprovalDenyReason> {
    let ToolGateOutcome::Failed(failure) = outcome else {
        return None;
    };
    let reason = failure.details.get("reason")?.as_str()?;
    [
        ApprovalDenyReason::Denied,
        ApprovalDenyReason::Timeout,
        ApprovalDenyReason::Cancelled,
        ApprovalDenyReason::NoApprover,
        ApprovalDenyReason::RouteFailed,
    ]
    .into_iter()
    .find(|candidate| candidate.as_str() == reason)
}

#[test]
fn a_confirm_command_with_no_approver_is_denied_before_dispatch() {
    let (outcome, calls) = run_gate(json!({"argv": ["rm", "-rf", "build"]}));
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("confirm must fail without an approver")
    };
    assert_eq!(failure.code, ErrorCode::ApprovalDenied);
    assert_eq!(calls, 0);
}

#[test]
fn an_unknown_command_with_no_approver_is_denied_before_dispatch() {
    let (outcome, calls) = run_gate(json!({"argv": ["definitely-unknown"]}));
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("unknown must ask and then fail")
    };
    assert_eq!(failure.code, ErrorCode::ApprovalDenied);
    assert_eq!(calls, 0);
}

/// The tightening sentence a hardline shell denial carries (spec 52.12 §2.1).
const HARDLINE_SENTENCE: &str = "This is never authorizable: no approval can unlock it, and the user must handle it outside the agent. Do not retry, and do not reach the same result with a different command.";

/// The non-widening sentence an escalate refusal or unbound denial carries.
const CANNOT_WIDEN_SENTENCE: &str = "This cannot be widened for this call. Use a narrower command inside what is allowed, or stop and tell the user what you need and why.";

#[test]
fn deny_is_returned_before_approval_and_never_dispatches_in_the_gate() {
    let (outcome, calls) = run_gate(json!({"command": "rm -rf /"}));
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("hardline must fail")
    };
    assert_eq!(failure.code, ErrorCode::CommandBlocked);
    assert_eq!(failure.remediation, Some(HARDLINE_SENTENCE));
    assert!(!failure.message.contains("shell policy"));
    assert_eq!(calls, 0);
}

/// A hardline verdict that the non-hardline refusal path also carries keeps
/// the tightening sentence: the deny is never authorizable, so no widening
/// route may be offered (spec 52.12 §2.1).
#[test]
fn a_hardline_verdict_offers_no_widening_route() {
    let (outcome, calls) = run_gate(json!({"argv": ["sudo", "true"]}));
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("hardline must fail")
    };
    assert_eq!(failure.code, ErrorCode::CommandBlocked);
    assert_eq!(failure.remediation, Some(HARDLINE_SENTENCE));
    assert_ne!(failure.remediation, Some(CANNOT_WIDEN_SENTENCE));
    assert_eq!(calls, 0);
}

#[test]
fn a_safe_command_dispatches_without_approval_in_the_gate() {
    let (outcome, calls) = run_gate_with_policy(json!({"argv": ["ls"]}), ApprovalPolicy::Never);
    assert!(matches!(outcome, ToolGateOutcome::Executed(_)));
    assert_eq!(calls, 1);
}

#[test]
fn a_workspace_read_has_no_outside_finding() {
    let fixture = fixture();
    let plan = rsia_core::tools::shell::evaluate(
        &ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec!["ls".into(), "src".into()]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &fixture.policy,
        &fixture.rw,
        None,
    )
    .unwrap();
    assert!(
        plan.verdict
            .rule_ids()
            .iter()
            .all(|id| !id.starts_with("shell.path.outside"))
    );
}

#[test]
fn a_deny_still_never_prompts() {
    let (config, _temp) = config();
    let request = ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: None,
        command: Some("echo x > /dev/sda".into()),
        cwd: None,
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
    };
    let error = rsia_core::tools::shell::evaluate(&request, &config.policy, &config.cwd, None)
        .expect_err("the device write is a Deny");
    let ShellError::Blocked { verdict } = error else {
        panic!("a device write must be blocked")
    };
    assert_eq!(verdict.level, RiskLevel::Deny);
    assert!(
        verdict
            .rule_ids()
            .iter()
            .any(|id| id == "shell.path.device_write"),
        "the denial is the device write, not the operator gate"
    );
    let hook = ShellPolicyHook::from_config(&config);
    assert_eq!(
        hook.approval_need(
            &call(json!({"command": "echo x > /dev/sda"})),
            &turn_context()
        ),
        ApprovalNeed::NotRequired
    );
}

#[test]
fn a_system_directory_read_is_denied_by_the_gate_deny_set() {
    let fixture = fixture();
    let guard = RootsGuard::with_deny_set(
        WorkspaceRoots::new(vec![]),
        PathDenySet::from_environment(fixture.temp.path(), None),
    );
    let error = guard
        .classify(
            &[PathCheck {
                path: "/etc/hosts".into(),
                access: Access::Read,
                escalated: false,
            }],
            &turn_context(),
        )
        .unwrap_err();
    assert!(matches!(error, PolicyError::PathEscaped { .. }));
}

#[test]
fn an_external_ask_without_an_approver_is_no_approver() {
    let (outcome, calls) = run_gate_with_rule_layer(
        json!({"argv": ["cat", "/etc/hosts"]}),
        PermissionDefaults {
            external: ExternalDefault::Ask,
            ..PermissionDefaults::default()
        },
    );
    assert_eq!(
        denial_reason(&outcome),
        Some(ApprovalDenyReason::NoApprover)
    );
    assert_eq!(calls, 0);
}

/// What one rule-layer gate run left behind: the outcome, the dispatch and
/// observer records, the approval sender, and the rule that allowed the path.
struct RuleGateRun {
    outcome: ToolGateOutcome,
    dispatch: FakeDispatch,
    observer: RecordingObserver,
    sender: Arc<RecordingSender>,
    rule: PermissionRule,
}

/// Runs one gate call over a rule layer whose single rule allows reading
/// `outside`, so the shell gate mounts it read-only (spec 45.2 AC-1).
/// An approver is registered and an allow answer is queued, so a prompt would
/// be both deliverable and observable instead of failing as `no_approver`.
fn run_gate_with_external_read_rule(outside: &Path, args: serde_json::Value) -> RuleGateRun {
    run_gate_with_rule(
        PermissionMatcher::Path {
            path: outside.to_path_buf(),
            access: PathAccess::Read,
        },
        Vec::new(),
        args,
        false,
    )
}

fn run_gate_with_command_prefix_rule(
    prefix: &[&str],
    grants: Vec<SessionGrant>,
    args: serde_json::Value,
    host: bool,
) -> RuleGateRun {
    run_gate_with_rule(
        PermissionMatcher::CommandPrefix {
            argv: prefix.iter().map(|token| (*token).to_owned()).collect(),
        },
        grants,
        args,
        host,
    )
}

fn run_gate_with_rule(
    matcher: PermissionMatcher,
    grants: Vec<SessionGrant>,
    args: serde_json::Value,
    host: bool,
) -> RuleGateRun {
    let fixture = fixture();
    let mut policy = fixture.policy.clone();
    if host {
        policy.capabilities = SandboxCapabilities::host();
    }
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy,
        cwd: fixture.rw.clone(),
        executor: Arc::new(RecordingExecutor::new(b"", b"")),
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(rsia_core::tools::shell::UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    let hook = ShellPolicyHook::from_config(&config);
    let precondition = ShellPreExecution::from_config(&config);
    let workspace_roots = vec![WorkspaceRoot {
        path: fixture.rw.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = RootsGuard::new(WorkspaceRoots::new(workspace_roots.clone()));
    let rule = PermissionRule {
        id: PermissionRuleId::new(),
        effect: PermissionEffect::Allow,
        matcher,
        scope: PermissionScope::Project,
        created_at: Timestamp::from_millis(1),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    };
    let snapshot = PermissionSnapshot {
        generation: 1,
        project: vec![rule.clone()],
        ..PermissionSnapshot::default()
    };
    let permissions =
        FixedPermissions::new(snapshot, PermissionDefaults::default()).with_grants(grants);
    let dispatch = FakeDispatch::default();
    let observer = RecordingObserver::default();
    let clock = FixedClock;
    let sender = Arc::new(RecordingSender::new());
    let router = Arc::new(ApprovalRouter::new());
    let ctx = turn_context();
    router.register_approver(ctx.session_id(), 1);
    sender.answer_next(rsia_protocol::ApprovalDecision::Allow, false);
    let sender_port: Arc<dyn rsia_core::tools::policy::ApprovalSender> =
        Arc::clone(&sender) as Arc<dyn rsia_core::tools::policy::ApprovalSender>;
    let broker = Arc::new(ApprovalBroker::new(Arc::clone(&router), sender_port));
    sender.wire(
        Arc::downgrade(&broker),
        rsia_core::tools::policy::Responder {
            session_id: ctx.session_id(),
            agent_id: ctx.agent_id(),
        },
    );
    let gate = ToolGate::with_parts(
        Arc::new(ApprovalCache::new()),
        broker,
        Arc::new(DenialBreaker::new()),
    );
    let deps = GateDeps {
        hook: &hook,
        paths: &paths,
        preconditions: &precondition,
        dispatch: &dispatch,
        clock: &clock,
        observer: &observer,
        dispatch_budget: None,
        permissions: Some(&permissions),
        workspace_roots: &workspace_roots,
        add_dirs: &[],
        full_disk_read: false,
    };
    let spec = spec();
    let tool_policy = rsia_core::tools::policy::ToolPolicy::new(
        rsia_protocol::PresetId::new(),
        1,
        vec![rsia_extension::Capability::CodeExecute],
        ApprovalPolicy::Ask,
        Vec::new(),
        rsia_core::tools::policy::ApprovalRoute::Connection,
        60_000,
        ctx.session_id(),
        None,
        ctx.tool_policy_hash().clone(),
        None,
        rsia_core::tools::shell::ExecutionBackend::Process,
    );
    let inv = ToolInvocation {
        call: call(args),
        spec: &spec,
        policy: &tool_policy,
        turn_limits: Limits::new(u64::MAX, 0),
        request_limits: None,
        ctx: &ctx,
        notice: ApprovalNotice {
            session_id: ctx.session_id(),
            seq: 1,
            created_at: Timestamp::from_millis(1),
        },
    };
    let abort = AbortCell::new();
    let mut future = gate.invoke(&inv, &deps, &abort);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let outcome = match future.as_mut().poll(&mut cx) {
        Poll::Ready(outcome) => outcome,
        Poll::Pending => panic!("gate did not resolve synchronously"),
    };
    drop(future);
    RuleGateRun {
        outcome,
        dispatch,
        observer,
        sender,
        rule,
    }
}

/// AC-1: an `Allow` read rule for an external directory makes the shell gate
/// mount it read-only and skip approval entirely, recording `reason=rule`.
///
/// This is the shell half of AC-1: the rule layer, not the sandbox, answers the
/// call. The dispatch records the `EffectiveRoots` it received, the sender
/// records any prompt (there must be none even with an approver registered),
/// and the observer records the single `approval_allowed` audit line.
#[test]
fn ac1_a_shell_external_read_rule_mounts_and_skips_approval() {
    let outside_temp = tempfile::tempdir().expect("an external directory");
    let outside =
        std::fs::canonicalize(outside_temp.path()).expect("a canonical external directory");
    std::fs::write(outside.join("note.txt"), "outside\n").expect("the external file");
    let RuleGateRun {
        outcome,
        dispatch,
        observer,
        sender,
        rule,
    } = run_gate_with_external_read_rule(
        &outside,
        json!({"argv": ["ls", outside.display().to_string()]}),
    );
    assert!(
        matches!(outcome, ToolGateOutcome::Executed(_)),
        "the rule allowed the call: {outcome:?}"
    );
    assert_eq!(dispatch.calls(), 1);
    assert!(
        sender.requests.lock().unwrap().is_empty(),
        "the rule-decided call must send no approval.requested"
    );
    let roots = dispatch.roots();
    assert_eq!(roots.len(), 1);
    let mounted: Vec<_> = roots[0]
        .external
        .iter()
        .filter(|root| root.path == outside)
        .collect();
    assert_eq!(
        mounted.len(),
        1,
        "the external directory is mounted: {roots:?}"
    );
    assert_eq!(mounted[0].mode, RootMode::Ro);

    let allowed = observer.allowed_lines();
    assert_eq!(allowed.len(), 1, "exactly one allowed line: {allowed:?}");
    let (reason, grant, rule_ids) = &allowed[0];
    assert_eq!(reason, "rule");
    assert_eq!(grant, "-");
    assert_eq!(rule_ids, &vec![rule.id.to_string()]);
}

/// A write target inside an external read-only root is refused by the shell
/// precondition before any approval: the rule mounts the root as `Ro`, the
/// effective shell policy refuses the write, and the gate returns
/// `CommandBlocked` without prompting (spec 302.5 AC-6).
#[test]
fn a_write_into_a_read_only_external_root_is_blocked_before_approval() {
    let outside_temp = tempfile::tempdir().expect("an external directory");
    let outside =
        std::fs::canonicalize(outside_temp.path()).expect("a canonical external directory");
    let outside = outside.display().to_string();
    for argv in [
        vec!["git", "--git-dir", outside.as_str(), "status"],
        vec!["cargo", "test", "--manifest-path", outside.as_str()],
    ] {
        let RuleGateRun {
            outcome,
            dispatch,
            sender,
            ..
        } = run_gate_with_external_read_rule(Path::new(&outside), json!({"argv": argv}));
        let ToolGateOutcome::Failed(failure) = outcome else {
            panic!("{argv:?} must be blocked: {outcome:?}");
        };
        assert_eq!(failure.code, ErrorCode::CommandBlocked, "{argv:?}");
        assert_eq!(dispatch.calls(), 0);
        assert!(
            sender.requests.lock().unwrap().is_empty(),
            "a blocked write must not prompt"
        );
    }
}

/// The outcome, prompt record, and dispatch roots of one escalated gate run.
struct EscalationRun {
    outcome: ToolGateOutcome,
    sender: Arc<RecordingSender>,
    dispatch: support::gate_fixtures::FakeDispatch,
}

enum RunnerMode {
    EnforcedProcess,
    Host,
}

fn apply_backend(policy: &mut rsia_core::tools::shell::CommandPolicy, mode: RunnerMode) {
    let (capabilities, execution) = match mode {
        RunnerMode::EnforcedProcess => (
            SandboxCapabilities::enforced(),
            rsia_core::tools::shell::ExecutionBackend::Process,
        ),
        RunnerMode::Host => (
            SandboxCapabilities::host(),
            rsia_core::tools::shell::ExecutionBackend::Host,
        ),
    };
    policy.capabilities = capabilities;
    policy.execution = execution;
    policy.origin = rsia_core::tools::shell::ShellOrigin::Agent;
}

/// Shared runner for [`run_gate_with_escalation`] and [`run_host_gate`].
fn run_escalation_gate(
    make_args: impl FnOnce(&Path) -> serde_json::Value,
    approve: Option<ApprovalGrant>,
    home: Option<&Path>,
    mode: RunnerMode,
) -> EscalationRun {
    use rsia_core::domain::WorkspaceRoot;
    use rsia_core::tools::shell::ExecutionBackend;
    use support::gate_fixtures::FakeDispatch;

    let fixture = fixture();
    let workspace = std::fs::canonicalize(&fixture.rw).expect("a canonical workspace");
    std::fs::write(workspace.join("file"), "line1\nline2\n").expect("a workspace fixture file");
    let args = make_args(&workspace);
    let use_fixed_clock = match mode {
        RunnerMode::EnforcedProcess => false,
        RunnerMode::Host => true,
    };
    let mut config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy,
        cwd: workspace.clone(),
        executor: Arc::new(RecordingExecutor::new(b"", b"")),
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(rsia_core::tools::shell::UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    apply_backend(&mut config.policy, mode);
    let execution = config.policy.execution;
    let hook = ShellPolicyHook::from_config(&config);
    let precondition = ShellPreExecution::from_config(&config);
    let workspace_roots = vec![WorkspaceRoot {
        path: workspace.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    // The workspace is not under the data root, so the deny set stays a pure
    // system/credential set.
    let data = tempfile::tempdir().expect("a data root");
    let paths = RootsGuard::with_deny_set(
        WorkspaceRoots::new(workspace_roots.clone()),
        PathDenySet::from_environment(data.path(), home),
    );
    let dispatch = FakeDispatch::default();
    let manual_clock = ManualClock::new();
    let fixed_clock = FixedClock;
    let observer = NoopObserver;
    let sender = Arc::new(RecordingSender::new());
    let router = Arc::new(ApprovalRouter::new());
    let permissions = FixedPermissions::from_defaults(PermissionDefaults {
        external: ExternalDefault::Ask,
        ..PermissionDefaults::default()
    });
    let ctx = turn_context();
    if let Some(grant) = approve {
        router.register_approver(ctx.session_id(), 1);
        sender.answer_next_grant(rsia_protocol::ApprovalDecision::Allow, grant);
    }
    let sender_port: Arc<dyn rsia_core::tools::policy::ApprovalSender> =
        Arc::clone(&sender) as Arc<dyn rsia_core::tools::policy::ApprovalSender>;
    let broker = Arc::new(ApprovalBroker::new(Arc::clone(&router), sender_port));
    sender.wire(
        Arc::downgrade(&broker),
        rsia_core::tools::policy::Responder {
            session_id: ctx.session_id(),
            agent_id: ctx.agent_id(),
        },
    );
    let gate = ToolGate::with_parts(
        Arc::new(ApprovalCache::new()),
        broker,
        Arc::new(DenialBreaker::new()),
    );
    let spec = spec();
    let tool_policy = rsia_core::tools::policy::ToolPolicy::new(
        rsia_protocol::PresetId::new(),
        1,
        vec![rsia_extension::Capability::CodeExecute],
        ApprovalPolicy::Ask,
        Vec::new(),
        rsia_core::tools::policy::ApprovalRoute::Connection,
        60_000,
        ctx.session_id(),
        None,
        ctx.tool_policy_hash().clone(),
        None,
        execution,
    );
    let inv = ToolInvocation {
        call: call(args),
        spec: &spec,
        policy: &tool_policy,
        turn_limits: Limits::new(u64::MAX, 0),
        request_limits: None,
        ctx: &ctx,
        notice: ApprovalNotice {
            session_id: ctx.session_id(),
            seq: 1,
            created_at: Timestamp::from_millis(1),
        },
    };
    let abort = AbortCell::new();
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let outcome = if use_fixed_clock {
        let deps = GateDeps {
            hook: &hook,
            paths: &paths,
            preconditions: &precondition,
            dispatch: &dispatch,
            clock: &fixed_clock,
            observer: &observer,
            dispatch_budget: None,
            permissions: Some(&permissions),
            workspace_roots: &workspace_roots,
            add_dirs: &[],
            full_disk_read: false,
        };
        let mut future = gate.invoke(&inv, &deps, &abort);
        let outcome = match future.as_mut().poll(&mut cx) {
            Poll::Ready(outcome) => outcome,
            Poll::Pending => panic!("gate did not resolve synchronously"),
        };
        drop(future);
        outcome
    } else {
        let deps = GateDeps {
            hook: &hook,
            paths: &paths,
            preconditions: &precondition,
            dispatch: &dispatch,
            clock: &manual_clock,
            observer: &observer,
            dispatch_budget: None,
            permissions: Some(&permissions),
            workspace_roots: &workspace_roots,
            add_dirs: &[],
            full_disk_read: false,
        };
        let mut future = gate.invoke(&inv, &deps, &abort);
        let outcome = match future.as_mut().poll(&mut cx) {
            Poll::Ready(outcome) => outcome,
            Poll::Pending => panic!("gate did not resolve synchronously"),
        };
        drop(future);
        outcome
    };
    EscalationRun {
        outcome,
        sender,
        dispatch,
    }
}

/// The same wiring as [`run_gate_with_rule_layer`], with `Enforced`, a real
/// deny set, and an optional one-shot grant queued for the prompt.
fn run_gate_with_escalation(
    make_args: impl FnOnce(&Path) -> serde_json::Value,
    approve: Option<ApprovalGrant>,
    home: Option<&Path>,
) -> EscalationRun {
    run_escalation_gate(make_args, approve, home, RunnerMode::EnforcedProcess)
}

/// Host-backend gate runner sharing the escalation gate wiring with `Host`
/// capabilities/backend and [`FixedClock`].
fn run_host_gate(
    args: serde_json::Value,
    home: Option<&Path>,
    approve: Option<ApprovalGrant>,
) -> EscalationRun {
    run_escalation_gate(|_| args, approve, home, RunnerMode::Host)
}

fn escalated_args(root: &str, access: &str) -> serde_json::Value {
    json!({
        "argv": ["python3", "-c", "print(1)"],
        "escalate": {"root": root, "access": access}
    })
}

fn approval_grant(one_shot: Vec<rsia_core::permissions::OneShotRoot>) -> ApprovalGrant {
    ApprovalGrant {
        remember: false,
        session: false,
        one_shot,
        scope: rsia_protocol::ApprovalGrantScope::Once,
    }
}

#[test]
fn ac2_an_escalated_read_asks_and_the_one_shot_mount_reaches_the_dispatch() {
    use rsia_core::permissions::OneShotRoot;
    use support::gate_fixtures::FakeDispatch;

    let outside_temp = tempfile::tempdir().expect("an external directory");
    let outside =
        std::fs::canonicalize(outside_temp.path()).expect("a canonical external directory");
    let run = run_gate_with_escalation(
        |_| escalated_args(&outside.display().to_string(), "read"),
        Some(approval_grant(vec![OneShotRoot {
            path: outside.clone(),
            mode: RootMode::Ro,
        }])),
        None,
    );

    let requests = run.sender.requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "exactly one prompt");
    let display = requests[0]
        .1
        .display
        .clone()
        .expect("the escalation card names its target");
    assert_eq!(display.action, ApprovalAction::ReadFile);
    assert_eq!(display.target, outside.display().to_string());
    drop(requests);

    assert!(
        matches!(run.outcome, ToolGateOutcome::Executed(_)),
        "{:?}",
        run.outcome
    );
    let dispatch: &FakeDispatch = &run.dispatch;
    assert_eq!(dispatch.calls(), 1);
    let roots = dispatch.roots();
    assert_eq!(roots.len(), 1);
    assert!(
        roots[0]
            .one_shot
            .iter()
            .any(|root| root.path == outside && root.mode == RootMode::Ro),
        "the one-shot read mount reaches the dispatch: {roots:?}"
    );
}

#[test]
fn ac6_a_denied_escalation_does_not_dispatch() {
    let outside_temp = tempfile::tempdir().expect("an external directory");
    let outside =
        std::fs::canonicalize(outside_temp.path()).expect("a canonical external directory");
    let run = run_gate_with_escalation(
        |_| escalated_args(&outside.display().to_string(), "read"),
        None,
        None,
    );
    assert_eq!(
        denial_reason(&run.outcome),
        Some(ApprovalDenyReason::NoApprover)
    );
    assert_eq!(run.dispatch.calls(), 0);
}

#[test]
fn ac9_an_escalation_inside_the_roots_does_not_ask() {
    let run = run_gate_with_escalation(
        |rw| escalated_args(&rw.display().to_string(), "read"),
        None,
        None,
    );
    assert!(run.sender.requests.lock().unwrap().is_empty());
    assert!(
        matches!(run.outcome, ToolGateOutcome::Executed(_)),
        "{:?}",
        run.outcome
    );
    assert_eq!(run.dispatch.calls(), 1);
    assert!(
        run.dispatch.roots()[0].one_shot.is_empty(),
        "an authorized root mounts nothing extra"
    );
}

#[test]
fn an_escalation_that_hits_the_deny_set_is_refused_before_the_prompt() {
    let home_temp = tempfile::tempdir().expect("a temporary home");
    let home = std::fs::canonicalize(home_temp.path()).expect("a canonical home");
    std::fs::create_dir_all(home.join(".ssh")).expect("a credential directory");
    let run = run_gate_with_escalation(
        |_| escalated_args(&home.join(".ssh").display().to_string(), "read"),
        None,
        Some(&home),
    );
    let ToolGateOutcome::Failed(failure) = &run.outcome else {
        panic!("the credential root must be refused: {:?}", run.outcome)
    };
    assert_eq!(failure.code, ErrorCode::PathEscaped);
    assert!(run.sender.requests.lock().unwrap().is_empty());
    assert_eq!(run.dispatch.calls(), 0);
}

#[test]
fn g01_a_confirm_card_with_escalate_prefixes_its_keys_and_omits_cmd() {
    let outside_temp = tempfile::tempdir().expect("an external directory");
    let outside =
        std::fs::canonicalize(outside_temp.path()).expect("a canonical external directory");
    let run = run_gate_with_escalation(
        |_| {
            json!({
                "argv": ["rm", "-rf", "src"],
                "escalate": {"root": outside.display().to_string(), "access": "read"}
            })
        },
        Some(approval_grant(Vec::new())),
        None,
    );

    let requests = run.sender.requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "exactly one prompt");
    let payload = &requests[0].1;
    let prefix = format!("cwd=/work root={} access=read ", outside.display());
    assert!(payload.summary.starts_with(&prefix), "{}", payload.summary);
    assert!(
        payload.summary.contains("shell command level=confirm"),
        "{}",
        payload.summary
    );
    assert!(!payload.summary.contains("cmd="), "{}", payload.summary);
    assert_eq!(
        payload.display,
        Some(ApprovalDisplayView {
            action: ApprovalAction::RunCommand,
            target: "rm -rf src".to_owned(),
        })
    );
    assert_eq!(payload.can_remember, Some(false));
    assert_eq!(payload.can_remember_session, None);
    assert!(payload.suggestions.is_empty());
    drop(requests);
    assert!(
        matches!(run.outcome, ToolGateOutcome::Executed(_)),
        "{:?}",
        run.outcome
    );
    assert_eq!(run.dispatch.calls(), 1);
}

#[test]
fn g02_an_external_path_card_with_escalate_adds_the_command() {
    let outside_temp = tempfile::tempdir().expect("an external directory");
    let outside =
        std::fs::canonicalize(outside_temp.path()).expect("a canonical external directory");
    let run = run_gate_with_escalation(
        |_| escalated_args(&outside.display().to_string(), "read"),
        Some(approval_grant(vec![rsia_core::permissions::OneShotRoot {
            path: outside.clone(),
            mode: RootMode::Ro,
        }])),
        None,
    );

    let requests = run.sender.requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "exactly one prompt");
    let payload = &requests[0].1;
    assert_eq!(
        payload.summary,
        format!(
            "cwd=/work root={} access=read cmd=python3 -c 'print(1)' read access outside the workspace",
            outside.display()
        )
    );
    assert_eq!(
        payload.display,
        Some(ApprovalDisplayView {
            action: ApprovalAction::ReadFile,
            target: outside.display().to_string(),
        })
    );
    drop(requests);
    assert!(
        matches!(run.outcome, ToolGateOutcome::Executed(_)),
        "{:?}",
        run.outcome
    );
    assert_eq!(run.dispatch.calls(), 1);
}

#[test]
fn g03_an_explicit_args_cwd_is_resolved_into_the_prefix() {
    let outside_temp = tempfile::tempdir().expect("an external directory");
    let outside =
        std::fs::canonicalize(outside_temp.path()).expect("a canonical external directory");
    let run = run_gate_with_escalation(
        |rw| {
            std::fs::create_dir_all(rw.join("sub")).expect("a subdirectory");
            json!({
                "command": "rm -rf src",
                "cwd": "sub",
                "escalate": {"root": outside.display().to_string(), "access": "read"}
            })
        },
        Some(approval_grant(Vec::new())),
        None,
    );

    let requests = run.sender.requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "exactly one prompt");
    let payload = &requests[0].1;
    let prefix = format!("cwd=/work/sub root={} access=read ", outside.display());
    assert!(payload.summary.starts_with(&prefix), "{}", payload.summary);
    assert!(!payload.summary.contains("cmd="), "{}", payload.summary);
}

#[test]
fn g04_an_escalate_root_inside_the_workspace_still_shows_as_root() {
    let seen = Arc::new(std::sync::Mutex::new(PathBuf::new()));
    let captured = Arc::clone(&seen);
    let run = run_gate_with_escalation(
        move |rw| {
            *captured.lock().unwrap() = rw.to_path_buf();
            json!({
                "argv": ["rm", "-rf", "src"],
                "escalate": {"root": rw.display().to_string(), "access": "read"}
            })
        },
        Some(approval_grant(Vec::new())),
        None,
    );
    let workspace = seen.lock().unwrap().clone();

    let requests = run.sender.requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "exactly one prompt");
    let payload = &requests[0].1;
    let prefix = format!("cwd=/work root={} access=read ", workspace.display());
    assert!(payload.summary.starts_with(&prefix), "{}", payload.summary);
    assert!(!payload.summary.contains("cmd="), "{}", payload.summary);
    assert_eq!(
        payload.display,
        Some(ApprovalDisplayView {
            action: ApprovalAction::RunCommand,
            target: "rm -rf src".to_owned(),
        })
    );
}

#[test]
fn g05_escalate_does_not_change_the_display_or_the_options() {
    let outside_temp = tempfile::tempdir().expect("an external directory");
    let outside =
        std::fs::canonicalize(outside_temp.path()).expect("a canonical external directory");
    let with_escalate = run_gate_with_escalation(
        |_| {
            json!({
                "argv": ["rm", "-rf", "src"],
                "escalate": {"root": outside.display().to_string(), "access": "read"}
            })
        },
        Some(approval_grant(Vec::new())),
        None,
    );
    let without_escalate = run_gate_with_escalation(
        |_| json!({"argv": ["rm", "-rf", "src"]}),
        Some(approval_grant(Vec::new())),
        None,
    );
    let escalated_requests = with_escalate.sender.requests.lock().unwrap();
    assert_eq!(escalated_requests.len(), 1, "exactly one prompt");
    let escalated = escalated_requests[0].1.clone();
    drop(escalated_requests);
    let plain_requests = without_escalate.sender.requests.lock().unwrap();
    assert_eq!(plain_requests.len(), 1, "exactly one prompt");
    let plain = plain_requests[0].1.clone();
    drop(plain_requests);
    assert_eq!(escalated.display, plain.display);
    assert_eq!(escalated.can_remember, plain.can_remember);
    assert_eq!(escalated.can_remember_session, plain.can_remember_session);
    assert_eq!(escalated.suggestions, plain.suggestions);
    assert!(
        plain.summary.starts_with("shell command level=confirm"),
        "{}",
        plain.summary
    );
    assert!(!plain.summary.contains("cwd="), "{}", plain.summary);
    assert!(!plain.summary.contains("root="), "{}", plain.summary);
    let prefix = format!("cwd=/work root={} access=read ", outside.display());
    assert!(
        escalated
            .summary
            .strip_prefix(&prefix)
            .is_some_and(|rest| rest.starts_with("shell command level=confirm ")),
        "{}",
        escalated.summary
    );
    assert!(matches!(
        with_escalate.outcome,
        ToolGateOutcome::Executed(_)
    ));
    assert!(matches!(
        without_escalate.outcome,
        ToolGateOutcome::Executed(_)
    ));
}

#[test]
fn h01_a_host_escalated_read_asks_with_a_path_suggestion_and_mounts_its_one_shot_root() {
    use rsia_core::permissions::OneShotRoot;

    let outside_temp = tempfile::tempdir().expect("an external directory");
    let outside =
        std::fs::canonicalize(outside_temp.path()).expect("a canonical external directory");
    let run = run_host_gate(
        json!({
            "argv": ["true"],
            "escalate": {"root": outside.display().to_string(), "access": "read"}
        }),
        None,
        Some(approval_grant(vec![OneShotRoot {
            path: outside.clone(),
            mode: RootMode::Ro,
        }])),
    );

    {
        let requests = run.sender.requests.lock().unwrap();
        assert_eq!(requests.len(), 1, "exactly one prompt");
        let payload = &requests[0].1;
        assert_eq!(
            payload.summary,
            format!(
                "cwd=/work root={} access=read cmd=true read access outside the workspace",
                outside.display()
            )
        );
        assert_eq!(
            payload.display,
            Some(ApprovalDisplayView {
                action: ApprovalAction::ReadFile,
                target: outside.display().to_string(),
            })
        );
        assert_eq!(payload.can_remember, Some(true));
        assert_eq!(payload.can_remember_session, Some(true));
        assert_eq!(payload.suggestions.len(), 1, "{:?}", payload.suggestions);
        assert_eq!(
            payload.suggestions[0].matcher,
            PermissionMatcherView::Path {
                path: outside.display().to_string(),
                access: rsia_protocol::PathAccess::Read,
            }
        );
        assert_eq!(
            payload.suggestions[0].scope,
            rsia_protocol::PermissionScope::Project
        );
    }
    assert!(
        matches!(run.outcome, ToolGateOutcome::Executed(_)),
        "{:?}",
        run.outcome
    );
    assert_eq!(run.dispatch.calls(), 1);
    let roots = run.dispatch.roots();
    assert_eq!(roots.len(), 1);
    assert!(
        roots[0]
            .one_shot
            .iter()
            .any(|root| root.path == outside && root.mode == RootMode::Ro),
        "the one-shot root reaches the dispatch: {roots:?}"
    );

    let denied = run_host_gate(
        json!({
            "argv": ["true"],
            "escalate": {"root": outside.display().to_string(), "access": "read"}
        }),
        None,
        None,
    );
    assert_eq!(
        denial_reason(&denied.outcome),
        Some(ApprovalDenyReason::NoApprover)
    );
    assert!(denied.sender.requests.lock().unwrap().is_empty());
    assert_eq!(denied.dispatch.calls(), 0);
}

#[test]
fn h02_a_host_confirm_card_with_escalate_offers_no_path_suggestion() {
    let outside_temp = tempfile::tempdir().expect("an external directory");
    let outside =
        std::fs::canonicalize(outside_temp.path()).expect("a canonical external directory");
    let args = json!({
        "command": "rm -rf src",
        "escalate": {"root": outside.display().to_string(), "access": "read"}
    });
    let run = run_host_gate(args.clone(), None, Some(approval_grant(Vec::new())));
    {
        let requests = run.sender.requests.lock().unwrap();
        assert_eq!(requests.len(), 1, "exactly one prompt");
        let payload = &requests[0].1;
        let prefix = format!(
            "cwd=/work root={} access=read shell command level=confirm ",
            outside.display()
        );
        assert!(payload.summary.starts_with(&prefix), "{}", payload.summary);
        assert!(
            payload.summary.contains("backend=host"),
            "{}",
            payload.summary
        );
        assert!(
            payload
                .summary
                .contains("isolation=files:none,network:open"),
            "{}",
            payload.summary
        );
        assert_eq!(
            payload.display,
            Some(ApprovalDisplayView {
                action: ApprovalAction::RunCommand,
                target: "rm -rf src".to_owned(),
            })
        );
        assert_eq!(payload.can_remember, Some(false));
        assert_eq!(payload.can_remember_session, None);
        assert!(payload.suggestions.is_empty(), "{:?}", payload.suggestions);
    }
    assert!(
        matches!(run.outcome, ToolGateOutcome::Executed(_)),
        "{:?}",
        run.outcome
    );
    assert_eq!(run.dispatch.calls(), 1);
    assert!(run.dispatch.roots()[0].one_shot.is_empty());

    let denied = run_host_gate(args, None, None);
    assert_eq!(
        denial_reason(&denied.outcome),
        Some(ApprovalDenyReason::NoApprover)
    );
    assert!(denied.sender.requests.lock().unwrap().is_empty());
    assert_eq!(denied.dispatch.calls(), 0);
}

#[test]
fn posix_shell_workspace_read_dispatches_without_host_approval() {
    let shell_run = run_host_gate(json!({"argv": ["sh", "-c", "wc file"]}), None, None);
    assert!(matches!(shell_run.outcome, ToolGateOutcome::Executed(_)));
    assert_eq!(shell_run.dispatch.calls(), 1);
    assert!(shell_run.sender.requests.lock().unwrap().is_empty());

    let direct_run = run_host_gate(json!({"argv": ["wc", "file"]}), None, None);
    assert!(matches!(direct_run.outcome, ToolGateOutcome::Executed(_)));
    assert_eq!(direct_run.dispatch.calls(), 1);
    assert!(direct_run.sender.requests.lock().unwrap().is_empty());
}

#[test]
fn posix_shell_credential_and_system_reads_are_denied_by_path_guard() {
    let home_temp = tempfile::tempdir().expect("a temporary home");
    let home = std::fs::canonicalize(home_temp.path()).expect("a canonical home");
    std::fs::create_dir_all(home.join(".ssh")).expect("a credential directory");
    let fake_key = home.join(".ssh/id_rsa");
    std::fs::write(&fake_key, "fake-credential-for-test\n").expect("a fake credential file");

    let cred_run = run_host_gate(
        json!({"argv": ["sh", "-c", format!("cat {}", fake_key.display())]}),
        Some(&home),
        None,
    );
    let ToolGateOutcome::Failed(cred_failure) = &cred_run.outcome else {
        panic!(
            "credential read must be refused by PathGuard: {:?}",
            cred_run.outcome
        )
    };
    assert_eq!(cred_failure.code, ErrorCode::PathEscaped);
    assert_eq!(cred_run.dispatch.calls(), 0);
    assert!(cred_run.sender.requests.lock().unwrap().is_empty());

    let system_run = run_host_gate(json!({"argv": ["sh", "-c", "wc /etc/hosts"]}), None, None);
    let ToolGateOutcome::Failed(system_failure) = &system_run.outcome else {
        panic!(
            "system root read must be refused by PathGuard: {:?}",
            system_run.outcome
        )
    };
    assert_eq!(system_failure.code, ErrorCode::PathEscaped);
    assert_eq!(system_run.dispatch.calls(), 0);
    assert!(system_run.sender.requests.lock().unwrap().is_empty());
}

#[test]
fn posix_shell_external_read_requires_one_shot_path_approval() {
    use rsia_core::permissions::OneShotRoot;

    let outside_temp = tempfile::tempdir().expect("an external directory");
    let outside =
        std::fs::canonicalize(outside_temp.path()).expect("a canonical external directory");
    let outside_file = outside.join("note.txt");
    std::fs::write(&outside_file, "outside\n").expect("an external file");

    // Confirm the inner payload stays shell.risk.read_only in the shell plan.
    let fixture = fixture();
    let mut host_policy = fixture.policy.clone();
    apply_backend(&mut host_policy, RunnerMode::Host);
    let plan = rsia_core::tools::shell::evaluate(
        &ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec![
                "sh".into(),
                "-c".into(),
                format!("wc {}", outside_file.display()),
            ]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &host_policy,
        &fixture.rw,
        None,
    )
    .expect("external read evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert!(
        plan.verdict
            .rule_ids()
            .contains(&"shell.risk.read_only".to_owned())
    );

    let approved = run_host_gate(
        json!({"argv": ["sh", "-c", format!("wc {}", outside_file.display())]}),
        None,
        Some(approval_grant(vec![OneShotRoot {
            path: outside_file.clone(),
            mode: RootMode::Ro,
        }])),
    );
    {
        let requests = approved.sender.requests.lock().unwrap();
        assert_eq!(requests.len(), 1, "exactly one prompt");
        let display = requests[0]
            .1
            .display
            .clone()
            .expect("the path approval card is populated");
        assert_eq!(display.action, ApprovalAction::RunCommand);
        assert_eq!(
            display.target,
            format!("sh -c 'wc {}'", outside_file.display())
        );
    }
    assert!(
        matches!(approved.outcome, ToolGateOutcome::Executed(_)),
        "{:?}",
        approved.outcome
    );
    assert_eq!(approved.dispatch.calls(), 1);
    let roots = approved.dispatch.roots();
    assert_eq!(roots.len(), 1);
    assert!(
        roots[0]
            .one_shot
            .iter()
            .any(|root| root.path == outside_file && root.mode == RootMode::Ro),
        "the one-shot read mount reaches the dispatch: {roots:?}"
    );

    let no_approver = run_host_gate(
        json!({"argv": ["sh", "-c", format!("wc {}", outside_file.display())]}),
        None,
        None,
    );
    assert_eq!(
        denial_reason(&no_approver.outcome),
        Some(ApprovalDenyReason::NoApprover)
    );
    assert_eq!(no_approver.dispatch.calls(), 0);
}

#[test]
fn a_policy_without_the_posture_keeps_the_existing_fingerprint() {
    let root = Path::new("/workspace");
    let workspace = vec![WorkspaceRoot {
        path: root.to_path_buf(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let writable =
        EffectiveWritableRoots::resolve(&workspace, SandboxMode::WorkspaceWrite, &[], &[], None);
    let without_posture = rsia_core::tools::shell::CommandPolicy::new(
        vec![root.to_path_buf()],
        vec![root.to_path_buf()],
        Vec::new(),
    )
    .with_writable(writable);
    assert!(without_posture.workspace_bound.is_none());

    let with_posture = without_posture.clone().with_workspace_bound(
        rsia_core::tools::shell::WorkspaceBoundExecution {
            protected: rsia_core::tools::shell::PolicyPathSet::default(),
            workspace_generation: 7,
        },
    );
    assert_eq!(
        without_posture.writable_fingerprint(),
        with_posture.writable_fingerprint()
    );
}

#[test]
fn the_posture_survives_for_call_and_for_invocation() {
    let root = Path::new("/workspace");
    let posture = rsia_core::tools::shell::WorkspaceBoundExecution {
        protected: rsia_core::tools::shell::PolicyPathSet::default(),
        workspace_generation: 42,
    };
    let policy = rsia_core::tools::shell::CommandPolicy::new(
        vec![root.to_path_buf()],
        vec![root.to_path_buf()],
        Vec::new(),
    )
    .with_workspace_bound(posture.clone());

    let call_id = ToolCallId::new();
    let after_call = policy.for_call(Some(&call_id));
    assert_eq!(after_call.workspace_bound.as_deref(), Some(&posture));

    let after_invocation = after_call.for_invocation(
        &rsia_core::permissions::EffectiveRoots::default(),
        policy.writable.clone(),
    );
    assert_eq!(after_invocation.workspace_bound.as_deref(), Some(&posture));
}

#[test]
fn a_bounded_call_records_the_posture_audit_fields() {
    use rsia_core::tools::shell::{
        ApprovalDisclosure, PolicyPathSet, WorkspaceBoundExecution, execute_shell,
    };

    let (mut config, _temp) = config();
    let audit = Arc::new(RecordingAudit::default());
    config.audit = Arc::clone(&audit) as Arc<dyn rsia_core::tools::shell::ShellAuditSink>;
    config.policy.capabilities = SandboxCapabilities::files_only_allow();
    config.policy = config.policy.with_workspace_bound(WorkspaceBoundExecution {
        protected: PolicyPathSet::default(),
        workspace_generation: 1,
    });

    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    support::block_on_poll_once(execute_shell(
        &config,
        ToolCallId::new(),
        ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec!["rm".into(), "-rf".into(), "build".into()]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &ctx,
    ))
    .expect("bounded command succeeds");

    let events = audit.take();
    let executed = events
        .iter()
        .find(|event| event.kind == rsia_core::tools::shell::ShellAuditKind::Executed)
        .expect("the bounded run is audited");
    assert_eq!(executed.isolation, "workspace_bounded");
    assert_eq!(executed.authorization.as_deref(), Some("workspace_write"));
    assert_eq!(
        executed.roots_fingerprint.as_deref(),
        Some(config.policy.writable.fingerprint.as_str())
    );
    assert_eq!(executed.generation, Some(1));
    assert_eq!(executed.approval, ApprovalDisclosure::Contained);
    assert_eq!(executed.approval.as_str(), "contained");
    assert_eq!(
        serde_json::to_value(ApprovalDisclosure::Contained).expect("serde"),
        json!("contained")
    );

    // p274 inline interpreter containment inside a posture turn also records `contained`.
    let audit_interp = Arc::new(RecordingAudit::default());
    config.audit = Arc::clone(&audit_interp) as Arc<dyn rsia_core::tools::shell::ShellAuditSink>;
    config.policy.capabilities = SandboxCapabilities::enforced();
    support::block_on_poll_once(execute_shell(
        &config,
        ToolCallId::new(),
        ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec!["python3".into(), "-c".into(), "print(1)".into()]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &ctx,
    ))
    .expect("contained interpreter succeeds");
    let interp_events = audit_interp.take();
    let interp_executed = interp_events
        .iter()
        .find(|event| event.kind == rsia_core::tools::shell::ShellAuditKind::Executed)
        .expect("the interpreter run is audited");
    assert_eq!(interp_executed.isolation, "workspace_bounded");
    assert_eq!(interp_executed.approval, ApprovalDisclosure::Contained);
}

#[test]
fn the_audit_roots_fingerprint_matches_the_policy_snapshot() {
    use rsia_core::tools::shell::{PolicyPathSet, WorkspaceBoundExecution, execute_shell};

    let (mut config, temp) = config();
    let data = temp.path().join("data");
    std::fs::create_dir_all(&data).expect("data root");
    let roots_a = [WorkspaceRoot {
        path: config.cwd.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let writable_a = EffectiveWritableRoots::resolve(
        &roots_a,
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        PrivateTempRoot::for_backend(SandboxBackend::Seatbelt, &data),
    );
    config.policy = config
        .policy
        .with_writable(writable_a)
        .with_workspace_bound(WorkspaceBoundExecution {
            protected: PolicyPathSet::default(),
            workspace_generation: 1,
        });

    let audit_a = Arc::new(RecordingAudit::default());
    config.audit = Arc::clone(&audit_a) as Arc<dyn rsia_core::tools::shell::ShellAuditSink>;
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    support::block_on_poll_once(execute_shell(
        &config,
        ToolCallId::new(),
        ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec!["ls".into()]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &ctx,
    ))
    .expect("first run succeeds");
    let event_a = audit_a
        .take()
        .into_iter()
        .find(|e| e.kind == rsia_core::tools::shell::ShellAuditKind::Executed)
        .expect("first executed event");
    assert_eq!(
        event_a.roots_fingerprint.as_deref(),
        Some(config.policy.writable.fingerprint.as_str())
    );

    // Changing a writable source (adding an additional writable root) changes
    // both the policy snapshot fingerprint and the audited roots_fingerprint.
    let extra = temp.path().join("extra");
    std::fs::create_dir_all(&extra).expect("extra root");
    let roots_b = [
        WorkspaceRoot {
            path: config.cwd.clone(),
            mode: RootMode::Rw,
            primary: true,
        },
        WorkspaceRoot {
            path: extra,
            mode: RootMode::Rw,
            primary: false,
        },
    ];
    let writable_b = EffectiveWritableRoots::resolve(
        &roots_b,
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        PrivateTempRoot::for_backend(SandboxBackend::Seatbelt, &data),
    );
    config.policy = config
        .policy
        .with_writable(writable_b)
        .with_workspace_bound(WorkspaceBoundExecution {
            protected: PolicyPathSet::default(),
            workspace_generation: 2,
        });
    let audit_b = Arc::new(RecordingAudit::default());
    config.audit = Arc::clone(&audit_b) as Arc<dyn rsia_core::tools::shell::ShellAuditSink>;
    support::block_on_poll_once(execute_shell(
        &config,
        ToolCallId::new(),
        ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec!["ls".into()]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &ctx,
    ))
    .expect("second run succeeds");
    let event_b = audit_b
        .take()
        .into_iter()
        .find(|e| e.kind == rsia_core::tools::shell::ShellAuditKind::Executed)
        .expect("second executed event");
    assert_eq!(
        event_b.roots_fingerprint.as_deref(),
        Some(config.policy.writable.fingerprint.as_str())
    );
    assert_ne!(event_a.roots_fingerprint, event_b.roots_fingerprint);
}

#[test]
fn a_host_call_never_reports_the_bounded_isolation() {
    use rsia_core::tools::shell::{
        ApprovalDisclosure, ExecutionBackend, ShellOrigin, execute_shell,
    };

    let (mut config, _temp) = config();
    let audit = Arc::new(RecordingAudit::default());
    config.audit = Arc::clone(&audit) as Arc<dyn rsia_core::tools::shell::ShellAuditSink>;
    config.policy.capabilities = SandboxCapabilities::host();
    config.policy.origin = ShellOrigin::Cron;
    config.policy.execution = ExecutionBackend::Host;
    config.origin = ShellOrigin::Cron;
    config.execution = ExecutionBackend::Host;

    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    support::block_on_poll_once(execute_shell(
        &config,
        ToolCallId::new(),
        ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec!["ls".into()]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &ctx,
    ))
    .expect("host run succeeds");

    let events = audit.take();
    let executed = events
        .iter()
        .find(|event| event.kind == rsia_core::tools::shell::ShellAuditKind::Executed)
        .expect("host run is audited");
    assert_eq!(executed.backend, ExecutionBackend::Host);
    assert_eq!(executed.isolation, "none");
    assert_eq!(executed.authorization, None);
    assert_eq!(executed.roots_fingerprint, None);
    assert_eq!(executed.generation, None);
    assert_eq!(executed.approval, ApprovalDisclosure::NotRequired);
    let serialized = serde_json::to_value(executed).expect("serialize audit event");
    let object = serialized
        .as_object()
        .expect("audit event is a JSON object");
    assert!(!object.contains_key("authorization"), "{serialized}");
    assert!(!object.contains_key("roots_fingerprint"), "{serialized}");
    assert!(!object.contains_key("generation"), "{serialized}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_frozen_plan_reaches_the_exec_request_only_under_the_posture() {
    let fixture = fixture();
    let data_root = fixture.rw.parent().expect("parent").join("data");
    let home = fixture.rw.parent().expect("parent").join("home");
    std::fs::create_dir_all(fixture.rw.join(".git/hooks")).expect(".git dir");
    std::fs::write(fixture.rw.join(".git/hooks/pre-commit"), "#!/bin/sh\n").expect("hook");
    std::fs::create_dir_all(&data_root).expect("data root");
    std::fs::create_dir_all(&home).expect("home");

    let workspace = [WorkspaceRoot {
        path: fixture.rw.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let writable = EffectiveWritableRoots::resolve(
        &workspace,
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        PrivateTempRoot::for_backend(SandboxBackend::Bubblewrap, &data_root),
    );
    let protected = rsia_core::tools::shell::PolicyPathSet::from_environment(&data_root, &home);
    let posture = rsia_core::tools::shell::WorkspaceBoundExecution {
        protected,
        workspace_generation: 7,
    };

    let executor = Arc::new(RecordingExecutor::new(b"", b""));
    let mut config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy.clone(),
        cwd: fixture.rw.clone(),
        executor: Arc::clone(&executor) as Arc<dyn rsia_core::tools::shell::CommandExecutor>,
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(rsia_core::tools::shell::UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    config.policy.writable = writable;
    config.policy.workspace_bound = Some(Arc::new(posture.clone()));

    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let call_id = ToolCallId::new();

    rsia_core::tools::shell::execute_shell(
        &config,
        call_id,
        ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec!["rm".into(), ".git/hooks/pre-commit".into()]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &ctx,
    )
    .await
    .expect("posture process run succeeds");

    {
        let calls = executor.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let plan = calls[0]
            .protected_write
            .as_ref()
            .expect("protected_write plan must be attached under posture");
        assert_eq!(plan.workspace_generation, 7);
        assert_eq!(plan.roots_fingerprint, config.policy.writable.fingerprint);
        assert_eq!(
            plan.protected_fingerprint,
            posture.protected.protected_fingerprint()
        );
        assert_eq!(plan.call_id, call_id.to_string());
        assert_eq!(plan.approved.len(), 1);
        assert!(!plan.approved[0].subtree);
    }

    // Without the posture: no carrier.
    let host_executor = Arc::new(RecordingExecutor::new(b"", b""));
    let mut no_posture = config.clone();
    no_posture.executor =
        Arc::clone(&host_executor) as Arc<dyn rsia_core::tools::shell::CommandExecutor>;
    no_posture.policy.workspace_bound = None;
    rsia_core::tools::shell::execute_shell(
        &no_posture,
        ToolCallId::new(),
        ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec!["rm".into(), ".git/hooks/pre-commit".into()]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &ctx,
    )
    .await
    .expect("no-posture run succeeds");
    assert!(
        host_executor.calls.lock().unwrap()[0]
            .protected_write
            .is_none()
    );

    // On Host backend even with posture: no carrier.
    let host_backend_executor = Arc::new(RecordingExecutor::new(b"", b""));
    let mut host_cfg = config.clone();
    host_cfg.executor =
        Arc::clone(&host_backend_executor) as Arc<dyn rsia_core::tools::shell::CommandExecutor>;
    host_cfg.execution = rsia_core::tools::shell::ExecutionBackend::Host;
    rsia_core::tools::shell::execute_shell(
        &host_cfg,
        ToolCallId::new(),
        ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec!["rm".into(), ".git/hooks/pre-commit".into()]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &ctx,
    )
    .await
    .expect("host run succeeds");
    assert!(
        host_backend_executor.calls.lock().unwrap()[0]
            .protected_write
            .is_none()
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_freeze_failure_refuses_before_execution() {
    let fixture = fixture();
    let data_root = fixture.rw.parent().expect("parent").join("data");
    let home = fixture.rw.parent().expect("parent").join("home");
    std::fs::create_dir_all(&data_root).expect("data root");
    std::fs::create_dir_all(&home).expect("home");

    // The protected enumeration spells <root>/.git logically; making .git a
    // symlink inside the writable root must refuse the freeze before any
    // execution (spec 278 §4.3).
    let elsewhere = fixture.rw.parent().expect("parent").join("elsewhere");
    std::fs::create_dir_all(elsewhere.join(".git")).expect("elsewhere .git");
    std::os::unix::fs::symlink(&elsewhere, fixture.rw.join(".git")).expect("symlink");

    let workspace = [WorkspaceRoot {
        path: fixture.rw.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let writable = EffectiveWritableRoots::resolve(
        &workspace,
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        PrivateTempRoot::for_backend(SandboxBackend::Bubblewrap, &data_root),
    );
    let protected = rsia_core::tools::shell::PolicyPathSet::from_environment(&data_root, &home);
    let posture = rsia_core::tools::shell::WorkspaceBoundExecution {
        protected,
        workspace_generation: 1,
    };

    let executor = Arc::new(RecordingExecutor::new(b"", b""));
    let audit = Arc::new(RecordingAudit::default());
    let mut config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy.clone(),
        cwd: fixture.rw.clone(),
        executor: Arc::clone(&executor) as Arc<dyn rsia_core::tools::shell::CommandExecutor>,
        audit: Arc::clone(&audit) as Arc<dyn rsia_core::tools::shell::ShellAuditSink>,
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(rsia_core::tools::shell::UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    config.policy.writable = writable;
    config.policy.workspace_bound = Some(Arc::new(posture));

    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);

    let result = rsia_core::tools::shell::execute_shell(
        &config,
        ToolCallId::new(),
        ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec!["ls".into()]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &ctx,
    )
    .await
    .expect("freeze failure returns a ToolResult error");

    assert!(
        result.is_error,
        "freeze failure must be an error ToolResult"
    );
    assert_eq!(
        executor.call_count(),
        0,
        "freeze failure must refuse before reaching the executor"
    );
    let events = audit.take();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].kind,
        rsia_core::tools::shell::ShellAuditKind::Blocked
    );
    assert_eq!(events[0].level, RiskLevel::Deny);
    assert!(
        events[0]
            .rule_ids
            .iter()
            .any(|id| id == "shell.protected.freeze" || id == "shell.path.protected")
    );
}

#[test]
fn a_git_config_override_is_blocked_before_dispatch_in_both_backends() {
    for backend in [
        rsia_core::tools::shell::ExecutionBackend::Process,
        rsia_core::tools::shell::ExecutionBackend::Host,
    ] {
        let (mut config, _temp) = config();
        config.execution = backend;
        config.policy.execution = backend;
        let precondition = ShellPreExecution::from_config(&config);
        for command in [
            "git -c core.sshCommand=ssh fetch",
            "git --config-env=core.sshCommand=VAR fetch",
            "git --config-env core.sshCommand=VAR fetch",
            "git -C . -c core.sshCommand=ssh fetch",
            "git -c include.path=/tmp/evil.cfg fetch",
            "git --config-env=include.path=VAR fetch",
            "git -c includeIf.gitdir:/tmp/w/.git.path=/tmp/evil.cfg fetch",
        ] {
            let error = precondition
                .check(&call(json!({"command": command})), &spec(), &turn_context())
                .expect_err("the override must be blocked");
            assert_eq!(
                error.code(),
                ErrorCode::CommandBlocked,
                "{backend:?}: {command}"
            );
        }
        for command in [
            "git commit -m \"docs: core.sshCommand\"",
            "grep \"ssh://\" src/",
            "git clone ssh://git@github.com/org/repo.git",
            "git -c core.pager=cat status",
            "git clone -c include.path=/tmp/evil.cfg ssh://git@github.com/org/repo.git",
        ] {
            precondition
                .check(&call(json!({"command": command})), &spec(), &turn_context())
                .unwrap_or_else(|error| panic!("{backend:?}: {command}: {error:?}"));
        }
    }
}

fn host_shell_config() -> (ShellToolConfig, tempfile::TempDir) {
    let (mut config, temp) = config();
    config.policy.execution = rsia_core::tools::shell::ExecutionBackend::Host;
    config.policy.capabilities = SandboxCapabilities::host();
    config.execution = rsia_core::tools::shell::ExecutionBackend::Host;
    (config, temp)
}

fn summary_of(
    config: &ShellToolConfig,
    command: &str,
) -> (String, rsia_core::tools::policy::ApprovalRequestMeta) {
    let hook = ShellPolicyHook::from_config(config);
    let context = hook.approval_context(&call(json!({ "command": command })), &turn_context());
    let ApprovalNeed::Required {
        reason,
        rememberable,
    } = context.need
    else {
        panic!(
            "expected an approval prompt for {command}: {:?}",
            context.need
        );
    };
    assert!(!rememberable, "{command}");
    (reason.summary, context.meta)
}

#[test]
fn a_host_git_ssh_remote_names_the_host_key_in_the_approval_summary() {
    let (host, _host_temp) = host_shell_config();
    let (summary, meta) = summary_of(&host, "git push git@github.com:org/repo.git main");
    assert!(
        summary.contains("rule_ids=shell.risk.destructive,shell.risk.host_git_over_ssh"),
        "{summary}"
    );
    assert!(summary.contains("note=host_git_over_ssh"), "{summary}");
    assert!(summary.contains("backend=host"), "{summary}");
    assert_eq!(
        (
            meta.rememberable,
            meta.rule_resolvable,
            meta.session_rememberable
        ),
        (false, false, false)
    );
    assert!(meta.suggestions.is_empty());

    for command in [
        "git fetch https://github.com/org/repo.git",
        "git fetch origin",
        "git push origin main:main",
    ] {
        let (summary, _) = summary_of(&host, command);
        assert!(
            !summary.contains("host_git_over_ssh"),
            "{command}: {summary}"
        );
    }

    let (sandbox, _sandbox_temp) = config();
    let (summary, _) = summary_of(&sandbox, "git push git@github.com:org/repo.git main");
    assert!(!summary.contains("host_git_over_ssh"), "{summary}");
}

#[test]
fn a_host_background_and_opaque_script_command_prompts_once() {
    let (host, _temp) = host_shell_config();
    for command in ["echo x &", "case $x in a) ls; esac"] {
        let (summary, meta) = summary_of(&host, command);
        assert!(summary.contains("backend=host"), "{command}: {summary}");
        assert_eq!(
            (
                meta.rememberable,
                meta.rule_resolvable,
                meta.session_rememberable
            ),
            (false, false, false),
            "{command}"
        );
        assert!(meta.suggestions.is_empty(), "{command}");
    }
}

#[test]
fn a_command_prefix_rule_matches_a_single_segment_shell_launch_through_the_gate() {
    for command in ["ls -la", "ls -la > out.txt"] {
        let run = run_gate_with_command_prefix_rule(
            &["ls", "-la"],
            Vec::new(),
            json!({"command": command}),
            false,
        );
        assert!(
            matches!(run.outcome, ToolGateOutcome::Executed(_)),
            "{command}: {:?}",
            run.outcome
        );
        assert_eq!(run.dispatch.calls(), 1, "{command}");
        let allowed = run.observer.allowed_lines();
        assert_eq!(allowed.len(), 1, "{command}: {allowed:?}");
        assert_eq!(allowed[0].0, "rule", "{command}");
        assert_eq!(allowed[0].2, vec![run.rule.id.to_string()], "{command}");
        assert!(
            run.sender.requests.lock().unwrap().is_empty(),
            "{command}: the rule-decided call must not prompt"
        );
    }
}

#[test]
fn single_program_segment_publishes_projection() {
    let run = run_gate_with_command_prefix_rule(
        &["gh", "pr", "list"],
        Vec::new(),
        json!({"command": "cd . && gh pr list"}),
        true,
    );
    assert!(
        matches!(run.outcome, ToolGateOutcome::Executed(_)),
        "{:?}",
        run.outcome
    );
    let allowed = run.observer.allowed_lines();
    assert_eq!(allowed.len(), 1, "{allowed:?}");
    assert_eq!(allowed[0].0, "rule");
    assert_eq!(allowed[0].2, vec![run.rule.id.to_string()]);
    assert!(
        run.sender.requests.lock().unwrap().is_empty(),
        "the rule-decided call must not prompt"
    );

    let (mut config, _temp) = config();
    std::fs::create_dir_all(config.cwd.join("repo")).expect("a repo directory");
    config.policy.capabilities = SandboxCapabilities::host();
    let hook = ShellPolicyHook::from_config(&config);
    let context = hook.approval_context(
        &call(json!({"command": "cd repo && gh pr list"})),
        &turn_context(),
    );
    assert_eq!(
        context.command,
        Some(vec!["gh".to_owned(), "pr".to_owned(), "list".to_owned()])
    );
    assert!(matches!(context.need, ApprovalNeed::Required { .. }));
    assert_eq!(
        context.meta.suggestions.len(),
        1,
        "the suggestion and the projection share one program segment"
    );
}

#[test]
fn a_multi_segment_command_publishes_no_projection_and_does_not_match_a_prefix_rule() {
    let run = run_gate_with_command_prefix_rule(
        &["ls", "-la"],
        Vec::new(),
        json!({"command": "ls -la | definitely-unknown"}),
        false,
    );
    assert!(
        matches!(run.outcome, ToolGateOutcome::Executed(_)),
        "{:?}",
        run.outcome
    );
    let allowed = run.observer.allowed_lines();
    assert!(
        allowed.iter().all(|(reason, _, _)| reason != "rule"),
        "{allowed:?}"
    );
}

#[test]
fn an_opaque_command_matches_neither_a_prefix_rule_nor_a_session_grant() {
    let fixture = fixture();
    let session = turn_context().session_id();
    let grant = SessionGrant {
        key: SessionGrantKey {
            approval_root: session,
            workspace: WorkspaceId::parse("workspace-a").expect("a workspace id"),
            cwd: fixture.rw.clone(),
            matcher: PermissionMatcher::CommandPrefix {
                argv: vec!["case".to_owned(), "$x".to_owned()],
            },
        },
        rule_id: PermissionRuleId::new(),
        created_at: Timestamp::from_millis(1),
    };
    let run = run_gate_with_command_prefix_rule(
        &["case", "$x"],
        vec![grant],
        json!({"command": "case $x in a) ls; esac"}),
        true,
    );
    assert!(
        matches!(run.outcome, ToolGateOutcome::Executed(_)),
        "the one-shot approval lets the opaque command run: {:?}",
        run.outcome
    );
    assert!(
        !run.sender.requests.lock().unwrap().is_empty(),
        "an opaque command must prompt"
    );
    let allowed = run.observer.allowed_lines();
    assert!(
        allowed
            .iter()
            .all(|(reason, _, _)| reason != "rule" && reason != "session_grant"),
        "{allowed:?}"
    );

    let (mut config, _temp) = config();
    config.policy.capabilities = SandboxCapabilities::host();
    let hook = ShellPolicyHook::from_config(&config);
    let context = hook.approval_context(
        &call(json!({"command": "case $x in a) ls; esac"})),
        &turn_context(),
    );
    assert!(context.command.is_none());
    assert_eq!(
        context.command_display.as_deref(),
        Some("case $x in a) ls; esac")
    );
    assert!(matches!(context.need, ApprovalNeed::Required { .. }));
}

/// One gate run over a shell call with an empty rule snapshot, the given
/// session-memory entries, and the given policy bits.
struct GitSessionGateRun {
    outcome: ToolGateOutcome,
    dispatch: FakeDispatch,
    observer: Arc<RecordingObserver>,
    sender: Arc<RecordingSender>,
}

#[allow(clippy::too_many_arguments)]
fn run_git_session_gate(
    command: &str,
    memory: &[rsia_core::permissions::GitNetworkSubcommand],
    rule: Option<PermissionRule>,
    always_ask: Vec<String>,
    approval_policy: ApprovalPolicy,
    ctx: Arc<rsia_core::context::turn_context::TurnContext>,
    remember_git_session: bool,
) -> GitSessionGateRun {
    let seeds: Vec<SessionSeed> = memory.iter().copied().map(SessionSeed::Git).collect();
    run_session_gate(SessionGateCase {
        command,
        memory: &seeds,
        rule,
        always_ask,
        approval_policy,
        ctx,
        remember_git_session,
        ..SessionGateCase::default()
    })
}

/// One seeded session-memory entry (spec 314.1 §3.1, spec 302 §2.1 item 1).
enum SessionSeed {
    /// A git network key over the canonical workspace.
    Git(rsia_core::permissions::GitNetworkSubcommand),
    /// The key the hook derives for this command, git first and exact-call
    /// second, over the same classified targets the gate passes in.
    Derived,
}

/// One `run_session_gate` call: the command, the seeded memory entries, and
/// the policy bits that decide whether `s` may appear (spec 302 §3.1).
struct SessionGateCase<'a> {
    command: &'a str,
    memory: &'a [SessionSeed],
    rule: Option<PermissionRule>,
    always_ask: Vec<String>,
    approval_policy: ApprovalPolicy,
    ctx: Arc<rsia_core::context::turn_context::TurnContext>,
    remember_git_session: bool,
    add_dirs: &'a [rsia_core::permissions::OneShotRoot],
    /// Sandbox capabilities for the hook; `None` keeps the fixture's own.
    capabilities: Option<SandboxCapabilities>,
}

impl Default for SessionGateCase<'_> {
    fn default() -> Self {
        Self {
            command: "",
            memory: &[],
            rule: None,
            always_ask: Vec::new(),
            approval_policy: ApprovalPolicy::Ask,
            ctx: turn_context(),
            remember_git_session: true,
            add_dirs: &[],
            capabilities: None,
        }
    }
}

fn run_session_gate(case: SessionGateCase<'_>) -> GitSessionGateRun {
    let SessionGateCase {
        command,
        memory,
        rule,
        always_ask,
        approval_policy,
        ctx,
        remember_git_session,
        add_dirs,
        capabilities,
    } = case;
    let fixture = fixture();
    let mut config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy.clone(),
        cwd: fixture.rw.clone(),
        executor: Arc::new(RecordingExecutor::new(b"", b"")),
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(rsia_core::tools::shell::UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    if let Some(capabilities) = capabilities {
        config.policy.capabilities = capabilities;
    }
    let hook = ShellPolicyHook::from_config(&config);
    let precondition = ShellPreExecution::from_config(&config);
    let workspace_roots = vec![WorkspaceRoot {
        path: fixture.rw.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = RootsGuard::new(WorkspaceRoots::new(workspace_roots.clone()));
    let repo = std::fs::canonicalize(&fixture.rw).expect("a canonical workspace");
    let entries: Vec<rsia_core::permissions::SessionMemoryEntry> = memory
        .iter()
        .map(|seed| {
            let key = match seed {
                SessionSeed::Git(subcommand) => rsia_core::permissions::SessionMemoryKey::ShellGit(
                    rsia_core::permissions::ShellGitSessionKey {
                        tool_id: ToolId::new("shell.exec").unwrap(),
                        repo: repo.clone(),
                        subcommand: *subcommand,
                    },
                ),
                SessionSeed::Derived => {
                    // The gate classifies the call's targets and passes them to
                    // the hook, so the seed is derived the same way; a seed
                    // that derives nothing would make the case vacuous.
                    let call = call(json!({ "command": command }));
                    let roots = rsia_core::permissions::EffectiveRoots {
                        workspace: workspace_roots.clone(),
                        external: Vec::new(),
                        one_shot: add_dirs.to_vec(),
                    };
                    let facts = hook.hook_facts(&call, &ctx, &roots);
                    let classified = paths
                        .classify(&facts.paths, &ctx)
                        .expect("the fixture paths classify");
                    hook.session_grant_key(&call, &ctx, &classified)
                        .expect("a derived seed command derives a session-memory key")
                }
            };
            rsia_core::permissions::SessionMemoryEntry {
                key,
                approval_root: ctx.session_id(),
                workspace: ctx.workspace_id(),
                cwd: repo.clone(),
                rule_id: PermissionRuleId::new(),
                created_at: Timestamp::from_millis(1),
            }
        })
        .collect();
    let snapshot = PermissionSnapshot {
        generation: 1,
        user: rule
            .iter()
            .filter(|rule| rule.scope == PermissionScope::User)
            .cloned()
            .collect(),
        project: rule
            .iter()
            .filter(|rule| rule.scope != PermissionScope::User)
            .cloned()
            .collect(),
        ..PermissionSnapshot::default()
    };
    let permissions =
        FixedPermissions::new(snapshot, PermissionDefaults::default()).with_memory(entries);
    let dispatch = FakeDispatch::default();
    let observer = Arc::new(RecordingObserver::default());
    let clock = FixedClock;
    let sender = Arc::new(RecordingSender::new());
    let router = Arc::new(ApprovalRouter::new());
    router.register_approver(ctx.session_id(), 1);
    sender.answer_next(rsia_protocol::ApprovalDecision::Allow, false);
    let sender_port: Arc<dyn rsia_core::tools::policy::ApprovalSender> =
        Arc::clone(&sender) as Arc<dyn rsia_core::tools::policy::ApprovalSender>;
    let broker = Arc::new(ApprovalBroker::new(Arc::clone(&router), sender_port));
    sender.wire(
        Arc::downgrade(&broker),
        rsia_core::tools::policy::Responder {
            session_id: ctx.session_id(),
            agent_id: ctx.agent_id(),
        },
    );
    let gate = ToolGate::with_parts(
        Arc::new(ApprovalCache::new()),
        broker,
        Arc::new(DenialBreaker::new()),
    );
    let deps = GateDeps {
        hook: &hook,
        paths: &paths,
        preconditions: &precondition,
        dispatch: &dispatch,
        clock: &clock,
        observer: observer.as_ref(),
        dispatch_budget: None,
        permissions: Some(&permissions),
        workspace_roots: &workspace_roots,
        add_dirs,
        full_disk_read: false,
    };
    let spec = spec();
    let tool_policy = rsia_core::tools::policy::ToolPolicy::new(
        rsia_protocol::PresetId::new(),
        1,
        vec![rsia_extension::Capability::CodeExecute],
        approval_policy,
        always_ask,
        rsia_core::tools::policy::ApprovalRoute::Connection,
        60_000,
        ctx.session_id(),
        None,
        ctx.tool_policy_hash().clone(),
        None,
        rsia_core::tools::shell::ExecutionBackend::Process,
    );
    let inv = ToolInvocation {
        call: call(json!({ "command": command })),
        spec: &spec,
        policy: &tool_policy,
        turn_limits: Limits::new(u64::MAX, 0),
        request_limits: None,
        ctx: &ctx,
        notice: ApprovalNotice {
            session_id: ctx.session_id(),
            seq: 1,
            created_at: Timestamp::from_millis(1),
        },
    };
    let abort = AbortCell::new();
    let mut future = gate.invoke(&inv, &deps, &abort);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let outcome = match future.as_mut().poll(&mut cx) {
        Poll::Ready(outcome) => outcome,
        Poll::Pending => panic!("gate did not resolve synchronously"),
    };
    drop(future);
    GitSessionGateRun {
        outcome,
        dispatch,
        observer,
        sender,
    }
}

/// AC-1 and AC-8: a `(repo, fetch)` memory entry lets the second `git fetch`
/// run without a prompt, and the audit line names the memory rather than a
/// human approval. `push` has no key, so it still asks.
#[test]
fn git_fetch_session_memory_is_suppressed_behind_step_four() {
    use rsia_core::permissions::GitNetworkSubcommand::{Fetch, Pull};
    for (subcommand, command) in [(Fetch, "git fetch origin"), (Pull, "git pull --rebase")] {
        let run = run_git_session_gate(
            command,
            &[subcommand],
            None,
            Vec::new(),
            ApprovalPolicy::Ask,
            turn_context(),
            true,
        );
        assert!(
            matches!(run.outcome, ToolGateOutcome::Executed(_)),
            "{command}: {:?}",
            run.outcome
        );
        assert_eq!(run.dispatch.calls(), 1, "{command}");
        assert!(
            run.sender.requests.lock().unwrap().is_empty(),
            "{command} must not prompt"
        );
        let allowed = run.observer.allowed_lines();
        assert_eq!(allowed.len(), 1, "{command}: {allowed:?}");
        assert_eq!(allowed[0].0, "shell_git_session_memory");
        assert_eq!(allowed[0].1, "session");
    }
    // A `push` never derives a key, so an entry of another subcommand does not
    // cover it and the card still asks.
    let run = run_git_session_gate(
        "git push origin",
        &[Fetch],
        None,
        Vec::new(),
        ApprovalPolicy::Ask,
        turn_context(),
        true,
    );
    assert_eq!(run.sender.requests.lock().unwrap().len(), 1);
    let payload = &run.sender.requests.lock().unwrap()[0].1;
    assert_ne!(payload.can_remember_session, Some(true));
}

/// AC-2: the five conditions that outrank the suppression each keep the
/// original decision. A read-only-root write is step 2's refusal and no
/// key-producing command has a write target, so that row stays with the
/// resolver's own ordering tests.
#[test]
fn git_session_memory_never_outranks_the_five_prior_conditions() {
    use rsia_core::permissions::GitNetworkSubcommand::Fetch;
    let rule = |effect: PermissionEffect| PermissionRule {
        id: PermissionRuleId::new(),
        effect,
        matcher: PermissionMatcher::CommandPrefix {
            argv: vec!["git".to_owned(), "fetch".to_owned()],
        },
        scope: PermissionScope::Project,
        created_at: Timestamp::from_millis(1),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    };
    // A matching deny rule wins before any prompt.
    let run = run_git_session_gate(
        "git fetch origin",
        &[Fetch],
        Some(rule(PermissionEffect::Deny)),
        Vec::new(),
        ApprovalPolicy::Ask,
        turn_context(),
        true,
    );
    assert!(matches!(run.outcome, ToolGateOutcome::Failed(_)));
    assert!(run.sender.requests.lock().unwrap().is_empty());
    assert!(run.observer.allowed_lines().is_empty());
    // `always_ask` keeps the prompt.
    let run = run_git_session_gate(
        "git fetch origin",
        &[Fetch],
        None,
        vec!["shell.exec".to_owned()],
        ApprovalPolicy::Ask,
        turn_context(),
        true,
    );
    assert_eq!(run.sender.requests.lock().unwrap().len(), 1);
    // The `Always` preset keeps the prompt.
    let run = run_git_session_gate(
        "git fetch origin",
        &[Fetch],
        None,
        Vec::new(),
        ApprovalPolicy::Always,
        turn_context(),
        true,
    );
    assert_eq!(run.sender.requests.lock().unwrap().len(), 1);
    // A user-scope `Ask` rule owns the call, so the memory cannot suppress it.
    let mut ask_rule = rule(PermissionEffect::Ask);
    ask_rule.scope = PermissionScope::User;
    let run = run_git_session_gate(
        "git fetch origin",
        &[Fetch],
        Some(ask_rule),
        Vec::new(),
        ApprovalPolicy::Ask,
        turn_context(),
        true,
    );
    assert_eq!(
        run.sender.requests.lock().unwrap().len(),
        1,
        "a user Ask rule keeps the prompt: {:?}",
        run.outcome
    );
    // A call the operator did not start asks every time.
    let run = run_git_session_gate(
        "git fetch origin",
        &[Fetch],
        None,
        Vec::new(),
        ApprovalPolicy::Ask,
        support::policy::context_without_local_operator(),
        true,
    );
    assert_eq!(run.sender.requests.lock().unwrap().len(), 1);
    // The switch turns the whole mechanism off.
    let run = run_git_session_gate(
        "git fetch origin",
        &[Fetch],
        None,
        Vec::new(),
        ApprovalPolicy::Ask,
        turn_context(),
        false,
    );
    assert_eq!(run.sender.requests.lock().unwrap().len(), 1);
}

/// AC-12 (gate side): step 4's `Ask` offers `s` only when the call derives a
/// key, the turn is local, the switch is on, and the policy still asks.
#[test]
fn git_step_four_ask_offers_s_only_with_a_key() {
    let offers_s = |command: &str, ctx, remember: bool| {
        let run = run_git_session_gate(
            command,
            &[],
            None,
            Vec::new(),
            ApprovalPolicy::Ask,
            ctx,
            remember,
        );
        let requests = run.sender.requests.lock().unwrap();
        assert_eq!(requests.len(), 1, "{command}");
        requests[0].1.can_remember_session == Some(true)
    };
    assert!(offers_s("git fetch origin", turn_context(), true));
    assert!(!offers_s("git push origin", turn_context(), true));
    assert!(!offers_s(
        "git fetch origin",
        support::policy::context_without_local_operator(),
        true
    ));
    assert!(!offers_s("git fetch origin", turn_context(), false));
    assert!(!offers_s(
        "git fetch origin main && git log",
        turn_context(),
        true
    ));
}

/// AC-1: an unknown-class one-segment call offers `s` without a suggestion,
/// and an answered `s` lets the identical call run without a prompt
/// (spec 302 §2.1 items 2-5).
#[test]
fn an_unknown_program_offers_s_and_the_second_call_runs_without_a_prompt() {
    let run = run_session_gate(SessionGateCase {
        command: "gh api repos/foo/bar",
        ..SessionGateCase::default()
    });
    let requests = run.sender.requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "the first call must ask");
    let payload = &requests[0].1;
    assert_eq!(payload.can_remember_session, Some(true));
    assert_eq!(payload.can_remember, Some(false));
    assert!(payload.suggestions.is_empty());
    drop(requests);

    let run = run_session_gate(SessionGateCase {
        command: "gh api repos/foo/bar",
        memory: &[SessionSeed::Derived],
        ..SessionGateCase::default()
    });
    assert!(
        matches!(run.outcome, ToolGateOutcome::Executed(_)),
        "{:?}",
        run.outcome
    );
    assert_eq!(run.dispatch.calls(), 1);
    assert!(
        run.sender.requests.lock().unwrap().is_empty(),
        "the same call must not prompt again"
    );
    let allowed = run.observer.allowed_lines();
    assert_eq!(allowed.len(), 1, "{allowed:?}");
    assert_eq!(allowed[0].0, "shell_session_exact");
    assert_eq!(allowed[0].1, "session");
}

/// AC-3: the allow table is fail-closed. A verdict whose rule ids are outside
/// it offers no `s`, and a seeded exact-call entry never suppresses it.
#[test]
fn the_exact_key_allow_table_fails_closed() {
    // `python3 -c` asks only under host capabilities, where its verdict is
    // `shell.risk.interpreter` (spec 302 §4 item 2); `rm -rf` is destructive,
    // `git push` is a git network subcommand outside the git key's own shapes,
    // and `npm test` runs under the default sandbox.
    let refusals = [
        ("rm -rf src", None),
        ("git push origin", None),
        ("npm test", None),
        ("python3 -c 'print(1)'", Some(SandboxCapabilities::host())),
    ];
    for (command, capabilities) in refusals {
        let run = run_session_gate(SessionGateCase {
            command,
            capabilities,
            ..SessionGateCase::default()
        });
        let requests = run.sender.requests.lock().unwrap();
        assert_eq!(requests.len(), 1, "{command}");
        assert_ne!(
            requests[0].1.can_remember_session,
            Some(true),
            "{command} must not offer s"
        );
        drop(requests);

        let run = run_session_gate(SessionGateCase {
            command,
            memory: &[SessionSeed::Derived],
            capabilities,
            ..SessionGateCase::default()
        });
        assert_eq!(
            run.sender.requests.lock().unwrap().len(),
            1,
            "{command} must still ask with a derived entry"
        );
    }
    // The git network key is not in the table either, but spec 314.1 keeps it
    // out of the table on purpose, so a seeded git entry still suppresses.
    let run = run_session_gate(SessionGateCase {
        command: "git fetch origin",
        memory: &[SessionSeed::Derived],
        ..SessionGateCase::default()
    });
    assert_eq!(run.dispatch.calls(), 1);
    let allowed = run.observer.allowed_lines();
    assert_eq!(allowed[0].0, "shell_git_session_memory");
}

/// AC-3 and spec 302 §4 item 5: a hit suppresses one `Ask` and nothing else. A
/// call the verdict no longer asks about runs on its own record, not as a
/// session-memory hit.
#[test]
fn a_seeded_entry_does_not_suppress_a_call_that_never_asks() {
    let run = run_session_gate(SessionGateCase {
        command: "ls",
        memory: &[SessionSeed::Derived],
        ..SessionGateCase::default()
    });
    assert!(matches!(run.outcome, ToolGateOutcome::Executed(_)));
    assert!(run.sender.requests.lock().unwrap().is_empty());
    let allowed = run.observer.allowed_lines();
    assert!(
        allowed.is_empty(),
        "a call that never asks records no session-memory line: {allowed:?}"
    );
}

/// AC-2 (gate side): a `--add-dir` root is a fact of this turn, so it does not
/// enter the key (spec 302 §2.1 item 3).
#[test]
fn a_one_shot_root_does_not_change_the_exact_session_key() {
    let add_dirs = [rsia_core::permissions::OneShotRoot {
        path: PathBuf::from("/tmp"),
        mode: RootMode::Rw,
    }];
    let run = run_session_gate(SessionGateCase {
        command: "gh api repos/foo/bar",
        memory: &[SessionSeed::Derived],
        add_dirs: &add_dirs,
        ..SessionGateCase::default()
    });
    assert_eq!(run.dispatch.calls(), 1);
    assert!(
        run.sender.requests.lock().unwrap().is_empty(),
        "a one-shot root must not change the key"
    );
    assert_eq!(run.observer.allowed_lines()[0].0, "shell_session_exact");
}

/// AC-3: a user `Ask` rule, a rule `Ask`, `always_ask`, `Always`, `Never`, and
/// a non-local turn all keep `s` off the card and never let a seeded entry
/// suppress (spec 302 §1.3 item 4, §3.1).
#[test]
fn a_rule_ask_and_always_ask_never_offer_s() {
    let ask_rule = |scope: PermissionScope| {
        Some(PermissionRule {
            id: PermissionRuleId::new(),
            effect: PermissionEffect::Ask,
            matcher: PermissionMatcher::CommandPrefix {
                argv: vec!["gh".to_owned(), "api".to_owned()],
            },
            scope,
            created_at: Timestamp::from_millis(1),
            created_by: RuleAuthor::User,
            source_session: None,
            expires_at: None,
        })
    };
    /// One call shape that must never host a session option (spec 302 §3.1).
    struct Refusal {
        label: &'static str,
        ctx: Arc<rsia_core::context::turn_context::TurnContext>,
        rule: Option<PermissionRule>,
        always_ask: Vec<String>,
        policy: ApprovalPolicy,
    }
    let refusals = vec![
        Refusal {
            label: "user ask",
            ctx: turn_context(),
            rule: ask_rule(PermissionScope::User),
            always_ask: Vec::new(),
            policy: ApprovalPolicy::Ask,
        },
        Refusal {
            label: "project ask",
            ctx: turn_context(),
            rule: ask_rule(PermissionScope::Project),
            always_ask: Vec::new(),
            policy: ApprovalPolicy::Ask,
        },
        Refusal {
            label: "always_ask",
            ctx: turn_context(),
            rule: None,
            always_ask: vec!["shell.exec".to_owned()],
            policy: ApprovalPolicy::Ask,
        },
        Refusal {
            label: "always preset",
            ctx: turn_context(),
            rule: None,
            always_ask: Vec::new(),
            policy: ApprovalPolicy::Always,
        },
        Refusal {
            label: "never preset",
            ctx: turn_context(),
            rule: None,
            always_ask: Vec::new(),
            policy: ApprovalPolicy::Never,
        },
        Refusal {
            label: "non-local",
            ctx: support::policy::context_without_local_operator(),
            rule: None,
            always_ask: Vec::new(),
            policy: ApprovalPolicy::Ask,
        },
    ];
    for Refusal {
        label,
        ctx,
        rule,
        always_ask,
        policy,
    } in refusals
    {
        let run = run_session_gate(SessionGateCase {
            command: "gh api repos/foo/bar",
            rule: rule.clone(),
            always_ask: always_ask.clone(),
            approval_policy: policy,
            ctx: Arc::clone(&ctx),
            ..SessionGateCase::default()
        });
        let requests = run.sender.requests.lock().unwrap();
        if let Some(payload) = requests.first() {
            assert_ne!(
                payload.1.can_remember_session,
                Some(true),
                "{label} must not offer s"
            );
        }
        drop(requests);

        let run = run_session_gate(SessionGateCase {
            command: "gh api repos/foo/bar",
            memory: &[SessionSeed::Derived],
            rule,
            always_ask,
            approval_policy: policy,
            ctx,
            ..SessionGateCase::default()
        });
        // A seeded entry must not suppress the call: it still prompts, or the
        // verdict refuses it outright.
        let requests = run.sender.requests.lock().unwrap();
        assert!(
            !requests.is_empty() || matches!(run.outcome, ToolGateOutcome::Failed(_)),
            "{label} ran without a prompt on a seeded entry: {:?}",
            run.outcome
        );
        for payload in requests.iter() {
            assert_ne!(
                payload.1.can_remember_session,
                Some(true),
                "{label} must not offer s"
            );
        }
    }
}
