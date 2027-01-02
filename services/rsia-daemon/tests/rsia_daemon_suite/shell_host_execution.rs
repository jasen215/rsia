#![allow(dead_code, unused_imports)]
//! The host backend boundary for `shell.exec` (spec 268).
//!
//! The turn-level choice between host and process lives in
//! `turn/tooling.rs`; these tests pin what each backend reports once chosen:
//! the success text, the refusal payload, the escalation rule, and the
//! audit line.

use rsia_protocol::RootMode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rsia_core::config::{EffectiveCapabilities, PromptUpdate, ReasoningFormat};
use rsia_core::context::budget::ContextBudget;
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
};
use rsia_core::context::prefix::PrefixTracker;
use rsia_core::context::turn_context::{
    ProviderConfigDigest, RuntimeFacts, TurnContext, TurnContextInput, build_turn_context,
};
use rsia_core::domain::{SessionBinding, WorkspaceRoot};
use rsia_core::permissions::{
    PermissionDecision, PermissionDefaults, PermissionEffect, PermissionFacts, PermissionMatcher,
    PermissionRule, PermissionScope, PermissionSnapshot, RuleAuthor,
    evaluate as evaluate_permission,
};
use rsia_core::process::lifecycle::GroupKill;
use rsia_core::tools::output::default_policy;
use rsia_core::tools::policy::{ApprovalContext, ApprovalNeed, ToolPolicyHook};
use rsia_core::tools::shell::ShellPolicyHook;
use rsia_core::tools::shell::{
    ApprovalDisclosure, CommandCapture, CommandExecutor, CommandPolicy, ExecRequest,
    ExecutionBackend, HostExecutor, Launch, PolicyFingerprint, PolicyIntegrity,
    PolicyIntegrityState, RiskLevel, SandboxCapabilities, ShellAuditEvent, ShellAuditKind,
    ShellAuditSink, ShellError, ShellOrigin, ShellRequest, ShellToolConfig, ShellToolProvider,
    TokioExecutor, UnavailableRebinder, evaluate,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_extension::{
    CallCtx, CancelToken, InstructionSnapshot, Limits, MemorySnapshot, SeamFuture, SkillSnapshot,
    ToolCall, ToolId, ToolProvider, ToolResult,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, Budget, PermissionRuleId, PresetId, PromptMode, PromptRole,
    SandboxMode, SessionId, Timestamp, ToolCallId, TurnContextId, TurnId, WorkspaceId,
    WorkspaceTrust,
};
use serde_json::Value;

/// A shell audit sink that keeps every event for inspection.
#[derive(Default)]
struct RecordingAudit {
    events: Mutex<Vec<ShellAuditEvent>>,
}

impl RecordingAudit {
    fn events(&self) -> Vec<ShellAuditEvent> {
        self.events
            .lock()
            .expect("the audit lock is not poisoned")
            .clone()
    }
}

impl ShellAuditSink for RecordingAudit {
    fn record(&self, event: ShellAuditEvent) {
        self.events
            .lock()
            .expect("the audit lock is not poisoned")
            .push(event);
    }
}

/// An executor that records calls and never runs a process.
struct CountingExecutor {
    calls: Arc<AtomicUsize>,
}

impl CommandExecutor for CountingExecutor {
    fn execute(
        &self,
        _request: ExecRequest,
        _cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, ShellError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(ShellError::Spawn {
                detail: "the test executor does not spawn".to_owned(),
            })
        })
    }

    fn spawn_session(
        &self,
        _request: ExecRequest,
        _cancel: CancelToken,
    ) -> SeamFuture<'_, Result<Box<dyn rsia_extension::SandboxProcess>, ShellError>> {
        Box::pin(async {
            Err(ShellError::Internal {
                detail: "test executor cannot spawn sessions".to_owned(),
            })
        })
    }
}

fn workspace(temp: &tempfile::TempDir) -> WorkspaceRoot {
    let path = temp.path().join("workspace");
    std::fs::create_dir_all(&path).expect("the test workspace is creatable");
    WorkspaceRoot {
        path,
        mode: RootMode::Rw,
        primary: true,
    }
}

fn config(
    root: &WorkspaceRoot,
    execution: ExecutionBackend,
    executor: Arc<dyn CommandExecutor>,
    audit: Arc<dyn ShellAuditSink>,
) -> ShellToolConfig {
    let mut policy =
        CommandPolicy::new(vec![root.path.clone()], vec![root.path.clone()], Vec::new());
    policy.capabilities = if execution == ExecutionBackend::Host {
        SandboxCapabilities::host()
    } else {
        SandboxCapabilities::enforced()
    };
    policy.execution = execution;
    policy.origin = ShellOrigin::Agent;
    policy.sandbox_mode = SandboxMode::WorkspaceWrite;
    ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy,
        cwd: root.path.clone(),
        executor,
        audit,
        redaction: default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
        roots: vec![root.clone()],
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: ShellOrigin::Agent,
        remember_git_session: true,
        execution,
        policy_integrity: None,
        spill_dir: None,
    }
}

fn call(provider: &ShellToolProvider, args: Value) -> ToolResult {
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let tool = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("shell.exec").expect("the shell id is valid"),
        args,
    );
    block_on(provider.invoke(tool, &ctx)).expect("the test call reaches the provider")
}

/// Polls one seam future to completion on a small current-thread runtime.
fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the test runtime builds")
        .block_on(future)
}

fn body(result: &ToolResult) -> Value {
    serde_json::from_str(&result.output).expect("a ToolFailure envelope is JSON")
}

#[test]
fn a_local_agent_turn_uses_the_host_backend() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let audit = Arc::new(RecordingAudit::default());
    let provider = ShellToolProvider::new(config(
        &root,
        ExecutionBackend::Host,
        Arc::new(HostExecutor::new(5_000, None)),
        Arc::clone(&audit) as Arc<dyn ShellAuditSink>,
    ));
    let result = call(
        &provider,
        serde_json::json!({"argv": ["printf", "hi"], "cwd": root.path.to_string_lossy()}),
    );
    assert!(!result.is_error, "{}", result.output);
    assert!(result.output.contains("hi"), "{}", result.output);
    let executed = audit
        .events()
        .into_iter()
        .find(|event| event.kind == ShellAuditKind::Executed)
        .expect("the host call is audited");
    assert_eq!(executed.backend, ExecutionBackend::Host);
    assert_eq!(executed.isolation, "none");
}

#[test]
fn a_host_shell_in_place_rewrite_appends_the_guidance() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let notes = root.path.join("notes.txt");
    std::fs::write(&notes, "a\n").expect("the workspace file is writable");
    let provider = ShellToolProvider::new(config(
        &root,
        ExecutionBackend::Host,
        Arc::new(HostExecutor::new(5_000, None)),
        Arc::new(RecordingAudit::default()),
    ));
    let result = call(
        &provider,
        serde_json::json!({
            "command": "sed -i.bak 's/a/b/' notes.txt",
            "cwd": root.path.to_string_lossy(),
        }),
    );
    assert!(!result.is_error, "{}", result.output);
    assert_eq!(
        std::fs::read_to_string(&notes).expect("the file remains readable"),
        "b\n"
    );
    assert!(
        result
            .output
            .contains(rsia_core::tools::shell::IN_PLACE_EDIT_GUIDANCE),
        "{}",
        result.output
    );
}

#[test]
fn a_channel_turn_does_not_get_the_host_backend() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let audit = Arc::new(RecordingAudit::default());
    let provider = ShellToolProvider::new(config(
        &root,
        ExecutionBackend::Process,
        Arc::new(TokioExecutor),
        Arc::clone(&audit) as Arc<dyn ShellAuditSink>,
    ));
    let result = call(
        &provider,
        serde_json::json!({"argv": ["printf", "hi"], "cwd": root.path.to_string_lossy()}),
    );
    assert!(!result.is_error, "{}", result.output);
    assert!(result.output.contains("hi"), "{}", result.output);
    let executed = audit
        .events()
        .into_iter()
        .find(|event| event.kind == ShellAuditKind::Executed)
        .expect("the process call is audited");
    assert_eq!(executed.backend, ExecutionBackend::Process);
    assert_eq!(executed.isolation, "process");
}

#[test]
fn a_source_refusal_reports_started_false() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let calls = Arc::new(AtomicUsize::new(0));
    let provider = ShellToolProvider::new(config(
        &root,
        ExecutionBackend::Host,
        Arc::new(CountingExecutor {
            calls: Arc::clone(&calls),
        }),
        Arc::new(RecordingAudit::default()),
    ));
    let result = call(
        &provider,
        serde_json::json!({"argv": ["sudo", "true"], "cwd": root.path.to_string_lossy()}),
    );
    assert!(result.is_error);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no process was started");
    let payload = body(&result);
    assert_eq!(payload["error"]["details"]["started"], false);
    assert_eq!(payload["error"]["details"]["level"], "deny");
}

#[test]
fn a_hardline_command_is_refused_on_host() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let provider = ShellToolProvider::new(config(
        &root,
        ExecutionBackend::Host,
        Arc::new(HostExecutor::new(5_000, None)),
        Arc::new(RecordingAudit::default()),
    ));
    let result = call(
        &provider,
        serde_json::json!({"argv": ["sudo", "true"], "cwd": root.path.to_string_lossy()}),
    );
    assert!(result.is_error);
    let payload = body(&result);
    let rules = payload["error"]["details"]["rule_ids"]
        .as_array()
        .expect("the refusal names its rules");
    assert!(
        rules.iter().any(|rule| rule
            .as_str()
            .is_some_and(|rule| rule.starts_with("shell.hardline"))),
        "{}",
        result.output
    );
}

#[test]
fn a_host_escalation_marks_the_declared_root_as_an_escalated_path_arg() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let outside = tempfile::tempdir().expect("an external directory");
    let outside = std::fs::canonicalize(outside.path()).expect("a canonical external directory");
    let mut policy =
        CommandPolicy::new(vec![root.path.clone()], vec![root.path.clone()], Vec::new());
    policy.capabilities = SandboxCapabilities::host();
    policy.execution = ExecutionBackend::Host;
    let request = ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: Some(vec!["python3".into(), "-c".into(), "print(1)".into()]),
        command: None,
        cwd: None,
        timeout_ms: None,
        escalate: Some(rsia_core::tools::shell::ShellEscalation {
            root: outside.display().to_string(),
            access: rsia_core::tools::shell::Access::Read,
        }),
        wait_for_previous: false,
    };
    let plan =
        evaluate(&request, &policy, &root.path, None).expect("the host backend accepts escalate");
    let declared: Vec<_> = plan.paths.iter().filter(|arg| arg.escalated).collect();
    assert_eq!(declared.len(), 1, "one declared root: {:?}", plan.paths);
    assert_eq!(declared[0].access, rsia_core::tools::shell::Access::Read);
    assert_eq!(declared[0].value, outside.display().to_string());
}

#[test]
fn a_host_shell_escalation_request_executes_on_the_host_without_isolation() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let outside = tempfile::tempdir().expect("an external directory");
    let audit = Arc::new(RecordingAudit::default());
    let provider = ShellToolProvider::new(config(
        &root,
        ExecutionBackend::Host,
        Arc::new(HostExecutor::new(5_000, None)),
        Arc::clone(&audit) as Arc<dyn ShellAuditSink>,
    ));
    let result = call(
        &provider,
        serde_json::json!({
            "argv": ["printf", "hi"],
            "cwd": root.path.to_string_lossy(),
            "escalate": {
                "root": outside.path().to_string_lossy(),
                "access": "read",
            },
        }),
    );
    assert!(!result.is_error, "{}", result.output);
    assert!(result.output.contains("hi"), "{}", result.output);
    // The old host refusal text must not come back through this path.
    assert!(!result.output.contains("there is no sandbox to escalate"));
    let executed = audit
        .events()
        .into_iter()
        .find(|event| event.kind == ShellAuditKind::Executed)
        .expect("the host escalation is audited");
    assert_eq!(executed.backend, ExecutionBackend::Host);
    assert_eq!(executed.isolation, "none");
}

#[test]
fn a_host_shell_hardline_command_renders_the_hardline_remediation() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let calls = Arc::new(AtomicUsize::new(0));
    let provider = ShellToolProvider::new(config(
        &root,
        ExecutionBackend::Host,
        Arc::new(CountingExecutor {
            calls: Arc::clone(&calls),
        }),
        Arc::new(RecordingAudit::default()),
    ));
    let result = call(
        &provider,
        serde_json::json!({"argv": ["sudo", "true"], "cwd": root.path.to_string_lossy()}),
    );
    assert!(result.is_error, "{}", result.output);
    let payload = body(&result);
    assert_eq!(payload["error"]["code"], "command_blocked");
    let rules = payload["error"]["details"]["rule_ids"]
        .as_array()
        .expect("the refusal names its rules");
    assert!(
        rules.iter().any(|rule| rule
            .as_str()
            .is_some_and(|rule| rule.starts_with("shell.hardline"))),
        "{}",
        result.output
    );
    let remediation = payload["error"]["remediation"]
        .as_str()
        .expect("the hardline sentence is present");
    for anchor in [
        "no approval can unlock",
        "outside the agent",
        "different command",
    ] {
        assert!(remediation.contains(anchor), "{anchor}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// A baseline checker that always reports one changed path.
struct ChangedBaseline;

impl PolicyIntegrity for ChangedBaseline {
    fn check(&self, _writable_roots: &[std::path::PathBuf]) -> PolicyIntegrityState {
        PolicyIntegrityState::Changed(vec![PolicyFingerprint {
            path: std::path::PathBuf::from("/data/config.toml"),
            digest: "00".to_owned(),
            size: 1,
            modified_ms: 1,
        }])
    }

    fn baseline_generation(&self) -> Option<u64> {
        Some(7)
    }
}

/// A baseline checker whose check cannot run.
struct UnavailableBaseline;

impl PolicyIntegrity for UnavailableBaseline {
    fn check(&self, _writable_roots: &[std::path::PathBuf]) -> PolicyIntegrityState {
        PolicyIntegrityState::Unavailable("the anchor record is not usable".to_owned())
    }

    fn baseline_generation(&self) -> Option<u64> {
        Some(2)
    }
}

/// A baseline checker that keeps the default `baseline_generation`.
struct BareBaseline;

impl PolicyIntegrity for BareBaseline {
    fn check(&self, _writable_roots: &[std::path::PathBuf]) -> PolicyIntegrityState {
        PolicyIntegrityState::Unchanged
    }
}

/// A baseline checker that reports the baseline unchanged with a generation.
struct GeneratedBaseline;

impl PolicyIntegrity for GeneratedBaseline {
    fn check(&self, _writable_roots: &[std::path::PathBuf]) -> PolicyIntegrityState {
        PolicyIntegrityState::Unchanged
    }

    fn baseline_generation(&self) -> Option<u64> {
        Some(3)
    }
}

fn host_config(
    root: &WorkspaceRoot,
    calls: &Arc<AtomicUsize>,
    audit: &Arc<RecordingAudit>,
) -> rsia_core::tools::shell::ShellToolConfig {
    let mut shell = config(
        root,
        ExecutionBackend::Host,
        Arc::new(CountingExecutor {
            calls: Arc::clone(calls),
        }),
        Arc::clone(audit) as Arc<dyn ShellAuditSink>,
    );
    shell.policy_integrity = None;
    shell
}

#[test]
fn a_changed_policy_baseline_fails_the_next_agent_call_closed() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let calls = Arc::new(AtomicUsize::new(0));
    let audit = Arc::new(RecordingAudit::default());
    let mut shell = host_config(&root, &calls, &audit);
    shell.policy_integrity = Some(Arc::new(ChangedBaseline));
    let provider = ShellToolProvider::new(shell);
    let result = call(
        &provider,
        serde_json::json!({"argv": ["printf", "hi"], "cwd": root.path.to_string_lossy()}),
    );
    assert!(result.is_error);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "nothing was started");
    let payload = body(&result);
    assert_eq!(payload["error"]["details"]["reason"], "policy_changed");
    assert_eq!(payload["error"]["details"]["started"], false);
    assert_eq!(
        payload["error"]["details"]["paths"],
        serde_json::json!(["/data/config.toml"])
    );
    assert_eq!(payload["error"]["details"]["unavailable"], false);
}

#[test]
fn a_changed_policy_baseline_lists_paths_and_points_at_confirm() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let calls = Arc::new(AtomicUsize::new(0));
    let audit = Arc::new(RecordingAudit::default());
    let mut shell = host_config(&root, &calls, &audit);
    shell.policy_integrity = Some(Arc::new(ChangedBaseline));
    let provider = ShellToolProvider::new(shell);
    let result = call(
        &provider,
        serde_json::json!({"argv": ["printf", "hi"], "cwd": root.path.to_string_lossy()}),
    );
    let payload = body(&result);
    assert_eq!(payload["error"]["code"], "forbidden");
    assert_eq!(
        payload["error"]["message"],
        "policy files changed since the last confirmed baseline"
    );
    let remediation = payload["error"]["remediation"]
        .as_str()
        .expect("a remediation sentence");
    assert!(
        remediation.contains("rsia permissions confirm"),
        "{remediation}"
    );
    assert!(remediation.contains("restore them"), "{remediation}");

    let event = audit
        .events()
        .into_iter()
        .find(|event| event.kind == ShellAuditKind::PolicyChanged)
        .expect("the policy change is audited");
    assert_eq!(event.rule_ids, vec!["shell.policy.changed".to_owned()]);
    assert_eq!(event.policy_writes, vec!["/data/config.toml".to_owned()]);
    assert_eq!(event.policy_baseline_gen, Some(7));
}

#[test]
fn an_unavailable_policy_baseline_is_reported_apart_from_a_change() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let calls = Arc::new(AtomicUsize::new(0));
    let audit = Arc::new(RecordingAudit::default());
    let mut shell = host_config(&root, &calls, &audit);
    shell.policy_integrity = Some(Arc::new(UnavailableBaseline));
    let provider = ShellToolProvider::new(shell);
    let result = call(
        &provider,
        serde_json::json!({"argv": ["printf", "hi"], "cwd": root.path.to_string_lossy()}),
    );
    assert!(result.is_error);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let payload = body(&result);
    assert_eq!(payload["error"]["code"], "forbidden");
    assert_eq!(payload["error"]["details"]["reason"], "policy_changed");
    assert_eq!(payload["error"]["details"]["started"], false);
    assert_eq!(payload["error"]["details"]["unavailable"], true);
    assert_eq!(payload["error"]["details"]["paths"], serde_json::json!([]));
    let message = payload["error"]["message"].as_str().expect("a message");
    assert!(
        message.starts_with("policy files could not be checked: "),
        "{message}"
    );
    assert!(
        message.contains("the anchor record is not usable"),
        "{message}"
    );
    assert_eq!(
        payload["error"]["remediation"],
        "Report the policy check failure to the operator; do not retry."
    );
}

#[test]
fn an_unavailable_policy_baseline_audits_the_unavailable_rule_id() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let calls = Arc::new(AtomicUsize::new(0));
    let audit = Arc::new(RecordingAudit::default());
    let mut shell = host_config(&root, &calls, &audit);
    shell.policy_integrity = Some(Arc::new(UnavailableBaseline));
    let provider = ShellToolProvider::new(shell);
    let _ = call(
        &provider,
        serde_json::json!({"argv": ["printf", "hi"], "cwd": root.path.to_string_lossy()}),
    );
    let event = audit
        .events()
        .into_iter()
        .find(|event| event.kind == ShellAuditKind::PolicyChanged)
        .expect("the unavailable check is audited");
    assert_eq!(event.rule_ids, vec!["shell.policy.unavailable".to_owned()]);
    assert!(event.policy_writes.is_empty(), "{:?}", event.policy_writes);
    assert_eq!(event.policy_baseline_gen, Some(2));
}

#[test]
fn the_audit_event_carries_the_policy_baseline_generation() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let calls = Arc::new(AtomicUsize::new(0));
    let audit = Arc::new(RecordingAudit::default());
    let mut shell = host_config(&root, &calls, &audit);
    shell.policy_integrity = Some(Arc::new(GeneratedBaseline));
    let provider = ShellToolProvider::new(shell);
    let _ = call(
        &provider,
        serde_json::json!({"argv": ["printf", "hi"], "cwd": root.path.to_string_lossy()}),
    );
    let executed = audit
        .events()
        .into_iter()
        .find(|event| event.kind == ShellAuditKind::Executed)
        .expect("the execution is audited");
    assert_eq!(executed.policy_baseline_gen, Some(3));

    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let calls = Arc::new(AtomicUsize::new(0));
    let audit = Arc::new(RecordingAudit::default());
    let mut shell = host_config(&root, &calls, &audit);
    shell.policy_integrity = Some(Arc::new(BareBaseline));
    let provider = ShellToolProvider::new(shell);
    let _ = call(
        &provider,
        serde_json::json!({"argv": ["printf", "hi"], "cwd": root.path.to_string_lossy()}),
    );
    let bare = audit
        .events()
        .into_iter()
        .find(|event| event.kind == ShellAuditKind::Executed)
        .expect("the execution is audited");
    assert_eq!(bare.policy_baseline_gen, None);
}

#[test]
fn the_host_audit_never_claims_a_sandbox() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let audit = Arc::new(RecordingAudit::default());
    let provider = ShellToolProvider::new(config(
        &root,
        ExecutionBackend::Host,
        Arc::new(HostExecutor::new(5_000, None)),
        Arc::clone(&audit) as Arc<dyn ShellAuditSink>,
    ));
    let result = call(
        &provider,
        serde_json::json!({"argv": ["printf", "hi"], "cwd": root.path.to_string_lossy()}),
    );
    assert!(!result.is_error, "{}", result.output);
    let events = audit.events();
    let executed = events
        .iter()
        .find(|event| event.kind == ShellAuditKind::Executed)
        .expect("the host call is audited");
    assert_eq!(executed.origin, ShellOrigin::Agent);
    assert_eq!(executed.backend, ExecutionBackend::Host);
    assert_eq!(executed.isolation, "none");
    assert!(executed.started);
    assert_eq!(executed.group_kill, GroupKill::Ok);
}

#[test]
fn the_host_outcome_text_carries_no_structured_fields() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let provider = ShellToolProvider::new(config(
        &root,
        ExecutionBackend::Host,
        Arc::new(HostExecutor::new(5_000, None)),
        Arc::new(RecordingAudit::default()),
    ));
    let result = call(
        &provider,
        serde_json::json!({"argv": ["printf", "hi"], "cwd": root.path.to_string_lossy()}),
    );
    assert!(!result.is_error, "{}", result.output);
    assert!(result.output.contains("hi"), "{}", result.output);
    for field in ["backend", "isolation", "exit_code", "risk"] {
        assert!(
            !result.output.contains(field),
            "{field} leaked into {}",
            result.output
        );
    }
    assert!(!result.output.starts_with('{'), "{}", result.output);
}

#[test]
fn a_safe_posix_shell_payload_executes_on_host_without_approval() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let audit = Arc::new(RecordingAudit::default());
    let cfg = config(
        &root,
        ExecutionBackend::Host,
        Arc::new(HostExecutor::new(5_000, None)),
        Arc::clone(&audit) as Arc<dyn ShellAuditSink>,
    );
    std::fs::write(root.path.join("notes.txt"), "alpha\nbeta\ngamma\n")
        .expect("the in-workspace file is writable");

    let argv_request = ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: Some(vec!["sh".into(), "-c".into(), "wc notes.txt".into()]),
        command: None,
        cwd: Some(root.path.to_string_lossy().into_owned()),
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
    };
    let argv_plan = evaluate(&argv_request, &cfg.policy, &root.path, None)
        .expect("the argv shell read evaluates");
    assert_eq!(argv_plan.verdict.level, RiskLevel::Safe);
    assert_eq!(
        argv_plan.launch,
        Launch::Argv(vec!["sh".into(), "-c".into(), "wc notes.txt".into()])
    );

    let command_request = ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: None,
        command: Some("sh -lc 'cat notes.txt'".into()),
        cwd: Some(root.path.to_string_lossy().into_owned()),
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
    };
    let command_plan = evaluate(&command_request, &cfg.policy, &root.path, None)
        .expect("the command-form shell read evaluates");
    assert_eq!(command_plan.verdict.level, RiskLevel::Safe);
    assert_eq!(
        command_plan.launch,
        Launch::Shell {
            shell: rsia_core::tools::shell::default_shell(),
            command: "sh -lc 'cat notes.txt'".into(),
        }
    );

    let provider = ShellToolProvider::new(cfg);

    let wc_result = call(
        &provider,
        serde_json::json!({
            "argv": ["sh", "-c", "wc notes.txt"],
            "cwd": root.path.to_string_lossy(),
        }),
    );
    assert!(!wc_result.is_error, "{}", wc_result.output);
    assert!(wc_result.output.contains("3"), "{}", wc_result.output);
    assert!(
        wc_result.output.contains("notes.txt"),
        "{}",
        wc_result.output
    );

    let cat_result = call(
        &provider,
        serde_json::json!({
            "command": "sh -lc 'cat notes.txt'",
            "cwd": root.path.to_string_lossy(),
        }),
    );
    assert!(!cat_result.is_error, "{}", cat_result.output);
    assert!(
        cat_result.output.contains("alpha\nbeta\ngamma\n"),
        "{}",
        cat_result.output
    );

    let events = audit.events();
    let executed: Vec<_> = events
        .iter()
        .filter(|event| event.kind == ShellAuditKind::Executed)
        .collect();
    assert_eq!(executed.len(), 2, "{events:?}");
    for event in executed {
        assert_eq!(event.origin, ShellOrigin::Agent);
        assert_eq!(event.backend, ExecutionBackend::Host);
        assert_eq!(event.isolation, "none");
        assert_eq!(event.approval, ApprovalDisclosure::NotRequired);
        assert_eq!(event.level, RiskLevel::Safe);
        assert!(
            !event
                .rule_ids
                .iter()
                .any(|id| id == "shell.risk.interpreter")
        );
        assert!(event.started);
        assert_eq!(event.group_kill, GroupKill::Ok);
    }
}

fn test_turn_context() -> Arc<TurnContext> {
    let blob = || {
        BlobRef::parse("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
            .expect("the empty digest is a valid blob ref")
    };
    build_turn_context(TurnContextInput {
        id: TurnContextId::new(),
        session_id: SessionId::new(),
        turn_id: TurnId::new(),
        session: SessionBinding {
            agent_id: AgentId::parse("agent-a").expect("a static agent id"),
            workspace_id: WorkspaceId::parse("workspace-a").expect("a static workspace id"),
            workspace_generation: 1,
            preset_id: PresetId::new(),
            preset_generation: 1,
            preset_prompt_hash: blob(),
            security_profile: None,
        },
        cwd: "/work".to_owned(),
        provider: "test".to_owned(),
        model: "scripted".to_owned(),
        reasoning_effort: None,
        model_limits: ModelLimits::from_config(128_000, 4_096),
        effective_capabilities: EffectiveCapabilities::default(),
        model_calibration: Arc::new(ModelCalibrationCell::detached(ModelCalibration::default())),
        catalog_status: CatalogStatus::NotConfigured,
        prefix_tracker: Arc::new(PrefixTracker::detached()),
        prefix_route: "test|scripted".into(),
        wire_format: ReasoningFormat::OpenRouter,
        sandbox_mode: SandboxMode::WorkspaceWrite,
        workspace_trust: WorkspaceTrust::Trusted,
        local_operator: true,
        sandbox_facts: None,
        approval_policy: ApprovalPolicy::Ask,
        permission_preset: "standard".to_owned(),
        config_generation: 1,
        prompt_update: PromptUpdate::InPlace,
        prompt_mode: PromptMode::Composed,
        prompt_role: PromptRole::Parent,
        tools: Vec::new(),
        provider_config_digest: ProviderConfigDigest {
            compat: blob(),
            reasoning: blob(),
            timeouts: blob(),
            retry: blob(),
        },
        instructions: Arc::new(InstructionSnapshot {
            files: Vec::new(),
            skipped: Vec::new(),
        }),
        skills: Arc::new(SkillSnapshot {
            entries: Vec::new(),
            skipped: Vec::new(),
            include_global: false,
        }),
        memory: Arc::new(MemorySnapshot::default()),
        user: None,
        memory_scope: None,
        group_backlog: Vec::new(),
        group_paths: None,
        group_scope: None,
        runtime: RuntimeFacts {
            date: "2026-11-04".to_owned(),
            timezone: "UTC".to_owned(),
            platform: "test".to_owned(),
            version: "0.1.0".to_owned(),
            roots: Vec::new(),
        },
        context_budget: ContextBudget::default(),
        budget_limits: Budget::default(),
        plan_mode: false,
        route: None,
        created_at: Timestamp::from_millis(0),
    })
    .expect("the test turn context builds")
    .context
}

#[test]
fn d01_a_host_compound_command_runs_through_bash() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let audit = Arc::new(RecordingAudit::default());
    let cfg = config(
        &root,
        ExecutionBackend::Host,
        Arc::new(HostExecutor::new(5_000, None)),
        Arc::clone(&audit) as Arc<dyn ShellAuditSink>,
    );
    let request = ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: None,
        command: Some("echo a | tr a b".into()),
        cwd: Some(root.path.to_string_lossy().into_owned()),
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
    };
    let plan = evaluate(&request, &cfg.policy, &root.path, None).expect("the command evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    let provider = ShellToolProvider::new(cfg);
    let piped = call(
        &provider,
        serde_json::json!({
            "command": "echo a | tr a b",
            "cwd": root.path.to_string_lossy(),
        }),
    );
    assert!(!piped.is_error, "{}", piped.output);
    assert!(piped.output.contains("b\n"), "{}", piped.output);

    let redirect = call(
        &provider,
        serde_json::json!({
            "command": "echo hi > out.txt",
            "cwd": root.path.to_string_lossy(),
        }),
    );
    assert!(!redirect.is_error, "{}", redirect.output);
    assert_eq!(
        std::fs::read_to_string(root.path.join("out.txt")).expect("the redirect wrote its file"),
        "hi\n"
    );
    let executed = audit
        .events()
        .into_iter()
        .filter(|event| event.kind == ShellAuditKind::Executed)
        .count();
    assert_eq!(executed, 2);
}

#[test]
fn d02_the_host_environment_drops_bash_startup_keys() {
    // The host environment filter reaches a real host child: the startup
    // keys in the test process are absent, so `BASH_ENV` and `IFS` are at
    // their bash defaults and no exported function exists.
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let provider = ShellToolProvider::new(config(
        &root,
        ExecutionBackend::Host,
        Arc::new(HostExecutor::new(5_000, None)),
        Arc::new(RecordingAudit::default()),
    ));
    let bash_env = call(
        &provider,
        serde_json::json!({
            "command": "printf '%s' \"${BASH_ENV:-empty}\"",
            "cwd": root.path.to_string_lossy(),
        }),
    );
    assert!(!bash_env.is_error, "{}", bash_env.output);
    assert!(bash_env.output.contains("empty"), "{}", bash_env.output);
    let ifs = call(
        &provider,
        serde_json::json!({
            "command": "printf '%s' \"${IFS:-empty}\"",
            "cwd": root.path.to_string_lossy(),
        }),
    );
    assert!(!ifs.is_error, "{}", ifs.output);
    assert!(!ifs.output.contains(':'), "{}", ifs.output);
    let func = call(
        &provider,
        serde_json::json!({
            "command": "type rsia_hidden >/dev/null 2>&1 && printf present || printf absent",
            "cwd": root.path.to_string_lossy(),
        }),
    );
    assert!(!func.is_error, "{}", func.output);
    assert!(func.output.contains("absent"), "{}", func.output);
}

#[test]
fn d03_inline_assignments_and_hardline_words_are_blocked_in_the_daemon_path() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let audit = Arc::new(RecordingAudit::default());
    let provider = ShellToolProvider::new(config(
        &root,
        ExecutionBackend::Host,
        Arc::new(HostExecutor::new(5_000, None)),
        Arc::clone(&audit) as Arc<dyn ShellAuditSink>,
    ));
    for (command, rule) in [
        ("BASH_ENV=/tmp/x echo hi", "shell.hardline.env_assignment"),
        ("then rm -rf /", "shell.hardline.root_remove"),
    ] {
        let result = call(
            &provider,
            serde_json::json!({"command": command, "cwd": root.path.to_string_lossy()}),
        );
        assert!(result.is_error, "{command}: {}", result.output);
        let payload = body(&result);
        assert_eq!(payload["error"]["code"], "command_blocked", "{command}");
        let rules = payload["error"]["details"]["rule_ids"]
            .as_array()
            .expect("blocked verdict names rules");
        assert!(
            rules.iter().any(|id| id.as_str() == Some(rule)),
            "{command}: {}",
            result.output
        );
    }
    let events = audit.events();
    assert!(
        events
            .iter()
            .all(|event| event.kind == ShellAuditKind::Blocked),
        "{events:?}"
    );
}

#[test]
fn d04_a_stored_command_prefix_rule_matches_single_segment_shell_launches() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let cfg = config(
        &root,
        ExecutionBackend::Host,
        Arc::new(HostExecutor::new(5_000, None)),
        Arc::new(RecordingAudit::default()),
    );
    let hook = ShellPolicyHook::from_config(&cfg);
    let context = test_turn_context();
    let rule = PermissionRule {
        id: PermissionRuleId::new(),
        effect: PermissionEffect::Allow,
        matcher: PermissionMatcher::CommandPrefix {
            argv: vec!["echo".into(), "hi".into()],
        },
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
    let tool = ToolId::new("shell.exec").expect("a static tool id");

    let single_call = ToolCall::new(
        ToolCallId::new(),
        tool.clone(),
        serde_json::json!({"command": "echo hi", "cwd": root.path.to_string_lossy()}),
    );
    let single: ApprovalContext = hook.approval_context(&single_call, &context);
    assert_eq!(
        single.command,
        Some(vec!["echo".to_owned(), "hi".to_owned()])
    );
    let single_facts = PermissionFacts {
        tool_id: &tool,
        approval_policy: ApprovalPolicy::Ask,
        always_ask: false,
        always_exempt: false,
        hook: &single,
        command: single.command.as_deref(),
        paths: &[],
        force_write: false,
        risk_kinds: &[],
        session_grants: &[],
        workspace_roots: &[],
        require_all_targets: false,
        full_disk_read: false,
    };
    assert!(matches!(
        evaluate_permission(&single_facts, &snapshot, PermissionDefaults::default()),
        PermissionDecision::AllowRule(id) if id == rule.id
    ));

    let multi_call = ToolCall::new(
        ToolCallId::new(),
        tool.clone(),
        serde_json::json!({
            "command": "echo hi; definitely-unknown",
            "cwd": root.path.to_string_lossy()
        }),
    );
    let multi = hook.approval_context(&multi_call, &context);
    assert!(multi.command.is_none());
    assert!(matches!(multi.need, ApprovalNeed::Required { .. }));
    let multi_facts = PermissionFacts {
        hook: &multi,
        command: multi.command.as_deref(),
        ..single_facts
    };
    assert!(!matches!(
        evaluate_permission(&multi_facts, &snapshot, PermissionDefaults::default()),
        PermissionDecision::AllowRule(_) | PermissionDecision::AllowSession(_)
    ));
}
