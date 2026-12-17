#![allow(dead_code, unused_imports)]
//! The host backend boundary for `shell.exec` (spec 268).
//!
//! The turn-level choice between host and process lives in
//! `turn/tooling.rs`; these tests pin what each backend reports once chosen:
//! the success payload, the refusal payload, the escalation rule, and the
//! audit line.

use rsia_protocol::RootMode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::process::lifecycle::GroupKill;
use rsia_core::tools::output::default_policy;
use rsia_core::tools::shell::{
    ApprovalDisclosure, CommandCapture, CommandExecutor, CommandPolicy, ExecRequest,
    ExecutionBackend, HostExecutor, Launch, PolicyFingerprint, PolicyIntegrity,
    PolicyIntegrityState, RiskLevel, SandboxCapabilities, ShellAuditEvent, ShellAuditKind,
    ShellAuditSink, ShellError, ShellOrigin, ShellRequest, ShellToolConfig, ShellToolProvider,
    TokioExecutor, UnavailableRebinder, evaluate,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_extension::{
    CallCtx, CancelToken, Limits, SeamFuture, ToolCall, ToolId, ToolProvider, ToolResult,
};
use rsia_protocol::{SandboxMode, ToolCallId};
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
        execution,
        policy_integrity: None,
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
    serde_json::from_str(&result.output).expect("the shell result is JSON")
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
        audit,
    ));
    let result = call(
        &provider,
        serde_json::json!({"argv": ["printf", "hi"], "cwd": root.path.to_string_lossy()}),
    );
    assert!(!result.is_error, "{}", result.output);
    let payload = body(&result);
    assert_eq!(payload["backend"], "host");
    assert_eq!(payload["isolation"], "none");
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
        audit,
    ));
    let result = call(
        &provider,
        serde_json::json!({"argv": ["printf", "hi"], "cwd": root.path.to_string_lossy()}),
    );
    assert!(!result.is_error, "{}", result.output);
    let payload = body(&result);
    assert_eq!(payload["backend"], "process");
    assert_eq!(payload["isolation"], "process");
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
fn an_escalation_is_refused_on_host() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let outside = tempfile::tempdir().expect("an external directory");
    let mut policy =
        CommandPolicy::new(vec![root.path.clone()], vec![root.path.clone()], Vec::new());
    policy.capabilities = SandboxCapabilities::host();
    policy.execution = ExecutionBackend::Host;
    let request = ShellRequest {
        argv: Some(vec!["python3".into(), "-c".into(), "print(1)".into()]),
        command: None,
        cwd: None,
        timeout_ms: None,
        escalate: Some(rsia_core::tools::shell::ShellEscalation {
            root: outside.path().to_string_lossy().into_owned(),
            access: rsia_core::tools::shell::Access::Read,
        }),
    };
    let error = evaluate(&request, &policy, &root.path, None)
        .expect_err("the host backend has no roots to escalate");
    assert!(
        matches!(&error, ShellError::Forbidden { message } if message == "there is no sandbox to escalate"),
        "{error:?}"
    );
}

/// A baseline checker that always reports one changed path.
struct ChangedBaseline;

impl PolicyIntegrity for ChangedBaseline {
    fn check(&self) -> PolicyIntegrityState {
        PolicyIntegrityState::Changed(vec![PolicyFingerprint {
            path: std::path::PathBuf::from("/data/config.toml"),
            digest: "00".to_owned(),
            size: 1,
            modified_ms: 1,
        }])
    }
}

#[test]
fn a_changed_policy_baseline_fails_the_next_agent_call_closed() {
    let temp = tempfile::tempdir().expect("a temp directory");
    let root = workspace(&temp);
    let calls = Arc::new(AtomicUsize::new(0));
    let mut shell = config(
        &root,
        ExecutionBackend::Host,
        Arc::new(CountingExecutor {
            calls: Arc::clone(&calls),
        }),
        Arc::new(RecordingAudit::default()),
    );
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
fn the_host_outcome_reports_the_backend_it_used() {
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
        serde_json::json!({"argv": ["true"], "cwd": root.path.to_string_lossy()}),
    );
    assert!(!result.is_error);
    let payload = body(&result);
    assert_eq!(payload["backend"], "host");
    assert_eq!(payload["isolation"], "none");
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
        argv: Some(vec!["sh".into(), "-c".into(), "wc notes.txt".into()]),
        command: None,
        cwd: Some(root.path.to_string_lossy().into_owned()),
        timeout_ms: None,
        escalate: None,
    };
    let argv_plan = evaluate(&argv_request, &cfg.policy, &root.path, None)
        .expect("the argv shell read evaluates");
    assert_eq!(argv_plan.verdict.level, RiskLevel::Safe);
    assert_eq!(
        argv_plan.launch,
        Launch::Argv(vec!["sh".into(), "-c".into(), "wc notes.txt".into()])
    );

    let command_request = ShellRequest {
        argv: None,
        command: Some("sh -lc 'cat notes.txt'".into()),
        cwd: Some(root.path.to_string_lossy().into_owned()),
        timeout_ms: None,
        escalate: None,
    };
    let command_plan = evaluate(&command_request, &cfg.policy, &root.path, None)
        .expect("the command-form shell read evaluates");
    assert_eq!(command_plan.verdict.level, RiskLevel::Safe);
    assert_eq!(
        command_plan.launch,
        Launch::Argv(vec!["sh".into(), "-lc".into(), "cat notes.txt".into()])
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
    let wc_payload = body(&wc_result);
    assert_eq!(wc_payload["backend"], "host");
    assert_eq!(wc_payload["isolation"], "none");
    let wc_output = wc_payload["output"]
        .as_str()
        .expect("wc output is a string");
    assert!(wc_output.contains("3"), "{wc_output:?}");
    assert!(wc_output.contains("notes.txt"), "{wc_output:?}");

    let cat_result = call(
        &provider,
        serde_json::json!({
            "command": "sh -lc 'cat notes.txt'",
            "cwd": root.path.to_string_lossy(),
        }),
    );
    assert!(!cat_result.is_error, "{}", cat_result.output);
    let cat_payload = body(&cat_result);
    assert_eq!(cat_payload["backend"], "host");
    assert_eq!(cat_payload["isolation"], "none");
    let cat_output = cat_payload["output"]
        .as_str()
        .expect("cat output is a string");
    assert!(
        cat_output.contains("alpha\nbeta\ngamma\n"),
        "{cat_output:?}"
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
