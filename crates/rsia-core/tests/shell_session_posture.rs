//! The session posture guard and the sandbox denial diagnostics of
//! `shell.session` (spec 52.14).

#![allow(dead_code, unused_imports)]
mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_core::sandbox::writable::EffectiveWritableRoots;
use rsia_core::tools::shell::session::posture::{covers, refuses};
use rsia_core::tools::shell::session::{
    OutputSlice, SessionError, SessionHandle, SessionOutcome, SessionStatus, ShellSessionProvider,
    render_session_outcome,
};
use rsia_core::tools::shell::tool::PROXY_DENIAL_NOTICE;
use rsia_core::tools::shell::{
    CommandCapture, CommandExecutor, CommandPolicy, DenialReason, ESCALATE_GUIDANCE, ExecRequest,
    ExecutionBackend, HostExecutor, NetworkBoundary, SANDBOX_DENIAL_NOTICE, SIGTERM_GRACE_MS,
    SandboxCapabilities, SessionDenialFacts, ShellError,
};
use rsia_extension::{CancelToken, SandboxProcess, SeamFuture, ToolCall, ToolId};
use rsia_protocol::{ErrorCode, SandboxMode, Timestamp, ToolCallId};
use serde_json::json;
use support::session::{Call, manager, policy, spawn};

/// Sentence J, the session-path `next` (spec 52.14 §3 rule 3, D8).
const SENTENCE_J: &str = "To widen the sandbox, close this session and resend the command \
with shell.exec and escalate; the retry asks the user for approval.";
/// Sentence C, the cannot-widen `next` (spec 52.12).
const SENTENCE_C: &str = "This cannot be widened for this call. Use a narrower command inside \
what is allowed, or stop and tell the user what you need and why.";
/// The unverified path hint prefix (spec 288).
const HINT_PREFIX: &str = "Suspected denied path from stderr (unverified): ";

/// Real directories, canonicalized because the writable snapshot resolves
/// its roots; on macOS `/var` is a symlink to `/private/var`.
struct Roots {
    _temp: tempfile::TempDir,
    ws: PathBuf,
    cache: PathBuf,
    extra: PathBuf,
    data: PathBuf,
}

fn roots() -> Roots {
    let temp = tempfile::tempdir().expect("tempdir");
    // `tempfile` hands back the lexical temp path (`/var/...` on macOS), while
    // the writable snapshot stores the canonical root (`/private/var/...`).
    let temp_path = temp.path().canonicalize().expect("canonical temp");
    let ws = temp_path.join("ws");
    let cache = ws.join("cache");
    let extra = temp_path.join("extra");
    let data = temp_path.join("data");
    for dir in [&ws, &cache, &extra, &data] {
        std::fs::create_dir_all(dir).expect("dir");
    }
    Roots {
        _temp: temp,
        ws,
        cache,
        extra,
        data,
    }
}

fn base(read: &[&Path], write: &[&Path], read_only: &[&Path]) -> CommandPolicy {
    let mut policy = CommandPolicy::new(
        read.iter().map(|path| path.to_path_buf()).collect(),
        write.iter().map(|path| path.to_path_buf()).collect(),
        read_only.iter().map(|path| path.to_path_buf()).collect(),
    );
    policy.capabilities = SandboxCapabilities::enforced();
    policy.sandbox_mode = SandboxMode::WorkspaceWrite;
    policy.execution = ExecutionBackend::Process;
    policy
}

#[test]
fn sandbox_modes_order_from_read_only_to_danger_full_access() {
    assert!(SandboxMode::ReadOnly < SandboxMode::WorkspaceWrite);
    assert!(SandboxMode::WorkspaceWrite < SandboxMode::DangerFullAccess);
    assert!(SandboxMode::ReadOnly < SandboxMode::DangerFullAccess);
}

#[test]
fn network_boundaries_order_from_isolated_to_unavailable() {
    assert!(NetworkBoundary::Isolated < NetworkBoundary::Allowlisted);
    assert!(NetworkBoundary::Allowlisted < NetworkBoundary::Open);
    assert!(NetworkBoundary::Open < NetworkBoundary::Unavailable);
}

#[test]
fn the_host_backend_ranks_wider_than_the_process_backend() {
    assert!(ExecutionBackend::Host.rank() > ExecutionBackend::Process.rank());
}

#[test]
fn the_mode_and_network_order_match_the_wire_names() {
    for (mode, wire) in [
        (SandboxMode::ReadOnly, "read_only"),
        (SandboxMode::WorkspaceWrite, "workspace_write"),
        (SandboxMode::DangerFullAccess, "danger_full_access"),
    ] {
        assert_eq!(mode.as_str(), wire);
        assert_eq!(SandboxMode::parse(wire), Some(mode));
    }
    assert_eq!(NetworkBoundary::Isolated as u8, 0);
    assert_eq!(NetworkBoundary::Unavailable as u8, 3);
}

#[test]
fn a_mode_downgrade_narrows_and_a_mode_widening_does_not() {
    let roots = roots();
    let started = base(&[&roots.ws], &[&roots.ws], &[]);
    assert!(covers(&started, &started));

    let mut tighter = started.clone();
    tighter.sandbox_mode = SandboxMode::ReadOnly;
    assert!(!covers(&started, &tighter));

    let mut wider = started.clone();
    wider.sandbox_mode = SandboxMode::DangerFullAccess;
    assert!(covers(&started, &wider));
}

#[test]
fn a_narrower_backend_or_capability_narrows_and_a_wider_one_does_not() {
    let roots = roots();
    let started = base(&[&roots.ws], &[&roots.ws], &[]);

    // The host backend is wider than the process backend, not narrower.
    let mut host = started.clone();
    host.execution = ExecutionBackend::Host;
    assert!(covers(&started, &host));
    let mut from_host = started.clone();
    from_host.execution = ExecutionBackend::Host;
    let mut to_process = from_host.clone();
    to_process.execution = ExecutionBackend::Process;
    assert!(!covers(&from_host, &to_process));

    // `files: false` is wider than `files: true`.
    let mut no_files = started.clone();
    no_files.capabilities = SandboxCapabilities::danger_full_access();
    assert!(covers(&started, &no_files));
    assert!(!covers(&no_files, &started));

    // The network order: narrower refuses, wider passes.
    let mut allowlisted = started.clone();
    allowlisted.capabilities = SandboxCapabilities::files_only_proxy();
    let mut isolated = started.clone();
    isolated.capabilities = SandboxCapabilities::enforced();
    assert!(!covers(&allowlisted, &isolated));
    assert!(covers(&isolated, &allowlisted));
    let mut open = started.clone();
    open.capabilities = SandboxCapabilities::files_only_allow();
    let mut unavailable = started.clone();
    unavailable.capabilities = SandboxCapabilities::unavailable();
    assert!(covers(&open, &unavailable));
    assert!(!covers(&unavailable, &open));
}

#[test]
fn a_removed_or_narrowed_read_root_narrows_and_a_new_one_does_not() {
    let roots = roots();
    let started = base(&[&roots.ws, &roots.data], &[&roots.ws], &[]);

    let mut less = started.clone();
    less.read_roots = vec![roots.ws.clone()];
    assert!(!covers(&started, &less));

    let mut more = started.clone();
    more.read_roots.push(roots.extra.clone());
    assert!(covers(&started, &more));

    let mut narrower_choice = started.clone();
    narrower_choice.read_roots = vec![roots.ws.join("sub")];
    assert!(!covers(&started, &narrower_choice));
}

#[test]
fn a_removed_or_narrowed_write_root_narrows_and_a_new_one_does_not() {
    let roots = roots();
    let started = base(&[&roots.ws], &[&roots.ws, &roots.extra], &[]);

    let mut less = started.clone();
    less.writable = EffectiveWritableRoots::resolve(&[], started.sandbox_mode, &[], &[], None);
    assert!(!covers(&started, &less));

    let mut more = started.clone();
    more.writable = started
        .writable
        .clone()
        .for_backend(rsia_core::sandbox::SandboxBackend::Seatbelt, &roots.data);
    assert!(covers(&started, &more));

    // Replacing a start root by its own subdirectory narrows it.
    let nested = base(&[&roots.ws], &[&roots.cache], &[]);
    let started_ws = base(&[&roots.ws], &[&roots.ws], &[]);
    assert!(!covers(&started_ws, &nested));
}

#[test]
fn a_read_only_root_added_inside_a_start_writable_root_narrows() {
    let roots = roots();
    let started = base(&[&roots.ws], &[&roots.ws], &[]);

    let mut masked = started.clone();
    masked.read_only_roots = vec![roots.cache.clone()];
    assert!(!covers(&started, &masked));

    // A start read-only root that is kept, removed, or turned writable passes.
    let mut started_ro = started.clone();
    started_ro.read_only_roots = vec![roots.cache.clone()];
    assert!(covers(&started_ro, &started_ro));
    let mut removed = started_ro.clone();
    removed.read_only_roots.clear();
    assert!(covers(&started_ro, &removed));
    let mut outside = started.clone();
    outside.read_only_roots = vec![roots.data.clone()];
    assert!(covers(&started, &outside));
}

#[test]
fn the_ignored_fields_do_not_narrow() {
    let roots = roots();
    let started = base(&[&roots.ws], &[&roots.ws], &[]);
    let mut current = started.clone();
    current.read_allow.push(roots.data.clone());
    current.forbidden_commands.push("rm".to_owned());
    current.allowed_commands.push("ls".to_owned());
    current.write_approval = rsia_core::tools::shell::WriteApproval::All;
    current.workspace_only = false;
    current.temp_roots.push(roots.extra.clone());
    current.private_temp = Some(roots.extra.clone());
    current.env_model = rsia_core::tools::shell::EnvModel::Inherit;
    current.max_command_bytes = 1;
    assert!(covers(&started, &current));
}

#[test]
fn a_missing_snapshot_or_an_unreadable_current_policy_fails_closed() {
    let roots = roots();
    let started = base(&[&roots.ws], &[&roots.ws], &[]);
    assert!(!refuses(Some(&started), Some(&started)));
    assert!(refuses(None, Some(&started)));
    assert!(refuses(Some(&started), None));
    assert!(refuses(None, None));
}

#[test]
fn a_per_call_private_temp_does_not_narrow() {
    let roots = roots();
    let mut started = base(&[&roots.ws], &[&roots.ws], &[]);
    started.writable = started
        .writable
        .clone()
        .for_backend(rsia_core::sandbox::SandboxBackend::Seatbelt, &roots.data);
    assert!(started.writable.private_temp.is_some());
    assert_eq!(started.writable.write_roots(), vec![roots.ws.clone()]);

    let call_id = ToolCallId::new();
    let call_view = started.for_call(Some(&call_id));
    assert!(call_view.private_temp.is_some());
    assert_ne!(call_view.write_roots, started.write_roots);
    assert!(covers(&started, &call_view));
}

#[tokio::test]
async fn the_manager_records_the_start_snapshot_and_judges_it() {
    let roots = roots();
    let started = base(&[&roots.ws], &[&roots.ws], &[]);
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();

    let mut spawn = spawn("sleep 5", false);
    spawn.policy = Some(started.clone());
    let handle = manager.open(spawn, &ctx).await.expect("opens");
    assert!(
        !manager
            .posture_narrowed(&handle.id, Some(&started))
            .expect("judges")
    );
    let mut tighter = started.clone();
    tighter.sandbox_mode = SandboxMode::ReadOnly;
    assert!(
        manager
            .posture_narrowed(&handle.id, Some(&tighter))
            .expect("judges")
    );
    assert!(manager.posture_narrowed(&handle.id, None).expect("judges"));
    assert_eq!(
        manager
            .start_capabilities(&handle.id)
            .expect("capabilities"),
        Some(started.capabilities)
    );

    let mut unsnapshotted = support::session::spawn("sleep 5", false);
    unsnapshotted.policy = None;
    let second = manager.open(unsnapshotted, &ctx).await.expect("opens");
    assert!(
        manager
            .posture_narrowed(&second.id, Some(&started))
            .expect("judges")
    );
    assert_eq!(
        manager
            .start_capabilities(&second.id)
            .expect("capabilities"),
        None
    );

    assert!(matches!(
        manager.posture_narrowed("ps-missing", Some(&started)),
        Err(SessionError::NotFound { .. })
    ));
    assert!(matches!(
        manager.start_capabilities("ps-missing"),
        Err(SessionError::NotFound { .. })
    ));
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

fn spec_id() -> ToolId {
    ToolId::new("shell.session").expect("valid tool id")
}

fn session_call(args: serde_json::Value) -> ToolCall {
    ToolCall::new(ToolCallId::new(), spec_id(), args)
}

fn envelope(result: &rsia_extension::ToolResult) -> serde_json::Value {
    serde_json::from_str(&result.output).expect("error envelope")
}

fn tight_policy() -> CommandPolicy {
    let mut policy = policy();
    policy.sandbox_mode = SandboxMode::ReadOnly;
    policy
}

#[tokio::test]
async fn a_narrowed_session_refuses_read_wait_and_write_with_the_coded_envelope() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let session = manager
        .open(spawn("sleep 5", false), &ctx)
        .await
        .expect("opens");
    let provider =
        ShellSessionProvider::new(Arc::clone(&manager)).with_policy(Arc::new(tight_policy()));

    for action in [
        json!({"action": "read", "session_id": session.id}),
        json!({"action": "wait", "session_id": session.id, "timeout_ms": 100, "idle_ms": 0}),
        json!({"action": "write", "session_id": session.id, "text": "x"}),
    ] {
        let result = provider
            .run(session_call(action), &ctx)
            .await
            .expect("refusal is a result");
        assert!(result.is_error, "{}", result.output);
        let value = envelope(&result);
        let error = value["error"].as_object().expect("error object");
        let mut keys: Vec<&str> = error.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["code", "details", "message", "remediation"]);
        assert_eq!(error["code"], json!("session_posture_narrowed"));
        assert_eq!(
            error["message"],
            json!(ErrorCode::SessionPostureNarrowed.default_message())
        );
        assert_eq!(error["details"]["session_id"], json!(session.id));
        assert_eq!(error["remediation"], json!(SENTENCE_J));
    }
    assert_eq!(manager.list().1, 1, "the session is kept");
    assert!(
        manager
            .list()
            .0
            .iter()
            .any(|summary| summary.id == session.id)
    );
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn a_narrowed_session_refuses_reside_with_the_coded_envelope() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let session = manager
        .open(spawn("sleep 5", false), &ctx)
        .await
        .expect("opens");
    let provider =
        ShellSessionProvider::new(Arc::clone(&manager)).with_policy(Arc::new(tight_policy()));
    let result = provider
        .run(
            session_call(json!({"action": "reside", "session_id": session.id})),
            &ctx,
        )
        .await
        .expect("refusal is a result");
    assert!(result.is_error, "{}", result.output);
    let value = envelope(&result);
    assert_eq!(value["error"]["code"], json!("session_posture_narrowed"));
    assert_eq!(value["error"]["details"]["session_id"], json!(session.id));
    assert!(
        !manager.list().0.iter().any(|summary| summary.resident),
        "a refused reside does not declare residency"
    );
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn list_kill_close_are_not_guarded() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let session = manager
        .open(spawn("sleep 5", false), &ctx)
        .await
        .expect("opens");
    let provider =
        ShellSessionProvider::new(Arc::clone(&manager)).with_policy(Arc::new(tight_policy()));
    let listed = provider
        .run(session_call(json!({"action": "list"})), &ctx)
        .await
        .expect("list runs");
    assert!(!listed.is_error, "{}", listed.output);
    assert!(listed.output.contains(&session.id), "{}", listed.output);
    let killed = provider
        .run(
            session_call(json!({"action": "kill", "session_id": session.id})),
            &ctx,
        )
        .await
        .expect("kill runs");
    assert!(!killed.is_error, "{}", killed.output);
    let closed = provider
        .run(
            session_call(json!({"action": "close", "session_id": session.id})),
            &ctx,
        )
        .await
        .expect("close runs");
    assert!(!closed.is_error, "{}", closed.output);
}

#[tokio::test]
async fn an_unreadable_current_policy_fails_closed() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let session = manager
        .open(spawn("sleep 5", false), &ctx)
        .await
        .expect("opens");
    let provider = ShellSessionProvider::new(Arc::clone(&manager));
    for action in [
        json!({"action": "read", "session_id": session.id}),
        json!({"action": "write", "session_id": session.id, "text": "x"}),
    ] {
        let result = provider
            .run(session_call(action), &ctx)
            .await
            .expect("refusal is a result");
        assert!(result.is_error);
        assert_eq!(
            envelope(&result)["error"]["code"],
            json!("session_posture_narrowed")
        );
    }
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn a_missing_start_snapshot_fails_closed() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let mut spawn = spawn("sleep 5", false);
    spawn.policy = None;
    let session = manager.open(spawn, &ctx).await.expect("opens");
    let provider = ShellSessionProvider::new(Arc::clone(&manager)).with_policy(Arc::new(policy()));
    let result = provider
        .run(
            session_call(json!({"action": "read", "session_id": session.id})),
            &ctx,
        )
        .await
        .expect("refusal is a result");
    assert!(result.is_error);
    assert_eq!(
        envelope(&result)["error"]["code"],
        json!("session_posture_narrowed")
    );
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn an_unknown_session_is_not_found_even_without_a_policy() {
    let provider = ShellSessionProvider::new(manager());
    let call = Call::new();
    let ctx = call.ctx();
    let result = provider
        .run(
            session_call(json!({"action": "read", "session_id": "ps-missing"})),
            &ctx,
        )
        .await
        .expect("refusal is a result");
    assert!(result.is_error);
    assert_eq!(envelope(&result)["error"]["code"], json!("not_found"));
}

#[tokio::test]
async fn an_equal_or_wider_policy_keeps_the_session_usable() {
    let roots = roots();
    let started = base(&[&roots.ws], &[&roots.ws], &[]);
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();

    let mut host_wider = base(&[&roots.ws, &roots.data], &[&roots.ws, &roots.data], &[]);
    host_wider.execution = ExecutionBackend::Host;
    let mut mode_wider = started.clone();
    mode_wider.sandbox_mode = SandboxMode::DangerFullAccess;
    for current in [started.clone(), mode_wider, host_wider] {
        let mut spawn = spawn("printf hi; exit 0", false);
        spawn.policy = Some(started.clone());
        let session = manager.open(spawn, &ctx).await.expect("opens");
        let provider =
            ShellSessionProvider::new(Arc::clone(&manager)).with_policy(Arc::new(current));
        let result = provider
            .run(
                session_call(json!({"action": "wait", "session_id": session.id, "timeout_ms": 5_000, "idle_ms": 0})),
                &ctx,
            )
            .await
            .expect("wait runs");
        assert!(!result.is_error, "{}", result.output);
        assert!(result.output.contains("hi"), "{}", result.output);
    }
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[test]
fn restart_is_not_a_session_action() {
    let provider = ShellSessionProvider::new(manager()).with_policy(Arc::new(policy()));
    let call = Call::new();
    let ctx = call.ctx();
    let fut = provider.run(
        session_call(json!({"action": "restart", "session_id": "ps-1"})),
        &ctx,
    );
    let error = block_on(fut).expect_err("invalid params is an error");
    assert!(
        matches!(error, rsia_extension::ToolError::InvalidParams { ref field, .. } if field == "args"),
        "{error:?}"
    );
}

#[test]
fn shell_session_has_no_escalate_argument() {
    let provider = ShellSessionProvider::new(manager()).with_policy(Arc::new(policy()));
    let call = Call::new();
    let ctx = call.ctx();
    let fut = provider.run(
        session_call(json!({
            "action": "read",
            "session_id": "ps-1",
            "escalate": {"root": "/data", "access": "read"}
        })),
        &ctx,
    );
    let error = block_on(fut).expect_err("invalid params is an error");
    assert!(
        matches!(error, rsia_extension::ToolError::InvalidParams { ref field, .. } if field == "args"),
        "{error:?}"
    );
}

/// Drives one future to completion with the shared single-poll helper; the
/// invalid-argument refusals complete on the first poll.
fn block_on<F: std::future::Future>(future: F) -> F::Output {
    let mut boxed = Box::pin(future);
    loop {
        if let std::task::Poll::Ready(output) = support::poll_once(&mut boxed) {
            return output;
        }
    }
}

/// A host executor that answers the session denial probe with fixed facts.
struct ProbingHost {
    inner: HostExecutor,
    facts: SessionDenialFacts,
}

impl ProbingHost {
    fn new(facts: SessionDenialFacts) -> Self {
        Self {
            inner: HostExecutor::new(SIGTERM_GRACE_MS, None),
            facts,
        }
    }
}

impl CommandExecutor for ProbingHost {
    fn execute(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, ShellError>> {
        self.inner.execute(request, cancel)
    }

    fn spawn_session(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<Box<dyn SandboxProcess>, ShellError>> {
        self.inner.spawn_session(request, cancel)
    }

    fn session_denial_facts(
        &self,
        since: Timestamp,
        status: i32,
        stderr_tail: &[u8],
    ) -> SessionDenialFacts {
        let _ = (since, status, stderr_tail);
        self.facts.clone()
    }
}

const DENIAL_COMMAND: &str = "printf 'cat: /secret: Permission denied\\n' >&2; exit 1";

async fn denied_session(
    capabilities: SandboxCapabilities,
    facts: SessionDenialFacts,
) -> (
    Arc<rsia_core::tools::shell::session::SessionManager>,
    String,
    ShellSessionProvider,
) {
    denied_session_for(DENIAL_COMMAND, capabilities, facts).await
}

async fn denied_session_for(
    command: &str,
    capabilities: SandboxCapabilities,
    facts: SessionDenialFacts,
) -> (
    Arc<rsia_core::tools::shell::session::SessionManager>,
    String,
    ShellSessionProvider,
) {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let mut started = policy();
    started.capabilities = capabilities;
    let mut spawn = spawn(command, false);
    spawn.executor = Arc::new(ProbingHost::new(facts));
    spawn.policy = Some(started.clone());
    let session = manager.open(spawn, &ctx).await.expect("opens");
    let provider = ShellSessionProvider::new(Arc::clone(&manager)).with_policy(Arc::new(started));
    (manager, session.id, provider)
}

fn sandbox_denial() -> SessionDenialFacts {
    SessionDenialFacts {
        denied: true,
        denial_reason: Some(DenialReason::Sandbox),
        denied_hosts: Vec::new(),
    }
}

async fn wait_exit(provider: &ShellSessionProvider, id: &str, ctx: &rsia_extension::CallCtx<'_>) {
    let waited = provider
        .run(
            session_call(
                json!({"action": "wait", "session_id": id, "timeout_ms": 5_000, "idle_ms": 0}),
            ),
            ctx,
        )
        .await
        .expect("wait runs");
    assert!(!waited.is_error, "{}", waited.output);
}

fn last_line(text: &str) -> &str {
    text.rsplit('\n').next().unwrap_or(text)
}

#[tokio::test]
async fn a_read_after_an_exit_with_denial_facts_appends_the_denied_block() {
    let (manager, id, provider) =
        denied_session(SandboxCapabilities::enforced(), sandbox_denial()).await;
    let call = Call::new();
    let ctx = call.ctx();
    let waited = provider
        .run(
            session_call(
                json!({"action": "wait", "session_id": id, "timeout_ms": 5_000, "idle_ms": 0}),
            ),
            &ctx,
        )
        .await
        .expect("wait runs");
    assert!(!waited.is_error, "{}", waited.output);
    let listed_before = manager.list().1;
    let read = provider
        .run(
            session_call(json!({"action": "read", "session_id": id})),
            &ctx,
        )
        .await
        .expect("read runs");
    assert!(!read.is_error, "{}", read.output);
    let expected = format!("{SANDBOX_DENIAL_NOTICE} {HINT_PREFIX}/secret {SENTENCE_J}");
    assert_eq!(last_line(&read.output), expected, "{}", read.output);
    assert_eq!(manager.list().1, listed_before);
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn a_wait_after_an_exit_appends_the_denied_block_once() {
    let (manager, id, provider) =
        denied_session(SandboxCapabilities::enforced(), sandbox_denial()).await;
    let call = Call::new();
    let ctx = call.ctx();
    let waited = provider
        .run(
            session_call(
                json!({"action": "wait", "session_id": id, "timeout_ms": 5_000, "idle_ms": 0}),
            ),
            &ctx,
        )
        .await
        .expect("wait runs");
    assert!(!waited.is_error, "{}", waited.output);
    let expected = format!("{SANDBOX_DENIAL_NOTICE} {HINT_PREFIX}/secret {SENTENCE_J}");
    assert_eq!(last_line(&waited.output), expected, "{}", waited.output);
    assert_eq!(
        waited.output.matches(SANDBOX_DENIAL_NOTICE).count(),
        1,
        "{}",
        waited.output
    );
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn an_unbounded_start_sandbox_uses_the_cannot_widen_sentence_without_a_hint() {
    let (manager, id, provider) =
        denied_session(SandboxCapabilities::unavailable(), sandbox_denial()).await;
    let call = Call::new();
    let ctx = call.ctx();
    wait_exit(&provider, &id, &ctx).await;
    let read = provider
        .run(
            session_call(json!({"action": "read", "session_id": id})),
            &ctx,
        )
        .await
        .expect("read runs");
    let expected = format!("{SANDBOX_DENIAL_NOTICE} {SENTENCE_C}");
    assert_eq!(last_line(&read.output), expected, "{}", read.output);
    assert!(!read.output.contains(HINT_PREFIX), "{}", read.output);
    assert!(!read.output.contains("escalate"), "{}", read.output);
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn a_proxy_denial_uses_the_proxy_notice_without_a_hint() {
    let facts = SessionDenialFacts {
        denied: true,
        denial_reason: Some(DenialReason::ProxyDenied),
        denied_hosts: vec!["a.example".to_owned()],
    };
    let (manager, id, provider) = denied_session(SandboxCapabilities::enforced(), facts).await;
    let call = Call::new();
    let ctx = call.ctx();
    wait_exit(&provider, &id, &ctx).await;
    let read = provider
        .run(
            session_call(json!({"action": "read", "session_id": id})),
            &ctx,
        )
        .await
        .expect("read runs");
    let expected = format!("{PROXY_DENIAL_NOTICE} {SENTENCE_C}");
    assert_eq!(last_line(&read.output), expected, "{}", read.output);
    assert!(!read.output.contains(HINT_PREFIX), "{}", read.output);
    assert!(!read.output.contains(SENTENCE_J), "{}", read.output);
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn a_wait_that_does_not_reach_exit_carries_no_diagnostic() {
    let (manager, id, provider) =
        denied_session_for("sleep 5", SandboxCapabilities::enforced(), sandbox_denial()).await;
    let call = Call::new();
    let ctx = call.ctx();
    let expired = provider
        .run(
            session_call(json!({
                "action": "wait",
                "session_id": id,
                "timeout_ms": 0,
                "idle_ms": 0
            })),
            &ctx,
        )
        .await
        .expect("wait runs");
    assert!(!expired.is_error, "{}", expired.output);
    assert!(
        !expired.output.contains(SANDBOX_DENIAL_NOTICE),
        "{}",
        expired.output
    );
    let read = provider
        .run(
            session_call(json!({"action": "read", "session_id": id})),
            &ctx,
        )
        .await
        .expect("read runs");
    assert!(
        !read.output.contains(SANDBOX_DENIAL_NOTICE),
        "{}",
        read.output
    );
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn a_write_result_and_a_running_read_carry_no_diagnostic() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let session = manager
        .open(spawn("sleep 5", false), &ctx)
        .await
        .expect("opens");
    let provider = ShellSessionProvider::new(Arc::clone(&manager)).with_policy(Arc::new(policy()));
    let written = provider
        .run(
            session_call(json!({"action": "write", "session_id": session.id, "text": "x"})),
            &ctx,
        )
        .await
        .expect("write runs");
    assert!(!written.is_error, "{}", written.output);
    assert!(
        !written.output.contains(SANDBOX_DENIAL_NOTICE),
        "{}",
        written.output
    );
    let read = provider
        .run(
            session_call(json!({"action": "read", "session_id": session.id})),
            &ctx,
        )
        .await
        .expect("read runs");
    assert!(!read.is_error, "{}", read.output);
    assert!(
        !read.output.contains(SANDBOX_DENIAL_NOTICE),
        "{}",
        read.output
    );
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[test]
fn render_session_outcome_appends_the_denial_after_the_status_line() {
    let outcome = SessionOutcome::Read {
        handle: SessionHandle {
            id: "ps-1".to_owned(),
            watermark: 3,
            status: SessionStatus::Exited { exit_code: 1 },
            started_at_ms: 1,
        },
        slice: OutputSlice {
            output: "body".to_owned(),
            truncated: false,
            omitted_bytes: 0,
        },
    };
    let plain = render_session_outcome(&outcome, None);
    assert_eq!(plain, "body\nExit code: 1");
    let with_denial = render_session_outcome(&outcome, Some(SENTENCE_J));
    assert_eq!(with_denial, format!("body\nExit code: 1\n{SENTENCE_J}"));
}

#[test]
fn the_denied_block_has_one_notice_one_hint_and_one_next() {
    // The one-shot path spells the same block with the escalate sentence A;
    // the session path swaps only the final sentence for J (spec 52.14 D8).
    let one_shot = format!("{SANDBOX_DENIAL_NOTICE} {HINT_PREFIX}/secret {ESCALATE_GUIDANCE}");
    let session = format!("{SANDBOX_DENIAL_NOTICE} {HINT_PREFIX}/secret {SENTENCE_J}");
    assert_eq!(
        one_shot.strip_suffix(ESCALATE_GUIDANCE),
        session.strip_suffix(SENTENCE_J)
    );
}
