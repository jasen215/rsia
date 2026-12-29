//! `shell.exec` session entry: yield_ms, pty, handoff handle, and status lines
//! (spec 52.1 §3 rules 6 to 8, 14, Task 5).

#![allow(dead_code, unused_imports)]
mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rsia_core::tools::output::default_policy;
use rsia_core::tools::shell::session::{
    SessionLimits, SessionManager, SessionStatus, TerminationReason,
};
use rsia_core::tools::shell::{
    CommandCapture, CommandExecutor, ExecRequest, ExecutionBackend, HostExecutor, SIGTERM_GRACE_MS,
    ShellError, ShellOrigin, ShellRequest, ShellToolConfig, TIMED_OUT_STATUS_LINE,
    UnavailableRebinder, execute_shell, session_window, shell_exec_spec,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_extension::{CallCtx, CancelToken, Limits, SeamFuture, ToolError};
use rsia_protocol::ToolCallId;
use support::shell::{RecordingAudit, command_request, fixture, redaction, request};

fn manager() -> Arc<SessionManager> {
    Arc::new(SessionManager::new(
        SessionLimits {
            max_active: 8,
            buffer_bytes: 1_048_576,
        },
        default_policy(SourceKind::Terminal, RedactionMode::Mask),
        None,
    ))
}

/// Counts spawned sessions and delegates to the host executor.
struct CountingHost {
    inner: HostExecutor,
    spawns: AtomicUsize,
}

impl CountingHost {
    fn new() -> Self {
        Self {
            inner: HostExecutor::new(SIGTERM_GRACE_MS, None),
            spawns: AtomicUsize::new(0),
        }
    }

    fn spawns(&self) -> usize {
        self.spawns.load(Ordering::SeqCst)
    }
}

impl CommandExecutor for CountingHost {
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
    ) -> SeamFuture<'_, Result<Box<dyn rsia_extension::SandboxProcess>, ShellError>> {
        self.spawns.fetch_add(1, Ordering::SeqCst);
        self.inner.spawn_session(request, cancel)
    }
}

fn config(
    executor: Arc<dyn CommandExecutor>,
    sessions: Option<Arc<SessionManager>>,
) -> (ShellToolConfig, tempfile::TempDir) {
    let fixture = fixture();
    let config = ShellToolConfig {
        policy: fixture.policy.clone(),
        cwd: fixture.rw.clone(),
        executor,
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: ShellOrigin::Agent,
        execution: ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
        sessions,
    };
    (config, fixture.temp)
}

async fn run(
    config: &ShellToolConfig,
    request: ShellRequest,
) -> Result<rsia_extension::ToolResult, ToolError> {
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    execute_shell(config, ToolCallId::new(), request, &ctx).await
}

fn session_request(command: &str, yield_ms: Option<u64>, pty: Option<bool>) -> ShellRequest {
    ShellRequest {
        yield_ms,
        pty,
        ..command_request(command)
    }
}

fn exit_code_of(result: &rsia_extension::ToolResult) -> &str {
    result
        .output
        .lines()
        .find(|line| line.starts_with("Exit code:"))
        .unwrap_or("<none>")
}

#[tokio::test]
async fn no_session_params_keeps_the_one_shot_path_exactly() {
    let manager = manager();
    let host = Arc::new(CountingHost::new());
    let (config, _temp) = config(host.clone(), Some(Arc::clone(&manager)));
    let result = run(&config, request(&["true"])).await.expect("runs");
    assert_eq!(result.output, "(no output)");
    assert!(!result.is_error);
    assert_eq!(host.spawns(), 0, "no session is started");
    assert!(manager.list().0.is_empty());
}

#[tokio::test]
async fn pty_false_without_yield_stays_one_shot() {
    let manager = manager();
    let host = Arc::new(CountingHost::new());
    let (config, _temp) = config(host.clone(), Some(Arc::clone(&manager)));
    let result = run(
        &config,
        ShellRequest {
            pty: Some(false),
            ..request(&["true"])
        },
    )
    .await
    .expect("runs");
    assert_eq!(result.output, "(no output)");
    assert!(!result.is_error);
    assert_eq!(host.spawns(), 0);
    assert!(manager.list().0.is_empty());
}

#[tokio::test]
async fn yield_ms_zero_returns_a_running_handle_immediately() {
    let manager = manager();
    let (config, _temp) = config(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Some(Arc::clone(&manager)),
    );
    let started = Instant::now();
    let result = run(&config, session_request("sleep 5", Some(0), None))
        .await
        .expect("the handoff returns");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "yield_ms 0 hands off at once: {:?}",
        started.elapsed()
    );
    assert!(!result.is_error, "a running handle is not an error");
    assert!(
        result.output.contains(" is running. Do not poll it,"),
        "{}",
        result.output
    );
    assert!(!result.output.contains("Exit code:"), "{}", result.output);
    let (summaries, active, _) = manager.list();
    assert_eq!(active, 1, "the process was not killed: {summaries:?}");
    assert!(matches!(summaries[0].status, SessionStatus::Running));
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn yield_window_hands_off_running_with_the_fixed_status_line() {
    let manager = manager();
    let (config, _temp) = config(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Some(Arc::clone(&manager)),
    );
    let result = run(
        &config,
        session_request("printf hi; sleep 5", Some(300), None),
    )
    .await
    .expect("the handoff returns");
    assert!(!result.is_error);
    let text = result.output.clone();
    assert!(text.starts_with("hi\n"), "{text}");
    assert!(
        text.ends_with(
            " is running. Do not poll it, and do not start another command for the same result."
        ),
        "{text}"
    );
    assert!(text.contains("\nSession ps-"), "{text}");
    assert!(!text.starts_with('{'));
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn the_handoff_output_is_not_repeated_by_the_default_read() {
    let manager = manager();
    let (config, _temp) = config(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Some(Arc::clone(&manager)),
    );
    let handoff = run(
        &config,
        session_request("printf one; sleep 1; printf two", Some(300), None),
    )
    .await
    .expect("the handoff returns");
    assert!(!handoff.is_error, "{}", handoff.output);
    assert!(handoff.output.starts_with("one"), "{}", handoff.output);
    let id = handoff
        .output
        .lines()
        .find_map(|line| {
            line.strip_suffix(
                " is running. Do not poll it, and do not start another command for the same result.",
            )
            .and_then(|head| head.strip_prefix("Session "))
            .map(str::to_owned)
        })
        .expect("a running status line");

    // The model already has the handoff output, so a default read after it
    // returns only what arrived later (spec 52.1 §3 rules 7 and 9).
    let outcome = manager
        .wait(&id, 5_000, 0, 65_536, CancelToken::new())
        .await
        .expect("the wait returns");
    assert_eq!(
        outcome.handle.status,
        SessionStatus::Exited { exit_code: 0 }
    );
    assert!(outcome.slice.output.contains("two"), "{:?}", outcome.slice);
    assert!(!outcome.slice.output.contains("one"), "{:?}", outcome.slice);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[test]
fn yield_window_clamps_nonzero_values_and_pty_defaults_to_10000() {
    assert_eq!(session_window(Some(0), None), Some(0));
    assert_eq!(session_window(Some(0), Some(true)), Some(0));
    assert_eq!(session_window(Some(1), None), Some(250));
    assert_eq!(session_window(Some(250), None), Some(250));
    assert_eq!(session_window(Some(30_001), None), Some(30_000));
    assert_eq!(session_window(Some(500), None), Some(500));
    assert_eq!(session_window(None, Some(true)), Some(10_000));
    assert_eq!(session_window(None, Some(false)), None);
    assert_eq!(session_window(None, None), None);
}

#[tokio::test]
async fn exited_inside_the_window_returns_the_exit_code_and_a_handle() {
    let manager = manager();
    let (config, _temp) = config(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Some(Arc::clone(&manager)),
    );
    let started = Instant::now();
    let result = run(
        &config,
        session_request("printf ok; exit 3", Some(5_000), None),
    )
    .await
    .expect("the call returns");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(result.is_error);
    assert!(result.output.contains("ok"), "{}", result.output);
    assert_eq!(exit_code_of(&result), "Exit code: 3");
    assert!(!result.output.contains(" is running."), "{}", result.output);
    let (summaries, active, _) = manager.list();
    assert_eq!(active, 0);
    assert_eq!(summaries[0].status, SessionStatus::Exited { exit_code: 3 });
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn explicit_timeout_before_the_window_terminates_and_reports_timeout() {
    let manager = manager();
    let (config, _temp) = config(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Some(Arc::clone(&manager)),
    );
    let mut request = session_request("sleep 5", Some(5_000), None);
    request.timeout_ms = Some(150);
    let result = run(&config, request).await.expect("the call returns");
    assert!(result.is_error);
    assert!(
        result.output.contains(TIMED_OUT_STATUS_LINE),
        "{}",
        result.output
    );
    assert_eq!(exit_code_of(&result), "Exit code: 124");
    let (summaries, active, _) = manager.list();
    assert_eq!(active, 0);
    assert_eq!(
        summaries[0].status,
        SessionStatus::Terminated {
            reason: TerminationReason::Timeout
        }
    );
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn session_mode_without_timeout_has_no_hard_deadline() {
    let manager = manager();
    let (config, _temp) = config(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Some(Arc::clone(&manager)),
    );
    let result = run(
        &config,
        session_request("sleep 1; printf done", Some(250), None),
    )
    .await
    .expect("the handoff returns");
    assert!(!result.is_error);
    assert!(result.output.contains(" is running."), "{}", result.output);
    let id = manager.list().0[0].id.clone();
    let cancel = CancelToken::new();
    let outcome = manager
        .wait(&id, 5_000, 0, 65_536, cancel)
        .await
        .expect("the wait returns");
    assert_eq!(
        outcome.handle.status,
        SessionStatus::Exited { exit_code: 0 }
    );
    assert!(outcome.slice.output.contains("done"), "{:?}", outcome.slice);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn session_mode_requires_a_manager() {
    let (config, _temp) = config(Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)), None);
    let by_yield = run(&config, session_request("true", Some(0), None))
        .await
        .expect("a refusal is a result");
    assert!(by_yield.is_error);
    let envelope: serde_json::Value =
        serde_json::from_str(&by_yield.output).expect("the envelope is JSON");
    assert_eq!(envelope["error"]["code"], "invalid_params");
    assert_eq!(envelope["error"]["details"]["field"], "yield_ms");
    assert_eq!(envelope["error"]["details"]["started"], false);

    let by_pty = run(&config, session_request("true", None, Some(true)))
        .await
        .expect("a refusal is a result");
    assert!(by_pty.is_error);
    let envelope: serde_json::Value =
        serde_json::from_str(&by_pty.output).expect("the envelope is JSON");
    assert_eq!(envelope["error"]["code"], "invalid_params");
    assert_eq!(envelope["error"]["details"]["field"], "pty");
}

#[tokio::test]
async fn pty_true_is_pty_unavailable_until_the_pty_slice() {
    let manager = manager();
    let host = Arc::new(CountingHost::new());
    let (config, _temp) = config(host.clone(), Some(Arc::clone(&manager)));
    let result = run(&config, session_request("true", None, Some(true)))
        .await
        .expect("a refusal is a result");
    assert!(result.is_error);
    let envelope: serde_json::Value =
        serde_json::from_str(&result.output).expect("the envelope is JSON");
    assert_eq!(envelope["error"]["code"], "pty_unavailable");
    assert_eq!(
        host.spawns(),
        0,
        "an unavailable pty never falls back to a pipe session"
    );
}

#[test]
fn the_shell_exec_description_names_yield_ms_pty_and_wait_recipe() {
    let spec = shell_exec_spec();
    for anchor in [
        "yield_ms",
        "pty",
        "shell.session",
        "Do not poll",
        "call wait to get the result",
    ] {
        assert!(spec.description.contains(anchor), "missing: {anchor}");
    }
    let properties = &spec.schema["properties"];
    assert_eq!(properties["yield_ms"]["type"], "integer");
    assert_eq!(properties["pty"]["type"], "boolean");
    assert_eq!(
        spec.schema["additionalProperties"],
        serde_json::json!(false)
    );
    assert!(
        spec.description
            .contains("only an explicit timeout_ms applies")
    );
}
