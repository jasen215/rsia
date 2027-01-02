//! `shell.exec` session entry: yield_ms, pty, handoff handle, and status lines
//! (spec 52.1 §3 rules 6 to 8, 14, Task 5).

#![allow(dead_code, unused_imports)]
use crate::support;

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
    shell_exec_spec_with_default_handoff,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_extension::{CallCtx, CancelToken, Limits, SeamFuture, ToolError};
use rsia_protocol::ToolCallId;
use support::shell::{command_request, request, run_shell, session_manager, shell_config_with};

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

    fn supports_pty(&self) -> bool {
        self.inner.supports_pty()
    }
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
    let manager = session_manager();
    let host = Arc::new(CountingHost::new());
    let (config, _temp) = shell_config_with(host.clone(), Some(Arc::clone(&manager)), None);
    let result = run_shell(&config, request(&["true"])).await.expect("runs");
    assert_eq!(result.output, "(no output)");
    assert!(!result.is_error);
    assert_eq!(host.spawns(), 0, "no session is started");
    assert!(manager.list().0.is_empty());
}

#[tokio::test]
async fn pty_false_without_yield_stays_one_shot() {
    let manager = session_manager();
    let host = Arc::new(CountingHost::new());
    let (config, _temp) = shell_config_with(host.clone(), Some(Arc::clone(&manager)), None);
    let result = run_shell(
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
    let manager = session_manager();
    let (config, _temp) = shell_config_with(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Some(Arc::clone(&manager)),
        None,
    );
    let started = Instant::now();
    let result = run_shell(&config, session_request("sleep 5", Some(0), None))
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
    let manager = session_manager();
    let (config, _temp) = shell_config_with(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Some(Arc::clone(&manager)),
        None,
    );
    let result = run_shell(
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
    let manager = session_manager();
    let (config, _temp) = shell_config_with(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Some(Arc::clone(&manager)),
        None,
    );
    let handoff = run_shell(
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
    assert_eq!(session_window(Some(0), None, None), Some(0));
    assert_eq!(session_window(Some(0), Some(true), None), Some(0));
    assert_eq!(session_window(Some(1), None, None), Some(250));
    assert_eq!(session_window(Some(250), None, None), Some(250));
    assert_eq!(session_window(Some(30_001), None, None), Some(30_000));
    assert_eq!(session_window(Some(500), None, None), Some(500));
    assert_eq!(session_window(None, Some(true), None), Some(10_000));
    assert_eq!(session_window(None, Some(false), None), None);
    assert_eq!(session_window(None, None, None), None);
}

#[tokio::test]
async fn exited_inside_the_window_returns_the_exit_code_and_a_handle() {
    let manager = session_manager();
    let (config, _temp) = shell_config_with(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Some(Arc::clone(&manager)),
        None,
    );
    let started = Instant::now();
    let result = run_shell(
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
    let manager = session_manager();
    let (config, _temp) = shell_config_with(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Some(Arc::clone(&manager)),
        None,
    );
    let mut request = session_request("sleep 5", Some(5_000), None);
    request.timeout_ms = Some(150);
    let result = run_shell(&config, request).await.expect("the call returns");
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
    let manager = session_manager();
    let (config, _temp) = shell_config_with(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Some(Arc::clone(&manager)),
        None,
    );
    let result = run_shell(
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
    let (config, _temp) = shell_config_with(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        None,
        None,
    );
    let by_yield = run_shell(&config, session_request("true", Some(0), None))
        .await
        .expect("a refusal is a result");
    assert!(by_yield.is_error);
    let envelope: serde_json::Value =
        serde_json::from_str(&by_yield.output).expect("the envelope is JSON");
    assert_eq!(envelope["error"]["code"], "invalid_params");
    assert_eq!(envelope["error"]["details"]["field"], "yield_ms");
    assert_eq!(envelope["error"]["details"]["started"], false);

    let by_pty = run_shell(&config, session_request("true", None, Some(true)))
        .await
        .expect("a refusal is a result");
    assert!(by_pty.is_error);
    let envelope: serde_json::Value =
        serde_json::from_str(&by_pty.output).expect("the envelope is JSON");
    assert_eq!(envelope["error"]["code"], "invalid_params");
    assert_eq!(envelope["error"]["details"]["field"], "pty");
}

#[tokio::test]
async fn pty_true_spawns_a_pty_session_on_the_host_backend() {
    let manager = session_manager();
    let host = Arc::new(CountingHost::new());
    let (config, _temp) = shell_config_with(host.clone(), Some(Arc::clone(&manager)), None);
    let result = run_shell(&config, session_request("printf ready", None, Some(true)))
        .await
        .expect("a pty session is a result");
    assert!(!result.is_error, "pty session output: {}", result.output);
    assert!(result.output.contains("ready"), "{}", result.output);
    assert_eq!(
        host.spawns(),
        0,
        "a pty session is spawned by the pty path, not the pipe executor"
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

#[test]
fn the_description_states_the_default_handoff_window_and_the_wait_recipe() {
    let description = shell_exec_spec().description;
    for anchor in [
        "15000 ms",
        "yield_ms overrides this default window",
        "pty: true keeps its own 10000 ms window",
        "An explicit timeout_ms is a hard deadline",
        "never hands off",
        "There is no completion notification yet",
        "shell.session wait",
        "repeat wait",
        "do not sleep or poll with repeated read",
        "shell.session wait recipe",
    ] {
        assert!(description.contains(anchor), "missing: {anchor}");
    }
}

#[test]
fn the_description_without_the_budget_omits_the_handoff_paragraph() {
    let description = shell_exec_spec_with_default_handoff(None, false).description;
    for anchor in [
        "default window",
        "foreground",
        "There is no completion notification yet",
    ] {
        assert!(!description.contains(anchor), "unexpected: {anchor}");
    }
    assert!(
        description.contains("Pass yield_ms or pty: true"),
        "{description}"
    );
    assert!(description.contains("Examples: "), "{description}");
}

#[test]
fn a_custom_budget_shows_its_own_window_in_the_description() {
    let description = shell_exec_spec_with_default_handoff(Some(4_000), false).description;
    assert!(description.contains("4000 ms"), "{description}");
    assert!(!description.contains("15000 ms"), "{description}");
    assert!(description.contains("pty: true keeps its own 10000 ms window"));
}

#[test]
fn the_description_states_sticky_persistence_only_when_it_is_on() {
    let sticky = shell_exec_spec_with_default_handoff(None, true);
    assert!(
        sticky.description.contains(
            "Within one turn, cd, export, and an activated environment persist across \
             calls that do not pass yield_ms, pty, or persist; pass one of those for a \
             clean one-shot shell."
        ),
        "{}",
        sticky.description
    );
    assert!(
        !sticky
            .description
            .contains("cd and export do not persist across calls"),
        "{}",
        sticky.description
    );
    let sticky_cwd = sticky.schema["properties"]["cwd"]["description"]
        .as_str()
        .expect("the cwd field description");
    assert!(
        sticky_cwd.contains("Pass yield_ms, pty, or persist for a clean one-shot shell")
            && sticky_cwd.contains("argv calls always run one-shot"),
        "{sticky_cwd}"
    );

    let one_shot = shell_exec_spec_with_default_handoff(None, false);
    assert!(
        one_shot
            .description
            .contains("cd and export do not persist across calls"),
        "{}",
        one_shot.description
    );
    assert!(
        !one_shot.description.contains("Within one turn"),
        "sticky off keeps the one-shot text: {}",
        one_shot.description
    );
    assert_eq!(
        one_shot.schema["properties"]["cwd"]["description"]
            .as_str()
            .expect("the cwd field description"),
        "Working directory; defaults to the session cwd. cd and export do not persist across calls."
    );
}
