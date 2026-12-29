//! The default foreground budget: window selection, the one-shot projection of
//! a window exit, record release, and the handoff failure paths (spec 52.4).

#![allow(dead_code, unused_imports)]
mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_core::tools::shell::session::{SessionLimits, SessionStatus};
use rsia_core::tools::shell::{
    CommandCapture, CommandExecutor, DenialReason, ExecRequest, HostExecutor,
    IN_PLACE_EDIT_GUIDANCE, SIGTERM_GRACE_MS, SandboxCapabilities, SessionDenialFacts,
    ShellRequest, ShellToolConfig, session_window,
};
use rsia_extension::{CancelToken, SandboxProcess, SeamFuture, ToolError};
use support::shell::{
    command_request, run_shell, session_manager, session_manager_with, shell_config_with,
};

fn host() -> Arc<dyn CommandExecutor> {
    Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None))
}

/// A host executor whose one-shot capture and session probe both report a
/// sandbox denial, so the two paths can be compared byte for byte.
struct DenyingExecutor {
    inner: HostExecutor,
}

impl DenyingExecutor {
    fn new() -> Self {
        Self {
            inner: HostExecutor::new(SIGTERM_GRACE_MS, None),
        }
    }
}

impl CommandExecutor for DenyingExecutor {
    fn execute(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, rsia_core::tools::shell::ShellError>> {
        Box::pin(async move {
            let mut capture = self.inner.execute(request, cancel).await?;
            capture.denied = true;
            capture.denial_reason = Some(DenialReason::Sandbox);
            Ok(capture)
        })
    }

    fn spawn_session(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<Box<dyn SandboxProcess>, rsia_core::tools::shell::ShellError>> {
        self.inner.spawn_session(request, cancel)
    }

    fn session_denial_facts(
        &self,
        since: rsia_protocol::Timestamp,
        status: i32,
        stderr_tail: &[u8],
    ) -> SessionDenialFacts {
        let _ = (since, status, stderr_tail);
        SessionDenialFacts {
            denied: true,
            denial_reason: Some(DenialReason::Sandbox),
            denied_hosts: Vec::new(),
        }
    }
}

/// A host executor whose seam reports a timeout as an error, as the sandbox
/// executor does, so the projected timeout keeps that shape.
struct TimeoutErrorExecutor {
    inner: HostExecutor,
}

impl TimeoutErrorExecutor {
    fn new() -> Self {
        Self {
            inner: HostExecutor::new(SIGTERM_GRACE_MS, None),
        }
    }
}

impl CommandExecutor for TimeoutErrorExecutor {
    fn execute(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, rsia_core::tools::shell::ShellError>> {
        Box::pin(async move {
            let capture = self.inner.execute(request, cancel).await?;
            if capture.timed_out {
                return Err(rsia_core::tools::shell::ShellError::ToolTimeout { timeout_ms: 0 });
            }
            Ok(capture)
        })
    }

    fn spawn_session(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<Box<dyn SandboxProcess>, rsia_core::tools::shell::ShellError>> {
        self.inner.spawn_session(request, cancel)
    }

    fn timeout_is_error(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn a_default_budget_call_that_exits_inside_the_window_matches_the_one_shot_text() {
    let off = {
        let (config, _temp) = shell_config_with(host(), Some(session_manager()), None);
        run_shell(&config, command_request("printf hello")).await
    }
    .expect("runs");
    let manager = session_manager();
    let on = {
        let (config, _temp) = shell_config_with(host(), Some(Arc::clone(&manager)), Some(15_000));
        run_shell(&config, command_request("printf hello")).await
    }
    .expect("runs");
    assert_eq!(
        on.output, off.output,
        "window-exit text must match one-shot"
    );
    assert!(on.output.contains("=== stdout ==="), "{}", on.output);
    assert!(!on.output.contains("Session ps-"), "{}", on.output);
    assert!(!on.is_error);
    assert!(manager.list().0.is_empty(), "the record is released");
}

#[tokio::test]
async fn a_nonzero_exit_inside_the_window_keeps_the_exit_line_and_is_an_error() {
    let command = "printf oops >&2; exit 3";
    let off = {
        let (config, _temp) = shell_config_with(host(), Some(session_manager()), None);
        run_shell(&config, command_request(command)).await
    }
    .expect("runs");
    let manager = session_manager();
    let on = {
        let (config, _temp) = shell_config_with(host(), Some(Arc::clone(&manager)), Some(15_000));
        run_shell(&config, command_request(command)).await
    }
    .expect("runs");
    assert_eq!(on.output, off.output);
    assert!(on.output.contains("Exit code: 3"), "{}", on.output);
    assert!(on.is_error);
    assert!(manager.list().0.is_empty());
}

#[tokio::test]
async fn stdout_and_stderr_stay_in_the_one_shot_order() {
    let command = "printf out; printf err >&2";
    let off = {
        let (config, _temp) = shell_config_with(host(), Some(session_manager()), None);
        run_shell(&config, command_request(command)).await
    }
    .expect("runs");
    let on = {
        let (config, _temp) = shell_config_with(host(), Some(session_manager()), Some(15_000));
        run_shell(&config, command_request(command)).await
    }
    .expect("runs");
    assert_eq!(on.output, off.output);
    assert!(on.output.contains("=== stdout ==="), "{}", on.output);
    assert!(on.output.contains("=== stderr ==="), "{}", on.output);
}

#[tokio::test]
async fn a_denial_inside_the_window_keeps_the_denial_copy_and_path_hint() {
    let make = |budget: Option<u64>| {
        let (mut config, temp) = shell_config_with(
            Arc::new(DenyingExecutor::new()),
            Some(session_manager()),
            budget,
        );
        config.policy.capabilities = SandboxCapabilities::enforced();
        (config, temp)
    };
    let (off_config, _off_temp) = make(None);
    let denied_command = "printf body; printf '/secret: Permission denied\\n' >&2; exit 1";
    let off = run_shell(&off_config, command_request(denied_command))
        .await
        .expect("runs");
    let (on_config, _on_temp) = make(Some(15_000));
    let on = run_shell(&on_config, command_request(denied_command))
        .await
        .expect("runs");
    assert_eq!(on.output, off.output, "denial copy must match one-shot");
    assert!(
        off.output.contains("sandbox denied this operation"),
        "{}",
        off.output
    );
    assert!(
        off.output
            .contains("Suspected denied path from stderr (unverified): /secret"),
        "{}",
        off.output
    );
    assert!(off.output.contains("resend this exact"), "{}", off.output);
}

#[tokio::test]
async fn an_in_place_edit_inside_the_window_keeps_the_misuse_guidance() {
    let make = |budget: Option<u64>| {
        let (config, temp) = shell_config_with(host(), Some(session_manager()), budget);
        (config, temp)
    };
    let (off_config, off_temp) = make(None);
    std::fs::write(off_temp.path().join("rw/notes.txt"), "a\n").expect("note");
    let off = run_shell(&off_config, command_request("sed -i 's/a/b/' notes.txt"))
        .await
        .expect("runs");
    let (on_config, on_temp) = make(Some(15_000));
    std::fs::write(on_temp.path().join("rw/notes.txt"), "a\n").expect("note");
    let on = run_shell(&on_config, command_request("sed -i 's/a/b/' notes.txt"))
        .await
        .expect("runs");
    assert_eq!(on.output, off.output);
    assert!(on.output.contains(IN_PLACE_EDIT_GUIDANCE), "{}", on.output);
}

#[tokio::test]
async fn an_explicit_yield_zero_keeps_the_session_shape() {
    let manager = session_manager();
    let (config, _temp) = shell_config_with(host(), Some(Arc::clone(&manager)), Some(15_000));
    let result = run_shell(
        &config,
        ShellRequest {
            yield_ms: Some(0),
            ..command_request("true")
        },
    )
    .await
    .expect("runs");
    assert!(result.output.contains("Session ps-"), "{}", result.output);
    assert_eq!(
        manager.list().0.len(),
        1,
        "an explicit session is not released"
    );
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn pty_true_keeps_its_own_ten_second_window_and_pty_false_takes_the_budget() {
    assert_eq!(session_window(None, Some(true)), Some(10_000));
    assert_eq!(session_window(None, Some(false)), None);

    let manager = session_manager();
    let (config, _temp) = shell_config_with(host(), Some(Arc::clone(&manager)), Some(15_000));
    let pty = run_shell(
        &config,
        ShellRequest {
            pty: Some(true),
            ..command_request("true")
        },
    )
    .await
    .expect("a refusal is a result");
    assert!(pty.is_error);
    let envelope: serde_json::Value =
        serde_json::from_str(&pty.output).expect("the refusal is JSON");
    assert_eq!(envelope["error"]["code"], "pty_unavailable");

    let off = {
        let (config, _temp) = shell_config_with(host(), Some(Arc::clone(&manager)), None);
        run_shell(
            &config,
            ShellRequest {
                pty: Some(false),
                ..command_request("printf hi")
            },
        )
        .await
    }
    .expect("runs");
    let on = run_shell(
        &config,
        ShellRequest {
            pty: Some(false),
            ..command_request("printf hi")
        },
    )
    .await
    .expect("runs");
    assert_eq!(on.output, off.output, "pty: false is the same as no pty");
}

#[tokio::test]
async fn a_timeout_inside_the_budget_terminates_and_projects_like_one_shot() {
    let command = "sleep 5";
    let off = {
        let (config, _temp) = shell_config_with(host(), Some(session_manager()), None);
        run_shell(
            &config,
            ShellRequest {
                timeout_ms: Some(200),
                ..command_request(command)
            },
        )
        .await
    }
    .expect("runs");
    let manager = session_manager();
    let on = {
        let (config, _temp) = shell_config_with(host(), Some(Arc::clone(&manager)), Some(5_000));
        run_shell(
            &config,
            ShellRequest {
                timeout_ms: Some(200),
                ..command_request(command)
            },
        )
        .await
    }
    .expect("runs");
    assert_eq!(on.output, off.output, "timed-out text must match one-shot");
    assert!(on.is_error);
    assert!(on.output.contains("Exit code: 124"), "{}", on.output);
    assert!(!on.output.contains("Session ps-"), "{}", on.output);
    assert!(manager.list().0.is_empty(), "the record is released");
}

#[tokio::test]
async fn a_timeout_the_executor_reports_as_an_error_keeps_that_shape_under_the_budget() {
    let manager = session_manager();
    let (config, _temp) = shell_config_with(
        Arc::new(TimeoutErrorExecutor::new()),
        Some(Arc::clone(&manager)),
        Some(5_000),
    );
    let on = run_shell(
        &config,
        ShellRequest {
            timeout_ms: Some(200),
            ..command_request("sleep 5")
        },
    )
    .await;
    let (off_config, _off_temp) = shell_config_with(
        Arc::new(TimeoutErrorExecutor::new()),
        Some(session_manager()),
        None,
    );
    let off = run_shell(
        &off_config,
        ShellRequest {
            timeout_ms: Some(200),
            ..command_request("sleep 5")
        },
    )
    .await;
    assert!(
        matches!(on, Err(ToolError::ToolTimeout)),
        "the projected timeout must keep the executor's error shape"
    );
    assert!(matches!(off, Err(ToolError::ToolTimeout)));
    assert!(manager.list().0.is_empty(), "the record is released");
}

#[tokio::test]
async fn two_short_commands_under_the_budget_both_project_and_release() {
    let manager = session_manager();
    let (config, _temp) = shell_config_with(host(), Some(Arc::clone(&manager)), Some(15_000));
    let first = run_shell(&config, command_request("printf one"))
        .await
        .expect("runs");
    let second = run_shell(&config, command_request("printf two"))
        .await
        .expect("runs");
    assert!(first.output.contains("one"), "{}", first.output);
    assert!(second.output.contains("two"), "{}", second.output);
    assert!(!first.output.contains("Session ps-"), "{}", first.output);
    assert!(!second.output.contains("Session ps-"), "{}", second.output);
    assert!(manager.list().0.is_empty());
}

#[tokio::test]
async fn a_command_still_running_at_the_budget_hands_off_and_stays_alive() {
    let manager = session_manager();
    let (config, _temp) = shell_config_with(host(), Some(Arc::clone(&manager)), Some(300));
    let started = Instant::now();
    let result = run_shell(&config, command_request("sleep 30"))
        .await
        .expect("runs");
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "the budget window elapsed: {:?}",
        started.elapsed()
    );
    assert!(result.output.contains("Session ps-"), "{}", result.output);
    assert!(
        result
            .output
            .contains("Do not poll it, and do not start another command for the same result."),
        "{}",
        result.output
    );
    assert!(!result.is_error);
    let listed = manager.list().0;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].status, SessionStatus::Running);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        manager.list().0[0].status,
        SessionStatus::Running,
        "the process was not killed at the budget"
    );
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn an_explicit_timeout_after_the_budget_still_hands_off_first() {
    let manager = session_manager();
    let (config, _temp) = shell_config_with(host(), Some(Arc::clone(&manager)), Some(300));
    let result = run_shell(
        &config,
        ShellRequest {
            timeout_ms: Some(10_000),
            ..command_request("sleep 30")
        },
    )
    .await
    .expect("runs");
    assert!(result.output.contains("Session ps-"), "{}", result.output);
    assert_eq!(manager.list().0.len(), 1);
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn a_session_limit_refusal_before_the_window_kills_the_process_and_reports_it() {
    let manager = session_manager_with(SessionLimits {
        max_active: 1,
        buffer_bytes: 1_048_576,
    });
    let (config, _temp) = shell_config_with(host(), Some(Arc::clone(&manager)), Some(300));
    let held = run_shell(&config, command_request("sleep 30"))
        .await
        .expect("runs");
    assert!(held.output.contains("Session ps-"), "{}", held.output);
    let refused = run_shell(&config, command_request("sleep 30"))
        .await
        .expect("runs");
    assert!(refused.is_error);
    let envelope: serde_json::Value =
        serde_json::from_str(&refused.output).expect("the refusal is JSON");
    assert_eq!(envelope["error"]["code"], "session_limit");
    let listed = manager.list().0;
    assert_eq!(listed.len(), 1, "only the held session remains");
    assert_eq!(listed[0].status, SessionStatus::Running);
    manager
        .shutdown_all(rsia_core::tools::shell::session::TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn a_turn_without_a_manager_ignores_the_budget_and_runs_one_shot() {
    let (config, _temp) = shell_config_with(host(), None, Some(300));
    let result = run_shell(&config, command_request("printf short"))
        .await
        .expect("runs");
    assert!(result.output.contains("short"), "{}", result.output);
    assert!(!result.output.contains("Session ps-"), "{}", result.output);
    assert!(!result.is_error);
}

#[tokio::test]
async fn a_call_without_the_budget_stays_one_shot() {
    let manager = session_manager();
    let (config, _temp) = shell_config_with(host(), Some(Arc::clone(&manager)), None);
    let result = run_shell(&config, command_request("printf short"))
        .await
        .expect("runs");
    assert!(!result.output.contains("Session ps-"), "{}", result.output);
    assert!(manager.list().0.is_empty());
}
