//! Sticky shell reuse across the calls of one turn (spec 52.6).
//!
//! Every test drives the real resident pipe shell through `execute_shell` on
//! the reference executor, so the wrapper, the delimiter, the two stream
//! readers, the binding check, and the failure paths run as the daemon runs
//! them.

#![allow(dead_code, unused_imports)]

use crate::support;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::policy::ToolPolicyHook;
use rsia_core::tools::shell::{
    Access, CommandExecutor, CommandPolicy, ExecutionBackend, RULESET_CURRENT, STDERR_HEADER,
    STDOUT_HEADER, ShellAuditKind, ShellEscalation, ShellOrigin, ShellPolicyHook, ShellRequest,
    ShellToolConfig, StickyShells, TerminationReason, TokioExecutor, UnavailableRebinder,
    execute_shell, fingerprint,
};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolError, ToolId, ToolResult};
use rsia_protocol::ToolCallId;

use support::policy::turn_context;
use support::shell::{
    RecordingAudit, RecordingExecutor, command_request, fixture, redaction, run_shell,
    session_manager,
};

/// One workspace plus everything a sticky configuration needs.
struct Workspace {
    _temp: tempfile::TempDir,
    rw: PathBuf,
    policy: CommandPolicy,
    audit: Arc<RecordingAudit>,
    sticky: Arc<StickyShells>,
    executor: Arc<dyn CommandExecutor>,
}

impl Workspace {
    fn new() -> Self {
        let fixture = fixture();
        let mut policy = fixture.policy;
        policy.execution = ExecutionBackend::Host;
        Self {
            _temp: fixture.temp,
            rw: fixture.rw,
            policy,
            audit: Arc::new(RecordingAudit::default()),
            sticky: Arc::new(StickyShells::new(None)),
            executor: Arc::new(TokioExecutor::new()),
        }
    }

    /// A configuration over `policy` with the sticky state on or off.
    fn config(&self, policy: CommandPolicy, sticky: bool) -> ShellToolConfig {
        ShellToolConfig {
            policy,
            cwd: self.rw.clone(),
            executor: Arc::clone(&self.executor),
            audit: self.audit.clone() as Arc<dyn rsia_core::tools::shell::ShellAuditSink>,
            redaction: redaction(),
            roots: Vec::new(),
            rebind: Arc::new(UnavailableRebinder),
            git_author: None,
            client_env: None,
            origin: ShellOrigin::Agent,
            remember_git_session: true,
            execution: ExecutionBackend::Host,
            policy_integrity: None,
            spill_dir: None,
            sessions: None,
            foreground_budget_ms: None,
            session_policy: None,
            sticky: sticky.then(|| Arc::clone(&self.sticky)),
        }
    }

    fn sticky_config(&self) -> ShellToolConfig {
        self.config(self.policy.clone(), true)
    }

    /// Creates and returns the `sub` directory inside the workspace.
    fn sub(&self) -> PathBuf {
        let sub = self.rw.join("sub");
        std::fs::create_dir_all(&sub).expect("create subdirectory");
        sub
    }
}

async fn call(config: &ShellToolConfig, request: ShellRequest) -> ToolResult {
    run_shell(config, request)
        .await
        .expect("the call returns a tool result")
}

fn no_roots() -> EffectiveRoots {
    EffectiveRoots {
        workspace: Vec::new(),
        external: Vec::new(),
        one_shot: Vec::new(),
    }
}

fn shell_call(request: &ShellRequest) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new("shell.exec").expect("tool id"),
        serde_json::to_value(request).expect("request json"),
    )
}

#[tokio::test]
async fn ac1_cd_and_environment_persist_across_calls() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    let sub = workspace.sub();
    let canonical_sub = std::fs::canonicalize(&sub).expect("canonical sub");

    let cd = call(&config, command_request("cd sub")).await;
    assert!(!cd.is_error, "cd must succeed: {}", cd.output);

    let pwd = call(&config, command_request("pwd")).await;
    assert!(
        pwd.output.contains(&canonical_sub.display().to_string()),
        "pwd follows the resident shell: {}",
        pwd.output
    );
    assert!(!pwd.output.contains("__RSIA_STICKY_"), "{}", pwd.output);

    let export = call(&config, command_request("export STICKY_MARK=from_previous")).await;
    assert!(!export.is_error, "{}", export.output);
    let echo = call(&config, command_request("echo $STICKY_MARK")).await;
    assert!(echo.output.contains("from_previous"), "{}", echo.output);
}

#[tokio::test]
async fn ac2_sticky_off_keeps_the_one_shot_path() {
    let workspace = Workspace::new();
    let recorder = Arc::new(RecordingExecutor::new(b"one-shot\n", b""));
    let mut config = workspace.config(workspace.policy.clone(), false);
    config.executor = recorder.clone();

    let first = call(&config, command_request("echo hi")).await;
    let second = call(&config, command_request("echo hi")).await;
    assert!(first.output.contains("one-shot"), "{}", first.output);
    assert!(second.output.contains("one-shot"), "{}", second.output);
    assert_eq!(
        recorder.calls.lock().expect("calls").len(),
        2,
        "each call runs through the executor"
    );
}

#[tokio::test]
async fn ac3_an_explicit_cwd_rebuilds_the_shell() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    let sub = workspace.sub();
    let canonical_sub = std::fs::canonicalize(&sub).expect("canonical sub");
    call(&config, command_request("export STICKY_MARK=one")).await;

    let mut explicit = command_request("echo $STICKY_MARK");
    explicit.cwd = Some("sub".to_owned());
    let rebuilt = call(&config, explicit).await;
    assert!(!rebuilt.is_error, "{}", rebuilt.output);
    assert!(
        !rebuilt.output.contains("one"),
        "an explicit cwd rebuilds the shell: {}",
        rebuilt.output
    );

    let pwd = call(&config, command_request("pwd")).await;
    assert!(
        pwd.output.contains(&canonical_sub.display().to_string()),
        "the rebuilt shell stays at the explicit cwd: {}",
        pwd.output
    );
}

#[tokio::test]
async fn ac3_a_narrower_turn_policy_rebuilds_the_shell() {
    let workspace = Workspace::new();
    let mut config = workspace.sticky_config();
    config.session_policy = Some(Arc::new(workspace.policy.clone()));
    call(&config, command_request("export STICKY_MARK=wide")).await;
    let kept = call(&config, command_request("echo $STICKY_MARK")).await;
    assert!(kept.output.contains("wide"), "{}", kept.output);

    let mut narrow = workspace.policy.clone();
    narrow.read_roots = vec![workspace.rw.clone()];
    narrow.read_only_roots = Vec::new();
    let mut narrowed = workspace.config(narrow, true);
    narrowed.session_policy = Some(Arc::new(workspace.policy.clone()));
    let rebuilt = call(&narrowed, command_request("echo $STICKY_MARK")).await;
    assert!(!rebuilt.is_error, "{}", rebuilt.output);
    assert!(
        !rebuilt.output.contains("wide"),
        "a narrower policy rebuilds the shell: {}",
        rebuilt.output
    );
}

#[tokio::test]
async fn ac3_a_changed_root_snapshot_rebuilds_the_shell() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    call(&config, command_request("export STICKY_MARK=fingerprint")).await;
    let kept = call(&config, command_request("echo $STICKY_MARK")).await;
    assert!(kept.output.contains("fingerprint"), "{}", kept.output);

    let mut changed = workspace.policy.clone();
    changed.writable.fingerprint = "changed-snapshot".to_owned();
    let changed_config = workspace.config(changed, true);
    let rebuilt = call(&changed_config, command_request("echo $STICKY_MARK")).await;
    assert!(!rebuilt.is_error, "{}", rebuilt.output);
    assert!(
        !rebuilt.output.contains("fingerprint"),
        "a changed root snapshot rebuilds the shell: {}",
        rebuilt.output
    );

    let again = call(&changed_config, command_request("echo $STICKY_MARK")).await;
    assert!(
        !again.output.contains("fingerprint"),
        "the rebuilt shell stays on the new binding: {}",
        again.output
    );
}

#[tokio::test]
async fn ac4_an_echoed_wrapper_line_is_uncertain_and_the_next_call_starts_fresh() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    call(
        &config,
        command_request("export STICKY_MARK=before_uncertain"),
    )
    .await;

    // `exec 2>&1` merges the shell's stderr into stdout; `set -v` then echoes
    // the next wrapper line, whose end-marker suffix is the literal
    // `$__rsia_sticky_rc`.
    let armed = call(&config, command_request("exec 2>&1; set -v")).await;
    assert!(
        !armed.is_error,
        "the arming call completes: {}",
        armed.output
    );

    let broken = call(&config, command_request("echo hi")).await;
    assert!(
        broken.is_error,
        "the boundary is unreadable: {}",
        broken.output
    );
    assert!(
        broken.output.contains("sticky_shell_uncertain"),
        "{}",
        broken.output
    );
    assert!(
        broken
            .output
            .contains("Retry once; the next call starts from a clean sticky shell."),
        "{}",
        broken.output
    );

    let fresh = call(&config, command_request("echo $STICKY_MARK")).await;
    assert!(
        !fresh.is_error,
        "the next call starts from a clean shell: {}",
        fresh.output
    );
    assert!(
        !fresh.output.contains("before_uncertain"),
        "{}",
        fresh.output
    );
    let recovered = call(&config, command_request("echo recovered")).await;
    assert!(
        recovered.output.contains("recovered"),
        "{}",
        recovered.output
    );
}

#[tokio::test]
async fn ac4_a_timeout_terminates_the_shell_and_the_next_call_starts_fresh() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    call(
        &config,
        command_request("export STICKY_MARK=before_timeout"),
    )
    .await;

    let mut slow = command_request("sleep 5");
    slow.timeout_ms = Some(100);
    let timed_out = call(&config, slow).await;
    assert!(timed_out.is_error, "{}", timed_out.output);
    assert!(
        timed_out
            .output
            .contains("Command timed out and was terminated."),
        "{}",
        timed_out.output
    );

    let fresh = call(&config, command_request("echo $STICKY_MARK")).await;
    assert!(!fresh.is_error, "{}", fresh.output);
    assert!(!fresh.output.contains("before_timeout"), "{}", fresh.output);
}

#[tokio::test]
async fn ac4_a_shell_exit_reports_its_status_and_the_next_call_starts_fresh() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    call(&config, command_request("export STICKY_MARK=before_exit")).await;

    let exited = call(&config, command_request("exit 3")).await;
    assert!(exited.is_error, "{}", exited.output);
    assert!(exited.output.contains("Exit code: 3"), "{}", exited.output);

    let fresh = call(&config, command_request("echo $STICKY_MARK")).await;
    assert!(!fresh.is_error, "{}", fresh.output);
    assert!(!fresh.output.contains("before_exit"), "{}", fresh.output);
}

#[tokio::test]
async fn ac6_bypass_calls_neither_read_nor_build_the_sticky_shell() {
    let workspace = Workspace::new();
    let mut config = workspace.sticky_config();
    config.sessions = Some(session_manager());
    let sessions = config.sessions.clone().expect("sessions");
    call(&config, command_request("export STICKY_MARK=kept")).await;

    let mut argv = command_request("unused");
    argv.command = None;
    argv.argv = Some(vec![
        "sh".to_owned(),
        "-c".to_owned(),
        "echo argv:$STICKY_MARK".to_owned(),
    ]);
    let argv_result = call(&config, argv).await;
    assert!(
        argv_result.output.contains("argv:"),
        "{}",
        argv_result.output
    );
    assert!(
        !argv_result.output.contains("argv:kept"),
        "an argv call does not see the sticky environment: {}",
        argv_result.output
    );

    let mut escalated = command_request("echo escalated:$STICKY_MARK");
    escalated.escalate = Some(ShellEscalation {
        root: workspace.rw.to_string_lossy().into_owned(),
        access: Access::Read,
    });
    let escalate_result = call(&config, escalated).await;
    assert!(!escalate_result.is_error, "{}", escalate_result.output);
    assert!(
        escalate_result.output.contains("escalated:"),
        "{}",
        escalate_result.output
    );
    assert!(
        !escalate_result.output.contains("escalated:kept"),
        "an escalated call does not see the sticky environment: {}",
        escalate_result.output
    );

    let mut handed = command_request("echo handed");
    handed.yield_ms = Some(0);
    let handed_result = call(&config, handed).await;
    assert!(!handed_result.is_error, "{}", handed_result.output);
    assert_eq!(
        sessions.list().0.len(),
        1,
        "the handed-off call is one session record"
    );

    let kept = call(&config, command_request("echo $STICKY_MARK")).await;
    assert!(kept.output.contains("kept"), "{}", kept.output);
}

#[tokio::test]
async fn ac7_the_sticky_shell_is_not_a_session_record() {
    let workspace = Workspace::new();
    let mut config = workspace.sticky_config();
    config.sessions = Some(session_manager());
    let sessions = config.sessions.clone().expect("sessions");

    let result = call(&config, command_request("echo hi")).await;
    assert!(result.output.contains("hi"), "{}", result.output);
    let (records, active, max_active) = sessions.list();
    assert!(records.is_empty(), "no session record is created");
    assert_eq!(active, 0, "no active session is consumed");
    assert_eq!(max_active, 8);
}

#[tokio::test]
async fn ac7_the_turn_end_terminates_the_sticky_shell() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    call(&config, command_request("export STICKY_MARK=at_turn_end")).await;
    assert!(
        workspace
            .sticky
            .default_cwd(&workspace.policy, &command_request("echo $STICKY_MARK"))
            .is_some(),
        "the sticky shell is live before the turn ends"
    );

    workspace
        .sticky
        .shutdown_all(TerminationReason::Killed)
        .await;
    assert!(
        workspace
            .sticky
            .default_cwd(&workspace.policy, &command_request("echo $STICKY_MARK"))
            .is_none(),
        "the turn end clears the slot"
    );

    let fresh = call(&config, command_request("echo $STICKY_MARK")).await;
    assert!(!fresh.is_error, "{}", fresh.output);
    assert!(!fresh.output.contains("at_turn_end"), "{}", fresh.output);
}

#[tokio::test]
async fn ac8_the_classification_baseline_follows_the_shell_cwd() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    let sub = workspace.sub();
    std::fs::write(sub.join("data.txt"), "from-sub\n").expect("write data file");
    let canonical_sub = std::fs::canonicalize(&sub).expect("canonical sub");

    call(&config, command_request("cd sub")).await;

    let request = command_request("cat data.txt");
    let result = call(&config, request.clone()).await;
    assert!(result.output.contains("from-sub"), "{}", result.output);

    let expected = fingerprint(
        &request,
        &canonical_sub,
        RULESET_CURRENT,
        &config.policy.writable_fingerprint(),
    );
    let executed = workspace
        .audit
        .take()
        .into_iter()
        .rfind(|event| event.kind == ShellAuditKind::Executed)
        .expect("an executed event");
    assert_eq!(
        executed.fingerprint, expected,
        "the execution baseline is the shell cwd"
    );

    let hook = ShellPolicyHook::from_config(&config);
    let hook_policy = config
        .policy
        .for_invocation(&no_roots(), config.policy.writable.clone());
    let hook_expected = fingerprint(
        &request,
        &canonical_sub,
        RULESET_CURRENT,
        &hook_policy.writable_fingerprint(),
    );
    let facts = hook.hook_facts(&shell_call(&request), &turn_context(), &no_roots());
    let containment = facts.containment.expect("the hook publishes containment");
    assert_eq!(
        containment.fingerprint, hook_expected,
        "the approval baseline is the shell cwd"
    );
}

#[tokio::test]
async fn ac8_a_removed_cwd_rebuilds_the_shell_at_the_session_cwd() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    let sub = workspace.sub();
    let canonical_rw = std::fs::canonicalize(&workspace.rw).expect("canonical rw");
    call(&config, command_request("cd sub")).await;
    let inside = call(&config, command_request("pwd")).await;
    assert!(inside.output.contains("sub"), "{}", inside.output);

    std::fs::remove_dir_all(&sub).expect("remove sub");
    let pwd = call(&config, command_request("pwd")).await;
    assert!(!pwd.is_error, "{}", pwd.output);
    assert!(
        pwd.output.contains(&canonical_rw.display().to_string()),
        "the shell restarts at the session cwd: {}",
        pwd.output
    );
    assert!(
        !pwd.output
            .contains(&canonical_rw.join("sub").display().to_string()),
        "{}",
        pwd.output
    );
}

#[tokio::test]
async fn ac9_bytes_after_the_end_marker_are_dropped() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();

    let armed = call(
        &config,
        command_request("(sleep 0.2; echo late_stdout; echo late_stderr >&2) &"),
    )
    .await;
    assert!(
        !armed.is_error,
        "the call must not wait for the background writer: {}",
        armed.output
    );
    assert!(!armed.output.contains("late_stdout"), "{}", armed.output);

    tokio::time::sleep(Duration::from_millis(600)).await;

    let next = call(&config, command_request("echo fresh")).await;
    assert!(next.output.contains("fresh"), "{}", next.output);
    assert!(
        !next.output.contains("late_stdout"),
        "stdout residue is dropped: {}",
        next.output
    );
    assert!(
        !next.output.contains("late_stderr"),
        "stderr residue is dropped: {}",
        next.output
    );
}

#[tokio::test]
async fn stdout_and_stderr_stay_separate_and_carry_no_markers() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();

    let result = call(&config, command_request("echo out_line; echo err_line >&2")).await;
    assert!(!result.is_error, "{}", result.output);
    let stdout_at = result
        .output
        .find(STDOUT_HEADER)
        .expect("the stdout section");
    let stderr_at = result
        .output
        .find(STDERR_HEADER)
        .expect("the stderr section");
    assert!(stdout_at < stderr_at, "{}", result.output);
    let out_line = result.output.find("out_line").expect("the stdout body");
    let err_line = result.output.find("err_line").expect("the stderr body");
    assert!(out_line < stderr_at, "{}", result.output);
    assert!(err_line > stderr_at, "{}", result.output);
    assert!(
        !result.output.contains("__RSIA_STICKY_"),
        "{}",
        result.output
    );
}

#[tokio::test]
async fn xtrace_on_stderr_does_not_cut_the_stderr_capture_short() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    // `set -x` traces the wrapper line, including the sync line's printf, to
    // stderr. The trace must stay in the capture instead of closing it early,
    // and the next call must still capture its own stderr.
    let result = call(&config, command_request("set -x; echo err_line >&2")).await;
    assert!(!result.is_error, "{}", result.output);
    assert!(result.output.contains("err_line"), "{}", result.output);

    let next = call(&config, command_request("echo err_line_two >&2")).await;
    assert!(!next.is_error, "{}", next.output);
    assert!(next.output.contains("err_line_two"), "{}", next.output);
}

#[tokio::test]
async fn stderr_without_a_trailing_newline_is_captured() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    let result = call(&config, command_request("printf 'no_newline' >&2")).await;
    assert!(!result.is_error, "{}", result.output);
    assert!(result.output.contains("no_newline"), "{}", result.output);
    // The wrapper newline that opens the sync line is not body.
    assert!(
        !result.output.contains(
            "no_newline
"
        ),
        "{}",
        result.output
    );
}

#[tokio::test]
async fn a_shell_that_merges_stderr_into_stdout_still_settles() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    // `exec 2>&1` moves the shell's stderr off this pipe for good, so the sync
    // line can no longer reach the stderr reader; end of file closes the
    // stderr window instead of holding the call open.
    let result = call(
        &config,
        command_request("exec 2>&1; echo out_line; echo err_line >&2"),
    )
    .await;
    assert!(!result.is_error, "{}", result.output);
    assert!(result.output.contains("out_line"), "{}", result.output);
    assert!(result.output.contains("err_line"), "{}", result.output);
}

#[tokio::test]
async fn b07_concurrent_sticky_calls_are_serialised_in_one_shell() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    let log = workspace.rw.join("order.log");
    let log_display = log.display();

    let first = command_request(&format!(
        "echo start1 >> '{log_display}'; sleep 0.3; echo end1 >> '{log_display}'"
    ));
    let second = command_request(&format!(
        "echo start2 >> '{log_display}'; echo end2 >> '{log_display}'"
    ));
    let (a, b) = tokio::join!(call(&config, first), call(&config, second));
    assert!(!a.is_error, "{}", a.output);
    assert!(!b.is_error, "{}", b.output);

    let text = std::fs::read_to_string(&log).expect("the order log");
    let lines: Vec<&str> = text.lines().collect();
    let expected_a = ["start1", "end1", "start2", "end2"];
    let expected_b = ["start2", "end2", "start1", "end1"];
    assert!(
        lines == expected_a || lines == expected_b,
        "one command runs at a time: {lines:?}"
    );
}

#[tokio::test]
async fn a_cancelled_call_terminates_the_shell_and_the_next_call_starts_fresh() {
    let workspace = Workspace::new();
    let config = workspace.sticky_config();
    call(&config, command_request("export STICKY_MARK=before_cancel")).await;

    let cancel = CancelToken::new();
    let firing = cancel.clone();
    let canceller = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        firing.cancel();
    });
    let limits = Limits::new(30_000, 64 * 1024);
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let result = execute_shell(&config, ToolCallId::new(), command_request("sleep 5"), &ctx).await;
    canceller.await.expect("the canceller task");
    assert!(
        matches!(result, Err(ToolError::Cancelled)),
        "a cancelled call returns the cancel error"
    );

    let fresh = call(&config, command_request("echo $STICKY_MARK")).await;
    assert!(!fresh.is_error, "{}", fresh.output);
    assert!(!fresh.output.contains("before_cancel"), "{}", fresh.output);
}
