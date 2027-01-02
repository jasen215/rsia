#![allow(dead_code, unused_imports)]
//! `shell.exec` misuse guidance integration tests (spec 52.11).

use crate::support;

use std::sync::Arc;

use rsia_core::tools::shell::tool::PROXY_DENIAL_NOTICE;
use rsia_core::tools::shell::{
    DenialReason, EXIT_CODE_PREFIX, IN_PLACE_EDIT_GUIDANCE, NO_OUTPUT_PLACEHOLDER, RiskLevel,
    SANDBOX_DENIAL_NOTICE, STDERR_HEADER, STDOUT_HEADER, SandboxCapabilities, ShellAuditKind,
    ShellError, ShellOrigin, ShellRequest, ShellToolConfig, TIMED_OUT_STATUS_LINE, evaluate,
    execute_shell,
};
use rsia_extension::{CallCtx, Limits};
use rsia_protocol::ToolCallId;
use support::block_on_poll_once;
use support::shell::{
    FailingExecutor, RecordingAudit, RecordingExecutor, command_request, fixture, redaction,
    request,
};

fn config(
    executor: Arc<dyn rsia_core::tools::shell::CommandExecutor>,
    audit: Arc<RecordingAudit>,
) -> (ShellToolConfig, tempfile::TempDir) {
    let fixture = fixture();
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy.clone(),
        cwd: fixture.rw.clone(),
        executor,
        audit,
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(rsia_core::tools::shell::UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    (config, fixture.temp)
}

fn run(
    config: &ShellToolConfig,
    request: &ShellRequest,
) -> Result<rsia_extension::ToolResult, rsia_extension::ToolError> {
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    block_on_poll_once(execute_shell(
        config,
        ToolCallId::new(),
        request.clone(),
        &ctx,
    ))
}

#[test]
fn a_sed_in_place_command_matches_the_result_golden() {
    let executor = Arc::new(RecordingExecutor::new(b"out", b""));
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(executor.clone(), audit.clone());
    let command = command_request("sed -i 's/a/b/' notes.txt");
    let result = run(&config, &command).unwrap();
    assert_eq!(
        result.output,
        include_str!("fixtures/shell_misuse_guidance.txt")
    );
    assert!(!result.is_error);
    assert_eq!(executor.call_count(), 1);

    let events = audit.take();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, ShellAuditKind::Executed);
    let plan = evaluate(&command, &config.policy, &config.cwd, None).unwrap();
    assert_eq!(events[0].level, plan.verdict.level);
    assert_eq!(events[0].ruleset, plan.verdict.ruleset);
    assert_eq!(events[0].rule_ids, plan.verdict.rule_ids());

    let control = run(&config, &request(&["touch", "a.txt"])).unwrap();
    let meta = result.output_meta.expect("misuse meta");
    let control_meta = control.output_meta.expect("control meta");
    assert_eq!(meta.bytes_returned, control_meta.bytes_returned);
    assert_eq!(meta.bytes_kept, control_meta.bytes_kept);
    assert_eq!(meta.bytes_marker, control_meta.bytes_marker);
    assert_eq!(meta.truncated, control_meta.truncated);
}

#[test]
fn a_perl_in_place_command_appends_the_guidance() {
    for command in [
        "perl -pi -e 's/a/b/' notes.txt",
        "perl -i -pe 's/a/b/' notes.txt",
    ] {
        let executor = Arc::new(RecordingExecutor::new(b"out", b""));
        let (config, _temp) = config(executor, Arc::new(RecordingAudit::default()));
        let result = run(&config, &command_request(command)).unwrap();
        assert!(
            result.output.contains(STDOUT_HEADER),
            "{command}: {}",
            result.output
        );
        assert!(
            result.output.ends_with(IN_PLACE_EDIT_GUIDANCE),
            "{command}: {}",
            result.output
        );
    }
}

#[test]
fn python_and_node_script_writes_append_the_guidance() {
    for command in [
        "python3 -c \"s=open('notes.txt').read().replace('a','b'); open('notes.txt','w').write(s)\"",
        "python3 -c \"open('notes.txt').write_text(s)\"",
        "node -e \"require('fs').writeFileSync('notes.js', s)\"",
    ] {
        let executor = Arc::new(RecordingExecutor::new(b"out", b""));
        let (config, _temp) = config(executor.clone(), Arc::new(RecordingAudit::default()));
        let result = run(&config, &command_request(command)).unwrap();
        assert!(
            result.output.contains(IN_PLACE_EDIT_GUIDANCE),
            "{command}: {}",
            result.output
        );
        assert!(!result.is_error, "{command}: {}", result.output);
        assert_eq!(executor.call_count(), 1, "{command}");
    }
}

#[test]
fn a_heredoc_python_rewrite_appends_the_guidance() {
    let command = "python3 - <<'EOF'\ns = open('notes.txt').read()\ns = s.replace('a', 'b')\nopen('notes.txt', 'w').write(s)\nEOF";
    let executor = Arc::new(RecordingExecutor::new(b"", b""));
    let (config, _temp) = config(executor.clone(), Arc::new(RecordingAudit::default()));
    let result = run(&config, &command_request(command)).unwrap();
    assert!(!result.is_error, "{}", result.output);
    assert!(
        result.output.contains(IN_PLACE_EDIT_GUIDANCE),
        "{}",
        result.output
    );
    assert_eq!(executor.call_count(), 1);
}

#[test]
fn argv_mode_detects_the_joined_words() {
    for argv in [
        vec!["sed", "-i", "s/a/b/", "notes.txt"],
        vec!["python3", "-c", "open('f','w').write_text(s)"],
    ] {
        let executor = Arc::new(RecordingExecutor::new(b"out", b""));
        let (config, _temp) = config(executor, Arc::new(RecordingAudit::default()));
        let result = run(&config, &request(&argv)).unwrap();
        assert!(result.output.contains(IN_PLACE_EDIT_GUIDANCE), "{argv:?}");
    }
    let executor = Arc::new(RecordingExecutor::new(b"out", b""));
    let (config, _temp) = config(executor, Arc::new(RecordingAudit::default()));
    let result = run(&config, &request(&["python3", "-c", "print(1)"])).unwrap();
    assert!(!result.output.contains(IN_PLACE_EDIT_GUIDANCE));
    assert_eq!(result.output, format!("{STDOUT_HEADER}out{STDERR_HEADER}"));
}

#[test]
fn the_guidance_lands_after_output_and_before_the_exit_line() {
    let mut executor = RecordingExecutor::new(b"out", b"");
    executor.status = 7;
    let (config, _temp) = config(Arc::new(executor), Arc::new(RecordingAudit::default()));
    let result = run(&config, &command_request("sed -i 's/a/b/' notes.txt")).unwrap();
    assert_eq!(
        result.output,
        format!("{STDOUT_HEADER}out{STDERR_HEADER}{IN_PLACE_EDIT_GUIDANCE}\n{EXIT_CODE_PREFIX}7")
    );
    assert!(result.is_error);
    let output = result.output.find("out").expect("output");
    let guidance = result
        .output
        .find(IN_PLACE_EDIT_GUIDANCE)
        .expect("guidance");
    let exit = result
        .output
        .find(EXIT_CODE_PREFIX)
        .expect("exit code line");
    assert!(output < guidance && guidance < exit);
}

#[test]
fn an_empty_output_puts_the_guidance_after_the_placeholder() {
    let executor = Arc::new(RecordingExecutor::new(b"", b""));
    let (config, _temp) = config(executor, Arc::new(RecordingAudit::default()));
    let result = run(&config, &command_request("sed -i 's/a/b/' notes.txt")).unwrap();
    assert_eq!(
        result.output,
        format!("{NO_OUTPUT_PLACEHOLDER}\n{IN_PLACE_EDIT_GUIDANCE}")
    );
}

#[test]
fn a_capture_timeout_still_appends_the_guidance() {
    let mut executor = RecordingExecutor::new(b"", b"");
    executor.timed_out = true;
    executor.status = 124;
    let (config, _temp) = config(Arc::new(executor), Arc::new(RecordingAudit::default()));
    let result = run(&config, &command_request("sed -i 's/a/b/' notes.txt")).unwrap();
    assert_eq!(
        result.output,
        format!(
            "{NO_OUTPUT_PLACEHOLDER}\n{IN_PLACE_EDIT_GUIDANCE}\n{TIMED_OUT_STATUS_LINE}\n{EXIT_CODE_PREFIX}124"
        )
    );
    assert!(result.is_error);
}

#[test]
fn the_truncation_marker_and_the_guidance_are_both_kept() {
    let executor = Arc::new(RecordingExecutor::new(&vec![b'x'; 70 * 1024], b""));
    let (config, _temp) = config(executor, Arc::new(RecordingAudit::default()));
    let result = run(&config, &command_request("sed -i 's/a/b/' notes.txt")).unwrap();
    assert!(
        result.output.contains("... [truncated"),
        "{}",
        result.output
    );
    assert!(result.output.ends_with(IN_PLACE_EDIT_GUIDANCE));
    let marker = result.output.find("... [truncated").expect("marker");
    let guidance = result
        .output
        .find(IN_PLACE_EDIT_GUIDANCE)
        .expect("guidance");
    assert!(marker < guidance);
    assert!(result.output_meta.expect("meta").truncated);
}

#[test]
fn a_denied_capture_never_appends_the_guidance() {
    let cases = [
        (
            SandboxCapabilities::files_only_allow(),
            DenialReason::Sandbox,
            SANDBOX_DENIAL_NOTICE,
        ),
        (
            SandboxCapabilities::files_only_proxy(),
            DenialReason::ProxyDenied,
            PROXY_DENIAL_NOTICE,
        ),
    ];
    for (capabilities, reason, notice) in cases {
        let mut executor = RecordingExecutor::new(b"", b"");
        executor.status = 1;
        executor.denied = true;
        executor.denial_reason = Some(reason);
        let (mut config, _temp) = config(Arc::new(executor), Arc::new(RecordingAudit::default()));
        config.policy.capabilities = capabilities;
        let result = run(&config, &command_request("sed -i 's/a/b/' notes.txt")).unwrap();
        assert!(
            !result.output.contains(IN_PLACE_EDIT_GUIDANCE),
            "{reason:?}: {}",
            result.output
        );
        assert!(
            result.output.contains(notice),
            "{reason:?}: {}",
            result.output
        );
        assert!(result.is_error);
    }
}

#[test]
fn only_the_agent_origin_receives_the_guidance() {
    for origin in [ShellOrigin::UserShell, ShellOrigin::Cron] {
        let executor = Arc::new(RecordingExecutor::new(b"out", b""));
        let (mut config, _temp) = config(executor.clone(), Arc::new(RecordingAudit::default()));
        config.origin = origin;
        let result = run(&config, &command_request("sed -i 's/a/b/' notes.txt")).unwrap();
        assert_eq!(
            result.output,
            format!("{STDOUT_HEADER}out{STDERR_HEADER}"),
            "{origin:?}"
        );
        assert!(!result.is_error);
        assert_eq!(executor.call_count(), 1);
    }
}

#[test]
fn a_pre_execution_refusal_carries_no_guidance() {
    let fixture = fixture();
    let executor = Arc::new(RecordingExecutor::new(b"", b""));
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy.clone(),
        cwd: fixture.rw.clone(),
        executor: executor.clone(),
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(rsia_core::tools::shell::UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    let read_only_target = fixture.ro.join("x");
    let refused = format!("sed -i 's/a/b/' {}", read_only_target.display());
    for command in [refused.as_str(), "sed -i 's/a/b/' x; rm -rf /"] {
        let result = run(&config, &command_request(command)).unwrap();
        assert!(result.is_error, "{command}: {}", result.output);
        assert!(
            !result.output.contains(IN_PLACE_EDIT_GUIDANCE),
            "{command}: {}",
            result.output
        );
        assert_eq!(executor.call_count(), 0, "{command}");
    }
}

#[test]
fn an_executor_error_carries_no_guidance() {
    let executor = Arc::new(FailingExecutor::new(ShellError::Spawn {
        detail: "denied by test".to_owned(),
    }));
    let (config, _temp) = config(executor, Arc::new(RecordingAudit::default()));
    let result = run(&config, &command_request("sed -i 's/a/b/' notes.txt")).unwrap();
    assert!(result.is_error);
    assert!(
        !result.output.contains(IN_PLACE_EDIT_GUIDANCE),
        "{}",
        result.output
    );
}

#[test]
fn repeated_hits_append_the_guidance_every_time() {
    let executor = Arc::new(RecordingExecutor::new(b"out", b""));
    let (config, _temp) = config(executor, Arc::new(RecordingAudit::default()));
    let first = run(&config, &command_request("sed -i 's/a/b/' notes.txt")).unwrap();
    let second = run(&config, &command_request("sed -i 's/a/b/' notes.txt")).unwrap();
    assert_eq!(first.output, second.output);
    assert!(first.output.ends_with(IN_PLACE_EDIT_GUIDANCE));
    assert!(second.output.ends_with(IN_PLACE_EDIT_GUIDANCE));
}

#[test]
fn a_safe_command_without_the_shape_is_unchanged() {
    let executor = Arc::new(RecordingExecutor::new(b"out", b"err"));
    let (config, _temp) = config(executor, Arc::new(RecordingAudit::default()));
    let result = run(&config, &request(&["touch", "a.txt"])).unwrap();
    assert_eq!(
        result.output,
        format!("{STDOUT_HEADER}out{STDERR_HEADER}err")
    );
    let result = run(&config, &command_request("grep -i x f")).unwrap();
    assert!(!result.output.contains(IN_PLACE_EDIT_GUIDANCE));
    assert_eq!(
        result.output,
        format!("{STDOUT_HEADER}out{STDERR_HEADER}err")
    );
}
