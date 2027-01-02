#![allow(dead_code, unused_imports)]
//! `shell.exec` execution tests (spec 52 §4-5).

use crate::support;

use std::sync::Arc;

use rsia_core::tools::shell::tool::PROXY_DENIAL_NOTICE;
use rsia_core::tools::shell::{
    DENIED_HOSTS_PREFIX, DenialReason, ESCALATE_GUIDANCE, EXIT_CODE_PREFIX, NO_OUTPUT_PLACEHOLDER,
    RiskLevel, SANDBOX_DENIAL_NOTICE, STDERR_HEADER, STDOUT_HEADER, SandboxCapabilities,
    ShellAuditKind, ShellError, ShellRequest, ShellToolConfig, TIMED_OUT_STATUS_LINE,
    execute_shell, fingerprint,
};
use rsia_extension::{CallCtx, Limits, ToolError};
use rsia_protocol::ToolCallId;
use support::block_on_poll_once;
use support::shell::{
    FailingExecutor, RecordingAudit, RecordingExecutor, fixture, redaction, request,
};

const CANNOT_WIDEN: &str = "This cannot be widened for this call. Use a narrower command inside what is allowed, or stop and tell the user what you need and why.";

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
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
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
) -> Result<rsia_extension::ToolResult, ToolError> {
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

/// The denied block's copy line, when the render produced one (spec 46.2 §4).
fn denial_line(output: &str) -> Option<&str> {
    output.lines().find(|line| {
        line.starts_with(SANDBOX_DENIAL_NOTICE) || line.starts_with(PROXY_DENIAL_NOTICE)
    })
}

#[test]
fn a_low_risk_argv_runs_with_a_tail_processed_output() {
    let executor = Arc::new(RecordingExecutor::new(b"out", b"err"));
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(executor.clone(), audit.clone());
    let result = run(&config, &request(&["touch", "a.txt"])).unwrap();
    assert!(!result.is_error);
    assert_eq!(
        result.output,
        format!("{STDOUT_HEADER}out{STDERR_HEADER}err")
    );
    let events = audit.take();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, ShellAuditKind::Executed);
    assert_eq!(events[0].level, RiskLevel::Low);
    assert_eq!(executor.call_count(), 1);
}

#[test]
fn a_nonzero_exit_is_a_normal_error_result() {
    let mut executor = RecordingExecutor::new(b"", b"");
    executor.status = 7;
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(Arc::new(executor), audit);
    let result = run(&config, &request(&["touch", "a.txt"])).unwrap();
    assert!(result.is_error);
    assert_eq!(
        result.output,
        format!("{NO_OUTPUT_PLACEHOLDER}\n{EXIT_CODE_PREFIX}7")
    );
}

#[test]
fn a_denied_command_carries_the_fixed_sandbox_copy() {
    let mut executor = RecordingExecutor::new(b"", b"cat: /secret: Permission denied\n");
    executor.status = 1;
    executor.denied = true;
    executor.denial_reason = Some(DenialReason::Sandbox);
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(Arc::new(executor), audit);
    let result = run(&config, &request(&["python3", "-c", "print(1)"])).unwrap();
    let denial = denial_line(&result.output).expect("a denial copy");
    assert!(denial.starts_with(SANDBOX_DENIAL_NOTICE), "{denial}");
    assert!(
        denial.ends_with(CANNOT_WIDEN),
        "the next step is the constant, verbatim: {denial}"
    );
    assert!(!denial.contains("escalate"), "{denial}");
    assert!(!denial.contains("(unverified): /secret"), "{denial}");
    assert!(
        denial.contains("Do not try to bypass the sandbox"),
        "{denial}"
    );
    assert!(!denial.contains("danger-full-access"), "{denial}");
    assert!(!result.output.starts_with('{'), "{}", result.output);
}

#[test]
fn an_ordinary_failure_has_no_denial_copy() {
    let mut executor = RecordingExecutor::new(b"", b"boom\n");
    executor.status = 7;
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(Arc::new(executor), audit);
    let result = run(&config, &request(&["touch", "a.txt"])).unwrap();
    assert!(
        denial_line(&result.output).is_none(),
        "an ordinary failure must not claim the sandbox refused it: {}",
        result.output
    );
    assert!(result.output.contains("boom"), "{}", result.output);
    assert!(
        result.output.ends_with(&format!("\n{EXIT_CODE_PREFIX}7")),
        "{}",
        result.output
    );
    assert!(!result.output.contains(CANNOT_WIDEN), "{}", result.output);
    assert!(
        !result.output.contains(ESCALATE_GUIDANCE),
        "{}",
        result.output
    );
}

#[test]
fn bounded_writes_execute_directly_in_bounded_mode() {
    let executor = Arc::new(RecordingExecutor::new(b"", b""));
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(executor.clone(), audit);
    for argv in [
        vec!["touch", "a"],
        vec!["mkdir", "dir"],
        vec!["cp", "a", "b"],
        vec!["mv", "b", "c"],
    ] {
        let result = run(&config, &request(&argv)).unwrap();
        assert!(!result.is_error, "{argv:?}");
    }
    assert_eq!(executor.call_count(), 4);
}

#[test]
fn a_denied_request_never_reaches_the_executor() {
    let executor = Arc::new(RecordingExecutor::new(b"", b""));
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(executor.clone(), audit.clone());
    let result = run(
        &config,
        &ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: None,
            command: Some("echo x > /dev/sda".into()),
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
    )
    .unwrap();
    assert!(result.is_error);
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(value["error"]["code"], "command_blocked");
    assert_eq!(executor.call_count(), 0);
    let events = audit.take();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, ShellAuditKind::Blocked);
    assert!(!events[0].rule_ids.is_empty());
}

#[test]
fn output_is_merged_and_processed_once_with_a_tail_window() {
    let executor = Arc::new(RecordingExecutor::new(b"out", b"err"));
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(executor, audit);
    let result = run(&config, &request(&["touch", "a.txt"])).unwrap();
    assert!(
        result.output.starts_with(STDOUT_HEADER),
        "{}",
        result.output
    );
    assert!(result.output.contains(STDERR_HEADER), "{}", result.output);
    let meta = result.output_meta.unwrap();
    assert_eq!(
        meta.capture_edge,
        rsia_extension::tool::output::CaptureEdge::Tail
    );
    assert_eq!(meta.lines_kept, 0);
    assert_eq!(meta.next_start_line, None);
}

#[test]
fn a_timeout_maps_to_tool_error_timeout() {
    let executor = Arc::new(FailingExecutor::new(ShellError::ToolTimeout {
        timeout_ms: 5,
    }));
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(executor, audit);
    assert!(matches!(
        run(&config, &request(&["touch", "a.txt"])),
        Err(ToolError::ToolTimeout)
    ));
}

#[test]
fn a_cancel_maps_to_tool_error_cancelled() {
    let executor = Arc::new(FailingExecutor::new(ShellError::Cancelled));
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(executor, audit);
    assert!(matches!(
        run(&config, &request(&["touch", "a.txt"])),
        Err(ToolError::Cancelled)
    ));
}

#[test]
fn executed_events_carry_level_ruleset_and_rule_ids_without_the_command_text() {
    let executor = Arc::new(RecordingExecutor::new(b"", b""));
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(executor, audit.clone());
    let _ = run(&config, &request(&["touch", "secret-name.txt"])).unwrap();
    let events = audit.take();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, ShellAuditKind::Executed);
    assert_eq!(events[0].ruleset, "rsia.shell.risk.v7");
    assert_eq!(events[0].fingerprint.len(), 64);
    let rendered = serde_json::to_string(&events[0]).unwrap();
    assert!(!rendered.contains("secret-name.txt"));
}

#[test]
fn an_enforced_denial_teaches_escalate() {
    let mut executor = RecordingExecutor::new(b"", b"Permission denied\n");
    executor.status = 1;
    executor.denied = true;
    let audit = Arc::new(RecordingAudit::default());
    let (mut config, _temp) = config(Arc::new(executor), audit);
    config.policy.capabilities = SandboxCapabilities::enforced();
    let result = run(&config, &request(&["python3", "-c", "print(1)"])).unwrap();
    let denial = denial_line(&result.output).expect("a denial copy");
    assert!(denial.starts_with(SANDBOX_DENIAL_NOTICE), "{denial}");
    assert!(
        denial.ends_with(rsia_core::tools::shell::ESCALATE_GUIDANCE),
        "the guidance line is the constant, verbatim: {denial}"
    );
}

#[test]
fn a_files_only_allow_denial_cannot_be_widened() {
    let mut executor = RecordingExecutor::new(b"", b"Permission denied\n");
    executor.status = 1;
    executor.denied = true;
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(Arc::new(executor), audit);
    let result = run(&config, &request(&["python3", "-c", "print(1)"])).unwrap();
    let expected = format!("{SANDBOX_DENIAL_NOTICE} {CANNOT_WIDEN}");
    assert_eq!(denial_line(&result.output), Some(expected.as_str()));
    assert!(!result.output.contains(ESCALATE_GUIDANCE));
    assert!(!result.output.contains("(unverified)"));
}

#[test]
fn a_bounded_denial_teaches_escalate() {
    let mut executor = RecordingExecutor::new(b"", b"Permission denied\n");
    executor.status = 1;
    executor.denied = true;
    executor.denial_reason = Some(DenialReason::Sandbox);
    let (mut config, _temp) = config(Arc::new(executor), Arc::new(RecordingAudit::default()));
    config.policy.capabilities = SandboxCapabilities::files_only_proxy();
    let result = run(&config, &request(&["python3", "-c", "print(1)"])).unwrap();
    let denial = denial_line(&result.output).expect("a denial copy");
    assert!(denial.starts_with(SANDBOX_DENIAL_NOTICE), "{denial}");
    assert!(denial.ends_with(ESCALATE_GUIDANCE), "{denial}");
}

#[test]
fn a_proxy_denial_does_not_teach_escalate() {
    let mut executor = RecordingExecutor::new(b"", b"blocked\n/secret: Permission denied\n");
    executor.status = 1;
    executor.denied = true;
    executor.denial_reason = Some(DenialReason::ProxyDenied);
    let (mut config, _temp) = config(Arc::new(executor), Arc::new(RecordingAudit::default()));
    config.policy.capabilities = SandboxCapabilities::files_only_proxy();
    let result = run(&config, &request(&["curl", "https://denied.example"])).unwrap();
    let denial = denial_line(&result.output).expect("a denial copy");
    assert!(denial.starts_with(PROXY_DENIAL_NOTICE), "{denial}");
    assert!(denial.ends_with(CANNOT_WIDEN), "{denial}");
    assert!(
        !result.output.contains(ESCALATE_GUIDANCE),
        "{}",
        result.output
    );
}

#[test]
fn the_fingerprint_binds_arguments_cwd_and_ruleset() {
    let first = request(&["touch", "a.txt"]);
    let base = fingerprint(
        &first,
        std::path::Path::new("/ws/a"),
        "rsia.shell.risk.v4",
        "writable-a",
    );
    assert_ne!(
        base,
        fingerprint(
            &first,
            std::path::Path::new("/ws/b"),
            "rsia.shell.risk.v4",
            "writable-a"
        )
    );
    assert_ne!(
        base,
        fingerprint(
            &first,
            std::path::Path::new("/ws/a"),
            "rsia.shell.risk.v2",
            "writable-a"
        )
    );
    assert_ne!(
        base,
        fingerprint(
            &first,
            std::path::Path::new("/ws/a"),
            "rsia.shell.risk.v1",
            "writable-a"
        )
    );
    let other = request(&["touch", "b.txt"]);
    assert_ne!(
        base,
        fingerprint(
            &other,
            std::path::Path::new("/ws/a"),
            "rsia.shell.risk.v4",
            "writable-a"
        )
    );
    assert_ne!(
        base,
        fingerprint(
            &first,
            std::path::Path::new("/ws/a"),
            "rsia.shell.risk.v4",
            "writable-b"
        )
    );
}

#[test]
fn a_confirmed_bounded_file_denial_appends_the_fixed_unverified_path_hint() {
    let mut executor = RecordingExecutor::new(b"", b"cat: /secret: Permission denied\n");
    executor.status = 1;
    executor.denied = true;
    executor.denial_reason = Some(DenialReason::Sandbox);
    let (mut config, _temp) = config(Arc::new(executor), Arc::new(RecordingAudit::default()));
    config.policy.capabilities = SandboxCapabilities::files_only_proxy();
    let result = run(&config, &request(&["touch", "a.txt"])).unwrap();
    let golden = include_str!("fixtures/sandbox_denial_path_hint.txt");
    assert_eq!(result.output, golden);
    let denial = denial_line(&result.output).expect("a denial copy");
    assert!(denial.starts_with(SANDBOX_DENIAL_NOTICE));
    assert!(denial.ends_with(ESCALATE_GUIDANCE));
    assert_eq!(denial.matches("(unverified): /secret").count(), 1);
}

#[test]
fn ordinary_failures_never_gain_a_path_hint() {
    for capabilities in [
        SandboxCapabilities::files_only_proxy(),
        SandboxCapabilities::enforced(),
    ] {
        let mut executor = RecordingExecutor::new(b"", b"/secret: Permission denied\n");
        executor.status = 1;
        let (mut config, _temp) = config(Arc::new(executor), Arc::new(RecordingAudit::default()));
        config.policy.capabilities = capabilities;
        let result = run(&config, &request(&["python3", "-c", "print(1)"])).unwrap();
        assert!(denial_line(&result.output).is_none(), "{}", result.output);
        assert!(!result.output.contains("(unverified)"), "{}", result.output);
    }
}

#[test]
fn proxy_denials_never_gain_a_path_hint() {
    let mut executor = RecordingExecutor::new(b"", b"/secret: Permission denied\n");
    executor.status = 1;
    executor.denied = true;
    executor.denial_reason = Some(DenialReason::ProxyDenied);
    let (mut config, _temp) = config(Arc::new(executor), Arc::new(RecordingAudit::default()));
    config.policy.capabilities = SandboxCapabilities::files_only_proxy();
    let result = run(&config, &request(&["python3", "-c", "print(1)"])).unwrap();
    let expected = format!("{PROXY_DENIAL_NOTICE} {CANNOT_WIDEN}");
    assert_eq!(denial_line(&result.output), Some(expected.as_str()));
    assert!(!result.output.contains("(unverified)"), "{}", result.output);
}

#[test]
fn unbounded_denials_never_gain_a_path_hint() {
    let mut files_unbounded = SandboxCapabilities::files_only_proxy();
    files_unbounded.files = false;
    for capabilities in [SandboxCapabilities::files_only_allow(), files_unbounded] {
        let mut executor = RecordingExecutor::new(b"", b"/secret: Permission denied\n");
        executor.status = 1;
        executor.denied = true;
        executor.denial_reason = Some(DenialReason::Sandbox);
        let (mut config, _temp) = config(Arc::new(executor), Arc::new(RecordingAudit::default()));
        config.policy.capabilities = capabilities;
        let result = run(&config, &request(&["python3", "-c", "print(1)"])).unwrap();
        let expected = format!("{SANDBOX_DENIAL_NOTICE} {CANNOT_WIDEN}");
        assert_eq!(denial_line(&result.output), Some(expected.as_str()));
    }
}

#[test]
fn ambiguous_or_unmarked_stderr_keeps_existing_denial_copy() {
    for stderr in [
        b"/a: permission denied\n/b: permission denied\n".as_slice(),
        b"cat failed\n".as_slice(),
        b"/secret'\" : permission denied\n".as_slice(),
    ] {
        let mut executor = RecordingExecutor::new(b"", stderr);
        executor.status = 1;
        executor.denied = true;
        executor.denial_reason = Some(DenialReason::Sandbox);
        let (mut config, _temp) = config(Arc::new(executor), Arc::new(RecordingAudit::default()));
        config.policy.capabilities = SandboxCapabilities::files_only_proxy();
        let result = run(&config, &request(&["python3", "-c", "print(1)"])).unwrap();
        let expected = format!("{SANDBOX_DENIAL_NOTICE} {ESCALATE_GUIDANCE}");
        assert_eq!(denial_line(&result.output), Some(expected.as_str()));
    }
}

#[test]
fn a_path_hint_does_not_change_roots_or_execution_side_effects() {
    let mut executor = RecordingExecutor::new(b"", b"cat: /secret: Permission denied\n");
    executor.status = 1;
    executor.denied = true;
    executor.denial_reason = Some(DenialReason::Sandbox);
    let executor = Arc::new(executor);
    let audit = Arc::new(RecordingAudit::default());
    let (mut config, _temp) = config(executor.clone(), audit.clone());
    config.policy.capabilities = SandboxCapabilities::files_only_proxy();
    let original_policy = config.policy.clone();
    let original_fingerprint = config.policy.writable_fingerprint();
    let result = run(&config, &request(&["touch", "a.txt"])).unwrap();
    assert!(
        result.output.contains("(unverified): /secret"),
        "{}",
        result.output
    );
    assert_eq!(config.policy, original_policy);
    assert_eq!(config.policy.writable_fingerprint(), original_fingerprint);
    assert_eq!(executor.call_count(), 1);
    let calls = executor.calls.lock().unwrap();
    let call = &calls[0];
    assert!(
        call.plan
            .policy_writes
            .iter()
            .all(|path| !path.contains("/secret"))
    );
    assert_eq!(
        call.plan.policy_writes,
        call.plan
            .verdict
            .protected_targets
            .iter()
            .map(|target| target.path.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(audit.take().len(), 1);
}

#[test]
fn a_timed_out_capture_renders_the_timeout_line_then_the_exit_code() {
    let mut executor = RecordingExecutor::new(b"", b"");
    executor.timed_out = true;
    executor.status = 124;
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(Arc::new(executor), audit);
    let result = run(&config, &request(&["touch", "a.txt"])).unwrap();
    assert!(result.is_error);
    assert_eq!(
        result.output,
        format!("{NO_OUTPUT_PLACEHOLDER}\n{TIMED_OUT_STATUS_LINE}\n{EXIT_CODE_PREFIX}124")
    );
}

#[test]
fn an_empty_successful_command_renders_the_placeholder() {
    let executor = Arc::new(RecordingExecutor::new(b"", b""));
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(executor, audit);
    let result = run(&config, &request(&["touch", "a.txt"])).unwrap();
    assert!(!result.is_error);
    assert_eq!(result.output, NO_OUTPUT_PLACEHOLDER);
}

#[test]
fn a_proxy_denial_lists_the_denied_hosts_after_the_copy() {
    let mut executor = RecordingExecutor::new(b"", b"blocked\n");
    executor.status = 1;
    executor.denied = true;
    executor.denial_reason = Some(DenialReason::ProxyDenied);
    executor.denied_hosts = vec!["a.example".to_owned(), "b.example".to_owned()];
    let (mut config, _temp) = config(Arc::new(executor), Arc::new(RecordingAudit::default()));
    config.policy.capabilities = SandboxCapabilities::files_only_proxy();
    let result = run(&config, &request(&["curl", "https://denied.example"])).unwrap();
    let expected = format!(
        "\n=== stdout ===\n\n=== stderr ===\nblocked\n{PROXY_DENIAL_NOTICE} {CANNOT_WIDEN}\n{DENIED_HOSTS_PREFIX}a.example, b.example\n{EXIT_CODE_PREFIX}1"
    );
    assert_eq!(result.output, expected);
}

#[test]
fn the_sandbox_denial_notice_is_the_narrowed_cause_and_constraint() {
    assert_eq!(
        SANDBOX_DENIAL_NOTICE,
        "The sandbox denied this operation. Do not try to bypass the sandbox."
    );
    for gone in [
        "Choose a different command",
        "sandbox policy denial",
        "tell the user",
    ] {
        assert!(!SANDBOX_DENIAL_NOTICE.contains(gone), "{gone}");
    }
    assert!(SANDBOX_DENIAL_NOTICE.contains("Do not try to bypass the sandbox"));
    assert_eq!(
        PROXY_DENIAL_NOTICE,
        "The connection was blocked by the network policy (host not in the allowlist). This is a policy denial, not a command error. Do not attempt to bypass the sandbox."
    );
}

#[test]
fn the_escalate_guidance_names_the_approval_prompt() {
    assert_eq!(
        ESCALATE_GUIDANCE,
        "To retry with the narrowest wider access, resend this exact command with escalate {\"root\": \"<abs path>\", \"access\": \"read|write\"}; the retry asks the user for approval. Otherwise stop and explain."
    );
    assert!(ESCALATE_GUIDANCE.contains("the retry asks the user for approval"));
    assert_eq!(
        ESCALATE_GUIDANCE
            .matches("resend this exact command")
            .count(),
        1
    );
    assert!(!ESCALATE_GUIDANCE.contains("retry this exact call"));
    assert!(!ESCALATE_GUIDANCE.contains("permission.request"));
    assert!(ESCALATE_GUIDANCE.split_whitespace().count() <= 40);
}

#[test]
fn each_executed_denial_key_appends_its_one_next() {
    let mut files_unbounded = SandboxCapabilities::files_only_proxy();
    files_unbounded.files = false;
    let cases: Vec<(SandboxCapabilities, Option<DenialReason>, &str, &str)> = vec![
        (
            SandboxCapabilities::files_only_proxy(),
            Some(DenialReason::Sandbox),
            SANDBOX_DENIAL_NOTICE,
            ESCALATE_GUIDANCE,
        ),
        (
            SandboxCapabilities::enforced(),
            Some(DenialReason::Sandbox),
            SANDBOX_DENIAL_NOTICE,
            ESCALATE_GUIDANCE,
        ),
        (
            SandboxCapabilities::files_only_allow(),
            Some(DenialReason::Sandbox),
            SANDBOX_DENIAL_NOTICE,
            CANNOT_WIDEN,
        ),
        (
            files_unbounded,
            Some(DenialReason::Sandbox),
            SANDBOX_DENIAL_NOTICE,
            CANNOT_WIDEN,
        ),
        (
            SandboxCapabilities::files_only_proxy(),
            Some(DenialReason::ProxyDenied),
            PROXY_DENIAL_NOTICE,
            CANNOT_WIDEN,
        ),
        (
            SandboxCapabilities::files_only_allow(),
            Some(DenialReason::ProxyDenied),
            PROXY_DENIAL_NOTICE,
            CANNOT_WIDEN,
        ),
        (
            SandboxCapabilities::files_only_allow(),
            None,
            SANDBOX_DENIAL_NOTICE,
            CANNOT_WIDEN,
        ),
        (
            SandboxCapabilities::files_only_proxy(),
            None,
            SANDBOX_DENIAL_NOTICE,
            ESCALATE_GUIDANCE,
        ),
    ];
    for (capabilities, reason, base, next) in cases {
        let mut executor = RecordingExecutor::new(b"out", b"");
        executor.status = 1;
        executor.denied = true;
        executor.denial_reason = reason;
        let executor = Arc::new(executor);
        let (mut config, _temp) = config(executor.clone(), Arc::new(RecordingAudit::default()));
        config.policy.capabilities = capabilities;
        let result = run(&config, &request(&["python3", "-c", "print(1)"])).unwrap();
        assert!(result.is_error);
        assert_eq!(executor.call_count(), 1);
        let denial = denial_line(&result.output).expect("a denial copy");
        assert!(denial.starts_with(base), "{denial}");
        assert!(denial.ends_with(next), "{denial}");
        assert_eq!(denial.matches(next).count(), 1, "{denial}");
        assert!(!denial.contains("(unverified)"), "{denial}");
        if next == CANNOT_WIDEN {
            assert!(!denial.contains("escalate"), "{denial}");
        } else {
            assert!(!denial.contains(CANNOT_WIDEN), "{denial}");
        }
    }
}

#[test]
fn a_bounded_sandbox_denial_places_the_path_hint_between_the_notice_and_the_next() {
    let mut executor = RecordingExecutor::new(b"", b"cat: /secret: Permission denied\n");
    executor.status = 1;
    executor.denied = true;
    executor.denial_reason = Some(DenialReason::Sandbox);
    let (mut config, _temp) = config(Arc::new(executor), Arc::new(RecordingAudit::default()));
    config.policy.capabilities = SandboxCapabilities::files_only_proxy();
    let result = run(&config, &request(&["touch", "a.txt"])).unwrap();
    let denial = denial_line(&result.output).expect("a denial copy");
    assert_eq!(
        denial,
        format!(
            "{SANDBOX_DENIAL_NOTICE} Suspected denied path from stderr (unverified): /secret {ESCALATE_GUIDANCE}"
        )
    );
    assert_eq!(denial.matches("(unverified): /secret").count(), 1);
}

#[test]
fn a_narrowed_denial_line_stays_within_the_word_budget() {
    let hinted = format!(
        "{SANDBOX_DENIAL_NOTICE} Suspected denied path from stderr (unverified): /secret {ESCALATE_GUIDANCE}"
    );
    for line in [
        format!("{SANDBOX_DENIAL_NOTICE} {ESCALATE_GUIDANCE}"),
        format!("{SANDBOX_DENIAL_NOTICE} {CANNOT_WIDEN}"),
        format!("{PROXY_DENIAL_NOTICE} {CANNOT_WIDEN}"),
        hinted,
    ] {
        assert!(
            line.split_whitespace().count() <= 60,
            "{} words: {line}",
            line.split_whitespace().count()
        );
    }
    assert!(ESCALATE_GUIDANCE.split_whitespace().count() <= 40);
    assert!(CANNOT_WIDEN.split_whitespace().count() <= 40);
}

#[test]
fn repeated_denials_carry_the_same_next() {
    for (capabilities, expected) in [
        (SandboxCapabilities::files_only_allow(), CANNOT_WIDEN),
        (SandboxCapabilities::files_only_proxy(), ESCALATE_GUIDANCE),
    ] {
        let mut executor = RecordingExecutor::new(b"out", b"");
        executor.status = 1;
        executor.denied = true;
        executor.denial_reason = Some(DenialReason::Sandbox);
        let (mut config, _temp) = config(Arc::new(executor), Arc::new(RecordingAudit::default()));
        config.policy.capabilities = capabilities;
        let first = run(&config, &request(&["touch", "a.txt"])).unwrap();
        let second = run(&config, &request(&["touch", "a.txt"])).unwrap();
        assert_eq!(first.output, second.output);
        let denial = denial_line(&first.output).expect("a denial copy");
        assert!(denial.ends_with(expected), "{denial}");
    }
}
