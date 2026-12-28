#![allow(dead_code, unused_imports)]
//! `shell.exec` execution tests (spec 52 §4-5).

mod support;

use std::sync::Arc;

use rsia_core::tools::shell::tool::PROXY_DENIAL_NOTICE;
use rsia_core::tools::shell::{
    DenialReason, ESCALATE_GUIDANCE, SANDBOX_DENIAL_NOTICE, SandboxCapabilities, ShellAuditKind,
    ShellError, ShellRequest, ShellToolConfig, execute_shell, fingerprint,
};
use rsia_extension::{CallCtx, Limits, ToolError};
use rsia_protocol::ToolCallId;
use support::block_on_poll_once;
use support::shell::{
    FailingExecutor, RecordingAudit, RecordingExecutor, fixture, redaction, request,
};

fn config(
    executor: Arc<dyn rsia_core::tools::shell::CommandExecutor>,
    audit: Arc<RecordingAudit>,
) -> (ShellToolConfig, tempfile::TempDir) {
    let fixture = fixture();
    let config = ShellToolConfig {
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
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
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

#[test]
fn a_low_risk_argv_runs_with_a_tail_processed_output() {
    let executor = Arc::new(RecordingExecutor::new(b"out", b"err"));
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(executor.clone(), audit);
    let result = run(&config, &request(&["touch", "a.txt"])).unwrap();
    assert!(!result.is_error);
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(value["exit_code"], 0);
    assert_eq!(value["risk"]["level"], "low");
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
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(value["exit_code"], 7);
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
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(value["denied"], true);
    assert_eq!(value["denial_reason"], "sandbox");
    assert_eq!(value["denial"], SANDBOX_DENIAL_NOTICE);
    let denial = value["denial"].as_str().unwrap();
    assert!(denial.contains("sandbox policy denial"));
    assert!(denial.starts_with(SANDBOX_DENIAL_NOTICE), "{denial}");
    assert!(!denial.contains("(unverified): /secret"));
    assert!(denial.contains("Do not try to bypass the sandbox"));
    assert!(!denial.contains("danger-full-access"));
}

#[test]
fn an_ordinary_failure_has_no_denial_copy() {
    let mut executor = RecordingExecutor::new(b"", b"boom\n");
    executor.status = 7;
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(Arc::new(executor), audit);
    let result = run(&config, &request(&["touch", "a.txt"])).unwrap();
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(value["denied"], false);
    assert!(
        value.get("denial").is_none(),
        "an ordinary failure must not claim the sandbox refused it"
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
            argv: None,
            command: Some("echo x > /dev/sda".into()),
            cwd: None,
            timeout_ms: None,
            escalate: None,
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
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    let output = value["output"].as_str().unwrap();
    assert!(output.contains("=== stdout ==="));
    assert!(output.contains("=== stderr ==="));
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
    assert_eq!(events[0].ruleset, "rsia.shell.risk.v3");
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
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    let denial = value["denial"].as_str().expect("a denial copy");
    assert!(denial.starts_with(SANDBOX_DENIAL_NOTICE), "{denial}");
    assert!(denial.contains("sandbox policy denial"), "{denial}");
    assert!(
        denial.ends_with(rsia_core::tools::shell::ESCALATE_GUIDANCE),
        "the guidance line is the constant, verbatim: {denial}"
    );
}

#[test]
fn a_files_only_allow_denial_keeps_the_old_copy() {
    let mut executor = RecordingExecutor::new(b"", b"Permission denied\n");
    executor.status = 1;
    executor.denied = true;
    let audit = Arc::new(RecordingAudit::default());
    let (config, _temp) = config(Arc::new(executor), audit);
    let result = run(&config, &request(&["python3", "-c", "print(1)"])).unwrap();
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(value["denial"], SANDBOX_DENIAL_NOTICE);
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
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert!(
        value["denial"]
            .as_str()
            .expect("a denial copy")
            .starts_with(SANDBOX_DENIAL_NOTICE)
    );
    assert!(
        value["denial"]
            .as_str()
            .expect("a denial copy")
            .ends_with(ESCALATE_GUIDANCE)
    );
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
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(value["denial"], PROXY_DENIAL_NOTICE);
}

#[test]
fn the_fingerprint_binds_arguments_cwd_and_ruleset() {
    let first = request(&["touch", "a.txt"]);
    let base = fingerprint(
        &first,
        std::path::Path::new("/ws/a"),
        "rsia.shell.risk.v3",
        "writable-a",
    );
    assert_ne!(
        base,
        fingerprint(
            &first,
            std::path::Path::new("/ws/b"),
            "rsia.shell.risk.v3",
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
            "rsia.shell.risk.v3",
            "writable-a"
        )
    );
    assert_ne!(
        base,
        fingerprint(
            &first,
            std::path::Path::new("/ws/a"),
            "rsia.shell.risk.v3",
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
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    let golden = include_str!("fixtures/sandbox_denial_path_hint.txt")
        .strip_suffix('\n')
        .unwrap();
    assert_eq!(value["denial"], golden);
    let denial = value["denial"].as_str().unwrap();
    assert!(denial.starts_with(SANDBOX_DENIAL_NOTICE));
    assert!(denial.ends_with(ESCALATE_GUIDANCE));
    assert_eq!(denial.matches("(unverified): /secret").count(), 1);
    assert_eq!(value["denied"], true);
    assert_eq!(value["denial_reason"], "sandbox");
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
        let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(value["denied"], false);
        assert!(value.get("denial").is_none());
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
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(value["denial"], PROXY_DENIAL_NOTICE);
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
        let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(value["denial"], SANDBOX_DENIAL_NOTICE);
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
        let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
        assert_eq!(
            value["denial"],
            format!("{SANDBOX_DENIAL_NOTICE} {ESCALATE_GUIDANCE}")
        );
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
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert!(
        value["denial"]
            .as_str()
            .unwrap()
            .contains("(unverified): /secret")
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
