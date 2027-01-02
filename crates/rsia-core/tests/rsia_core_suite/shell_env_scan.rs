#![allow(dead_code, unused_imports)]
//! Parse-independent inline assignment scan (spec 52.2 §3.2 R7).

use crate::support;

use std::sync::Arc;

use rsia_core::tools::policy::{ApprovalNeed, PreExecutionPolicy, ToolPolicyHook};
use rsia_core::tools::shell::{
    ENV_ASSIGNMENT_RULE_ID, ExecutionBackend, RiskLevel, RiskVerdict, ShellError, ShellOrigin,
    ShellPolicyHook, ShellPreExecution, ShellRequest, ShellToolConfig, UnavailableRebinder,
    evaluate, shell_exec_spec,
};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{ErrorCode, ToolCallId};
use support::policy::turn_context;
use support::shell::{RecordingAudit, RecordingExecutor, fixture, redaction};

fn command_request(command: &str) -> ShellRequest {
    ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: None,
        command: Some(command.to_owned()),
        cwd: None,
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
    }
}

fn argv_request(argv: &[&str]) -> ShellRequest {
    ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: Some(argv.iter().map(|arg| (*arg).to_owned()).collect()),
        command: None,
        cwd: None,
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
    }
}

fn blocked_verdict(request: &ShellRequest) -> RiskVerdict {
    let fixture = fixture();
    match evaluate(request, &fixture.policy, &fixture.rw, None) {
        Err(ShellError::Blocked { verdict }) => verdict,
        other => panic!("expected a blocked verdict, got {other:?}"),
    }
}

fn assert_assignment_denied(request: &ShellRequest, label: &str) {
    let verdict = blocked_verdict(request);
    assert_eq!(verdict.level, RiskLevel::Deny, "{label}");
    assert!(
        verdict
            .rule_ids()
            .iter()
            .any(|id| id == ENV_ASSIGNMENT_RULE_ID),
        "{label}: {verdict:?}"
    );
}

#[test]
fn every_startup_behavior_key_is_denied() {
    for key in [
        "BASH_ENV",
        "ENV",
        "SHELLOPTS",
        "BASHOPTS",
        "CDPATH",
        "GLOBIGNORE",
        "IFS",
        "PS4",
    ] {
        let line = format!("{key}=/tmp/x ls");
        let verdict = blocked_verdict(&command_request(&line));
        assert_eq!(verdict.level, RiskLevel::Deny, "{line}");
        let finding = verdict
            .findings
            .iter()
            .find(|finding| finding.rule_id == ENV_ASSIGNMENT_RULE_ID)
            .unwrap_or_else(|| panic!("{line} must name the assignment rule"));
        assert!(finding.reason.contains(key), "{line}: {finding:?}");
    }
    assert_assignment_denied(&command_request("BASH_FUNC_foo=/tmp/x ls"), "BASH_FUNC_");
}

#[test]
fn injection_keys_are_denied_while_secrets_and_path_are_not() {
    for key in [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "GIT_CONFIG_COUNT",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
    ] {
        let line = format!("{key}=/tmp/x ls");
        assert_assignment_denied(&command_request(&line), &line);
    }
    let fixture = fixture();
    for line in [
        "OPENAI_API_KEY=x ls",
        "GITHUB_TOKEN=x ls",
        "PATH=/usr/bin ls",
    ] {
        evaluate(&command_request(line), &fixture.policy, &fixture.rw, None)
            .unwrap_or_else(|error| panic!("{line} must not be denied: {error:?}"));
    }
}

#[test]
fn the_scan_ignores_quote_state_and_parse_failures() {
    for line in [
        "echo \"BASH_ENV=x\"",
        "echo 'IFS=:'",
        "cat <<EOF\nLD_PRELOAD=x\nEOF",
        "if BASH_ENV=x",
    ] {
        assert_assignment_denied(&command_request(line), line);
    }
    let fixture = fixture();
    evaluate(
        &command_request("echo BASH_ENVx"),
        &fixture.policy,
        &fixture.rw,
        None,
    )
    .expect("a longer word is not an assignment");
}

#[test]
fn nested_payloads_are_scanned() {
    for line in [
        "sh -c 'BASH_ENV=/tmp/x ls'",
        "bash -c \"LD_PRELOAD=/x ls\"",
        "echo $(BASH_ENV=/tmp/x ls)",
        "echo `IFS=: ls`",
        "env -S 'BASH_ENV=/tmp/x ls'",
        "env --split-string='BASH_ENV=/tmp/x ls'",
    ] {
        assert_assignment_denied(&command_request(line), line);
    }
}

#[test]
fn argv_elements_are_scanned() {
    assert_assignment_denied(
        &argv_request(&["bash", "-c", "BASH_ENV=/tmp/x ls"]),
        "argv payload",
    );
    assert_assignment_denied(
        &argv_request(&["git", "commit", "-m", "GIT_SSH=x"]),
        "argv data word",
    );
    let fixture = fixture();
    evaluate(&argv_request(&["env"]), &fixture.policy, &fixture.rw, None)
        .expect("a plain argv is not an assignment");
}

fn config() -> (ShellToolConfig, tempfile::TempDir) {
    let fixture = fixture();
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy,
        cwd: fixture.rw,
        executor: Arc::new(RecordingExecutor::new(b"", b"")),
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: ShellOrigin::Agent,
        remember_git_session: true,
        execution: ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    (config, fixture.temp)
}

#[test]
fn an_assignment_denial_cannot_be_unlocked_by_approval() {
    let (config, _temp) = config();
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("shell.exec").unwrap(),
        serde_json::json!({"command": "BASH_ENV=/tmp/x ls"}),
    );
    let error = ShellPreExecution::from_config(&config)
        .check(&call, &shell_exec_spec(), &turn_context())
        .expect_err("the precondition refuses the assignment");
    assert_eq!(error.code(), ErrorCode::CommandBlocked);
    let hook = ShellPolicyHook::from_config(&config);
    assert_eq!(
        hook.approval_need(&call, &turn_context()),
        ApprovalNeed::NotRequired
    );
}

#[test]
fn ssh_program_and_git_config_checks_stay_with_ssh_deny() {
    for (line, rule) in [
        ("ssh host", "shell.hardline.sandbox_ssh"),
        (
            "git -c core.sshCommand=ssh fetch",
            "shell.hardline.sandbox_git_ssh",
        ),
    ] {
        let verdict = blocked_verdict(&command_request(line));
        assert!(
            verdict.rule_ids().iter().any(|id| id == rule),
            "{line}: {verdict:?}"
        );
    }
}

#[test]
fn unrelated_identifier_forms_are_not_scanned() {
    let fixture = fixture();
    for line in ["MY_IFS=1 ls", "XGIT_CONFIG_FOO=1 ls", "echo GIT_CONFIG"] {
        evaluate(&command_request(line), &fixture.policy, &fixture.rw, None)
            .unwrap_or_else(|error| panic!("{line} must not be denied: {error:?}"));
    }
}
