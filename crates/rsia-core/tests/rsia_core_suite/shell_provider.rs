#![allow(dead_code, unused_imports)]
//! `shell.exec` provider tests (spec 52 §3-4).

use crate::support;

use std::sync::Arc;

use rsia_core::tools::shell::{ShellToolConfig, ShellToolProvider};
use rsia_extension::{CallCtx, Limits, ToolCall, ToolError, ToolId, ToolProvider, ToolQuery};
use rsia_protocol::ToolCallId;
use support::block_on_poll_once;
use support::shell::{RecordingAudit, RecordingExecutor, fixture, redaction};

fn provider() -> (ShellToolProvider, tempfile::TempDir) {
    let fixture = fixture();
    let executor = Arc::new(RecordingExecutor::new(b"", b""));
    let provider = ShellToolProvider::new(ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy,
        cwd: fixture.rw,
        executor,
        audit: Arc::new(RecordingAudit::default()),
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
    });
    (provider, fixture.temp)
}

fn invoke(
    provider: &ShellToolProvider,
    call: ToolCall,
) -> Result<rsia_extension::ToolResult, ToolError> {
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = rsia_extension::CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    block_on_poll_once(provider.invoke(call, &ctx))
}

#[test]
fn the_provider_lists_shell_exec_and_dispatches_argv() {
    let (provider, _temp) = provider();
    let listed = provider.list(&ToolQuery::registration());
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id.as_str(), "shell.exec");

    let result = invoke(
        &provider,
        ToolCall::new(
            ToolCallId::new(),
            ToolId::new("shell.exec").unwrap(),
            serde_json::json!({"argv": ["touch", "a.txt"]}),
        ),
    )
    .unwrap();
    assert!(!result.is_error);
}

#[test]
fn the_provider_rejects_both_argv_and_command() {
    let (provider, _temp) = provider();
    let result = invoke(
        &provider,
        ToolCall::new(
            ToolCallId::new(),
            ToolId::new("shell.exec").unwrap(),
            serde_json::json!({"argv": ["true"], "command": "true"}),
        ),
    )
    .unwrap();
    assert!(result.is_error);
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(value["error"]["code"], "invalid_params");
}

#[test]
fn the_provider_rejects_unknown_arguments_at_the_schema_level() {
    let (provider, _temp) = provider();
    let error = invoke(
        &provider,
        ToolCall::new(
            ToolCallId::new(),
            ToolId::new("shell.exec").unwrap(),
            serde_json::json!({"nope": 1}),
        ),
    )
    .unwrap_err();
    assert!(matches!(error, ToolError::InvalidParams { .. }));
}

#[test]
fn the_provider_rejects_an_unknown_tool_id() {
    let (provider, _temp) = provider();
    let error = invoke(
        &provider,
        ToolCall::new(
            ToolCallId::new(),
            ToolId::new("shell.other").unwrap(),
            serde_json::json!({}),
        ),
    )
    .unwrap_err();
    assert_eq!(error, ToolError::ToolNotFound);
}

#[test]
fn s02b_the_provider_accepts_wait_for_previous() {
    let spec = rsia_core::tools::shell::shell_exec_spec();
    assert!(spec.schema["properties"]["wait_for_previous"].is_object());
    let (provider, _temp) = provider();
    let result = invoke(
        &provider,
        ToolCall::new(
            ToolCallId::new(),
            ToolId::new("shell.exec").unwrap(),
            serde_json::json!({"argv": ["true"], "wait_for_previous": true}),
        ),
    )
    .expect("the provider accepts wait_for_previous");
    assert!(!result.is_error, "{}", result.output);
}

#[test]
fn s03b_the_provider_rejects_a_non_boolean_wait_for_previous() {
    let (provider, _temp) = provider();
    let error = invoke(
        &provider,
        ToolCall::new(
            ToolCallId::new(),
            ToolId::new("shell.exec").unwrap(),
            serde_json::json!({"command": "ls", "wait_for_previous": 1}),
        ),
    )
    .unwrap_err();
    assert!(matches!(error, ToolError::InvalidParams { .. }));
}
