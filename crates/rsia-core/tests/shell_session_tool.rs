//! The `shell.session` tool surface: spec, description, argument validation,
//! error codes, rendering, and the tool result contract (spec 52.1, Task 4).

use std::path::PathBuf;
use std::sync::Arc;

use rsia_core::tools::output::default_policy;
use rsia_core::tools::schema::validate_tool_schema;
use rsia_core::tools::shell::session::SessionSummary;
use rsia_core::tools::shell::session::spec::{ShellSessionArgs, ValidatedAction};
use rsia_core::tools::shell::session::{
    SHELL_SESSION_ID, SHELL_SESSION_NAME, SessionError, SessionLimits, SessionManager,
    SessionOutcome, SessionSpawn, SessionStatus, ShellSessionProvider, TerminationReason, WaitStop,
    render_session_outcome, shell_session_description, shell_session_spec,
};
use rsia_core::tools::shell::{
    ExecRequest, HostExecutor, Launch, MAX_CAPTURE_BYTES_PER_STREAM, Plan, SIGTERM_GRACE_MS,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolError, ToolId, ToolSource};
use rsia_protocol::{ErrorClass, ErrorCode, ToolCallId};
use serde_json::json;

fn spec_id() -> ToolId {
    ToolId::new(SHELL_SESSION_ID).expect("the tool id is valid")
}

fn policy() -> rsia_core::tools::shell::CommandPolicy {
    let mut policy =
        rsia_core::tools::shell::CommandPolicy::new(Vec::new(), Vec::new(), Vec::new());
    policy.capabilities = rsia_core::tools::shell::SandboxCapabilities::enforced();
    policy
}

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

struct Call {
    limits: Limits,
    cancel: CancelToken,
}

impl Call {
    fn new() -> Self {
        Self {
            limits: Limits::new(120_000, 512 * 1024),
            cancel: CancelToken::new(),
        }
    }

    fn ctx(&self) -> CallCtx<'_> {
        CallCtx::new(None, None, &self.limits, &self.cancel)
    }
}

async fn call(
    provider: &ShellSessionProvider,
    args: serde_json::Value,
    ctx: &CallCtx<'_>,
) -> Result<rsia_extension::ToolResult, ToolError> {
    provider
        .run(ToolCall::new(ToolCallId::new(), spec_id(), args), ctx)
        .await
}

fn parse(args: serde_json::Value) -> Result<ValidatedAction, SessionError> {
    let parsed: ShellSessionArgs = serde_json::from_value(args).expect("args deserialize");
    parsed.validate()
}

fn spawn(command: &str) -> SessionSpawn {
    SessionSpawn {
        policy: Some(policy()),
        executor: Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        request: ExecRequest {
            plan: Plan {
                launch: Launch::Shell {
                    shell: PathBuf::from("/bin/sh"),
                    command: command.to_owned(),
                },
                cwd: std::env::temp_dir(),
                env: vec![(
                    "PATH".to_owned(),
                    "/usr/bin:/bin:/usr/sbin:/sbin".to_owned(),
                )],
                timeout_ms: u64::MAX,
                verdict: rsia_core::tools::shell::RiskVerdict::new(
                    rsia_core::tools::shell::RiskLevel::Safe,
                ),
                expanded_argv: None,
                unwrapped: None,
                paths: Vec::new(),
                destructive_targets: Vec::new(),
                policy_writes: Vec::new(),
            },
            capture_max_bytes: MAX_CAPTURE_BYTES_PER_STREAM,
            git_author: None,
            client_env: None,
            grace_ms: SIGTERM_GRACE_MS,
            identity_registry: None,
            call_id: None,
            protected_write: None,
        },
        pty: false,
        persist: false,
        settle_ms: rsia_core::tools::shell::session::SETTLE_WINDOW_MS,
    }
}

#[test]
fn the_shell_session_spec_is_valid_in_the_44_subset_and_has_the_documented_shape() {
    let spec = shell_session_spec();
    validate_tool_schema(&spec).expect("the spec stays inside the 44 subset");
    assert_eq!(spec.id.as_str(), "shell.session");
    assert_eq!(spec.name, "shell_session");
    assert_eq!(spec.source, ToolSource::Builtin);
    assert_eq!(
        spec.capabilities,
        vec![rsia_extension::Capability::CodeExecute]
    );
    assert_eq!(spec.timeout_ms, 120_000);
    assert_eq!(spec.max_output_bytes, 65_536);
    let schema = &spec.schema;
    assert_eq!(schema["required"], json!(["action"]));
    assert_eq!(schema["additionalProperties"], json!(false));
    assert_eq!(
        schema["properties"]["action"]["enum"],
        json!([
            "read", "write", "wait", "kill", "close", "list", "reside", "handoff"
        ])
    );
    assert_eq!(SHELL_SESSION_NAME, "shell_session");
}

#[test]
fn the_model_description_carries_the_no_poll_rule_and_the_wait_recipe() {
    for anchor in [
        "Do not poll a running session with sleep or repeated read",
        "call wait to get the result",
        "one command that loops until the condition holds",
        "exits non-zero on failure",
        "pin the expected state",
        "Keep one command per result",
    ] {
        assert!(
            shell_session_description().contains(anchor),
            "missing anchor: {anchor}"
        );
    }
    assert!(shell_session_description().starts_with(
        "Manage a process session started by shell.exec with yield_ms or pty. read returns output after offset (default: after the last returned watermark). write sends stdin text to a session and needs approval;"
    ));
    assert!(shell_session_description().contains(
        "wait blocks until the process exits, is terminated, its output has been idle for idle_ms, or timeout_ms expires"
    ));
}

#[test]
fn the_catalog_has_shell_session_right_after_shell_exec() {
    let ids: Vec<String> = rsia_core::tools::builtin::builtin_tool_specs()
        .iter()
        .map(|spec| spec.id.as_str().to_owned())
        .collect();
    assert_eq!(ids.len(), 22);
    let shell = ids
        .iter()
        .position(|id| id == "shell.exec")
        .expect("shell.exec is in the catalog");
    assert_eq!(ids[shell + 1], "shell.session");
}

#[test]
fn action_argument_combinations_are_validated_before_any_effect() {
    let cases: [(serde_json::Value, &str); 6] = [
        (
            json!({"action": "list", "session_id": "ps-1"}),
            "session_id",
        ),
        (json!({"action": "read"}), "session_id"),
        (json!({"action": "read", "text": "x"}), "text"),
        (json!({"action": "wait", "offset": 1}), "offset"),
        (
            json!({"action": "read", "session_id": "ps-1", "submit": true}),
            "submit",
        ),
        (
            json!({"action": "wait", "session_id": "ps-1", "offset": 1}),
            "offset",
        ),
    ];
    for (args, field) in cases {
        match parse(args) {
            Err(SessionError::InvalidParams { field: actual, .. }) => {
                assert_eq!(actual, field);
            }
            other => panic!("expected invalid params for {field}, got {other:?}"),
        }
    }
    let unknown = serde_json::from_value::<ShellSessionArgs>(json!({"action": "read", "x": 1}));
    assert!(unknown.is_err(), "unknown fields are rejected");
}

#[tokio::test]
async fn a_malformed_argument_object_is_an_invalid_params_tool_error() {
    let provider = ShellSessionProvider::new(manager());
    let ctx = Call::new();
    let error = call(&provider, json!({"action": "bogus"}), &ctx.ctx())
        .await
        .expect_err("an unknown action is refused");
    match error {
        ToolError::InvalidParams { field, .. } => assert_eq!(field, "args"),
        other => panic!("expected invalid params, got {other:?}"),
    }
}

#[test]
fn wait_defaults_are_30000_and_3000_and_idle_zero_disables() {
    let defaults = parse(json!({"action": "wait", "session_id": "ps-1"})).expect("valid");
    assert_eq!(
        defaults,
        ValidatedAction::Wait {
            session_id: "ps-1".to_owned(),
            timeout_ms: 30_000,
            idle_ms: 3_000,
        }
    );
    let explicit = parse(json!({
        "action": "wait",
        "session_id": "ps-1",
        "timeout_ms": 5,
        "idle_ms": 0
    }))
    .expect("valid");
    assert_eq!(
        explicit,
        ValidatedAction::Wait {
            session_id: "ps-1".to_owned(),
            timeout_ms: 5,
            idle_ms: 0,
        }
    );
}

#[test]
fn the_three_new_error_codes_are_in_the_catalog() {
    assert_eq!(ErrorCode::SessionLimit.as_str(), "session_limit");
    assert_eq!(ErrorCode::SessionLimit.number(), 1053);
    assert_eq!(ErrorCode::SessionLimit.class(), ErrorClass::Conflict);
    assert!(ErrorCode::SessionLimit.retryable());
    assert_eq!(ErrorCode::PtyUnavailable.as_str(), "pty_unavailable");
    assert_eq!(ErrorCode::PtyUnavailable.number(), 1054);
    assert_eq!(ErrorCode::PtyUnavailable.class(), ErrorClass::Sandbox);
    assert!(!ErrorCode::PtyUnavailable.retryable());
    assert_eq!(ErrorCode::KillUnconfirmed.as_str(), "kill_unconfirmed");
    assert_eq!(ErrorCode::KillUnconfirmed.number(), 1055);
    assert_eq!(ErrorCode::KillUnconfirmed.class(), ErrorClass::Conflict);
    assert!(ErrorCode::KillUnconfirmed.retryable());
    assert_eq!(ErrorCode::ALL.len(), 64);
}

#[tokio::test]
async fn unknown_or_closed_sessions_are_not_found_errors() {
    let provider = ShellSessionProvider::new(manager());
    let ctx = Call::new();
    for action in ["read", "wait", "kill", "close"] {
        let result = call(
            &provider,
            json!({"action": action, "session_id": "ps-missing"}),
            &ctx.ctx(),
        )
        .await
        .expect("a failure is a result, not a tool error");
        assert!(result.is_error, "{action} must be an error result");
        let envelope: serde_json::Value =
            serde_json::from_str(&result.output).expect("the envelope is JSON");
        assert_eq!(envelope["error"]["code"], json!("not_found"), "{action}");
        assert!(
            envelope["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("ps-missing")),
            "{action}: {}",
            result.output
        );
    }
    let listed = call(&provider, json!({"action": "list"}), &ctx.ctx())
        .await
        .expect("list succeeds");
    assert_eq!(listed.output, "Sessions: 0/8 active");
    assert!(!listed.is_error);
}

#[tokio::test]
async fn read_and_wait_render_text_with_fixed_lines_and_no_json() {
    let manager = manager();
    let provider = ShellSessionProvider::new(Arc::clone(&manager)).with_policy(Arc::new(policy()));
    let ctx = Call::new();
    let handle = manager
        .open(spawn("printf abc; exit 3"), &ctx.ctx())
        .await
        .expect("the session opens");
    let _ = manager
        .await_exit_or_yield(&handle.id, 5_000, None, ctx.cancel.clone())
        .await
        .expect("the session ends");
    let read = call(
        &provider,
        json!({"action": "read", "session_id": handle.id, "offset": 0}),
        &ctx.ctx(),
    )
    .await
    .expect("read returns");
    assert!(!read.is_error);
    assert_eq!(read.output, "abc\nExit code: 3");
    assert!(!read.output.starts_with('{'));

    let second = manager
        .open(spawn("printf done; exit 0"), &ctx.ctx())
        .await
        .expect("the second session opens");
    let wait = call(
        &provider,
        json!({"action": "wait", "session_id": second.id, "timeout_ms": 1000, "idle_ms": 0}),
        &ctx.ctx(),
    )
    .await
    .expect("wait returns");
    assert!(!wait.is_error);
    assert!(
        wait.output
            .starts_with("done\nWait returned: exited after "),
        "{}",
        wait.output
    );
    assert!(wait.output.ends_with(" ms"), "{}", wait.output);
    assert!(!wait.output.contains("Exit code:"), "{}", wait.output);
    assert!(!wait.output.starts_with('{'));
}

#[tokio::test]
async fn list_renders_header_rows_and_own_sessions_only() {
    let first = manager();
    let second = manager();
    let provider = ShellSessionProvider::new(Arc::clone(&first));
    let ctx = Call::new();
    let handle = first
        .open(spawn("sleep 5"), &ctx.ctx())
        .await
        .expect("the session opens");
    let _other = second
        .open(spawn("sleep 5"), &ctx.ctx())
        .await
        .expect("the other session opens");
    let listed = call(&provider, json!({"action": "list"}), &ctx.ctx())
        .await
        .expect("list returns");
    let mut lines = listed.output.lines();
    assert_eq!(lines.next(), Some("Sessions: 1/8 active"));
    let row = lines.next().expect("one row");
    assert!(row.starts_with(&format!("{} running ", handle.id)), "{row}");
    assert!(row.contains("sleep 5"), "{row}");
    assert!(lines.next().is_none());
    assert!(!listed.output.contains(&_other.id));
    first.shutdown_all(TerminationReason::Killed).await;
    second.shutdown_all(TerminationReason::Killed).await;
}

fn running(id: &str) -> rsia_core::tools::shell::session::SessionHandle {
    rsia_core::tools::shell::session::SessionHandle {
        id: id.to_owned(),
        watermark: 1,
        status: SessionStatus::Running,
        started_at_ms: 1,
    }
}

fn slice(output: &str) -> rsia_core::tools::shell::session::OutputSlice {
    rsia_core::tools::shell::session::OutputSlice {
        output: output.to_owned(),
        truncated: false,
        omitted_bytes: 0,
    }
}

#[test]
fn the_running_status_line_is_the_spec_literal() {
    let text = render_session_outcome(
        &SessionOutcome::Read {
            handle: running("ps-1"),
            slice: slice("hi"),
        },
        None,
    );
    assert_eq!(
        text,
        "hi\nSession ps-1 is running. Do not poll it, and do not start another command for the same result."
    );
    let closed = render_session_outcome(
        &SessionOutcome::Close {
            session_id: "ps-1".to_owned(),
            group_kill: None,
        },
        None,
    );
    assert_eq!(closed, "Session ps-1 closed.");
    let killed = render_session_outcome(
        &SessionOutcome::Kill {
            handle: rsia_core::tools::shell::session::SessionHandle {
                id: "ps-1".to_owned(),
                watermark: 1,
                status: SessionStatus::Terminated {
                    reason: TerminationReason::Killed,
                },
                started_at_ms: 1,
            },
            group_kill: Some(rsia_core::process::lifecycle::GroupKill::Ok),
        },
        None,
    );
    assert_eq!(
        killed,
        "Session ps-1 was terminated: killed.\nProcess group: ok"
    );
}

#[test]
fn wait_renders_every_stop_token_and_the_waited_duration() {
    for (stop, token) in [
        (WaitStop::Exited, "exited"),
        (WaitStop::Terminated, "terminated"),
        (WaitStop::Idle, "idle"),
        (WaitStop::WaitExpired, "wait_expired"),
    ] {
        let text = render_session_outcome(
            &SessionOutcome::Wait {
                handle: running("ps-1"),
                slice: slice(""),
                waited_ms: 7,
                stop,
            },
            None,
        );
        assert!(
            text.contains(&format!("Wait returned: {token} after 7 ms")),
            "{text}"
        );
        assert!(text.starts_with("(no output)\n"));
        assert!(text.contains(" is running. Do not poll it,"), "{text}");
    }
    let exited = render_session_outcome(
        &SessionOutcome::Wait {
            handle: rsia_core::tools::shell::session::SessionHandle {
                id: "ps-1".to_owned(),
                watermark: 1,
                status: SessionStatus::Exited { exit_code: 0 },
                started_at_ms: 1,
            },
            slice: slice("x"),
            waited_ms: 5,
            stop: WaitStop::Exited,
        },
        None,
    );
    assert!(!exited.contains("Exit code:"));
    let failed = render_session_outcome(
        &SessionOutcome::Read {
            handle: rsia_core::tools::shell::session::SessionHandle {
                id: "ps-1".to_owned(),
                watermark: 1,
                status: SessionStatus::Exited { exit_code: 7 },
                started_at_ms: 1,
            },
            slice: slice("x"),
        },
        None,
    );
    assert!(failed.contains("Exit code: 7"), "{failed}");
    let timed_out = render_session_outcome(
        &SessionOutcome::Read {
            handle: rsia_core::tools::shell::session::SessionHandle {
                id: "ps-1".to_owned(),
                watermark: 1,
                status: SessionStatus::Terminated {
                    reason: TerminationReason::Timeout,
                },
                started_at_ms: 1,
            },
            slice: slice(""),
        },
        None,
    );
    assert!(timed_out.contains("Session ps-1 was terminated: timeout."));
}

#[test]
fn shell_session_errors_use_the_toolfailure_envelope() {
    let limit = SessionError::SessionLimit {
        limit: 2,
        sessions: vec!["ps-1".to_owned(), "ps-2".to_owned()],
    };
    let result = limit
        .into_result(ToolCallId::new())
        .expect("a limit is a result");
    assert!(result.is_error);
    let envelope: serde_json::Value =
        serde_json::from_str(&result.output).expect("the envelope is JSON");
    assert_eq!(envelope["error"]["code"], json!("session_limit"));
    assert_eq!(envelope["error"]["details"]["limit"], json!(2));
    assert_eq!(
        envelope["error"]["details"]["sessions"],
        json!(["ps-1", "ps-2"])
    );
    let unconfirmed = SessionError::KillUnconfirmed {
        session_id: "ps-1".to_owned(),
        group_kill: rsia_core::process::lifecycle::GroupKill::Unobserved,
    };
    let result = unconfirmed
        .into_result(ToolCallId::new())
        .expect("an unconfirmed kill is a result");
    let envelope: serde_json::Value =
        serde_json::from_str(&result.output).expect("the envelope is JSON");
    assert_eq!(envelope["error"]["code"], json!("kill_unconfirmed"));
    assert_eq!(envelope["error"]["details"]["session_id"], json!("ps-1"));
    assert_eq!(
        envelope["error"]["details"]["group_kill"],
        json!("unobserved")
    );
    let cancelled = SessionError::Cancelled.into_result(ToolCallId::new());
    assert_eq!(cancelled, Err(ToolError::Cancelled));
}

#[tokio::test]
async fn a_cancelled_wait_is_a_tool_error_not_a_result() {
    let manager = manager();
    let provider = ShellSessionProvider::new(Arc::clone(&manager)).with_policy(Arc::new(policy()));
    let ctx = Call::new();
    let handle = manager
        .open(spawn("sleep 5"), &ctx.ctx())
        .await
        .expect("the session opens");
    ctx.cancel.cancel();
    let error = call(
        &provider,
        json!({"action": "wait", "session_id": handle.id, "timeout_ms": 5000, "idle_ms": 0}),
        &ctx.ctx(),
    )
    .await
    .expect_err("a cancelled wait is an error");
    assert_eq!(error, ToolError::Cancelled);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn the_tool_result_is_not_an_error_for_a_running_handle() {
    let manager = manager();
    let provider = ShellSessionProvider::new(Arc::clone(&manager)).with_policy(Arc::new(policy()));
    let ctx = Call::new();
    let handle = manager
        .open(spawn("sleep 5"), &ctx.ctx())
        .await
        .expect("the session opens");
    let read = call(
        &provider,
        json!({"action": "read", "session_id": handle.id}),
        &ctx.ctx(),
    )
    .await
    .expect("read returns");
    assert!(!read.is_error);
    assert!(read.output.contains(" is running. Do not poll it,"));
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[test]
fn a_list_summary_renders_id_status_and_command() {
    let text = render_session_outcome(
        &SessionOutcome::List {
            sessions: vec![SessionSummary {
                id: "ps-1".to_owned(),
                command_summary: "make test".to_owned(),
                cwd: PathBuf::from("/tmp"),
                status: SessionStatus::Exited { exit_code: 2 },
                started_at_ms: 1,
                watermark: 3,
                resident: false,
                expires_at_ms: None,
                persist: false,
            }],
            active: 0,
            limit: 8,
        },
        None,
    );
    assert_eq!(text, "Sessions: 0/8 active\nps-1 exited:2 make test");
}

#[test]
fn the_schema_declares_keys_and_paste() {
    let spec = shell_session_spec();
    let keys = &spec.schema["properties"]["keys"];
    assert_eq!(keys["type"], json!("array"));
    assert_eq!(keys["items"]["type"], json!("string"));
    assert!(keys["description"].as_str().is_some_and(|d| !d.is_empty()));
    let paste = &spec.schema["properties"]["paste"];
    assert_eq!(paste["type"], json!("boolean"));
    assert!(paste["description"].as_str().is_some_and(|d| !d.is_empty()));
    assert_eq!(spec.schema["properties"]["text"]["type"], json!("string"));
    assert_eq!(
        spec.schema["properties"]["submit"]["type"],
        json!("boolean")
    );
    validate_tool_schema(&spec).expect("the spec stays inside the 44 subset");
}

#[test]
fn the_description_lists_every_key_name_and_the_paste_rules() {
    use rsia_core::tools::shell::session::KEY_NAMES;
    for name in KEY_NAMES {
        assert!(
            shell_session_description().contains(name),
            "description misses {name}"
        );
    }
    assert!(shell_session_description().contains("keys cannot be combined with paste"));
    assert!(shell_session_description().contains("bracketed paste"));
    assert!(shell_session_description().contains("no enter key"));
    assert!(shell_session_description().contains("submit: true"));
    assert!(shell_session_description().contains("needs approval"));
}

#[test]
fn keys_alone_is_a_valid_write() {
    match parse(json!({"action": "write", "session_id": "ps-1", "keys": ["up"]})) {
        Ok(ValidatedAction::Write {
            session_id,
            text,
            keys,
            paste,
            submit,
        }) => {
            assert_eq!(session_id, "ps-1");
            assert!(text.is_none());
            assert_eq!(keys, vec!["up".to_owned()]);
            assert!(!paste);
            assert!(!submit);
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn keys_and_paste_are_mutually_exclusive_but_paste_false_is_absent() {
    let error = parse(json!({"action": "write", "session_id": "ps-1", "keys": ["up"], "paste": true, "text": "x"}))
        .expect_err("mutually exclusive");
    assert!(matches!(error, SessionError::InvalidParams { ref field, .. } if field == "paste"));
    let action =
        parse(json!({"action": "write", "session_id": "ps-1", "keys": ["up"], "paste": false}))
            .expect("paste: false equals absent");
    assert!(matches!(
        action,
        ValidatedAction::Write { paste: false, .. }
    ));
}

#[test]
fn paste_requires_non_empty_text() {
    for args in [
        json!({"action": "write", "session_id": "ps-1", "paste": true}),
        json!({"action": "write", "session_id": "ps-1", "text": "", "paste": true}),
    ] {
        let error = parse(args).expect_err("paste needs text");
        assert!(matches!(error, SessionError::InvalidParams { ref field, .. } if field == "text"));
    }
}

#[test]
fn an_empty_write_is_rejected_and_pure_submit_text_is_kept() {
    for args in [
        json!({"action": "write", "session_id": "ps-1"}),
        json!({"action": "write", "session_id": "ps-1", "keys": []}),
        json!({"action": "write", "session_id": "ps-1", "keys": [], "submit": true}),
    ] {
        let error = parse(args).expect_err("nothing to write");
        assert!(matches!(error, SessionError::InvalidParams { ref field, .. } if field == "text"));
    }
    assert!(
        parse(json!({"action": "write", "session_id": "ps-1", "text": "", "submit": true})).is_ok()
    );
}

#[test]
fn unknown_key_names_are_rejected_with_the_whitelist() {
    for name in ["enter", "ctrl-i", "ctrl-j", "ctrl-m", "Up"] {
        let error = parse(json!({"action": "write", "session_id": "ps-1", "keys": [name]}))
            .expect_err("unknown key name");
        match error {
            SessionError::InvalidParams { field, message } => {
                assert_eq!(field, "keys");
                assert!(message.contains(name), "{message}");
                assert!(message.contains("escape"), "{message}");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }
}

#[test]
fn the_payload_limit_applies_to_text_keys_and_markers() {
    assert!(parse(json!({"action": "write", "session_id": "ps-1", "text": "a".repeat(8180), "keys": ["up"]})).is_ok());
    assert!(parse(json!({"action": "write", "session_id": "ps-1", "text": "a".repeat(8182), "keys": ["up"]})).is_ok());
    let error = parse(
        json!({"action": "write", "session_id": "ps-1", "text": "a".repeat(8190), "keys": ["up"]}),
    )
    .expect_err("too large");
    assert!(matches!(error, SessionError::InvalidParams { ref field, .. } if field == "keys"));
    let error = parse(
        json!({"action": "write", "session_id": "ps-1", "text": "a".repeat(8181), "paste": true}),
    )
    .expect_err("too large with markers");
    assert!(matches!(error, SessionError::InvalidParams { ref field, .. } if field == "text"));
    assert!(parse(json!({"action": "write", "session_id": "ps-1", "text": "a".repeat(8180), "keys": ["up"], "submit": true})).is_ok());
}

#[test]
fn keys_and_paste_are_only_valid_for_write() {
    let error = parse(json!({"action": "read", "session_id": "ps-1", "keys": ["up"]}))
        .expect_err("keys on read");
    assert!(matches!(error, SessionError::InvalidParams { ref field, .. } if field == "keys"));
    let error = parse(json!({"action": "wait", "session_id": "ps-1", "paste": true}))
        .expect_err("paste on wait");
    assert!(matches!(error, SessionError::InvalidParams { ref field, .. } if field == "paste"));
}
