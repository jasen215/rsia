//! Key and paste write preconditions, approval summaries, and write audits
//! (spec 52.5 §3 rules 3–9, §7 AC-2/AC-3/AC-4/AC-5/AC-8).

#![allow(dead_code, unused_imports)]

use crate::support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_core::tools::shell::audit::{
    ApprovalDisclosure, ShellAuditEvent, ShellAuditKind, ShellAuditSink,
};
use rsia_core::tools::shell::session::{
    AnsiState, SessionModes, SessionStatus, ShellSessionPolicyHook, ShellSessionPreExecution,
    ShellSessionProvider, strip_ansi_bytes,
};
use rsia_core::tools::shell::{ExecutionBackend, RiskLevel, ShellOrigin};
use rsia_extension::CancelToken;
use rsia_protocol::{ErrorCode, ToolCallId};
use serde_json::json;
use support::session::{Call, hex_bytes, manager, policy, read_until, spawn, write_call};

fn message(error: &rsia_core::tools::policy::PolicyError) -> String {
    error.details()["message"].as_str().unwrap_or("").to_owned()
}

#[derive(Default)]
struct RecordingAudit {
    events: Mutex<Vec<ShellAuditEvent>>,
}

impl RecordingAudit {
    fn events(&self) -> Vec<ShellAuditEvent> {
        self.events.lock().expect("lock").clone()
    }
}

impl ShellAuditSink for RecordingAudit {
    fn record(&self, event: ShellAuditEvent) {
        self.events.lock().expect("lock").push(event);
    }
}

#[tokio::test]
async fn keys_and_paste_on_a_pipe_session_are_rejected_before_approval() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let pipe = manager
        .open(spawn("sleep 30", false), &ctx)
        .await
        .expect("pipe session opens");
    let precondition = ShellSessionPreExecution::with_sessions(Arc::clone(&manager));

    let with_keys = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": pipe.id, "text": "x", "keys": ["up"]}),
    );
    let error = precondition.check_call(&with_keys).expect_err("pipe keys");
    assert_eq!(error.code(), ErrorCode::InvalidParams);
    assert_eq!(error.details()["field"], "keys");
    assert!(message(&error).contains("not a PTY"), "{}", message(&error));

    let with_paste = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": pipe.id, "text": "x", "paste": true}),
    );
    let error = precondition
        .check_call(&with_paste)
        .expect_err("pipe paste");
    assert_eq!(error.code(), ErrorCode::InvalidParams);
    assert_eq!(error.details()["field"], "paste");
    assert!(message(&error).contains("not a PTY"));

    // A text-only write on the pipe session still passes.
    let text_only = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": pipe.id, "text": "x"}),
    );
    assert!(precondition.check_call(&text_only).is_ok());
    let _ = manager.close(&pipe.id).await;
}

#[tokio::test]
async fn paste_requires_the_bracketed_paste_mode() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let session = manager
        .open(spawn("printf ready; sleep 30", true), &ctx)
        .await
        .expect("pty session opens");
    read_until(&manager, &session.id, "ready").await;
    let precondition = ShellSessionPreExecution::with_sessions(Arc::clone(&manager));

    let paste = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": session.id, "text": "x", "paste": true}),
    );
    let error = precondition.check_call(&paste).expect_err("paste mode off");
    assert_eq!(error.details()["field"], "paste");
    assert!(message(&error).contains("bracketed paste"));
    assert!(message(&error).contains("without paste"));
    assert!(manager.take_frozen_write(&paste.id).is_none());

    // Once the program enables bracketed paste, the same write passes and
    // freezes its wrapped bytes.
    let enabled = manager
        .open(
            spawn("printf '\\033[?2004h'; printf ready; sleep 30", true),
            &ctx,
        )
        .await
        .expect("pty session opens");
    read_until(&manager, &enabled.id, "ready").await;
    let paste = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": enabled.id, "text": "x", "paste": true}),
    );
    precondition.check_call(&paste).expect("paste mode on");
    let frozen = manager.take_frozen_write(&paste.id).expect("frozen");
    assert_eq!(frozen.bytes, b"\x1b[200~x\x1b[201~");

    let _ = manager.close(&session.id).await;
    let _ = manager.close(&enabled.id).await;
}

#[tokio::test]
async fn an_unknown_session_is_not_found_before_approval() {
    let manager = manager();
    let precondition = ShellSessionPreExecution::with_sessions(Arc::clone(&manager));
    let call = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": "ps-nope", "keys": ["up"]}),
    );
    let error = precondition.check_call(&call).expect_err("unknown session");
    assert_eq!(error.code(), ErrorCode::NotFound_);
    assert_eq!(error.details()["session_id"], "ps-nope");
}

#[test]
fn malformed_key_writes_are_rejected_before_the_session_is_read() {
    let manager = manager();
    let precondition = ShellSessionPreExecution::with_sessions(Arc::clone(&manager));
    let cases: Vec<(serde_json::Value, &str)> = vec![
        (
            json!({"action": "write", "session_id": "ps-1", "keys": ["enter"]}),
            "keys",
        ),
        (
            json!({"action": "write", "session_id": "ps-1", "keys": ["ctrl-i"]}),
            "keys",
        ),
        (
            json!({"action": "write", "session_id": "ps-1", "text": "x", "keys": ["up"], "paste": true}),
            "paste",
        ),
        (
            json!({"action": "write", "session_id": "ps-1", "paste": true}),
            "text",
        ),
        (json!({"action": "write", "session_id": "ps-1"}), "text"),
        (
            json!({"action": "write", "session_id": "ps-1", "text": "a".repeat(8190), "keys": ["up"]}),
            "keys",
        ),
        (
            json!({"action": "write", "session_id": "ps-1", "text": "a".repeat(8181), "paste": true}),
            "text",
        ),
        (
            json!({"action": "write", "session_id": "ps-1", "text": "a\u{0}b"}),
            "text",
        ),
    ];
    for (args, field) in cases {
        let call = write_call(ToolCallId::new(), args);
        let error = precondition.check_call(&call).expect_err("rejected");
        assert_eq!(error.code(), ErrorCode::InvalidParams, "{field}");
        assert_eq!(error.details()["field"], field);
        assert!(manager.take_frozen_write(&call.id).is_none());
    }
    // The unknown key message lists the whitelist.
    let call = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": "ps-1", "keys": ["enter"]}),
    );
    let error = precondition.check_call(&call).expect_err("unknown key");
    assert!(message(&error).contains("enter"), "{}", message(&error));
    assert!(message(&error).contains("escape"), "{}", message(&error));
}

#[tokio::test]
async fn a_passing_precondition_freezes_the_payload_with_the_current_modes() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let session = manager
        .open(
            spawn("printf '\\033[?1h'; printf ready; sleep 30", true),
            &ctx,
        )
        .await
        .expect("pty session opens");
    read_until(&manager, &session.id, "ready").await;
    let precondition = ShellSessionPreExecution::with_sessions(Arc::clone(&manager));
    let write = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": session.id, "keys": ["up"]}),
    );
    precondition
        .check_call(&write)
        .expect("precondition passes");
    let frozen = manager.take_frozen_write(&write.id).expect("frozen");
    assert_eq!(frozen.session_id, session.id);
    assert_eq!(frozen.bytes, b"\x1bOA");
    assert!(manager.take_frozen_write(&write.id).is_none());
    let _ = manager.close(&session.id).await;
}

#[tokio::test]
async fn a_frozen_write_reaches_the_pty_even_after_a_mode_flip() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let session = manager
        .open(
            spawn(
                "printf '\\033[?1h'; stty raw -echo; printf ready; dd bs=1 count=3 2>/dev/null | od -An -tx1",
                true,
            ),
            &ctx,
        )
        .await
        .expect("pty session opens");
    read_until(&manager, &session.id, "ready").await;
    let precondition = ShellSessionPreExecution::with_sessions(Arc::clone(&manager));
    let write = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": session.id, "keys": ["up"]}),
    );
    precondition
        .check_call(&write)
        .expect("precondition passes");
    // Flip the recorded mode back to normal before the provider writes.
    {
        let mut ansi = AnsiState::default();
        strip_ansi_bytes(b"\x1b[?1l", &mut ansi);
        assert_eq!(ansi.modes(), SessionModes::default());
    }
    let provider = ShellSessionProvider::new(Arc::clone(&manager)).with_policy(Arc::new(policy()));
    let result = provider.run(write, &ctx).await.expect("write runs");
    assert!(!result.is_error, "{}", result.output);
    let output = read_until(&manager, &session.id, "1b").await;
    assert_eq!(
        hex_bytes(&output),
        [0x1b, 0x4f, 0x41],
        "frozen SS3 bytes: {output:?}"
    );
    let _ = manager.close(&session.id).await;
}

#[tokio::test]
async fn a_keyed_write_records_one_audit_event_with_redacted_text() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let session = manager
        .open(
            spawn(
                "stty raw -echo; printf ready; dd bs=1 count=5 2>/dev/null | od -An -tx1",
                true,
            ),
            &ctx,
        )
        .await
        .expect("pty session opens");
    read_until(&manager, &session.id, "ready").await;
    let audit = Arc::new(RecordingAudit::default());
    let provider = ShellSessionProvider::new(Arc::clone(&manager))
        .with_policy(Arc::new(policy()))
        .with_audit(
            Arc::clone(&audit) as Arc<dyn ShellAuditSink>,
            ShellOrigin::Agent,
            ExecutionBackend::Host,
        );
    let write = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": session.id, "text": "password=hunter2", "keys": ["up", "tab"]}),
    );
    ShellSessionPreExecution::with_sessions(Arc::clone(&manager))
        .check_call(&write)
        .expect("precondition freezes the payload");
    let result = provider.run(write, &ctx).await.expect("write runs");
    assert!(!result.is_error, "{}", result.output);
    assert!(
        result.output.contains("Wrote 20 bytes."),
        "{}",
        result.output
    );

    let events = audit.events();
    assert_eq!(events.len(), 1, "one SessionWrite event");
    let event = &events[0];
    assert_eq!(event.kind, ShellAuditKind::SessionWrite);
    let write = event.session_write.as_ref().expect("write payload");
    assert_eq!(write.session, session.id.as_str());
    assert_eq!(write.keys, vec!["up".to_owned(), "tab".to_owned()]);
    assert!(!write.paste);
    assert_eq!(event.approval, ApprovalDisclosure::Approved);
    assert_eq!(event.ruleset, "rsia.shell.session.v1");
    let text = write.text.as_deref().expect("text recorded");
    assert!(!text.contains("hunter2"), "redacted: {text}");
    assert_eq!(event.fingerprint.len(), 64);

    // A write that never passes the precondition records nothing.
    let audit2 = Arc::new(RecordingAudit::default());
    let provider = ShellSessionProvider::new(Arc::clone(&manager))
        .with_policy(Arc::new(policy()))
        .with_audit(
            Arc::clone(&audit2) as Arc<dyn ShellAuditSink>,
            ShellOrigin::Agent,
            ExecutionBackend::Host,
        );
    let bad = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": session.id, "keys": ["enter"]}),
    );
    let result = provider.run(bad, &ctx).await.expect("refusal is a result");
    assert!(result.is_error);
    assert!(audit2.events().is_empty());

    let _ = manager.close(&session.id).await;
}

#[tokio::test]
async fn the_approval_summary_lists_key_names_and_paste() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let session = manager
        .open(spawn("printf 'secret-tool login'; sleep 30", true), &ctx)
        .await
        .expect("pty session opens");
    read_until(&manager, &session.id, "secret-tool").await;
    let hook = ShellSessionPolicyHook::with_sessions(Arc::clone(&manager));
    let write = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": session.id, "text": "password=hunter2", "keys": ["up", "ctrl-c"]}),
    );
    let context = hook.approval_context_for(&write);
    let reason = match &context.need {
        rsia_core::tools::policy::ApprovalNeed::Required { reason, .. } => reason,
        other => panic!("expected Required, got {other:?}"),
    };
    assert_eq!(reason.code, "shell_session_write");
    assert!(reason.summary.contains("session=ps-"), "{}", reason.summary);
    assert!(reason.summary.contains("command="), "{}", reason.summary);
    assert!(
        reason.summary.contains("keys=up,ctrl-c"),
        "{}",
        reason.summary
    );
    assert!(reason.summary.contains("paste=false"), "{}", reason.summary);
    assert!(!reason.summary.contains("hunter2"), "{}", reason.summary);
    assert!(context.meta.rememberable);
    assert!(context.meta.suggestions.is_empty());

    // A paste write says paste=true and an empty key list is "-".
    let paste = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": session.id, "text": "x", "paste": true}),
    );
    let context = hook.approval_context_for(&paste);
    let reason = match &context.need {
        rsia_core::tools::policy::ApprovalNeed::Required { reason, .. } => reason,
        other => panic!("expected Required, got {other:?}"),
    };
    assert!(reason.summary.contains("keys=-"), "{}", reason.summary);
    assert!(reason.summary.contains("paste=true"), "{}", reason.summary);

    // Read and list never ask.
    let read = write_call(
        ToolCallId::new(),
        json!({"action": "read", "session_id": session.id}),
    );
    assert!(matches!(
        hook.approval_context_for(&read).need,
        rsia_core::tools::policy::ApprovalNeed::NotRequired
    ));
    let _ = manager.close(&session.id).await;
}

#[test]
fn existing_audit_events_omit_the_session_write_fields() {
    let event = ShellAuditEvent {
        kind: ShellAuditKind::Executed,
        origin: ShellOrigin::Agent,
        backend: ExecutionBackend::Process,
        isolation: "process".into(),
        approval: ApprovalDisclosure::NotRequired,
        started: true,
        group_kill: rsia_core::process::lifecycle::GroupKill::Ok,
        policy_writes: Vec::new(),
        run_id: None,
        authorization: None,
        roots_fingerprint: None,
        generation: None,
        policy_baseline_gen: None,
        level: RiskLevel::Low,
        ruleset: "rsia.shell.risk.v4".into(),
        rule_ids: Vec::new(),
        fingerprint: "fp".into(),
        spill: None,
        session_write: None,
        session_lifecycle: None,
    };
    let json = serde_json::to_value(&event).expect("json");
    assert!(
        json.get("session_write").is_none(),
        "the write payload is omitted when absent"
    );
    assert_eq!(
        serde_json::to_value(ShellAuditKind::SessionWrite).expect("json"),
        json!("session_write")
    );
}

#[tokio::test]
async fn a_pipe_text_write_still_works_through_the_provider() {
    let manager = manager();
    let call = Call::new();
    let ctx = call.ctx();
    let session = manager
        .open(
            spawn("IFS= read -r line; printf 'got:%s' \"$line\"", false),
            &ctx,
        )
        .await
        .expect("pipe session opens");
    let provider = ShellSessionProvider::new(Arc::clone(&manager)).with_policy(Arc::new(policy()));
    let write = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": session.id, "text": "hello", "submit": true}),
    );
    let result = provider.run(write, &ctx).await.expect("write runs");
    assert!(!result.is_error, "{}", result.output);
    let outcome = manager
        .wait(&session.id, 5_000, 0, 512 * 1024, CancelToken::new())
        .await
        .expect("wait");
    assert!(
        outcome.slice.output.contains("got:hello"),
        "{:?}",
        outcome.slice.output
    );
    let status = manager
        .list()
        .0
        .into_iter()
        .find(|s| s.id == session.id)
        .map(|s| s.status);
    assert!(
        !matches!(status, Some(SessionStatus::Running)),
        "the submitted line ended the shell"
    );
    let _ = manager.close(&session.id).await;
}
