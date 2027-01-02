//! Subagent session handoff: ownership transfer, parent limit, access,
//! cleanup, notices, audit, and the `shell.session handoff` surface
//! (spec 52.9 §3 rules 1 to 10; AC-1 to AC-7).

#![allow(dead_code, unused_imports)]

use crate::support;

use std::sync::Arc;

use rsia_core::tools::shell::SessionLifecycleAction;
use rsia_core::tools::shell::session::render::{
    SESSION_HANDOFF_LINE_PREFIX, SESSION_HANDOFF_LINE_REST,
};
use rsia_core::tools::shell::session::{
    HANDOFF_NOTE_LIMIT_CHARS, HandoffParents, SessionError, SessionStatus, ShellSessionProvider,
    TerminationReason,
};
use rsia_protocol::{SessionId, ToolCallId};
use support::session::{
    Call, RecordingAudit, call_session, gated, open_sleeping, registry, registry_with_audit,
    release, spawn, wait_until_terminal,
};

/// A fixed parent lookup: every caller registered here maps to its parent.
struct FakeParents {
    pairs: Vec<(SessionId, SessionId)>,
}

impl FakeParents {
    fn new(pairs: &[(SessionId, SessionId)]) -> Arc<Self> {
        Arc::new(Self {
            pairs: pairs.to_vec(),
        })
    }
}

impl HandoffParents for FakeParents {
    fn handoff_parent(&self, caller: SessionId) -> Option<SessionId> {
        self.pairs
            .iter()
            .find(|(child, _)| *child == caller)
            .map(|(_, parent)| *parent)
    }
}

#[tokio::test]
async fn h02_handoff_moves_ownership_and_hides_the_session_from_the_caller() {
    let registry = registry();
    let child = SessionId::new();
    let parent = SessionId::new();
    let child_scope = registry.scope(child);
    let parent_scope = registry.scope(parent);
    let id = open_sleeping(&child_scope, "sleep 30").await;

    child_scope
        .handoff(&parent, &id, "run the dev server")
        .expect("handoff succeeds");

    // The caller can no longer see or touch the session.
    assert!(matches!(
        child_scope.read(&id, None, 65_536),
        Err(SessionError::NotFound { .. })
    ));
    assert!(matches!(
        child_scope.write(&id, "x", true),
        Err(SessionError::NotFound { .. })
    ));
    assert!(matches!(
        child_scope.kill(&id).await,
        Err(SessionError::NotFound { .. })
    ));
    assert!(matches!(
        child_scope.close(&id).await,
        Err(SessionError::NotFound { .. })
    ));
    assert!(matches!(
        child_scope.reside(&id, None),
        Err(SessionError::NotFound { .. })
    ));
    assert!(matches!(
        child_scope.handoff(&parent, &id, "again"),
        Err(SessionError::NotFound { .. })
    ));
    assert_eq!(child_scope.list().0.len(), 0);
    assert_eq!(child_scope.list().1, 0);

    // The parent now owns it.
    let (sessions, active, limit) = parent_scope.list();
    assert_eq!(limit, 8);
    assert_eq!(active, 1);
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, id);
    let (handle, _) = parent_scope.read(&id, None, 65_536).expect("parent read");
    assert!(matches!(handle.status, SessionStatus::Running));
    parent_scope
        .write(&id, "x\n", true)
        .expect("parent write reaches stdin");
    parent_scope.close(&id).await.expect("parent close");
    assert_eq!(parent_scope.list().0.len(), 0);
}

#[tokio::test]
async fn h03_the_parent_active_limit_counts_handed_off_sessions() {
    let registry = registry();
    let child = SessionId::new();
    let parent = SessionId::new();
    let child_scope = registry.scope(child);
    let parent_scope = registry.scope(parent);

    for _ in 0..7 {
        open_sleeping(&parent_scope, "sleep 30").await;
    }
    let id = open_sleeping(&child_scope, "sleep 30").await;
    child_scope
        .handoff(&parent, &id, "seventh")
        .expect("seventh handoff fits");
    assert_eq!(parent_scope.list().1, 8);
    assert_eq!(child_scope.list().1, 0);

    let second = open_sleeping(&child_scope, "sleep 30").await;
    let error = child_scope
        .handoff(&parent, &second, "eighth")
        .expect_err("the parent is full");
    match &error {
        SessionError::ParentSessionLimit { limit } => assert_eq!(*limit, 8),
        other => panic!("unexpected error: {other:?}"),
    }
    let result = error
        .into_result(ToolCallId::new())
        .expect("error envelope");
    assert!(result.is_error);
    assert!(result.output.contains("session_limit"), "{}", result.output);
    assert!(
        !result.output.contains(&parent.to_string()),
        "{}",
        result.output
    );
    // The refused session stayed with the child.
    assert_eq!(child_scope.list().1, 1);
    assert_eq!(parent_scope.list().1, 8);
    let (_, _) = child_scope.read(&second, None, 65_536).expect("still owns");

    child_scope.shutdown_all(TerminationReason::Killed).await;
    parent_scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn h04_an_exited_or_terminated_record_is_invalid_params() {
    let registry = registry();
    let child = SessionId::new();
    let parent = SessionId::new();
    let scope = registry.scope(child);
    let call = Call::new();

    let exited = scope
        .open(spawn("true", false), &call.ctx())
        .await
        .expect("opens")
        .id;
    wait_until_terminal(&scope, &exited).await;
    let error = scope
        .handoff(&parent, &exited, "too late")
        .expect_err("exited");
    match &error {
        SessionError::InvalidParams { field, message } => {
            assert_eq!(field, "session_id");
            assert_eq!(message, "session has exited");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(scope.list().1, 0);

    let killed = open_sleeping(&scope, "sleep 30").await;
    let _ = scope.kill(&killed).await.expect("kill");
    let error = scope
        .handoff(&parent, &killed, "too late")
        .expect_err("terminated");
    assert!(
        matches!(error, SessionError::InvalidParams { .. }),
        "{error:?}"
    );
    // Still the caller's record.
    assert!(scope.read(&killed, None, 65_536).is_ok());
    assert!(matches!(
        registry.scope(parent).read(&killed, None, 65_536),
        Err(SessionError::NotFound { .. })
    ));

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn h05_unknown_other_owner_and_closed_ids_are_not_found() {
    let registry = registry();
    let child = SessionId::new();
    let parent = SessionId::new();
    let scope = registry.scope(child);
    let other = registry.scope(SessionId::new());

    assert!(matches!(
        scope.handoff(&parent, "ps-unknown", "why"),
        Err(SessionError::NotFound { .. })
    ));

    let foreign = open_sleeping(&other, "sleep 30").await;
    assert!(matches!(
        scope.handoff(&parent, &foreign, "why"),
        Err(SessionError::NotFound { .. })
    ));

    let closed = open_sleeping(&scope, "sleep 30").await;
    scope.close(&closed).await.expect("close");
    assert!(matches!(
        scope.handoff(&parent, &closed, "why"),
        Err(SessionError::NotFound { .. })
    ));
    assert_eq!(registry.scope(parent).list().0.len(), 0);

    other.shutdown_all(TerminationReason::Killed).await;
    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn h06_the_handoff_note_reaches_only_the_parents_notice() {
    let registry = registry();
    let child = SessionId::new();
    let parent = SessionId::new();
    let child_scope = registry.scope(child);
    let parent_scope = registry.scope(parent);
    let call = Call::new();

    let id = child_scope
        .open(spawn(&gated("printf 'ready'; exit 1"), false), &call.ctx())
        .await
        .expect("opens")
        .id;
    child_scope.reside(&id, Some(60_000)).expect("reside");
    child_scope
        .handoff(&parent, &id, "  run the dev server  ")
        .expect("handoff");
    release(&parent_scope, &id);
    wait_until_terminal(&parent_scope, &id).await;

    assert!(
        registry.claim_due_notices_for(&child).is_empty(),
        "the child never gets the notice"
    );
    let notices = registry.claim_due_notices_for(&parent);
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].session_id, id);
    assert_eq!(
        notices[0].handoff_note.as_deref(),
        Some("run the dev server")
    );
    assert!(
        registry.claim_due_notices_for(&parent).is_empty(),
        "a claim is final"
    );

    // A non-resident handed-off session that ends at the parent's turn
    // boundary leaves no notice behind.
    let plain = open_sleeping(&child_scope, "sleep 30").await;
    child_scope
        .handoff(&parent, &plain, "plain")
        .expect("handoff");
    parent_scope.shutdown_all(TerminationReason::Killed).await;
    assert!(registry.claim_due_notices_for(&parent).is_empty());
}

#[tokio::test]
async fn h07_cleanup_follows_the_current_owner() {
    let registry = registry();
    let child = SessionId::new();
    let parent = SessionId::new();
    let child_scope = registry.scope(child);
    let parent_scope = registry.scope(parent);

    let handed = open_sleeping(&child_scope, "sleep 30").await;
    child_scope
        .handoff(&parent, &handed, "long job")
        .expect("handoff");
    let stayed = open_sleeping(&child_scope, "sleep 30").await;

    // The child's turn end skips the handed-off session and ends its own.
    child_scope.shutdown_all(TerminationReason::Killed).await;
    assert_eq!(child_scope.list().0.len(), 0);
    let (handle, _) = parent_scope
        .read(&handed, None, 65_536)
        .expect("the handed-off session survives the child's turn");
    assert!(matches!(handle.status, SessionStatus::Running));
    assert_eq!(parent_scope.list().0.len(), 1);

    // The parent's turn end terminates it when it never declared residency.
    parent_scope.shutdown_all(TerminationReason::Killed).await;
    assert_eq!(parent_scope.list().0.len(), 0);
    let _ = stayed;
}

#[tokio::test]
async fn h08_handoff_preserves_the_record_and_does_not_reside() {
    let registry = registry();
    let child = SessionId::new();
    let parent = SessionId::new();
    let child_scope = registry.scope(child);
    let parent_scope = registry.scope(parent);
    let call = Call::new();

    let id = child_scope
        .open(spawn("printf 'held'; sleep 30", false), &call.ctx())
        .await
        .expect("opens")
        .id;
    let (before_handle, _) = child_scope.read(&id, None, 65_536).expect("read");
    assert!(before_handle.watermark > 0);
    child_scope.reside(&id, Some(60_000)).expect("reside");

    child_scope
        .handoff(&parent, &id, "keep it")
        .expect("handoff");

    let (sessions, _, _) = parent_scope.list();
    assert_eq!(sessions.len(), 1);
    let summary = &sessions[0];
    assert!(summary.resident);
    assert!(summary.expires_at_ms.is_some());
    assert_eq!(summary.watermark, before_handle.watermark);
    assert_eq!(summary.command_summary, "printf 'held'; sleep 30");
    assert!(!summary.persist);
    let (after_handle, _) = parent_scope.read(&id, None, 65_536).expect("read");
    assert_eq!(after_handle.watermark, before_handle.watermark);

    // A plain handout stays non-resident with no expiry.
    let plain = open_sleeping(&child_scope, "sleep 30").await;
    child_scope
        .handoff(&parent, &plain, "plain")
        .expect("handoff");
    let (sessions, _, _) = parent_scope.list();
    let plain_summary = sessions
        .iter()
        .find(|summary| summary.id == plain)
        .expect("listed");
    assert!(!plain_summary.resident);
    assert_eq!(plain_summary.expires_at_ms, None);

    parent_scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn u02_a_successful_handoff_records_one_audit_and_failures_record_none() {
    let audit = Arc::new(RecordingAudit::default());
    let registry = registry_with_audit(&audit);
    let child = SessionId::new();
    let parent = SessionId::new();
    let scope = registry.scope(child);

    let id = open_sleeping(&scope, "sleep 30").await;
    scope
        .handoff(&parent, &id, "run the dev server")
        .expect("handoff");
    let events = audit.handoffs();
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.session, id);
    assert_eq!(event.owner, parent.to_string());
    assert_eq!(event.action, SessionLifecycleAction::HandedOff);
    assert_eq!(
        event.from_owner.as_deref(),
        Some(child.to_string().as_str())
    );
    assert_eq!(event.to_owner.as_deref(), Some(parent.to_string().as_str()));
    assert_eq!(event.note.as_deref(), Some("run the dev server"));
    assert_eq!(event.source, None);
    assert_eq!(event.reason, None);
    assert_eq!(event.ttl_ms, None);
    assert_eq!(event.expires_at_ms, None);
    assert_eq!(event.cause, None);

    // Failures write nothing: unknown, already handed off, exited, and a
    // full parent.
    assert!(matches!(
        scope.handoff(&parent, "ps-unknown", "x"),
        Err(SessionError::NotFound { .. })
    ));
    assert!(matches!(
        scope.handoff(&parent, &id, "x"),
        Err(SessionError::NotFound { .. })
    ));
    let exited = scope
        .open(spawn("true", false), &Call::new().ctx())
        .await
        .expect("opens")
        .id;
    wait_until_terminal(&scope, &exited).await;
    assert!(matches!(
        scope.handoff(&parent, &exited, "x"),
        Err(SessionError::InvalidParams { .. })
    ));
    // A full parent writes nothing either.
    let small = Arc::new(RecordingAudit::default());
    let limited = registry_with_audit(&small);
    let limited_child = SessionId::new();
    let limited_parent = SessionId::new();
    let limited_child_scope = limited.scope(limited_child);
    let limited_parent_scope = limited.scope(limited_parent);
    for _ in 0..8 {
        open_sleeping(&limited_parent_scope, "sleep 30").await;
    }
    let refused = open_sleeping(&limited_child_scope, "sleep 30").await;
    assert!(matches!(
        limited_child_scope.handoff(&limited_parent, &refused, "x"),
        Err(SessionError::ParentSessionLimit { .. })
    ));
    assert!(small.handoffs().is_empty(), "{:?}", small.handoffs());
    assert_eq!(audit.handoffs().len(), 1);

    registry
        .scope(parent)
        .shutdown_all(TerminationReason::Killed)
        .await;
    scope.shutdown_all(TerminationReason::Killed).await;
    limited_parent_scope
        .shutdown_all(TerminationReason::Killed)
        .await;
    limited_child_scope
        .shutdown_all(TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn u03_the_handoff_note_is_redacted_into_the_audit_and_the_notice() {
    let audit = Arc::new(RecordingAudit::default());
    let registry = registry_with_audit(&audit);
    let child = SessionId::new();
    let parent = SessionId::new();
    let child_scope = registry.scope(child);
    let parent_scope = registry.scope(parent);

    let call = Call::new();
    let id = child_scope
        .open(spawn(&gated("exit 1"), false), &call.ctx())
        .await
        .expect("opens")
        .id;
    child_scope.reside(&id, Some(60_000)).expect("reside");
    child_scope
        .handoff(&parent, &id, "run with token sk-abcdefghijklmnopqrstuvwxyz")
        .expect("handoff");
    release(&parent_scope, &id);
    let events = audit.handoffs();
    assert_eq!(events.len(), 1, "{events:?}");
    let note = events[0].note.clone().expect("note");
    assert!(!note.contains("sk-abcdefghijklmnopqrstuvwxyz"), "{note}");
    assert!(note.contains("***"), "{note}");

    wait_until_terminal(&parent_scope, &id).await;
    let notices = registry.claim_due_notices_for(&parent);
    assert_eq!(notices.len(), 1);
    let notice_note = notices[0].handoff_note.clone().expect("notice note");
    assert_eq!(notice_note, note);
    assert!(!notice_note.contains("sk-abcdefghijklmnopqrstuvwxyz"));
    assert!(
        rsia_core::tools::shell::session::render_session_notice(&notices[0])
            .contains("Handed off to you by a subagent before it finished. Purpose: ")
    );
}

#[tokio::test]
async fn p01_the_provider_refuses_handoff_without_a_parent_lookup() {
    let registry = registry();
    let child = SessionId::new();
    let parent = SessionId::new();
    let scope = registry.scope(child);
    let id = open_sleeping(&scope, "sleep 30").await;

    // No lookup attached.
    let bare = ShellSessionProvider::new(Arc::clone(&scope));
    let result = call_session(
        &bare,
        serde_json::json!({"action": "handoff", "session_id": id, "data": "run it"}),
    )
    .await
    .expect("result");
    assert!(result.is_error);
    assert!(result.output.contains("forbidden"), "{}", result.output);
    assert!(!result.output.contains(&parent.to_string()));
    assert_eq!(scope.list().1, 1);

    // A lookup that returns nothing for this caller (non-subagent, archived
    // parent, or missing parent) refuses the same way.
    let none = ShellSessionProvider::new(Arc::clone(&scope)).with_parents(FakeParents::new(&[]));
    let result = call_session(
        &none,
        serde_json::json!({"action": "handoff", "session_id": id, "data": "run it"}),
    )
    .await
    .expect("result");
    assert!(result.is_error);
    assert!(result.output.contains("forbidden"), "{}", result.output);
    assert_eq!(scope.list().1, 1);

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn p02_p03_the_provider_hands_off_as_the_scopes_owner() {
    let registry = registry();
    let child = SessionId::new();
    let parent = SessionId::new();
    let scope = registry.scope(child);
    let id = open_sleeping(&scope, "sleep 30").await;
    assert_eq!(scope.owner(), child);

    let other_child = SessionId::new();
    let lookup = FakeParents::new(&[(child, parent), (other_child, SessionId::new())]);
    let provider = ShellSessionProvider::new(Arc::clone(&scope))
        .with_policy(Arc::new(support::session::policy()))
        .with_parents(lookup);

    let result = call_session(
        &provider,
        serde_json::json!({"action": "handoff", "session_id": id, "data": "  run it  "}),
    )
    .await
    .expect("result");
    assert!(!result.is_error, "{}", result.output);
    assert_eq!(
        result.output,
        format!("{SESSION_HANDOFF_LINE_PREFIX}{id}{SESSION_HANDOFF_LINE_REST}")
    );
    assert!(!result.output.contains(&parent.to_string()));

    // The parent owns it now; the child's provider no longer sees it.
    let parent_scope = registry.scope(parent);
    assert_eq!(parent_scope.list().0.len(), 1);
    let gone = call_session(&provider, serde_json::json!({"action": "list"}))
        .await
        .expect("list");
    assert_eq!(gone.output, "Sessions: 0/8 active");

    parent_scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a01_a03_handoff_arguments_are_validated_and_rendered() {
    let registry = registry();
    let child = SessionId::new();
    let parent = SessionId::new();
    let scope = registry.scope(child);
    let provider = ShellSessionProvider::new(Arc::clone(&scope))
        .with_parents(FakeParents::new(&[(child, parent)]));

    // Missing data, blank data, and over-long data are invalid_params.
    for args in [
        serde_json::json!({"action": "handoff", "session_id": "ps-1"}),
        serde_json::json!({"action": "handoff", "session_id": "ps-1", "data": "   "}),
        serde_json::json!({
            "action": "handoff",
            "session_id": "ps-1",
            "data": "x".repeat(HANDOFF_NOTE_LIMIT_CHARS + 1),
        }),
        serde_json::json!({"action": "handoff", "data": "why"}),
        serde_json::json!({"action": "list", "data": "why"}),
    ] {
        let result = call_session(&provider, args.clone()).await.expect("result");
        assert!(result.is_error, "{args}: {}", result.output);
        assert!(
            result.output.contains("invalid_params"),
            "{args}: {}",
            result.output
        );
    }

    let id = open_sleeping(&scope, "sleep 30").await;
    let result = call_session(
        &provider,
        serde_json::json!({"action": "handoff", "session_id": id, "data": "ok"}),
    )
    .await
    .expect("result");
    assert!(!result.is_error, "{}", result.output);
    assert_eq!(
        result.output,
        format!(
            "Handed off session {id} to your parent agent. Your parent now owns it and will receive its completion; you can no longer use it. Mention the handoff in your final answer."
        )
    );
    registry
        .scope(parent)
        .shutdown_all(TerminationReason::Killed)
        .await;
}

#[tokio::test]
async fn e02_the_parents_policy_judges_a_handed_off_session_and_handoff_skips_the_guard() {
    let registry = registry();
    let child = SessionId::new();
    let parent = SessionId::new();
    let child_scope = registry.scope(child);
    let parent_scope = registry.scope(parent);
    let id = open_sleeping(&child_scope, "printf ready; sleep 30").await;

    // The session started under the enforced policy of `spawn`; a provider
    // whose current policy is narrower would refuse read/wait/write. Handoff
    // itself never consults the guard.
    let mut tight = support::session::policy();
    tight.sandbox_mode = rsia_protocol::SandboxMode::ReadOnly;
    let narrow = Arc::new(tight);
    let child_provider = ShellSessionProvider::new(Arc::clone(&child_scope))
        .with_policy(Arc::clone(&narrow))
        .with_parents(FakeParents::new(&[(child, parent)]));
    let handed = call_session(
        &child_provider,
        serde_json::json!({"action": "handoff", "session_id": id, "data": "run it"}),
    )
    .await
    .expect("result");
    assert!(!handed.is_error, "{}", handed.output);
    assert_eq!(
        handed.output,
        format!("{SESSION_HANDOFF_LINE_PREFIX}{id}{SESSION_HANDOFF_LINE_REST}")
    );

    // After the handoff the child's provider reports the session as gone, not
    // as narrowed.
    let gone = call_session(
        &child_provider,
        serde_json::json!({"action": "read", "session_id": id}),
    )
    .await
    .expect("result");
    assert!(gone.is_error, "{}", gone.output);
    assert!(gone.output.contains("not_found"), "{}", gone.output);

    // The parent's narrow policy judges the session it now owns.
    let parent_provider =
        ShellSessionProvider::new(Arc::clone(&parent_scope)).with_policy(Arc::clone(&narrow));
    let narrowed = call_session(
        &parent_provider,
        serde_json::json!({"action": "read", "session_id": id}),
    )
    .await
    .expect("result");
    assert!(narrowed.is_error, "{}", narrowed.output);
    assert!(
        narrowed.output.contains("session_posture_narrowed"),
        "{}",
        narrowed.output
    );

    // Under the policy the session started with, the parent reads it.
    let matching = ShellSessionProvider::new(Arc::clone(&parent_scope))
        .with_policy(Arc::new(support::session::policy()));
    let read = call_session(
        &matching,
        serde_json::json!({"action": "read", "session_id": id}),
    )
    .await
    .expect("result");
    assert!(!read.is_error, "{}", read.output);

    parent_scope.shutdown_all(TerminationReason::Killed).await;
}

#[test]
fn a02_the_spec_lists_handoff_and_data() {
    let spec = rsia_core::tools::shell::session::shell_session_spec();
    let schema = serde_json::to_value(&spec.schema).expect("schema");
    let actions = schema["properties"]["action"]["enum"]
        .as_array()
        .expect("enum");
    assert!(
        actions.iter().any(|value| value == "handoff"),
        "{actions:?}"
    );
    let data = &schema["properties"]["data"];
    assert_eq!(data["type"], "string");
    assert_eq!(
        data["description"],
        "Purpose of the handoff for your parent agent; required for handoff, whitespace-trimmed, at most 500 characters. It reaches the parent's completion notice and the audit log after redaction."
    );
    assert_eq!(
        schema["properties"]["action"]["description"],
        "The session action: read output, write input, wait for a result, terminate, close, list, keep this session's process sessions alive across turns, or hand a running session to your parent agent."
    );
    let description = rsia_core::tools::shell::session::shell_session_description();
    assert!(
        description.contains(
            "handoff gives a running session you own to your parent agent with a required one-sentence purpose in data; your parent then owns it and receives its completion notice, and you can no longer use it."
        )
    );
}

#[tokio::test]
async fn ac7_a_handoff_racing_a_natural_exit_is_success_or_invalid_params() {
    for _ in 0..8 {
        let registry = registry();
        let child = SessionId::new();
        let parent = SessionId::new();
        let child_scope = registry.scope(child);
        let parent_scope = registry.scope(parent);
        let call = Call::new();
        let id = child_scope
            .open(spawn("sleep 0.01", false), &call.ctx())
            .await
            .expect("opens")
            .id;
        match child_scope.handoff(&parent, &id, "racing") {
            Ok(()) => {
                assert!(matches!(
                    child_scope.read(&id, None, 65_536),
                    Err(SessionError::NotFound { .. })
                ));
                assert_eq!(parent_scope.list().0.len(), 1);
            }
            Err(SessionError::InvalidParams { .. }) => {
                assert_eq!(child_scope.list().0.len(), 1);
                assert_eq!(parent_scope.list().0.len(), 0);
            }
            Err(other) => panic!("unexpected handoff failure: {other:?}"),
        }
        child_scope.shutdown_all(TerminationReason::Killed).await;
        parent_scope.shutdown_all(TerminationReason::Killed).await;
    }
}
