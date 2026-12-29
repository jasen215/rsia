//! Cross-turn residency, owner scoping, TTL, retention, and notices for
//! process sessions (spec 52.7 §3 rules 1, 5, 6, 7, 8, 10; AC-1 to AC-10).

#![allow(dead_code, unused_imports)]

pub mod support;

use std::sync::Arc;
use std::time::Duration;

use rsia_core::tools::output::default_policy;
use rsia_core::tools::shell::session::{
    DEFAULT_SESSION_TTL_MS, NOTICE_TAIL_LIMIT_CHARS, ProcessSessionId, ResidentShutdown,
    SessionError, SessionLimits, SessionManager, SessionNotice, SessionRegistry, SessionSpawn,
    SessionStatus, ShellSessionProvider, TerminationReason, TerminationSource, WaitStop,
    render_session_notice,
};
use rsia_core::tools::shell::{
    SessionEvictionCause, SessionLifecycleAction, SessionLifecycleAudit, ShellAuditEvent,
    ShellAuditKind, ShellAuditSink,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_extension::{CancelToken, ToolCall, ToolError, ToolId};
use rsia_protocol::{SessionId, ToolCallId};
use support::session::{Call, spawn, write_call};

/// A registry with the default test limits (8 active, 1 MiB buffer) and a
/// 30 minute residency TTL.
fn registry() -> Arc<SessionRegistry> {
    Arc::new(SessionRegistry::new(
        SessionLimits {
            max_active: 8,
            buffer_bytes: 1_048_576,
        },
        default_policy(SourceKind::Terminal, RedactionMode::Mask),
        None,
    ))
}

/// A registry with one active slot.
fn registry_with_max_active(max_active: usize) -> Arc<SessionRegistry> {
    Arc::new(SessionRegistry::new(
        SessionLimits {
            max_active,
            buffer_bytes: 1_048_576,
        },
        default_policy(SourceKind::Terminal, RedactionMode::Mask),
        None,
    ))
}

async fn open_sleeping(scope: &Arc<SessionManager>, command: &str) -> String {
    let call = Call::new();
    scope
        .open(spawn(command, false), &call.ctx())
        .await
        .expect("opens")
        .id
}

#[tokio::test]
async fn another_owner_cannot_see_or_touch_a_session() {
    let registry = registry();
    let owner_a = SessionId::new();
    let owner_b = SessionId::new();
    let scope_a = registry.scope(owner_a);
    let scope_b = registry.scope(owner_b);

    let id = open_sleeping(&scope_a, "sleep 5").await;

    let error = scope_b.read(&id, None, 65_536).expect_err("read");
    assert!(matches!(error, SessionError::NotFound { .. }), "{error:?}");
    let error = scope_b.kill(&id).await.expect_err("kill");
    assert!(matches!(error, SessionError::NotFound { .. }), "{error:?}");
    let error = scope_b.close(&id).await.expect_err("close");
    assert!(matches!(error, SessionError::NotFound { .. }), "{error:?}");
    let error = scope_b.write(&id, "x", true).expect_err("write");
    assert!(matches!(error, SessionError::NotFound { .. }), "{error:?}");
    let error = scope_b.one_shot_view(&id).await.expect_err("one_shot_view");
    assert!(matches!(error, SessionError::NotFound { .. }), "{error:?}");
    assert_eq!(scope_b.list().0.len(), 0);
    assert_eq!(scope_b.list().1, 0);

    let (sessions, active, limit) = scope_a.list();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, id);
    assert_eq!(active, 1);
    assert_eq!(limit, 8);

    scope_a.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn the_active_limit_and_the_error_list_are_per_owner() {
    let registry = registry_with_max_active(1);
    let scope_a = registry.scope(SessionId::new());
    let scope_b = registry.scope(SessionId::new());

    let first = open_sleeping(&scope_a, "sleep 5").await;
    let error = scope_a
        .open(spawn("sleep 5", false), &Call::new().ctx())
        .await
        .expect_err("second open exceeds the per-owner limit");
    match &error {
        SessionError::SessionLimit { limit, sessions } => {
            assert_eq!(*limit, 1);
            assert_eq!(sessions, &vec![first.clone()]);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Another owner still has its own slot.
    let other = open_sleeping(&scope_b, "sleep 5").await;
    assert_ne!(first, other);

    scope_a.shutdown_all(TerminationReason::Killed).await;
    scope_b.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn dropping_a_scope_does_not_terminate_its_sessions() {
    let registry = registry();
    let owner = SessionId::new();
    let id = {
        let scope = registry.scope(owner);
        open_sleeping(&scope, "sleep 5").await
    };

    // The next turn's view of the same Session still sees the running record.
    let next = registry.scope(owner);
    let (sessions, active, _) = next.list();
    assert_eq!(sessions.len(), 1);
    assert_eq!(active, 1);
    let (handle, slice) = next.read(&id, None, 65_536).expect("read");
    assert!(matches!(handle.status, SessionStatus::Running));
    assert!(slice.output.is_empty(), "{slice:?}");

    next.shutdown_all(TerminationReason::Killed).await;
    // A non-resident session ends with its turn, records included (spec 52.7
    // §3 rule 8).
    let (sessions, active, _) = next.list();
    assert!(sessions.is_empty());
    assert_eq!(active, 0);
}

#[tokio::test]
async fn shutdown_all_terminates_only_the_owners_running_sessions() {
    let registry = registry();
    let scope_a = registry.scope(SessionId::new());
    let scope_b = registry.scope(SessionId::new());
    let a_id = open_sleeping(&scope_a, "sleep 5").await;
    let b_id = open_sleeping(&scope_b, "sleep 5").await;

    scope_a.shutdown_all(TerminationReason::Killed).await;

    let error = scope_a.read(&a_id, None, 65_536).expect_err("read");
    assert!(matches!(error, SessionError::NotFound { .. }), "{error:?}");
    let b_status = scope_b.read(&b_id, None, 65_536).expect("read").0.status;
    assert!(matches!(b_status, SessionStatus::Running), "{b_status:?}");

    scope_b.shutdown_all(TerminationReason::Killed).await;
}

fn spec_id() -> ToolId {
    ToolId::new("shell.session").expect("the tool id is valid")
}

async fn call_session(
    provider: &ShellSessionProvider,
    args: serde_json::Value,
) -> Result<rsia_extension::ToolResult, ToolError> {
    let holder = Call::new();
    provider
        .run(
            ToolCall::new(ToolCallId::new(), spec_id(), args),
            &holder.ctx(),
        )
        .await
}

#[tokio::test]
async fn reside_rejects_unknown_and_exited_sessions_without_changing_them() {
    let registry = registry();
    let owner = SessionId::new();
    let scope = registry.scope(owner);
    let other = registry.scope(SessionId::new());

    // Unknown id.
    let error = scope.reside("ps-missing", None).expect_err("unknown");
    assert!(matches!(error, SessionError::NotFound { .. }), "{error:?}");

    // Another owner's id.
    let id = open_sleeping(&scope, "sleep 5").await;
    let error = other.reside(&id, None).expect_err("other owner");
    assert!(matches!(error, SessionError::NotFound { .. }), "{error:?}");
    let (sessions, _, _) = scope.list();
    assert!(!sessions[0].resident);
    assert_eq!(sessions[0].expires_at_ms, None);

    // Exited session.
    let exited = open_sleeping(&scope, "exit 0").await;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (handle, _) = scope.read(&exited, None, 65_536).expect("read");
        if !matches!(handle.status, SessionStatus::Running) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "session never exited");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let error = scope.reside(&exited, None).expect_err("exited");
    match error {
        SessionError::InvalidParams { field, message } => {
            assert_eq!(field, "session_id");
            assert_eq!(message, "session has exited");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    let (sessions, _, _) = scope.list();
    let summary = sessions
        .iter()
        .find(|summary| summary.id == exited)
        .expect("exited record kept");
    assert!(!summary.resident);
    assert_eq!(summary.expires_at_ms, None);

    scope.shutdown_all(TerminationReason::Killed).await;
    other.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn reside_sets_an_expiry_and_repeating_it_refreshes_the_ttl() {
    let registry = registry();
    let scope = registry.scope(SessionId::new());
    let call = Call::new();
    let handle = scope
        .open(spawn("sleep 5", false), &call.ctx())
        .await
        .expect("opens");

    let first = scope.reside(&handle.id, None).expect("reside");
    assert_eq!(
        first.expires_at_ms,
        handle.started_at_ms + DEFAULT_SESSION_TTL_MS
    );
    assert!(matches!(first.handle.status, SessionStatus::Running));

    // Repeating with the same ttl is idempotent.
    let again = scope.reside(&handle.id, None).expect("reside again");
    assert_eq!(again.expires_at_ms, first.expires_at_ms);

    // A different ttl refreshes the expiry.
    let shorter = scope
        .reside(&handle.id, Some(60_000))
        .expect("reside short");
    assert_eq!(shorter.expires_at_ms, handle.started_at_ms + 60_000);

    let (sessions, _, _) = scope.list();
    let summary = &sessions[0];
    assert!(summary.resident);
    assert_eq!(summary.expires_at_ms, Some(handle.started_at_ms + 60_000));
    assert!(!summary.persist);

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn reside_clamps_the_ttl_and_uses_the_registry_default() {
    let registry = Arc::new(
        SessionRegistry::new(
            SessionLimits {
                max_active: 8,
                buffer_bytes: 1_048_576,
            },
            default_policy(SourceKind::Terminal, RedactionMode::Mask),
            None,
        )
        .with_residency_ttl(120_000),
    );
    assert_eq!(registry.residency_ttl_ms(), 120_000);
    let scope = registry.scope(SessionId::new());
    let call = Call::new();
    let handle = scope
        .open(spawn("sleep 5", false), &call.ctx())
        .await
        .expect("opens");

    let default = scope.reside(&handle.id, None).expect("default");
    assert_eq!(default.expires_at_ms, handle.started_at_ms + 120_000);

    let zero = scope.reside(&handle.id, Some(0)).expect("zero");
    assert_eq!(zero.expires_at_ms, handle.started_at_ms + 60_000);

    let huge = scope.reside(&handle.id, Some(u64::MAX)).expect("huge");
    assert_eq!(huge.expires_at_ms, handle.started_at_ms + 10_800_000);

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn the_provider_renders_reside_and_the_list_row_shows_the_expiry() {
    let registry = registry();
    let scope = registry.scope(SessionId::new());
    let provider = ShellSessionProvider::new(Arc::clone(&scope))
        .with_policy(Arc::new(support::session::policy()));
    let call = Call::new();
    let handle = scope
        .open(spawn("sleep 5", false), &call.ctx())
        .await
        .expect("opens");

    let resided = call_session(
        &provider,
        serde_json::json!({"action": "reside", "session_id": handle.id}),
    )
    .await
    .expect("reside returns");
    assert!(!resided.is_error, "{}", resided.output);
    let expected_first = format!(
        "Session {} is resident until {}.\nSession {} is running. Do not poll it, and do not start another command for the same result.",
        handle.id,
        handle.started_at_ms + DEFAULT_SESSION_TTL_MS,
        handle.id
    );
    assert_eq!(resided.output, expected_first);

    let listed = call_session(&provider, serde_json::json!({"action": "list"}))
        .await
        .expect("list returns");
    assert_eq!(
        listed.output,
        format!(
            "Sessions: 1/8 active\n{} running sleep 5 resident until {}",
            handle.id,
            handle.started_at_ms + DEFAULT_SESSION_TTL_MS
        )
    );

    // ttl_ms is only valid for reside.
    let invalid = call_session(
        &provider,
        serde_json::json!({"action": "list", "ttl_ms": 60000}),
    )
    .await
    .expect("invalid params returns a result");
    assert!(invalid.is_error);
    assert!(
        invalid.output.contains("invalid_params"),
        "{}",
        invalid.output
    );

    scope.shutdown_all(TerminationReason::Killed).await;
}

async fn wait_until_terminal(scope: &Arc<SessionManager>, id: &str) -> SessionStatus {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (handle, _) = scope.read(id, None, 65_536).expect("read");
        if !matches!(handle.status, SessionStatus::Running) {
            return handle.status;
        }
        assert!(std::time::Instant::now() < deadline, "session never ended");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_natural_exit_records_its_source_and_recomputes_the_retention_window() {
    let registry = registry();
    let scope = registry.scope(SessionId::new());
    let call = Call::new();
    let handle = scope
        .open(spawn("sleep 0.5; exit 1", false), &call.ctx())
        .await
        .expect("opens");
    let ttl_ms = 60_000;
    scope.reside(&handle.id, Some(ttl_ms)).expect("reside");

    let status = wait_until_terminal(&scope, &handle.id).await;
    assert!(
        matches!(status, SessionStatus::Exited { exit_code: 1 }),
        "{status:?}"
    );
    assert_eq!(
        scope.termination_source(&handle.id).expect("source"),
        Some(TerminationSource::Natural)
    );
    let ended = scope
        .ended_at_ms(&handle.id)
        .expect("ended")
        .expect("ended is recorded");
    assert!(ended >= handle.started_at_ms);
    let (sessions, _, _) = scope.list();
    let summary = &sessions[0];
    assert!(summary.resident);
    assert_eq!(summary.expires_at_ms, Some(ended + ttl_ms));
    assert_ne!(summary.expires_at_ms, Some(handle.started_at_ms + ttl_ms));

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn an_explicit_timeout_and_a_kill_keep_their_own_sources() {
    let registry = registry();
    let scope = registry.scope(SessionId::new());

    let timed = open_sleeping(&scope, "sleep 5").await;
    let cancel = CancelToken::new();
    let handle = scope
        .await_exit_or_yield(&timed, 1_000, Some(50), cancel)
        .await
        .expect("await");
    assert!(
        matches!(
            handle.status,
            SessionStatus::Terminated {
                reason: TerminationReason::Timeout
            }
        ),
        "{:?}",
        handle.status
    );
    assert_eq!(
        scope.termination_source(&timed).expect("source"),
        Some(TerminationSource::ExplicitTimeout)
    );

    let killed = open_sleeping(&scope, "sleep 5").await;
    scope.kill(&killed).await.expect("kill");
    assert_eq!(
        scope.termination_source(&killed).expect("source"),
        Some(TerminationSource::Kill)
    );

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a_killed_resident_session_keeps_its_record_and_window() {
    let registry = registry();
    let scope = registry.scope(SessionId::new());
    let call = Call::new();
    let handle = scope
        .open(spawn("sleep 5", false), &call.ctx())
        .await
        .expect("opens");
    let ttl_ms = 120_000;
    scope.reside(&handle.id, Some(ttl_ms)).expect("reside");

    scope.kill(&handle.id).await.expect("kill");
    let (after, slice) = scope.read(&handle.id, None, 65_536).expect("read stays");
    assert!(
        matches!(
            after.status,
            SessionStatus::Terminated {
                reason: TerminationReason::Killed
            }
        ),
        "{:?}",
        after.status
    );
    assert!(slice.output.is_empty());
    let ended = scope
        .ended_at_ms(&handle.id)
        .expect("ended")
        .expect("ended is recorded");
    let (sessions, _, _) = scope.list();
    assert_eq!(sessions.len(), 1);
    assert!(sessions[0].resident);
    assert_eq!(sessions[0].expires_at_ms, Some(ended + ttl_ms));

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a_turn_boundary_terminates_only_non_resident_sessions() {
    let registry = registry();
    let scope = registry.scope(SessionId::new());
    let call = Call::new();
    let resident = scope
        .open(spawn("sleep 5", false), &call.ctx())
        .await
        .expect("opens")
        .id;
    let plain = scope
        .open(spawn("sleep 5", false), &call.ctx())
        .await
        .expect("opens")
        .id;
    scope.reside(&resident, None).expect("reside");

    scope.shutdown_all(TerminationReason::Killed).await;

    let resident_status = scope.read(&resident, None, 65_536).expect("read").0.status;
    assert!(
        matches!(resident_status, SessionStatus::Running),
        "{resident_status:?}"
    );
    let error = scope.read(&plain, None, 65_536).expect_err("read");
    assert!(matches!(error, SessionError::NotFound { .. }), "{error:?}");
}

#[tokio::test]
async fn wait_expired_and_idle_do_not_mark_the_terminal_state_observed() {
    let registry = registry();
    let scope = registry.scope(SessionId::new());
    let provider = ShellSessionProvider::new(Arc::clone(&scope))
        .with_policy(Arc::new(support::session::policy()));
    let id = open_sleeping(&scope, "printf x; sleep 5").await;

    let expired = call_session(
        &provider,
        serde_json::json!({
            "action": "wait",
            "session_id": id,
            "timeout_ms": 30,
            "idle_ms": 0
        }),
    )
    .await
    .expect("wait returns");
    assert!(
        expired.output.contains("Wait returned: wait_expired"),
        "{}",
        expired.output
    );
    assert!(!scope.terminal_observed(&id).expect("observed"));

    let idle = call_session(
        &provider,
        serde_json::json!({
            "action": "wait",
            "session_id": id,
            "timeout_ms": 2_000,
            "idle_ms": 50
        }),
    )
    .await
    .expect("wait returns");
    assert!(
        idle.output.contains("Wait returned: idle"),
        "{}",
        idle.output
    );
    assert!(!scope.terminal_observed(&id).expect("observed"));

    // A terminal wait observes the end.
    scope.kill(&id).await.expect("kill");
    let terminated = call_session(
        &provider,
        serde_json::json!({"action": "wait", "session_id": id, "timeout_ms": 2_000}),
    )
    .await
    .expect("wait returns");
    assert!(
        terminated.output.contains("Wait returned: terminated"),
        "{}",
        terminated.output
    );
    assert!(scope.terminal_observed(&id).expect("observed"));

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a_terminal_read_observes_only_after_every_reader_drains() {
    let registry = registry();
    let scope = registry.scope(SessionId::new());
    let provider = ShellSessionProvider::new(Arc::clone(&scope))
        .with_policy(Arc::new(support::session::policy()));
    // The shell exits at once but a background child keeps stdout and stderr
    // open for a second (spec 52.7 §3 rule 6).
    let id = open_sleeping(&scope, "(sleep 1) & exit 0").await;

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let read = call_session(
            &provider,
            serde_json::json!({"action": "read", "session_id": id, "offset": 0}),
        )
        .await
        .expect("read returns");
        assert!(!read.output.contains(" is running."), "{}", read.output);
        if scope.terminal_observed(&id).expect("observed") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "read never marked the terminal state after the readers drained"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(scope.terminal_observed(&id).expect("observed"));

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn the_ttl_sweep_terminates_a_running_resident_with_timeout_and_ttl_sweep() {
    let registry = registry();
    let scope = registry.scope(SessionId::new());
    let call = Call::new();
    let handle = scope
        .open(spawn("sleep 5", false), &call.ctx())
        .await
        .expect("opens");
    let ttl_ms = 60_000;
    scope.reside(&handle.id, Some(ttl_ms)).expect("reside");

    // A tick before the deadline does nothing.
    let early = registry.sweep(std::time::Instant::now()).await;
    assert!(!early.skipped);
    assert!(early.terminated.is_empty());

    // A tick at the deadline terminates the session; its retention window
    // starts at the end, so the same tick does not evict it.
    let at_deadline = std::time::Instant::now() + Duration::from_secs(60);
    let report = registry.sweep(at_deadline).await;
    assert!(!report.skipped);
    assert_eq!(report.terminated, vec![handle.id.clone()]);
    assert!(report.evicted.is_empty(), "{report:?}");

    let (after, _) = scope.read(&handle.id, None, 65_536).expect("read stays");
    assert!(
        matches!(
            after.status,
            SessionStatus::Terminated {
                reason: TerminationReason::Timeout
            }
        ),
        "{:?}",
        after.status
    );
    assert_eq!(
        scope.termination_source(&handle.id).expect("source"),
        Some(TerminationSource::TtlSweep)
    );
    let ended = scope
        .ended_at_ms(&handle.id)
        .expect("ended")
        .expect("ended is recorded");
    let (sessions, _, _) = scope.list();
    assert_eq!(sessions[0].expires_at_ms, Some(ended + ttl_ms));
}

#[tokio::test]
async fn a_terminated_resident_record_is_evicted_after_its_retention_window() {
    let registry = registry();
    let scope = registry.scope(SessionId::new());
    let call = Call::new();
    let handle = scope
        .open(spawn("sleep 0.5; exit 1", false), &call.ctx())
        .await
        .expect("opens");
    scope.reside(&handle.id, None).expect("reside");
    wait_until_terminal(&scope, &handle.id).await;

    // Before the retention deadline the record is kept and readable.
    let early = registry.sweep(std::time::Instant::now()).await;
    assert!(early.evicted.is_empty(), "{early:?}");
    scope
        .read(&handle.id, None, 65_536)
        .expect("still readable");

    // After it, the record and its buffer are gone.
    let later = std::time::Instant::now() + Duration::from_secs(61 * 30);
    let report = registry.sweep(later).await;
    assert_eq!(report.evicted, vec![handle.id.clone()]);
    let error = scope.read(&handle.id, None, 65_536).expect_err("read");
    assert!(matches!(error, SessionError::NotFound { .. }), "{error:?}");
    assert!(scope.list().0.is_empty());

    // Repeated sweeps are idempotent.
    let again = registry.sweep(later).await;
    assert!(again.evicted.is_empty() && again.terminated.is_empty());
}

#[tokio::test]
async fn one_sweep_tick_terminates_at_most_the_batch_limit() {
    let registry = Arc::new(SessionRegistry::new(
        SessionLimits {
            max_active: 20,
            buffer_bytes: 1_048_576,
        },
        default_policy(SourceKind::Terminal, RedactionMode::Mask),
        None,
    ));
    let scope = registry.scope(SessionId::new());
    let call = Call::new();
    let mut ids = Vec::new();
    for _ in 0..17 {
        let mut request = spawn("sleep 5", false);
        request.settle_ms = 0;
        let id = scope.open(request, &call.ctx()).await.expect("opens").id;
        scope.reside(&id, Some(60_000)).expect("reside");
        ids.push(id);
    }

    let at_deadline = std::time::Instant::now() + Duration::from_secs(60);
    let first = registry.sweep(at_deadline).await;
    assert_eq!(first.terminated.len(), 16, "{first:?}");
    let (sessions, active, _) = scope.list();
    assert_eq!(active, 1, "{sessions:?}");

    let second = registry.sweep(at_deadline).await;
    assert_eq!(second.terminated.len(), 1, "{second:?}");
    assert_eq!(scope.list().1, 0);
}

#[tokio::test]
async fn an_estop_and_a_daemon_exit_terminate_every_resident_session() {
    let registry = registry();
    let owner_b = SessionId::new();
    let scope_a = registry.scope(SessionId::new());
    let scope_b = registry.scope(owner_b);
    let resident_a = open_sleeping(&scope_a, "sleep 5").await;
    let resident_b = open_sleeping(&scope_b, "sleep 5").await;
    let plain = open_sleeping(&scope_a, "sleep 5").await;
    scope_a.reside(&resident_a, None).expect("reside");
    scope_b.reside(&resident_b, None).expect("reside");

    // An estop terminates resident sessions only; a plain running session is
    // handled by its turn, not by this call.
    let report = registry
        .shutdown_resident(ResidentShutdown::Estop, None)
        .await;
    let ids: Vec<_> = report.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(ids.len(), 2, "{report:?}");
    assert!(ids.contains(&resident_a) && ids.contains(&resident_b));
    assert!(
        matches!(
            scope_a
                .read(&resident_a, None, 65_536)
                .expect("read")
                .0
                .status,
            SessionStatus::Terminated {
                reason: TerminationReason::Cancelled
            }
        ),
        "an estop stops with the cancelled reason"
    );
    assert_eq!(
        scope_a.termination_source(&resident_a).expect("source"),
        Some(TerminationSource::Estop)
    );
    assert!(matches!(
        scope_a.read(&plain, None, 65_536).expect("read").0.status,
        SessionStatus::Running
    ));

    // A scoped estop can narrow the owners.
    let resident_c = open_sleeping(&scope_a, "sleep 5").await;
    let resident_d = open_sleeping(&scope_b, "sleep 5").await;
    scope_a.reside(&resident_c, None).expect("reside");
    scope_b.reside(&resident_d, None).expect("reside");
    let owners: std::collections::HashSet<_> = std::iter::once(owner_b).collect();
    let report = registry
        .shutdown_resident(ResidentShutdown::DaemonExit, Some(&owners))
        .await;
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(matches!(
        scope_a
            .read(&resident_c, None, 65_536)
            .expect("read")
            .0
            .status,
        SessionStatus::Running
    ));
    assert!(matches!(
        scope_b
            .read(&resident_d, None, 65_536)
            .expect("read")
            .0
            .status,
        SessionStatus::Terminated {
            reason: TerminationReason::Killed
        }
    ));

    scope_a.shutdown_all(TerminationReason::Killed).await;
    scope_b.shutdown_all(TerminationReason::Killed).await;
}

/// Polls until the owner's notice is claimed; a terminal session whose readers
/// have not drained yet stays unclaimed, so the loop also waits that out.
async fn claim_due(registry: &Arc<SessionRegistry>, owner: &SessionId) -> Vec<SessionNotice> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let due = registry.claim_due_notices_for(owner);
        if !due.is_empty() {
            return due;
        }
        assert!(std::time::Instant::now() < deadline, "no notice became due");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Claims repeatedly until the owner settles: `due` holds what was delivered
/// and the record is no longer pending.
async fn settle_notice(registry: &Arc<SessionRegistry>, owner: &SessionId) -> Vec<SessionNotice> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut due = Vec::new();
    loop {
        due.extend(registry.claim_due_notices_for(owner));
        if !registry.owners_with_pending_notices().contains(owner) {
            return due;
        }
        assert!(std::time::Instant::now() < deadline, "notice never settled");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_resident_natural_exit_claims_one_notice_with_its_status_and_tail() {
    let registry = registry();
    let owner = SessionId::new();
    let scope = registry.scope(owner);
    let call = Call::new();
    let handle = scope
        .open(spawn("printf boom; exit 2", false), &call.ctx())
        .await
        .expect("opens");
    scope.reside(&handle.id, Some(60_000)).expect("reside");
    wait_until_terminal(&scope, &handle.id).await;

    let due = claim_due(&registry, &owner).await;
    assert_eq!(due.len(), 1);
    let notice = &due[0];
    assert_eq!(notice.session_id, handle.id);
    assert_eq!(notice.status, SessionStatus::Exited { exit_code: 2 });
    assert_eq!(notice.tail, "boom");
    assert!(!notice.command_summary.is_empty());
    assert_eq!(notice.handoff_note, None);
    let text = render_session_notice(notice);
    assert!(
        text.starts_with(&format!("Session {} exited:2.\n", handle.id)),
        "{text}"
    );
    assert!(text.contains("Last output:\nboom"), "{text}");

    // A notice is delivered at most once.
    assert!(registry.claim_due_notices_for(&owner).is_empty());
    assert!(!registry.owners_with_pending_notices().contains(&owner));

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn the_notice_tail_is_redacted_and_cut_to_the_limit() {
    let registry = registry();
    let owner = SessionId::new();
    let scope = registry.scope(owner);
    let secret = "sk-abcdefghijklmnopqrstuvwxyz";
    let command = format!("printf '%0600d'; printf ' token {secret}'; exit 1");
    let call = Call::new();
    let handle = scope
        .open(spawn(&command, false), &call.ctx())
        .await
        .expect("opens");
    scope.reside(&handle.id, Some(60_000)).expect("reside");
    wait_until_terminal(&scope, &handle.id).await;

    let due = claim_due(&registry, &owner).await;
    let notice = &due[0];
    assert!(
        !notice.tail.contains(secret),
        "secret leaked: {}",
        notice.tail
    );
    assert!(notice.tail.contains("token ***"), "{}", notice.tail);
    assert_eq!(
        notice.tail.chars().count(),
        NOTICE_TAIL_LIMIT_CHARS + 3,
        "{}",
        notice.tail
    );
    assert!(notice.tail.starts_with("..."), "{}", notice.tail);
    assert!(notice.tail.ends_with('*'), "{}", notice.tail);

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a_kill_and_an_empty_successful_exit_suppress_the_notice() {
    let registry = registry();
    let owner = SessionId::new();
    let scope = registry.scope(owner);

    // A killed resident session never notifies (rule 7).
    let killed = open_sleeping(&scope, "sleep 5").await;
    scope.reside(&killed, Some(60_000)).expect("reside");
    scope
        .kill(&killed)
        .await
        .expect("kills the resident session");
    assert!(settle_notice(&registry, &owner).await.is_empty());

    // A resident session that exits 0 without output never notifies (rule 7).
    let call = Call::new();
    let quiet = scope
        .open(spawn("sleep 0.4; exit 0", false), &call.ctx())
        .await
        .expect("opens");
    scope.reside(&quiet.id, Some(60_000)).expect("reside");
    let status = wait_until_terminal(&scope, &quiet.id).await;
    assert_eq!(status, SessionStatus::Exited { exit_code: 0 });
    assert!(settle_notice(&registry, &owner).await.is_empty());

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn an_observed_terminal_state_and_a_ttl_sweep_decide_the_notice() {
    let registry = registry();
    let owner = SessionId::new();
    let scope = registry.scope(owner);

    // An observed terminal state suppresses the notice (rule 6).
    let call = Call::new();
    let observed = scope
        .open(spawn("printf seen; exit 1", false), &call.ctx())
        .await
        .expect("opens");
    scope.reside(&observed.id, Some(60_000)).expect("reside");
    wait_until_terminal(&scope, &observed.id).await;
    scope.mark_observed(&observed.id).expect("observes");
    assert!(settle_notice(&registry, &owner).await.is_empty());

    // A TTL sweep termination notifies even though nothing was read (rule 7).
    let timed = open_sleeping(&scope, "sleep 5").await;
    scope.reside(&timed, Some(60_000)).expect("reside");
    let report = registry
        .sweep(std::time::Instant::now() + Duration::from_secs(60))
        .await;
    assert_eq!(report.terminated, vec![timed.clone()], "{report:?}");
    let due = claim_due(&registry, &owner).await;
    assert_eq!(due.len(), 1, "{due:?}");
    assert_eq!(due[0].session_id, timed);
    assert_eq!(
        due[0].status,
        SessionStatus::Terminated {
            reason: TerminationReason::Timeout
        }
    );
    assert_eq!(due[0].tail, "");

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a_wait_idle_does_not_observe_and_a_non_resident_session_never_notifies() {
    let registry = registry();
    let owner = SessionId::new();
    let scope = registry.scope(owner);
    let call = Call::new();

    // Wait-idle leaves the session unnotified; its later exit still notifies.
    let handle = scope
        .open(spawn("sleep 0.3; printf done; exit 0", false), &call.ctx())
        .await
        .expect("opens");
    scope.reside(&handle.id, Some(60_000)).expect("reside");
    let outcome = scope
        .wait(&handle.id, 50, 30, 65_536, CancelToken::new())
        .await
        .expect("waits");
    assert_eq!(outcome.stop, WaitStop::Idle);
    assert!(!scope.terminal_observed(&handle.id).expect("observed"));
    let due = claim_due(&registry, &owner).await;
    assert_eq!(due.len(), 1, "{due:?}");
    assert_eq!(due[0].session_id, handle.id);

    // A non-resident session never claims a notice.
    let plain = scope
        .open(spawn("printf plain; exit 1", false), &call.ctx())
        .await
        .expect("opens");
    wait_until_terminal(&scope, &plain.id).await;
    assert!(settle_notice(&registry, &owner).await.is_empty());

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn ending_a_resident_session_wakes_the_notice_subscriber() {
    let registry = registry();
    let owner = SessionId::new();
    let scope = registry.scope(owner);
    let mut wakeups = registry.subscribe_notices();
    wakeups.borrow_and_update();
    let call = Call::new();
    let handle = scope
        .open(spawn("sleep 0.3; printf done; exit 1", false), &call.ctx())
        .await
        .expect("opens");
    scope.reside(&handle.id, Some(60_000)).expect("reside");
    tokio::time::timeout(Duration::from_secs(5), wakeups.changed())
        .await
        .expect("the exit wakes the subscriber")
        .expect("the registry keeps the sender");
    let due = claim_due(&registry, &owner).await;
    assert_eq!(due.len(), 1, "{due:?}");

    scope.shutdown_all(TerminationReason::Killed).await;
}

/// A sink that keeps every lifecycle audit event for assertions.
#[derive(Default)]
struct RecordingAudit {
    events: std::sync::Mutex<Vec<ShellAuditEvent>>,
}

impl ShellAuditSink for RecordingAudit {
    fn record(&self, event: ShellAuditEvent) {
        if event.kind == ShellAuditKind::SessionLifecycle {
            self.events.lock().expect("audit lock").push(event);
        }
    }
}

impl RecordingAudit {
    fn lifecycle(&self) -> Vec<SessionLifecycleAudit> {
        self.events
            .lock()
            .expect("audit lock")
            .iter()
            .filter_map(|event| event.session_lifecycle.clone())
            .collect()
    }
}

fn registry_with_audit(audit: &Arc<RecordingAudit>) -> Arc<SessionRegistry> {
    Arc::new(
        SessionRegistry::new(
            SessionLimits {
                max_active: 8,
                buffer_bytes: 1_048_576,
            },
            default_policy(SourceKind::Terminal, RedactionMode::Mask),
            None,
        )
        .with_audit(Arc::clone(audit) as Arc<dyn ShellAuditSink>),
    )
}

async fn wait_lifecycle(audit: &Arc<RecordingAudit>, count: usize) -> Vec<SessionLifecycleAudit> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let events = audit.lifecycle();
        if events.len() >= count {
            return events;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "expected {count} lifecycle audits, saw {events:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn reside_records_one_resided_audit_and_its_rejections_record_none() {
    let audit = Arc::new(RecordingAudit::default());
    let registry = registry_with_audit(&audit);
    let owner = SessionId::new();
    let scope = registry.scope(owner);
    let call = Call::new();
    let handle = scope
        .open(spawn("sleep 5", false), &call.ctx())
        .await
        .expect("opens");

    let ttl_ms = 60_000;
    let outcome = scope.reside(&handle.id, Some(ttl_ms)).expect("reside");
    let events = wait_lifecycle(&audit, 1).await;
    let event = &events[0];
    assert_eq!(event.action, SessionLifecycleAction::Resided);
    assert_eq!(event.session, handle.id);
    assert_eq!(event.owner, owner.to_string());
    assert_eq!(event.ttl_ms, Some(ttl_ms));
    assert_eq!(event.expires_at_ms, Some(outcome.expires_at_ms));
    assert_eq!(event.source, None);
    assert_eq!(event.reason, None);
    assert_eq!(event.cause, None);

    // A repeated reside refreshes the TTL and records another Resided.
    scope
        .reside(&handle.id, Some(120_000))
        .expect("reside again");
    let events = wait_lifecycle(&audit, 2).await;
    assert_eq!(events[1].action, SessionLifecycleAction::Resided);
    assert_eq!(events[1].ttl_ms, Some(120_000));

    // Unknown and exited sessions record nothing (spec 52.7 rule 1, AC-10).
    assert!(matches!(
        scope.reside("ps-missing", None),
        Err(SessionError::NotFound { .. })
    ));
    assert_eq!(audit.lifecycle().len(), 2);
    let exited = scope
        .open(spawn("sleep 0.2; exit 0", false), &call.ctx())
        .await
        .expect("opens");
    wait_until_terminal(&scope, &exited.id).await;
    // The natural exit of the second session has its own Terminated audit.
    let events = wait_lifecycle(&audit, 3).await;
    assert_eq!(events[2].action, SessionLifecycleAction::Terminated);
    assert_eq!(events[2].session, exited.id);
    assert!(matches!(
        scope.reside(&exited.id, None),
        Err(SessionError::InvalidParams { .. })
    ));
    assert_eq!(audit.lifecycle().len(), 3);

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn natural_exit_and_explicit_timeout_audit_terminated_with_their_source() {
    let audit = Arc::new(RecordingAudit::default());
    let registry = registry_with_audit(&audit);
    let owner = SessionId::new();
    let scope = registry.scope(owner);

    let call = Call::new();
    let natural = scope
        .open(spawn("sleep 0.2; printf hi; exit 3", false), &call.ctx())
        .await
        .expect("opens");
    scope.reside(&natural.id, Some(60_000)).expect("reside");
    wait_until_terminal(&scope, &natural.id).await;
    let events = wait_lifecycle(&audit, 2).await;
    let terminated = &events[1];
    assert_eq!(terminated.action, SessionLifecycleAction::Terminated);
    assert_eq!(terminated.session, natural.id);
    assert_eq!(terminated.owner, owner.to_string());
    assert_eq!(terminated.source.as_deref(), Some("natural"));
    assert_eq!(terminated.reason, None);
    assert_eq!(terminated.ttl_ms, Some(60_000));
    assert!(terminated.expires_at_ms.is_some());

    let timed = open_sleeping(&scope, "sleep 5").await;
    scope.reside(&timed, Some(60_000)).expect("reside");
    let handle = scope
        .await_exit_or_yield(&timed, 1_000, Some(50), CancelToken::new())
        .await
        .expect("await");
    assert!(matches!(
        handle.status,
        SessionStatus::Terminated {
            reason: TerminationReason::Timeout
        }
    ));
    let events = wait_lifecycle(&audit, 4).await;
    let terminated = &events[3];
    assert_eq!(terminated.action, SessionLifecycleAction::Terminated);
    assert_eq!(terminated.session, timed);
    assert_eq!(terminated.source.as_deref(), Some("explicit_timeout"));
    assert_eq!(terminated.reason.as_deref(), Some("timeout"));

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn kill_close_and_turn_boundary_audit_their_sources_and_evictions() {
    let audit = Arc::new(RecordingAudit::default());
    let registry = registry_with_audit(&audit);
    let owner = SessionId::new();
    let scope = registry.scope(owner);
    let call = Call::new();

    // kill keeps the record and audits only the termination.
    let killed = open_sleeping(&scope, "sleep 5").await;
    scope.reside(&killed, Some(60_000)).expect("reside");
    scope.kill(&killed).await.expect("kill");
    let events = wait_lifecycle(&audit, 2).await;
    assert_eq!(events[1].action, SessionLifecycleAction::Terminated);
    assert_eq!(events[1].session, killed);
    assert_eq!(events[1].source.as_deref(), Some("kill"));
    assert_eq!(events[1].reason.as_deref(), Some("killed"));
    assert_eq!(audit.lifecycle().len(), 2);

    // close audits the termination and the closed eviction.
    let closed = open_sleeping(&scope, "sleep 5").await;
    scope.reside(&closed, Some(60_000)).expect("reside");
    scope.close(&closed).await.expect("close");
    let events = wait_lifecycle(&audit, 5).await;
    assert_eq!(events[3].action, SessionLifecycleAction::Terminated);
    assert_eq!(events[3].session, closed);
    assert_eq!(events[3].source.as_deref(), Some("close"));
    let evicted = &events[4];
    assert_eq!(evicted.action, SessionLifecycleAction::Evicted);
    assert_eq!(evicted.session, closed);
    assert_eq!(evicted.cause, Some(SessionEvictionCause::Closed));
    assert_eq!(evicted.ttl_ms, Some(60_000));

    // A non-resident session ends with its turn and is evicted as closed.
    let plain = scope
        .open(spawn("sleep 5", false), &call.ctx())
        .await
        .expect("opens");
    registry
        .shutdown_owned(&owner, TerminationReason::Killed)
        .await;
    let events = wait_lifecycle(&audit, 7).await;
    let terminated = &events[5];
    assert_eq!(terminated.action, SessionLifecycleAction::Terminated);
    assert_eq!(terminated.session, plain.id);
    assert_eq!(terminated.source.as_deref(), Some("close"));
    assert_eq!(terminated.reason.as_deref(), Some("killed"));
    assert_eq!(terminated.ttl_ms, None);
    let evicted = &events[6];
    assert_eq!(evicted.action, SessionLifecycleAction::Evicted);
    assert_eq!(evicted.session, plain.id);
    assert_eq!(evicted.cause, Some(SessionEvictionCause::Closed));
    assert_eq!(evicted.ttl_ms, None);

    scope.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn the_ttl_sweep_audits_its_termination_and_the_expired_eviction() {
    let audit = Arc::new(RecordingAudit::default());
    let registry = registry_with_audit(&audit);
    let scope = registry.scope(SessionId::new());
    let id = open_sleeping(&scope, "sleep 5").await;
    scope.reside(&id, Some(60_000)).expect("reside");

    let report = registry
        .sweep(std::time::Instant::now() + Duration::from_secs(60))
        .await;
    assert_eq!(report.terminated, vec![id.clone()], "{report:?}");
    let events = wait_lifecycle(&audit, 2).await;
    assert_eq!(events[1].action, SessionLifecycleAction::Terminated);
    assert_eq!(events[1].session, id);
    assert_eq!(events[1].source.as_deref(), Some("ttl_sweep"));
    assert_eq!(events[1].reason.as_deref(), Some("timeout"));

    let report = registry
        .sweep(std::time::Instant::now() + Duration::from_secs(3_600))
        .await;
    assert_eq!(report.evicted, vec![id.clone()], "{report:?}");
    let events = wait_lifecycle(&audit, 3).await;
    let evicted = &events[2];
    assert_eq!(evicted.action, SessionLifecycleAction::Evicted);
    assert_eq!(evicted.session, id);
    assert_eq!(evicted.cause, Some(SessionEvictionCause::Expired));
    assert_eq!(evicted.ttl_ms, Some(60_000));
    assert!(evicted.expires_at_ms.is_some());
}

#[tokio::test]
async fn estop_and_daemon_exit_audit_their_own_termination_sources() {
    let audit = Arc::new(RecordingAudit::default());
    let registry = registry_with_audit(&audit);
    let scope = registry.scope(SessionId::new());

    let estop = open_sleeping(&scope, "sleep 5").await;
    scope.reside(&estop, Some(60_000)).expect("reside");
    registry
        .shutdown_resident(ResidentShutdown::Estop, None)
        .await;
    let events = wait_lifecycle(&audit, 2).await;
    assert_eq!(events[1].action, SessionLifecycleAction::Terminated);
    assert_eq!(events[1].session, estop);
    assert_eq!(events[1].source.as_deref(), Some("estop"));
    assert_eq!(events[1].reason.as_deref(), Some("cancelled"));

    let exit = open_sleeping(&scope, "sleep 5").await;
    scope.reside(&exit, None).expect("reside");
    registry
        .shutdown_resident(ResidentShutdown::DaemonExit, None)
        .await;
    let events = wait_lifecycle(&audit, 4).await;
    assert_eq!(events[3].action, SessionLifecycleAction::Terminated);
    assert_eq!(events[3].session, exit);
    assert_eq!(events[3].source.as_deref(), Some("daemon_exit"));
    assert_eq!(events[3].reason.as_deref(), Some("killed"));
}
