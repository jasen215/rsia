//! The per-turn session manager: handles, buffer windows, waits, kill/close,
//! and the active limit (spec 52.1 §3, Task 3).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_core::process::identity::IdentityRegistry;
use rsia_core::process::lifecycle::{self, GroupKill};
use rsia_core::tools::output::default_policy;
use rsia_core::tools::shell::session::{
    SETTLE_WINDOW_MS, SessionError, SessionLimits, SessionManager, SessionSpawn, SessionStatus,
    TerminationReason, WaitStop,
};
use rsia_core::tools::shell::{
    ExecRequest, HostExecutor, Launch, MAX_CAPTURE_BYTES_PER_STREAM, Plan, SIGTERM_GRACE_MS,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_extension::{CallCtx, CancelToken, Limits};

const DEFAULT_LIMITS: SessionLimits = SessionLimits {
    max_active: 8,
    buffer_bytes: 1_048_576,
};

fn new_manager(limits: SessionLimits) -> Arc<SessionManager> {
    Arc::new(SessionManager::new(
        limits,
        default_policy(SourceKind::Terminal, RedactionMode::Mask),
        None,
    ))
}

fn manager_with_registry(
    limits: SessionLimits,
    registry: Arc<IdentityRegistry>,
) -> Arc<SessionManager> {
    Arc::new(SessionManager::new(
        limits,
        default_policy(SourceKind::Terminal, RedactionMode::Mask),
        Some(registry),
    ))
}

fn spawn(command: &str) -> SessionSpawn {
    SessionSpawn {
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
        settle_ms: SETTLE_WINDOW_MS,
        policy: None,
    }
}

struct Ctx {
    limits: Limits,
    cancel: CancelToken,
}

impl Ctx {
    fn new() -> Self {
        Self {
            limits: Limits::new(120_000, 512 * 1024),
            cancel: CancelToken::new(),
        }
    }

    fn call(&self) -> CallCtx<'_> {
        CallCtx::new(None, None, &self.limits, &self.cancel)
    }
}

#[tokio::test]
async fn open_returns_a_running_handle_with_the_creation_watermark() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("printf a; sleep 2"), &ctx.call())
        .await
        .expect("the session opens");
    assert!(matches!(handle.status, SessionStatus::Running));
    assert_eq!(handle.watermark, 1);
    assert!(handle.id.starts_with("ps-"));
    assert!(handle.started_at_ms > 0);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a_zero_settle_window_hands_off_before_any_output_arrives() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let mut request = spawn("printf a; sleep 2");
    request.settle_ms = 0;
    let started = Instant::now();
    let handle = manager
        .open(request, &ctx.call())
        .await
        .expect("the session opens");
    assert!(
        started.elapsed() < Duration::from_millis(SETTLE_WINDOW_MS),
        "a zero settle window waits for nothing"
    );
    assert!(matches!(handle.status, SessionStatus::Running));
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn read_without_offset_returns_only_new_output() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("printf a; sleep 0.3; printf b; sleep 5"), &ctx.call())
        .await
        .expect("the session opens");
    let (_, handoff) = manager
        .read_handoff(&handle.id, 65_536)
        .expect("the handoff read");
    assert_eq!(handoff.output, "a");
    let (_, first) = manager.read(&handle.id, None, 65_536).expect("read");
    assert_eq!(first.output, "");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (second_handle, after_b) = manager.read(&handle.id, None, 65_536).expect("read");
    assert_eq!(after_b.output, "b");
    assert_eq!(second_handle.watermark, 2);
    let (_, again) = manager.read(&handle.id, None, 65_536).expect("read");
    assert_eq!(again.output, "");
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn explicit_offset_reads_from_the_buffer() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("printf abc"), &ctx.call())
        .await
        .expect("the session opens");
    let ended = manager
        .await_exit_or_yield(&handle.id, 5_000, None, ctx.cancel.clone())
        .await
        .expect("the session ends");
    assert_eq!(ended.status, SessionStatus::Exited { exit_code: 0 });
    let (_, all) = manager.read(&handle.id, Some(0), 65_536).expect("read");
    assert_eq!(all.output, "abc");
    let (_, tail) = manager.read(&handle.id, Some(1), 65_536).expect("read");
    assert_eq!(tail.output, "bc");
    let (_, nothing) = manager.read(&handle.id, None, 65_536).expect("read");
    assert_eq!(nothing.output, "");
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn overflow_reports_omitted_bytes_in_the_window() {
    let ctx = Ctx::new();
    let manager = new_manager(SessionLimits {
        max_active: 8,
        buffer_bytes: 8,
    });
    let handle = manager
        .open(spawn("printf 0123456789"), &ctx.call())
        .await
        .expect("the session opens");
    let _ = manager
        .await_exit_or_yield(&handle.id, 5_000, None, ctx.cancel.clone())
        .await
        .expect("the session ends");
    let (_, start) = manager.read(&handle.id, Some(0), 65_536).expect("read");
    assert_eq!(start.output, "0123\n... 2 bytes omitted ...\n6789");
    assert_eq!(start.omitted_bytes, 2);
    let (_, tail) = manager.read(&handle.id, Some(6), 65_536).expect("read");
    assert_eq!(tail.output, "6789");
    assert_eq!(tail.omitted_bytes, 0);
    let (_, in_gap) = manager.read(&handle.id, Some(4), 65_536).expect("read");
    assert_eq!(in_gap.output, "... 2 bytes omitted ...\n6789");
    assert_eq!(in_gap.omitted_bytes, 2);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a_dropped_middle_is_marked_at_the_gap_and_a_truncated_body_starts_with_it() {
    let ctx = Ctx::new();
    let manager = new_manager(SessionLimits {
        max_active: 8,
        buffer_bytes: 8,
    });
    let handle = manager
        .open(spawn("printf 0123456789"), &ctx.call())
        .await
        .expect("the session opens");
    let _ = manager
        .await_exit_or_yield(&handle.id, 5_000, None, ctx.cancel.clone())
        .await
        .expect("the session ends");
    let (_, full) = manager.read(&handle.id, Some(0), 65_536).expect("read");
    assert_eq!(full.output, "0123\n... 2 bytes omitted ...\n6789");
    assert!(!full.truncated);
    let (_, capped) = manager.read(&handle.id, Some(0), 8).expect("read");
    assert!(capped.truncated);
    assert!(
        capped.output.starts_with("... 2 bytes omitted ...\n"),
        "a body that dropped the marker carries it at the start: {:?}",
        capped.output
    );
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn model_visible_output_is_capped_at_64k_and_marks_truncated() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("yes x | head -c 70000"), &ctx.call())
        .await
        .expect("the session opens");
    let ended = manager
        .await_exit_or_yield(&handle.id, 10_000, None, ctx.cancel.clone())
        .await
        .expect("the session ends");
    assert!(matches!(ended.status, SessionStatus::Exited { .. }));
    assert_eq!(ended.watermark, 70_000);
    let (_, slice) = manager.read(&handle.id, Some(0), 65_536).expect("read");
    assert!(slice.truncated);
    assert!(slice.output.len() <= 65_536 + 128, "{}", slice.output.len());
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn wait_returns_on_exit_with_the_final_status_and_slice() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("printf done; exit 4"), &ctx.call())
        .await
        .expect("the session opens");
    let started = Instant::now();
    let outcome = manager
        .wait(&handle.id, 30_000, 3_000, 65_536, ctx.cancel.clone())
        .await
        .expect("the wait returns");
    assert_eq!(outcome.stop, WaitStop::Exited);
    assert_eq!(
        outcome.handle.status,
        SessionStatus::Exited { exit_code: 4 }
    );
    assert_eq!(outcome.slice.output, "done");
    assert!(outcome.waited_ms < 5_000);
    assert!(started.elapsed() < Duration::from_secs(5));
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn wait_returns_idle_after_silence_and_wait_expired_at_the_deadline() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("sleep 1; printf late"), &ctx.call())
        .await
        .expect("the session opens");
    let idle = manager
        .wait(&handle.id, 10_000, 100, 65_536, ctx.cancel.clone())
        .await
        .expect("the wait returns");
    assert_eq!(idle.stop, WaitStop::Idle);
    assert!(matches!(idle.handle.status, SessionStatus::Running));
    let expired = manager
        .wait(&handle.id, 100, 0, 65_536, ctx.cancel.clone())
        .await
        .expect("the wait returns");
    assert_eq!(expired.stop, WaitStop::WaitExpired);
    assert!(matches!(expired.handle.status, SessionStatus::Running));
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn concurrent_waits_all_see_the_exit_but_one_slice() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("sleep 0.5; printf x"), &ctx.call())
        .await
        .expect("the session opens");
    let (first, second) = tokio::join!(
        manager.wait(&handle.id, 10_000, 0, 65_536, ctx.cancel.clone()),
        manager.wait(&handle.id, 10_000, 0, 65_536, ctx.cancel.clone()),
    );
    let first = first.expect("the first wait returns");
    let second = second.expect("the second wait returns");
    assert_eq!(first.stop, WaitStop::Exited);
    assert_eq!(second.stop, WaitStop::Exited);
    assert_eq!(first.handle.status, second.handle.status);
    let got_x = usize::from(first.slice.output == "x") + usize::from(second.slice.output == "x");
    assert_eq!(got_x, 1, "exactly one wait claims the slice");
    let empty =
        usize::from(first.slice.output.is_empty()) + usize::from(second.slice.output.is_empty());
    assert_eq!(empty, 1);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn wait_returns_cancelled_on_cancel_token() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("sleep 5"), &ctx.call())
        .await
        .expect("the session opens");
    ctx.cancel.cancel();
    let error = match manager
        .wait(&handle.id, 30_000, 0, 65_536, ctx.cancel.clone())
        .await
    {
        Ok(_) => panic!("the wait is cancelled"),
        Err(error) => error,
    };
    assert_eq!(error, SessionError::Cancelled);
    assert_eq!(
        state_read_status(&manager, &handle.id),
        SessionStatus::Running
    );
    manager.shutdown_all(TerminationReason::Killed).await;
}

fn state_read_status(manager: &SessionManager, id: &str) -> SessionStatus {
    manager
        .list()
        .0
        .into_iter()
        .find(|summary| summary.id == id)
        .map_or(SessionStatus::Running, |summary| summary.status)
}

#[tokio::test]
async fn wait_terminated_stop_reports_a_killed_session() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("sleep 5"), &ctx.call())
        .await
        .expect("the session opens");
    let killer = Arc::clone(&manager);
    let id = handle.id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = killer.kill(&id).await;
    });
    let outcome = manager
        .wait(&handle.id, 10_000, 0, 65_536, ctx.cancel.clone())
        .await
        .expect("the wait returns");
    assert_eq!(outcome.stop, WaitStop::Terminated);
    assert_eq!(
        outcome.handle.status,
        SessionStatus::Terminated {
            reason: TerminationReason::Killed
        }
    );
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn kill_terminates_the_process_group_and_reports_ok() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("sh -c 'sleep 5'"), &ctx.call())
        .await
        .expect("the session opens");
    let (killed, group_kill) = manager.kill(&handle.id).await.expect("kill returns");
    assert_eq!(
        killed.status,
        SessionStatus::Terminated {
            reason: TerminationReason::Killed
        }
    );
    assert_eq!(group_kill, Some(GroupKill::Ok));
    let (summaries, active, _) = manager.list();
    assert!(summaries.iter().any(|summary| summary.id == handle.id));
    assert_eq!(active, 0);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn kill_on_an_exited_session_sends_no_signal() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("exit 0"), &ctx.call())
        .await
        .expect("the session opens");
    let ended = manager
        .await_exit_or_yield(&handle.id, 5_000, None, ctx.cancel.clone())
        .await
        .expect("the session ends");
    assert_eq!(ended.status, SessionStatus::Exited { exit_code: 0 });
    let (after, group_kill) = manager.kill(&handle.id).await.expect("kill returns");
    assert_eq!(after.status, SessionStatus::Exited { exit_code: 0 });
    assert_eq!(group_kill, None);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn close_releases_an_exited_session_idempotently_and_not_found_afterwards() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("exit 0"), &ctx.call())
        .await
        .expect("the session opens");
    let _ = manager
        .await_exit_or_yield(&handle.id, 5_000, None, ctx.cancel.clone())
        .await
        .expect("the session ends");
    let (closed, group_kill) = manager.close(&handle.id).await.expect("close returns");
    assert_eq!(closed, handle.id);
    assert_eq!(group_kill, None);
    assert_eq!(
        manager.close(&handle.id).await,
        Err(SessionError::NotFound {
            session_id: handle.id.clone()
        })
    );
    let not_found = SessionError::NotFound {
        session_id: handle.id.clone(),
    };
    assert_eq!(
        manager.read(&handle.id, None, 65_536).map(|_| ()).err(),
        Some(not_found.clone())
    );
    assert_eq!(
        manager.kill(&handle.id).await.map(|_| ()).err(),
        Some(not_found.clone())
    );
    assert_eq!(
        manager
            .wait(&handle.id, 100, 0, 65_536, ctx.cancel.clone())
            .await
            .map(|_| ())
            .err(),
        Some(not_found)
    );
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn close_on_running_kills_and_releases() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("sleep 5"), &ctx.call())
        .await
        .expect("the session opens");
    let (closed, group_kill) = manager.close(&handle.id).await.expect("close returns");
    assert_eq!(closed, handle.id);
    assert_eq!(group_kill, Some(GroupKill::Ok));
    let (summaries, _, _) = manager.list();
    assert!(summaries.iter().all(|summary| summary.id != handle.id));
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn session_limit_counts_only_running_and_lists_closeable_ids() {
    let ctx = Ctx::new();
    let manager = new_manager(SessionLimits {
        max_active: 2,
        buffer_bytes: 65_536,
    });
    let short = manager
        .open(spawn("sleep 1.5"), &ctx.call())
        .await
        .expect("the first session opens");
    let long = manager
        .open(spawn("sleep 5"), &ctx.call())
        .await
        .expect("the second session opens");
    let error = manager
        .open(spawn("sleep 5"), &ctx.call())
        .await
        .expect_err("the third session is refused");
    match error {
        SessionError::SessionLimit { limit, sessions } => {
            assert_eq!(limit, 2);
            let mut expected = vec![short.id.clone(), long.id.clone()];
            expected.sort();
            let mut actual = sessions;
            actual.sort();
            assert_eq!(actual, expected);
        }
        other => panic!("expected a session limit, got {other:?}"),
    }
    tokio::time::sleep(Duration::from_millis(1_400)).await;
    let third = manager
        .open(spawn("sleep 5"), &ctx.call())
        .await
        .expect("a finished session frees its slot");
    let (summaries, active, limit) = manager.list();
    assert_eq!(active, 2);
    assert_eq!(limit, 2);
    assert!(summaries.iter().any(|summary| summary.id == short.id));
    assert!(summaries.iter().any(|summary| summary.id == third.id));
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn await_exit_or_yield_honours_the_window() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("sleep 5"), &ctx.call())
        .await
        .expect("the session opens");
    let started = Instant::now();
    let handoff = manager
        .await_exit_or_yield(&handle.id, 100, None, ctx.cancel.clone())
        .await
        .expect("the handoff returns");
    assert!(matches!(handoff.status, SessionStatus::Running));
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert_eq!(
        state_read_status(&manager, &handle.id),
        SessionStatus::Running
    );
    let quick = manager
        .open(spawn("printf x; exit 0"), &ctx.call())
        .await
        .expect("the quick session opens");
    let quick_started = Instant::now();
    let ended = manager
        .await_exit_or_yield(&quick.id, 5_000, None, ctx.cancel.clone())
        .await
        .expect("the quick session ends");
    assert_eq!(ended.status, SessionStatus::Exited { exit_code: 0 });
    assert!(quick_started.elapsed() < Duration::from_millis(500));
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn explicit_timeout_terminates_the_session_with_timeout_reason() {
    let ctx = Ctx::new();
    let dir = tempfile::tempdir().expect("a temp dir");
    let registry = Arc::new(IdentityRegistry::new(dir.path().join("procs")));
    let manager = manager_with_registry(DEFAULT_LIMITS, Arc::clone(&registry));
    let handle = manager
        .open(spawn("sleep 5"), &ctx.call())
        .await
        .expect("the session opens");
    let live = registry.live().expect("a readable registry");
    let pid = live
        .iter()
        .map(|identity| identity.pid)
        .find(|pid| lifecycle::group_alive(*pid))
        .expect("the session recorded a live pid");
    let ended = manager
        .await_exit_or_yield(&handle.id, 30_000, Some(100), ctx.cancel.clone())
        .await
        .expect("the handoff returns");
    assert_eq!(
        ended.status,
        SessionStatus::Terminated {
            reason: TerminationReason::Timeout
        }
    );
    assert!(!lifecycle::group_alive(pid));
    let (summaries, active, _) = manager.list();
    let summary = summaries
        .iter()
        .find(|summary| summary.id == handle.id)
        .expect("the session is listed");
    assert_eq!(
        summary.status,
        SessionStatus::Terminated {
            reason: TerminationReason::Timeout
        }
    );
    assert_eq!(active, 0);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn shutdown_all_kills_every_running_session() {
    let ctx = Ctx::new();
    let dir = tempfile::tempdir().expect("a temp dir");
    let registry = Arc::new(IdentityRegistry::new(dir.path().join("procs")));
    let manager = manager_with_registry(DEFAULT_LIMITS, Arc::clone(&registry));
    let first = manager
        .open(spawn("sleep 5"), &ctx.call())
        .await
        .expect("the first session opens");
    let second = manager
        .open(spawn("sleep 5"), &ctx.call())
        .await
        .expect("the second session opens");
    let pids: Vec<u32> = registry
        .live()
        .expect("a readable registry")
        .iter()
        .map(|identity| identity.pid)
        .filter(|pid| lifecycle::group_alive(*pid))
        .collect();
    assert_eq!(pids.len(), 2);
    manager.shutdown_all(TerminationReason::Killed).await;
    let (summaries, active, _) = manager.list();
    assert_eq!(active, 0);
    for summary in &summaries {
        assert_eq!(
            summary.status,
            SessionStatus::Terminated {
                reason: TerminationReason::Killed
            }
        );
    }
    for pid in &pids {
        assert!(!lifecycle::group_alive(*pid));
    }
    let other = new_manager(DEFAULT_LIMITS);
    let _ = other
        .open(spawn("sleep 5"), &ctx.call())
        .await
        .expect("a session of the other manager opens");
    assert!(
        other
            .list()
            .0
            .iter()
            .all(|summary| summary.id != first.id && summary.id != second.id)
    );
    drop(other);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let still_live: Vec<u32> = registry
        .live()
        .expect("a readable registry")
        .iter()
        .map(|identity| identity.pid)
        .filter(|pid| lifecycle::group_alive(*pid))
        .collect();
    assert!(
        still_live.is_empty(),
        "a dropped manager must terminate its sessions: {still_live:?}"
    );
    drop(manager);
}
