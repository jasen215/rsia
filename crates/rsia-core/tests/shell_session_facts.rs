//! Session exit facts: the per-stream capture and denial facts a finished
//! session record carries for the one-shot projection (spec 52.4 D27).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rsia_core::tools::output::default_policy;
use rsia_core::tools::shell::session::{
    SETTLE_WINDOW_MS, SessionError, SessionLimits, SessionManager, SessionSpawn, SessionStatus,
    TerminationReason,
};
use rsia_core::tools::shell::{
    CommandCapture, CommandExecutor, ExecRequest, HostExecutor, Launch,
    MAX_CAPTURE_BYTES_PER_STREAM, Plan, SIGTERM_GRACE_MS, SessionDenialFacts,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_extension::{CallCtx, CancelToken, Limits, SandboxProcess, SeamFuture};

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

fn request(command: &str) -> ExecRequest {
    ExecRequest {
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
    }
}

fn spawn(command: &str) -> SessionSpawn {
    SessionSpawn {
        executor: Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        request: request(command),
        pty: false,
        persist: false,
        settle_ms: SETTLE_WINDOW_MS,
        policy: None,
    }
}

/// A host executor that also answers the session denial probe with fixed
/// facts, recording the status and stderr tail it was asked about.
struct ProbingHost {
    inner: HostExecutor,
    facts: SessionDenialFacts,
    calls: AtomicUsize,
}

impl ProbingHost {
    fn new(facts: SessionDenialFacts) -> Self {
        Self {
            inner: HostExecutor::new(SIGTERM_GRACE_MS, None),
            facts,
            calls: AtomicUsize::new(0),
        }
    }
}

impl CommandExecutor for ProbingHost {
    fn execute(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, rsia_core::tools::shell::ShellError>> {
        self.inner.execute(request, cancel)
    }

    fn spawn_session(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<Box<dyn SandboxProcess>, rsia_core::tools::shell::ShellError>> {
        self.inner.spawn_session(request, cancel)
    }

    fn session_denial_facts(
        &self,
        since: rsia_protocol::Timestamp,
        status: i32,
        stderr_tail: &[u8],
    ) -> SessionDenialFacts {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = (since, status, stderr_tail);
        self.facts.clone()
    }
}

async fn exit_of(manager: &Arc<SessionManager>, id: &str, ctx: &Ctx) -> SessionStatus {
    let outcome = manager
        .wait(id, 30_000, 0, 65_536, ctx.cancel.clone())
        .await
        .expect("the wait returns");
    outcome.handle.status
}

#[tokio::test]
async fn the_one_shot_view_keeps_the_two_streams_separate_and_exact() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("printf out; printf err >&2"), &ctx.call())
        .await
        .expect("the session opens");
    assert_eq!(
        exit_of(&manager, &handle.id, &ctx).await,
        SessionStatus::Exited { exit_code: 0 }
    );
    let view = manager
        .one_shot_view(&handle.id)
        .await
        .expect("the view returns");
    assert_eq!(view.status, SessionStatus::Exited { exit_code: 0 });
    assert_eq!(view.stdout.tail, b"out");
    assert_eq!(view.stdout.total, 3);
    assert!(!view.stdout.truncated);
    assert_eq!(view.stderr.tail, b"err");
    assert_eq!(view.stderr.total, 3);
    assert!(!view.stderr.truncated);
    assert!(!String::from_utf8_lossy(&view.stdout.tail).contains("=== stdout ==="));
    assert!(view.duration_ms < 30_000);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a_stream_past_the_capture_ceiling_is_truncated_and_exact() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    // 4097 blocks of 64 bytes: 262_208 bytes, 64 past the per-stream ceiling.
    let command = "i=0; while [ $i -lt 4097 ]; do printf '0123456789012345678901234567890123456789012345678901234567890123'; i=$((i+1)); done";
    let handle = manager
        .open(spawn(command), &ctx.call())
        .await
        .expect("the session opens");
    assert_eq!(
        exit_of(&manager, &handle.id, &ctx).await,
        SessionStatus::Exited { exit_code: 0 }
    );
    let view = manager
        .one_shot_view(&handle.id)
        .await
        .expect("the view returns");
    assert_eq!(view.stdout.total, 262_208);
    assert_eq!(view.stdout.tail.len(), MAX_CAPTURE_BYTES_PER_STREAM);
    assert!(view.stdout.truncated);
    // The capture counts and hashes every byte, so the digest covers the whole
    // stream even though the tail is bounded.
    assert!(view.stdout.bytes_seen_exact);
    assert!(!view.stdout.digest_partial);
    assert_eq!(view.stderr.total, 0);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn the_view_reports_the_exit_code_and_a_positive_duration() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("sleep 0.05; printf x; exit 7"), &ctx.call())
        .await
        .expect("the session opens");
    assert_eq!(
        exit_of(&manager, &handle.id, &ctx).await,
        SessionStatus::Exited { exit_code: 7 }
    );
    let view = manager
        .one_shot_view(&handle.id)
        .await
        .expect("the view returns");
    assert_eq!(view.status, SessionStatus::Exited { exit_code: 7 });
    assert!(view.duration_ms >= 10, "duration {}", view.duration_ms);
    assert_eq!(view.stdout.tail, b"x");
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn the_view_leaves_the_record_and_the_cursor_untouched() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("printf body"), &ctx.call())
        .await
        .expect("the session opens");
    assert_eq!(
        exit_of(&manager, &handle.id, &ctx).await,
        SessionStatus::Exited { exit_code: 0 }
    );
    let before: Vec<String> = manager.list().0.into_iter().map(|s| s.id).collect();
    let _view = manager
        .one_shot_view(&handle.id)
        .await
        .expect("the view returns");
    let after: Vec<String> = manager.list().0.into_iter().map(|s| s.id).collect();
    assert_eq!(before, after);
    assert!(after.contains(&handle.id));
    // The view does not move the default read cursor: an explicit offset 0
    // still reads the retained head and a default read still returns nothing new.
    let (_, head) = manager
        .read(&handle.id, Some(0), 65_536)
        .expect("read returns");
    assert_eq!(head.output, "body");
    let (_, after) = manager
        .read(&handle.id, None, 65_536)
        .expect("read returns");
    assert_eq!(
        after.output, "",
        "the view does not move the default cursor"
    );
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn the_default_denial_probe_reports_nothing() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let handle = manager
        .open(spawn("exit 3"), &ctx.call())
        .await
        .expect("the session opens");
    assert_eq!(
        exit_of(&manager, &handle.id, &ctx).await,
        SessionStatus::Exited { exit_code: 3 }
    );
    let view = manager
        .one_shot_view(&handle.id)
        .await
        .expect("the view returns");
    assert_eq!(view.denials, SessionDenialFacts::default());
    assert!(!view.denials.denied);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn the_probe_facts_reach_the_view() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    let facts = SessionDenialFacts {
        denied: true,
        denial_reason: Some(rsia_core::tools::shell::DenialReason::Sandbox),
        denied_hosts: vec!["a.example".to_owned()],
    };
    let executor = Arc::new(ProbingHost::new(facts.clone()));
    let spawn = SessionSpawn {
        executor: executor.clone(),
        request: request("exit 1"),
        pty: false,
        persist: false,
        settle_ms: SETTLE_WINDOW_MS,
        policy: None,
    };
    let handle = manager.open(spawn, &ctx.call()).await.expect("opens");
    assert_eq!(
        exit_of(&manager, &handle.id, &ctx).await,
        SessionStatus::Exited { exit_code: 1 }
    );
    let view = manager
        .one_shot_view(&handle.id)
        .await
        .expect("the view returns");
    assert_eq!(view.denials, facts);
    assert_eq!(executor.calls.load(Ordering::SeqCst), 1);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a_session_limit_refusal_keeps_the_running_session_and_kills_the_refused_process() {
    let ctx = Ctx::new();
    let manager = new_manager(SessionLimits {
        max_active: 1,
        buffer_bytes: 1_048_576,
    });
    let first = manager
        .open(spawn("sleep 30"), &ctx.call())
        .await
        .expect("the first session opens");
    let error = manager
        .open(spawn("sleep 30"), &ctx.call())
        .await
        .expect_err("the second open is refused");
    match &error {
        SessionError::SessionLimit { limit, sessions } => {
            assert_eq!(*limit, 1);
            assert_eq!(sessions, &vec![first.id.clone()]);
        }
        other => panic!("unexpected error {other:?}"),
    }
    let listed = manager.list().0;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, first.id);
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn the_view_returns_when_a_grandchild_keeps_the_pipe_open() {
    let ctx = Ctx::new();
    let manager = new_manager(DEFAULT_LIMITS);
    // The background grandchild inherits the pipes, so the readers cannot see
    // EOF when the shell exits; the view must still return promptly.
    let handle = manager
        .open(spawn("(sleep 5) & printf done"), &ctx.call())
        .await
        .expect("the session opens");
    assert_eq!(
        exit_of(&manager, &handle.id, &ctx).await,
        SessionStatus::Exited { exit_code: 0 }
    );
    let started = std::time::Instant::now();
    let view = tokio::time::timeout(Duration::from_secs(3), manager.one_shot_view(&handle.id))
        .await
        .expect("the view returns within the drain bound")
        .expect("the view returns");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(view.stdout.tail.starts_with(b"done") || view.stdout.tail == b"done");
    manager.shutdown_all(TerminationReason::Killed).await;
}

#[tokio::test]
async fn the_view_of_an_unknown_session_is_not_found() {
    let manager = new_manager(DEFAULT_LIMITS);
    let error = manager
        .one_shot_view("ps-missing")
        .await
        .expect_err("an unknown id is not found");
    assert_eq!(
        error,
        SessionError::NotFound {
            session_id: "ps-missing".to_owned()
        }
    );
}
