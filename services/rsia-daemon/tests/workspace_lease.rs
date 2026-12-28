#![allow(dead_code, unused_imports)]
//! The daemon's `WriteLease` adapter over the SQLite lease manager (spec 51).
//!
//! Every test drives a real `SqliteIndex` in memory. The tools are executed
//! end to end so the assertions cover the path the model actually sees: the
//! rendered error code and details, and the row count the database keeps.

use rsia_protocol::RootMode;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::tools::fs::{
    FileChangeSink, FsReadArgs, FsRoots, FsToolConfig, FsWriteArgs, ReadRecord, ReadRecordStore,
    ReadStoreError, SinkError, WriteLocks, execute_fs_read, execute_fs_write,
};

use rsia_core::tools::output::default_policy;
use rsia_core::tools::policy::PolicyClock;
use rsia_core::turn::Clock;
use rsia_daemon::{SweepReport, WorkspaceLeases};
use rsia_extension::tool::output::{RedactionMode, RedactionPolicy, SourceKind};
use rsia_extension::{CallCtx, CancelToken, Limits, SeamFuture, ToolResult};
use rsia_protocol::{SessionId, Timestamp, ToolCallId, WorkspaceId};
use rsia_storage::{
    JsonlEventStore, LeaseError as StoreLeaseError, SqliteIndex, SqliteLeaseManager,
};
use serde_json::Value;
use tempfile::TempDir;

/// The instant every clock reports.
const NOW: i64 = 1_000;

/// The lease lifetime the fixture injects, so `NOW + 60s` is assertable.
const TTL_SECS: u64 = 60;

/// The `now` the lease adapter stamps on every acquire.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(NOW)
    }
}

/// The `now` the filesystem tools stamp on read records.
struct FixedPolicyClock;

impl PolicyClock for FixedPolicyClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(NOW)
    }

    fn sleep_until(&self, _deadline: Timestamp) -> SeamFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// A read-record store that remembers nothing.
#[derive(Default)]
struct EmptyStore;

impl ReadRecordStore for EmptyStore {
    fn get(
        &self,
        _session: SessionId,
        _canonical_path: &str,
    ) -> Result<Option<ReadRecord>, ReadStoreError> {
        Ok(None)
    }

    fn upsert(&self, _record: &ReadRecord) -> Result<(), ReadStoreError> {
        Ok(())
    }

    fn delete(&self, _session: SessionId, _canonical_path: &str) -> Result<(), ReadStoreError> {
        Ok(())
    }

    fn delete_others(
        &self,
        _workspace: WorkspaceId,
        _canonical_path: &str,
        _keep: SessionId,
    ) -> Result<Vec<SessionId>, ReadStoreError> {
        Ok(Vec::new())
    }
}

/// A sink that records nothing.
struct NoopSink;

impl FileChangeSink for NoopSink {
    fn file_changed(&self, _session: SessionId, _canonical_path: &str) -> Result<(), SinkError> {
        Ok(())
    }
}

/// A temporary two-root workspace and its in-memory lease database.
struct Fixture {
    temp: TempDir,
    index: Arc<SqliteIndex>,
    leases: Arc<WorkspaceLeases>,
    workspace: WorkspaceId,
    primary: PathBuf,
    secondary: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::Builder::new()
            .prefix("rsia-lease-")
            .tempdir_in("/tmp")
            .expect("temporary data root under /tmp");
        let primary = temp.path().join("root1");
        let secondary = temp.path().join("root2");
        std::fs::create_dir_all(&primary).expect("primary root");
        std::fs::create_dir_all(&secondary).expect("secondary root");

        let index = Arc::new(SqliteIndex::open_in_memory().expect("in-memory index"));
        let manager = Arc::new(SqliteLeaseManager::with_ttl(
            index.clone(),
            Duration::from_secs(TTL_SECS),
        ));
        let leases = Arc::new(WorkspaceLeases::with_manager(manager, Arc::new(FixedClock)));

        Self {
            temp,
            index,
            leases,
            workspace: WorkspaceId::parse("workspace-a").unwrap(),
            primary,
            secondary,
        }
    }

    /// A tool configuration for `session` over `roots`, with the lock key
    /// taken from `workspace` and relative paths resolved from `cwd`.
    fn config_roots(
        &self,
        session: SessionId,
        workspace: WorkspaceId,
        cwd: PathBuf,
        roots: Vec<(PathBuf, RootMode)>,
    ) -> FsToolConfig {
        FsToolConfig {
            roots: FsRoots::new(
                roots
                    .into_iter()
                    .enumerate()
                    .map(|(index, (path, mode))| WorkspaceRoot {
                        path,
                        mode,
                        primary: index == 0,
                    })
                    .collect(),
            ),
            cwd,
            session_id: session,
            workspace_id: workspace,
            store: Arc::new(EmptyStore),
            clock: Arc::new(FixedPolicyClock),
            redaction: redaction(),
            lease: self.leases.clone(),
            notifier: Arc::new(NoopSink),
            write_locks: Arc::new(WriteLocks::new()),
            missing_baseline_is_stale: false,
            full_disk_read: false,
            external_read_audit: Arc::new(rsia_core::tools::fs::NoopExternalReadSink),
        }
    }

    /// A two-root tool configuration for `session` with the given root mode.
    fn config(&self, session: SessionId, mode: RootMode) -> FsToolConfig {
        self.config_roots(
            session,
            self.workspace.clone(),
            self.primary.clone(),
            vec![(self.primary.clone(), mode), (self.secondary.clone(), mode)],
        )
    }

    fn lease_expires_at(&self) -> Option<i64> {
        self.index
            .with_connection(|conn| {
                conn.query_row("SELECT expires_at FROM workspace_leases", [], |row| {
                    row.get::<_, Option<i64>>(0)
                })
                .ok()
            })
            .flatten()
    }

    fn lease_holder(&self) -> Option<SessionId> {
        self.index
            .with_connection(|conn| {
                conn.query_row("SELECT session_id FROM workspace_leases", [], |row| {
                    row.get::<_, String>(0)
                })
                .ok()
            })
            .and_then(|text| SessionId::parse(&text).ok())
    }

    fn lease_rows(&self) -> i64 {
        self.index.with_connection(|conn| {
            conn.query_row("SELECT count(*) FROM workspace_leases", [], |row| {
                row.get(0)
            })
            .expect("count workspace_leases")
        })
    }

    /// The checkout key of every row, ordered by checkout root.
    fn lease_scopes(&self) -> Vec<String> {
        self.index.with_connection(|conn| {
            let mut statement = conn
                .prepare("SELECT checkout_root FROM workspace_leases ORDER BY checkout_root")
                .expect("prepare lease scopes");
            let rows = statement
                .query_map([], |row| row.get::<_, String>(0))
                .expect("query lease scopes");
            rows.map(|row| row.expect("lease scope row")).collect()
        })
    }

    /// The expiry of every row, ordered by checkout root.
    fn lease_expiries(&self) -> Vec<i64> {
        self.index.with_connection(|conn| {
            let mut statement = conn
                .prepare("SELECT expires_at FROM workspace_leases ORDER BY checkout_root")
                .expect("prepare lease expiries");
            let rows = statement
                .query_map([], |row| row.get::<_, i64>(0))
                .expect("query lease expiries");
            rows.map(|row| row.expect("lease expiry row")).collect()
        })
    }
}

/// 让 `dir` 成为一个主 checkout：`.git` 目录加 `HEAD`。
fn git_dir(dir: &std::path::Path) {
    std::fs::create_dir_all(dir.join(".git")).expect("git dir");
    std::fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").expect("HEAD");
}

/// 让 `dir` 成为一个 linked worktree：`.git` 是普通文件。
fn git_file(dir: &std::path::Path) {
    std::fs::create_dir_all(dir).expect("worktree dir");
    std::fs::write(dir.join(".git"), "gitdir: /elsewhere/.git/worktrees/x\n").expect("git file");
}

/// `path` 的规范字符串，用来和表里的键比较。
fn canonical(path: &std::path::Path) -> String {
    std::fs::canonicalize(path)
        .expect("canonical path")
        .to_string_lossy()
        .into_owned()
}

/// The redaction policy the core tool tests use.
fn redaction() -> RedactionPolicy {
    default_policy(SourceKind::FileRead, RedactionMode::Mask)
}

fn write(config: &FsToolConfig, path: &str, content: &str) -> ToolResult {
    let args = FsWriteArgs {
        path: path.into(),
        content: content.into(),
        create_only: None,
        force_write: None,
        reason: None,
    };
    execute(config, &args)
}

fn execute(config: &FsToolConfig, args: &FsWriteArgs) -> ToolResult {
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let call_id = ToolCallId::new();
    let ctx = CallCtx::new(None, Some(call_id), &limits, &cancel);
    execute_fs_write(config, call_id, args, &ctx).expect("write executor")
}

fn read(config: &FsToolConfig, path: &str) -> ToolResult {
    let args = FsReadArgs {
        path: path.into(),
        start_line: None,
        end_line: None,
        reason: None,
    };
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let call_id = ToolCallId::new();
    let ctx = CallCtx::new(None, Some(call_id), &limits, &cancel);
    execute_fs_read(config, call_id, &args, &ctx).expect("read executor")
}

fn failure(result: &ToolResult) -> Value {
    assert!(
        result.is_error,
        "call unexpectedly succeeded: {}",
        result.output
    );
    serde_json::from_str(&result.output).expect("error json")
}

fn at(millis: i64) -> Timestamp {
    Timestamp::from_millis(millis)
}

fn path_text(path: &std::path::Path) -> &str {
    path.to_str().expect("utf-8 path")
}

#[test]
fn a_second_session_on_another_root_returns_workspace_busy_with_the_holder() {
    let fixture = Fixture::new();
    let a = SessionId::new();
    let b = SessionId::new();
    let config_a = fixture.config(a, RootMode::Rw);
    let config_b = fixture.config(b, RootMode::Rw);

    let first = write(
        &config_a,
        path_text(&fixture.primary.join("a.txt")),
        "alpha",
    );
    assert!(!first.is_error, "first write failed: {}", first.output);

    let second = write(
        &config_b,
        path_text(&fixture.secondary.join("b.txt")),
        "beta",
    );
    let error = failure(&second);
    assert_eq!(error["error"]["code"], "workspace_busy");
    assert_eq!(
        error["error"]["details"]["holder_session_id"],
        Value::String(a.to_string())
    );
    assert_eq!(error["error"]["details"]["expires_at"], 61_000);
    assert_eq!(fixture.lease_rows(), 1);
}

#[test]
fn read_only_roots_never_create_a_lease_row() {
    let fixture = Fixture::new();
    let shared = fixture.primary.join("shared.txt");
    std::fs::write(&shared, "hello").expect("seed file");
    let a = fixture.config(SessionId::new(), RootMode::Ro);
    let b = fixture.config(SessionId::new(), RootMode::Ro);

    let first = read(&a, path_text(&shared));
    assert!(!first.is_error, "first read failed: {}", first.output);
    let second = read(&b, path_text(&shared));
    assert!(!second.is_error, "second read failed: {}", second.output);
    assert_eq!(fixture.lease_rows(), 0);
}

#[test]
fn a_storage_failure_maps_to_tool_failed_not_workspace_busy() {
    let fixture = Fixture::new();
    fixture
        .index
        .with_connection(|conn| conn.execute_batch("DROP TABLE workspace_leases"))
        .expect("drop the lease table");
    let config = fixture.config(SessionId::new(), RootMode::Rw);

    let result = write(
        &config,
        path_text(&fixture.primary.join("new.txt")),
        "hello",
    );
    let error = failure(&result);
    assert_eq!(error["error"]["code"], "tool_failed");
    assert_eq!(error["error"]["details"]["reason"], "lease_unavailable");
}

#[test]
fn a_failed_acquire_does_not_let_the_loser_release_the_holder() {
    let fixture = Fixture::new();
    let a = SessionId::new();
    let b = SessionId::new();

    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, a, at(NOW))
        .expect("A acquires");
    let busy = fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, b, at(NOW));
    assert!(matches!(busy, Err(StoreLeaseError::Busy { .. })));

    assert_eq!(
        fixture.leases.release_session(b).expect("B release"),
        0,
        "the failing session must not release the holder"
    );
    assert_eq!(fixture.lease_rows(), 1);

    assert_eq!(
        fixture.leases.release_session(a).expect("A release"),
        1,
        "the holder must release its own lease"
    );
    assert_eq!(fixture.lease_rows(), 0);
}

#[test]
fn a_reclaim_deletes_the_row_so_a_later_release_finds_nothing() {
    let fixture = Fixture::new();
    let a = SessionId::new();

    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, a, at(NOW))
        .expect("A acquires");
    assert_eq!(fixture.leases.reclaim(at(61_000)).expect("reclaim"), 1);
    assert_eq!(fixture.lease_rows(), 0);

    // The successful reclaim deletes the row, so the session now holds nothing
    // and its release has nothing to do.
    assert_eq!(
        fixture
            .leases
            .release_session(a)
            .expect("release after reclaim"),
        0,
        "a reclaimed row holds nothing"
    );
    assert_eq!(fixture.lease_rows(), 0);

    // Neither a repeated reclaim nor a repeated release may bring the entry
    // or the row back.
    assert_eq!(
        fixture.leases.reclaim(at(61_000)).expect("second reclaim"),
        0
    );
    assert_eq!(
        fixture.leases.release_session(a).expect("second release"),
        0,
        "a second release holds nothing"
    );
    assert_eq!(fixture.lease_rows(), 0);
}

#[test]
fn acquire_release_and_reclaim_write_no_session_events() {
    let fixture = Fixture::new();
    let store = JsonlEventStore::open(fixture.temp.path().join("sessions"));
    assert!(
        store.sessions_on_disk().expect("list sessions").is_empty(),
        "sessions exist before any lease work"
    );

    let a = SessionId::new();
    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, a, at(NOW))
        .expect("A acquires");
    fixture.leases.release_session(a).expect("release");
    fixture.leases.reclaim(at(61_000)).expect("reclaim");

    assert!(
        store.sessions_on_disk().expect("list sessions").is_empty(),
        "lease work wrote session events"
    );
}

#[test]
fn a_live_holder_is_renewed_across_a_span_longer_than_the_ttl() {
    let fixture = Fixture::new();
    let a = SessionId::new();
    let b = SessionId::new();
    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, a, at(NOW))
        .expect("A acquires");
    assert_eq!(fixture.lease_expires_at(), Some(61_000));

    let busy_at_40s = fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, b, at(40_000));
    assert!(matches!(busy_at_40s, Err(StoreLeaseError::Busy { .. })));

    let first = fixture.leases.sweep_at(at(40_000), |_| true);
    assert_eq!(first.renewed, 1);
    assert_eq!(first.released, 0);
    assert_eq!(fixture.lease_expires_at(), Some(100_000));

    let second = fixture.leases.sweep_at(at(90_000), |_| true);
    assert_eq!(second.renewed, 1);
    assert_eq!(fixture.lease_expires_at(), Some(150_000));
    assert_eq!(fixture.lease_holder(), Some(a));

    let busy_at_90s = fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, b, at(90_000));
    assert!(matches!(
        busy_at_90s,
        Err(StoreLeaseError::Busy {
            holder_session_id: Some(holder),
            expires_at: Some(expires),
        }) if holder == a && expires.as_millis() == 150_000
    ));
}

#[test]
fn a_released_holder_frees_the_workspace_without_a_sweep() {
    let fixture = Fixture::new();
    let a = SessionId::new();
    let b = SessionId::new();
    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, a, at(NOW))
        .expect("A acquires");
    assert_eq!(fixture.leases.release_session(a).expect("A releases"), 1);

    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, b, at(NOW))
        .expect("B writes immediately after the release");
    assert_eq!(fixture.lease_rows(), 1);
    assert_eq!(fixture.lease_holder(), Some(b));
}

#[test]
fn a_sweep_releases_a_holder_without_a_live_turn() {
    let fixture = Fixture::new();
    let a = SessionId::new();
    let b = SessionId::new();
    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, a, at(NOW))
        .expect("A acquires");

    let report = fixture.leases.sweep_at(at(NOW + 1), |_| false);
    assert_eq!(report.released, 1);
    assert_eq!(report.renewed, 0);
    assert_eq!(report.reclaimed, 0);
    assert_eq!(fixture.lease_rows(), 0);

    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, b, at(NOW + 1))
        .expect("B acquires after the sweep");
    assert_eq!(fixture.lease_holder(), Some(b));
}

// AC-6：清扫按行续租与释放，每个 checkout 键各一行。
#[test]
fn the_sweep_renews_and_releases_every_checkout_lease() {
    let fixture = Fixture::new();
    let a = SessionId::new();
    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), Some("/repos/x"), a, at(NOW))
        .expect("the main checkout lease");
    fixture
        .leases
        .acquire_at(
            fixture.workspace.clone(),
            Some("/repos/x/.worktrees/y"),
            a,
            at(NOW),
        )
        .expect("the worktree checkout lease");
    assert_eq!(
        fixture.lease_scopes(),
        ["/repos/x", "/repos/x/.worktrees/y"]
    );
    assert_eq!(fixture.lease_expiries(), [61_000, 61_000]);

    let first = fixture.leases.sweep_at(at(40_000), |session| session == a);
    assert_eq!(first.renewed, 2);
    assert_eq!(first.released, 0);
    assert_eq!(fixture.lease_expiries(), [100_000, 100_000]);

    let second = fixture.leases.sweep_at(at(70_000), |session| session == a);
    assert_eq!(second.renewed, 2);
    assert_eq!(fixture.lease_expiries(), [130_000, 130_000]);

    // Stop before 130_000: `reclaim` would delete both rows on TTL first and
    // report them as reclaimed instead of released.
    let third = fixture.leases.sweep_at(at(120_000), |_| false);
    assert_eq!(third.released, 2);
    assert_eq!(fixture.lease_rows(), 0);
}

#[test]
fn a_stolen_expired_row_is_renewed_for_the_new_holder() {
    let fixture = Fixture::new();
    let a = SessionId::new();
    let b = SessionId::new();
    let c = SessionId::new();
    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, a, at(NOW))
        .expect("A acquires");

    // B acquires through the same adapter: `acquire` deletes A's expired row
    // and inserts B. The database is the only truth, so A holds no entry.
    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, b, at(61_000))
        .expect("B steals the expired row");

    let report = fixture
        .leases
        .sweep_at(at(61_000), |session| session == a || session == b);
    assert_eq!(report.renewed, 1);
    assert_eq!(report.lost, 0);
    assert_eq!(report.released, 0);
    assert_eq!(
        fixture.leases.release_session(a).expect("A release"),
        0,
        "A no longer holds a row"
    );

    let busy = fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, c, at(61_000));
    assert!(matches!(
        busy,
        Err(StoreLeaseError::Busy {
            holder_session_id: Some(holder),
            ..
        }) if holder == b
    ));
}

#[test]
fn a_backward_clock_does_not_shorten_the_renewed_expiry() {
    let fixture = Fixture::new();
    let a = SessionId::new();
    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, a, at(100_000))
        .expect("A acquires");
    assert_eq!(fixture.lease_expires_at(), Some(160_000));

    let report = fixture.leases.sweep_at(at(50_000), |_| true);
    assert_eq!(report.renewed, 1);
    assert_eq!(fixture.lease_expires_at(), Some(160_000));
}

// AC-12：只读 Turn 不创建 lease 由既有 `read_only_roots_never_create_a_lease_row`
// 覆盖；本测试补「空表上驱动清扫，renewed/released/lost/failed 全为 0」。
#[test]
fn a_sweep_over_an_empty_lease_table_reports_nothing() {
    let fixture = Fixture::new();
    assert_eq!(
        fixture.leases.sweep_at(at(NOW), |_| true),
        SweepReport::default()
    );
}

#[test]
fn an_expired_live_holder_is_reclaimed_before_its_renewal() {
    let fixture = Fixture::new();
    let a = SessionId::new();
    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, a, at(NOW))
        .expect("A acquires");

    let report = fixture.leases.sweep_at(at(61_000), |session| session == a);
    assert_eq!(report.reclaimed, 1);
    assert_eq!(report.lost, 0);
    assert_eq!(fixture.lease_rows(), 0);
    assert_eq!(
        fixture
            .leases
            .release_session(a)
            .expect("release after reclaim"),
        0,
        "the reclaimed row is gone"
    );
}

// AC-10：清扫本身不写会话事件。
#[test]
fn sweep_writes_no_session_events() {
    let fixture = Fixture::new();
    let store = JsonlEventStore::open(fixture.temp.path().join("sessions"));
    let a = SessionId::new();
    fixture
        .leases
        .acquire_at(fixture.workspace.clone(), None, a, at(NOW))
        .expect("A acquires");
    fixture.leases.sweep_at(at(NOW), |_| true);
    fixture.leases.sweep_at(at(NOW), |_| false);
    assert!(
        store.sessions_on_disk().expect("list sessions").is_empty(),
        "sweep wrote session events"
    );
}

// AC-3：没有 `.git` 的 worktree 目录不构成 checkout 键，退回工作区键。
#[test]
fn a_worktree_without_a_git_entry_shares_the_workspace_lease() {
    let fixture = Fixture::new();
    let a = SessionId::new();
    let b = SessionId::new();
    let worktree = fixture.primary.join(".worktrees/x");
    std::fs::create_dir_all(&worktree).expect("worktree");
    let config_a = fixture.config_roots(
        a,
        fixture.workspace.clone(),
        worktree.clone(),
        vec![(fixture.primary.clone(), RootMode::Rw)],
    );
    let config_b = fixture.config_roots(
        b,
        fixture.workspace.clone(),
        fixture.primary.clone(),
        vec![(fixture.primary.clone(), RootMode::Rw)],
    );

    let first = write(&config_a, path_text(&worktree.join("a.txt")), "alpha");
    assert!(!first.is_error, "first write failed: {}", first.output);

    let second = write(&config_b, path_text(&fixture.primary.join("b.txt")), "beta");
    let error = failure(&second);
    assert_eq!(error["error"]["code"], "workspace_busy");
    assert!(
        error["error"]["details"].get("checkout_root").is_none(),
        "the workspace-wide key carries no checkout scope: {error}"
    );
    assert_eq!(
        error["error"]["details"]["holder_session_id"],
        Value::String(a.to_string())
    );
    assert_eq!(fixture.lease_rows(), 1);
    assert_eq!(
        fixture.lease_scopes(),
        [String::new()],
        "no git entry means the workspace-wide fallback key"
    );
}

#[test]
fn two_non_overlapping_workspaces_write_in_parallel() {
    let fixture = Fixture::new();
    let a = SessionId::new();
    let b = SessionId::new();
    let workspace_b = WorkspaceId::parse("workspace-b").unwrap();
    let config_a = fixture.config_roots(
        a,
        fixture.workspace.clone(),
        fixture.primary.clone(),
        vec![(fixture.primary.clone(), RootMode::Rw)],
    );
    let config_b = fixture.config_roots(
        b,
        workspace_b,
        fixture.secondary.clone(),
        vec![(fixture.secondary.clone(), RootMode::Rw)],
    );

    let first = write(
        &config_a,
        path_text(&fixture.primary.join("a.txt")),
        "alpha",
    );
    let second = write(
        &config_b,
        path_text(&fixture.secondary.join("b.txt")),
        "beta",
    );
    assert!(!first.is_error, "first write failed: {}", first.output);
    assert!(!second.is_error, "second write failed: {}", second.output);
    assert_eq!(fixture.lease_rows(), 2);
}

// AC-1：同一 workspace 里不同 checkout 的写互不阻塞，各占一行。
#[test]
fn two_sessions_write_in_different_checkouts_without_busy() {
    let fixture = Fixture::new();
    git_dir(&fixture.primary);
    let worktree = fixture.primary.join(".worktrees/x");
    git_file(&worktree);
    let a = SessionId::new();
    let b = SessionId::new();
    let c = SessionId::new();
    let roots = vec![
        (fixture.primary.clone(), RootMode::Rw),
        (fixture.secondary.clone(), RootMode::Rw),
    ];
    let config_a = fixture.config_roots(
        a,
        fixture.workspace.clone(),
        fixture.primary.clone(),
        roots.clone(),
    );
    let config_b = fixture.config_roots(
        b,
        fixture.workspace.clone(),
        worktree.clone(),
        roots.clone(),
    );
    let config_c = fixture.config_roots(
        c,
        fixture.workspace.clone(),
        fixture.secondary.clone(),
        roots,
    );

    let writes = [
        write(
            &config_a,
            path_text(&fixture.primary.join("a.txt")),
            "alpha",
        ),
        write(&config_b, path_text(&worktree.join("b.txt")), "beta"),
        write(
            &config_c,
            path_text(&fixture.secondary.join("c.txt")),
            "gamma",
        ),
    ];
    for result in &writes {
        assert!(!result.is_error, "write failed: {}", result.output);
    }
    assert_eq!(fixture.lease_rows(), 3);
    assert_eq!(
        fixture.lease_scopes(),
        [
            String::new(),
            canonical(&fixture.primary),
            canonical(&worktree)
        ],
        "one row per checkout, plus the workspace-wide fallback in root2"
    );
}

// AC-2：同一个 checkout 里的第二个写仍然 workspace_busy，并带上 checkout 键。
#[test]
fn two_sessions_write_in_the_same_checkout_still_busy() {
    let fixture = Fixture::new();
    git_dir(&fixture.primary);
    let a = SessionId::new();
    let b = SessionId::new();
    let config_a = fixture.config(a, RootMode::Rw);
    let config_b = fixture.config(b, RootMode::Rw);

    let first = write(
        &config_a,
        path_text(&fixture.primary.join("a.txt")),
        "alpha",
    );
    assert!(!first.is_error, "first write failed: {}", first.output);

    let second = write(
        &config_b,
        path_text(&fixture.primary.join("nested/b.txt")),
        "beta",
    );
    let error = failure(&second);
    assert_eq!(error["error"]["code"], "workspace_busy");
    let details = &error["error"]["details"];
    assert_eq!(
        details["checkout_root"],
        Value::String(canonical(&fixture.primary)),
        "the busy details name the checkout, not just the workspace"
    );
    assert_eq!(details["holder_session_id"], Value::String(a.to_string()));
    assert_eq!(details["expires_at"], 61_000);
    for key in ["holder_session_id", "expires_at", "expires_at_iso", "hint"] {
        assert!(
            details.get(key).is_some_and(|value| !value.is_null()),
            "busy details lost `{key}`: {error}"
        );
    }
    assert_eq!(fixture.lease_rows(), 1);
}

// AC-4：checkout 根高于工作区根时，租约仍以 checkout 根为键。
#[test]
fn a_checkout_root_above_the_workspace_root_is_the_key() {
    let fixture = Fixture::new();
    let repo = fixture.temp.path().join("repo");
    git_dir(&repo);
    assert!(repo.join(".git/HEAD").exists(), "the repo is a checkout");
    let crate_root = repo.join("crates/a");
    std::fs::create_dir_all(&crate_root).expect("crate root");
    let config = fixture.config_roots(
        SessionId::new(),
        fixture.workspace.clone(),
        crate_root.clone(),
        vec![(crate_root.clone(), RootMode::Rw)],
    );

    let result = write(
        &config,
        path_text(&crate_root.join("src/lib.rs")),
        "pub fn a() {}\n",
    );
    assert!(!result.is_error, "write failed: {}", result.output);
    assert_eq!(
        fixture.lease_scopes(),
        [canonical(&repo)],
        "the key is the checkout root, not the narrower workspace root"
    );
}

// AC-5：一个 session 同时持有两个 checkout 的租约，`release_session` 全释放。
// `session.cancel` 经 `release_session` 的接线由
// `turn_cancel_method::session_cancel_releases_the_workspace_lease` 覆盖。
#[test]
fn the_same_session_holds_two_checkout_leases_and_releases_both() {
    let fixture = Fixture::new();
    git_dir(&fixture.primary);
    let worktree = fixture.primary.join(".worktrees/x");
    git_file(&worktree);
    let a = SessionId::new();
    let d = SessionId::new();
    let roots = vec![(fixture.primary.clone(), RootMode::Rw)];
    let a_primary = fixture.config_roots(
        a,
        fixture.workspace.clone(),
        fixture.primary.clone(),
        roots.clone(),
    );
    let a_worktree = fixture.config_roots(
        a,
        fixture.workspace.clone(),
        worktree.clone(),
        roots.clone(),
    );

    let first = write(
        &a_primary,
        path_text(&fixture.primary.join("a.txt")),
        "alpha",
    );
    assert!(!first.is_error, "first write failed: {}", first.output);
    let second = write(&a_worktree, path_text(&worktree.join("b.txt")), "beta");
    assert!(!second.is_error, "second write failed: {}", second.output);
    assert_eq!(fixture.lease_rows(), 2);

    let mut expected = vec![canonical(&fixture.primary), canonical(&worktree)];
    expected.sort();
    let mut scopes = fixture.lease_scopes();
    scopes.sort();
    assert_eq!(
        scopes, expected,
        "the two rows carry the primary and worktree checkout scopes"
    );

    assert_eq!(
        fixture.leases.release_session(a).expect("release A"),
        2,
        "the release drops both checkout leases"
    );
    assert_eq!(fixture.lease_rows(), 0);

    let d_primary = fixture.config_roots(
        d,
        fixture.workspace.clone(),
        fixture.primary.clone(),
        roots.clone(),
    );
    let d_worktree = fixture.config_roots(d, fixture.workspace.clone(), worktree.clone(), roots);
    let third = write(
        &d_primary,
        path_text(&fixture.primary.join("d.txt")),
        "delta",
    );
    assert!(
        !third.is_error,
        "D must write the main checkout immediately: {}",
        third.output
    );
    let fourth = write(&d_worktree, path_text(&worktree.join("e.txt")), "epsilon");
    assert!(
        !fourth.is_error,
        "D must write the worktree immediately: {}",
        fourth.output
    );
}
