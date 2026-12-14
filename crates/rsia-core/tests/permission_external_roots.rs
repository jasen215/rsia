//! External root selection and mounting (spec 45.2 §3.5).
//!
//! Every logical test path is mapped into one canonical temporary directory so
//! the assertions keep the spec's `/data`-style names without writing outside
//! the test sandbox.

mod support;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::{
    EffectiveRoots, ExternalRoot, OneShotRoot, PathAccess, PermissionEffect, PermissionMatcher,
    PermissionRule, PermissionScope, PermissionSnapshot, RuleAuthor, external_roots,
};
use rsia_core::process::lifecycle::GroupKill;
use rsia_core::tools::fs::{FsError, FsRoots};
use rsia_core::tools::shell::{
    CapturedStream, CommandCapture, CommandExecutor, CommandPolicy, ExecRequest, ExecutionBackend,
    PathChecker, SandboxRebinder, ShellAuditEvent, ShellAuditSink, ShellError, ShellToolConfig,
    ShellToolProvider,
};
use rsia_extension::{CallCtx, CancelToken, Limits, SeamFuture, ToolCall, ToolError, ToolId};
use rsia_protocol::{PermissionRuleId, RootMode, Timestamp, ToolCallId};
use serde_json::json;
use support::block_on_poll_once;
use support::shell::redaction;

fn root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let dir = tempfile::tempdir().expect("a temporary test directory");
        let path = std::fs::canonicalize(dir.path()).expect("a canonical temporary directory");
        // The fixture lives for the whole test binary.
        std::mem::forget(dir);
        path
    })
}

fn logical(path: &str) -> PathBuf {
    root().join(path.trim_start_matches('/'))
}

fn ensure_dir(path: &Path) -> PathBuf {
    std::fs::create_dir_all(path).expect("a test directory");
    std::fs::canonicalize(path).expect("a canonical test directory")
}

fn ensure_file(path: &Path) -> PathBuf {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("a test parent directory");
    }
    if !path.is_file() {
        std::fs::write(path, b"fixture").expect("a test file");
    }
    std::fs::canonicalize(path).expect("a canonical test file")
}

fn allow_path(path: &Path, access: PathAccess) -> PermissionRule {
    PermissionRule {
        id: PermissionRuleId::new(),
        effect: PermissionEffect::Allow,
        matcher: PermissionMatcher::Path {
            path: path.to_path_buf(),
            access,
        },
        scope: PermissionScope::Project,
        created_at: Timestamp::from_millis(1),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

fn snapshot_with(rules: &[PermissionRule]) -> PermissionSnapshot {
    PermissionSnapshot {
        generation: 1,
        user: Vec::new(),
        project: rules.to_vec(),
        errors: Vec::new(),
        warnings: Vec::new(),
    }
}

#[test]
fn a_read_rule_becomes_an_ro_root_and_a_write_rule_an_rw_root() {
    let data = ensure_dir(&logical("/data"));
    let out = ensure_dir(&logical("/out"));
    let read = allow_path(&data, PathAccess::Read);
    let write = allow_path(&out, PathAccess::Write);
    let roots = external_roots(&snapshot_with(&[read.clone(), write.clone()]), &[]);
    assert_eq!(roots.len(), 2);
    assert_eq!(
        roots[0],
        ExternalRoot {
            path: data,
            mode: RootMode::Ro,
            rule_id: read.id,
        }
    );
    assert_eq!(
        roots[1],
        ExternalRoot {
            path: out,
            mode: RootMode::Rw,
            rule_id: write.id,
        }
    );
}

#[test]
fn an_expired_allow_rule_grants_no_root() {
    let data = ensure_dir(&logical("/expired-data"));
    let mut read = allow_path(&data, PathAccess::Read);
    read.expires_at = Some(Timestamp::from_millis(1));
    assert!(
        external_roots(&snapshot_with(&[read]), &[]).is_empty(),
        "an expired rule must not mount its path"
    );
}

#[test]
fn a_parent_write_rule_and_a_child_read_rule_keep_both_modes() {
    let data = ensure_dir(&logical("/nested-data"));
    let secret = ensure_dir(&data.join("secret"));
    ensure_file(&secret.join("x"));
    ensure_file(&data.join("new.txt"));
    let write = allow_path(&data, PathAccess::Write);
    let read = allow_path(&secret, PathAccess::Read);
    let roots = external_roots(&snapshot_with(&[write, read]), &[]);
    assert_eq!(roots.len(), 2);
    assert_eq!(roots[0].mode, RootMode::Rw);
    assert_eq!(roots[1].mode, RootMode::Ro);

    let fs_roots = FsRoots::new_with_external(Vec::new(), &roots);
    assert_eq!(
        fs_roots
            .resolve(&data, "secret/x")
            .expect("the child root is readable")
            .canonical,
        secret.join("x")
    );
    assert_eq!(
        fs_roots
            .resolve(&data, "new.txt")
            .expect("the parent root is readable")
            .canonical,
        data.join("new.txt")
    );
    assert!(matches!(
        fs_roots.resolve_write(&data, "secret/new.txt"),
        Err(FsError::Forbidden { .. })
    ));
    assert!(
        fs_roots.resolve_write(&data, "new.txt").is_ok(),
        "the parent write root stays writable"
    );
}

#[test]
fn a_workspace_root_is_never_upgraded_by_an_external_write_rule() {
    let workspace = ensure_dir(&logical("/ws"));
    let data = ensure_dir(&workspace.join("data"));
    let rule = allow_path(&data, PathAccess::Write);
    let roots = vec![WorkspaceRoot {
        path: workspace.clone(),
        mode: RootMode::Ro,
        primary: true,
    }];
    assert!(
        external_roots(&snapshot_with(&[rule]), &roots).is_empty(),
        "a rule inside a workspace root is not an external root"
    );

    let fs_roots = FsRoots::new_with_external(roots, &[]);
    ensure_file(&data.join("x"));
    assert!(fs_roots.resolve(&workspace, "data/x").is_ok());
    assert!(matches!(
        fs_roots.resolve_write(&workspace, "data/x"),
        Err(FsError::Forbidden { .. })
    ));
}

#[test]
fn a_one_shot_root_lives_for_exactly_one_invocation() {
    let roots = EffectiveRoots::default().with_one_shot(&[OneShotRoot {
        path: "/tmp/x".into(),
        mode: RootMode::Ro,
    }]);
    assert_eq!(roots.one_shot.len(), 1);
    assert!(EffectiveRoots::default().one_shot.is_empty());
    assert_eq!(
        EffectiveRoots::default()
            .with_one_shot(&roots.one_shot)
            .one_shot
            .len(),
        1
    );
}

#[test]
fn an_external_read_only_root_does_not_block_a_nested_writable_workspace_root() {
    let temp = tempfile::tempdir().expect("a temporary directory");
    let data = ensure_dir(&temp.path().join("data"));
    let workspace = ensure_dir(&data.join("ws"));
    ensure_file(&data.join("y"));
    let external = ExternalRoot {
        path: data.clone(),
        mode: RootMode::Ro,
        rule_id: PermissionRuleId::new(),
    };
    let policy = CommandPolicy::new(vec![workspace.clone()], vec![workspace.clone()], Vec::new())
        .with_external(std::slice::from_ref(&external));
    let checker = PathChecker::new(&policy);
    assert!(
        checker.check_write("x", &workspace).is_ok(),
        "the nested writable workspace root keeps its write grant"
    );
    assert!(
        checker.check_write("y", &data).is_ok(),
        "the external read-only parent is the rule layer's decision"
    );
    assert!(checker.check_read("y", &data).is_ok());

    // The boundary itself is observable through the filesystem resolver: the
    // nested workspace stays writable while the external Ro parent refuses.
    let fs_roots = FsRoots::new_with_external(
        vec![WorkspaceRoot {
            path: workspace.clone(),
            mode: RootMode::Rw,
            primary: true,
        }],
        &[external],
    );
    assert!(
        fs_roots.resolve_write(&workspace, "x").is_ok(),
        "the nested writable workspace root keeps its write grant"
    );
    assert!(
        matches!(
            fs_roots.resolve_write(&data, "y"),
            Err(FsError::Forbidden { .. })
        ),
        "the external read-only boundary refuses the write"
    );
    assert!(
        fs_roots.resolve(&data, "y").is_ok(),
        "the external read-only parent stays readable"
    );
}

/// An executor that records every execution.
#[derive(Default)]
struct CountingExecutor {
    calls: AtomicUsize,
}

impl CommandExecutor for CountingExecutor {
    fn execute(
        &self,
        _request: ExecRequest,
        _cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, ShellError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(CommandCapture {
                status: 0,
                timed_out: false,
                duration_ms: 0,
                stdout: CapturedStream::from_bounded(Vec::new(), 1),
                stderr: CapturedStream::from_bounded(Vec::new(), 1),
                denied: false,
                denial_reason: None,
                denied_hosts: Vec::new(),
                backend: ExecutionBackend::Process,
                started: true,
                group_kill: GroupKill::Ok,
            })
        })
    }
}

/// A rebinder that cannot build a sandbox.
struct FailingRebinder;

impl SandboxRebinder for FailingRebinder {
    fn rebind<'a>(
        &'a self,
        _workspace_roots: &'a [WorkspaceRoot],
        _external: &'a [ExternalRoot],
    ) -> SeamFuture<'a, Result<Option<Arc<dyn CommandExecutor>>, ShellError>> {
        Box::pin(async {
            Err(ShellError::SandboxUnavailable {
                diagnosis: rsia_core::sandbox::diagnose(
                    None,
                    &rsia_core::sandbox::SandboxConfig::default(),
                    rsia_protocol::SandboxMode::WorkspaceWrite,
                ),
            })
        })
    }
}

/// An audit sink that records nothing.
struct NoopAudit;

impl ShellAuditSink for NoopAudit {
    fn record(&self, _event: ShellAuditEvent) {}
}

#[test]
fn a_one_shot_mount_that_the_backend_cannot_build_fails_closed() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let cwd = std::fs::canonicalize(dir.path()).expect("a canonical cwd");
    let executor = Arc::new(CountingExecutor::default());
    let provider = ShellToolProvider::new(ShellToolConfig {
        policy: CommandPolicy::new(vec![cwd.clone()], vec![], vec![]),
        cwd,
        executor: executor.clone(),
        audit: Arc::new(NoopAudit),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(FailingRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
    });
    let roots = EffectiveRoots::default().with_one_shot(&[OneShotRoot {
        path: dir.path().to_path_buf(),
        mode: RootMode::Rw,
    }]);
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("shell.exec").expect("a static tool id"),
        json!({"argv": ["echo", "ok"]}),
    );
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let result = block_on_poll_once(provider.invoke_with_roots(call, &ctx, &roots));
    assert!(matches!(result, Err(ToolError::SandboxUnavailable)));
    assert_eq!(
        executor.calls.load(Ordering::SeqCst),
        0,
        "a failed rebind must not dispatch"
    );
}
