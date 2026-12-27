#![allow(dead_code, unused_imports)]
//! External roots reach the `fs.*` provider through the dispatch seam
//! (spec 45.2 §3.5).
//!
//! `BuiltinDispatch` routes `fs.*` to `FsToolProvider::invoke_with_roots`; this
//! test drives that same seam with the real provider so an external read rule
//! reads its target and a write to a read-only root is refused.

use rsia_protocol::RootMode;
use std::path::Path;
use std::sync::Arc;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::{
    EffectiveRoots, PathAccess, PermissionEffect, PermissionMatcher, PermissionRule,
    PermissionScope, PermissionSnapshot, RuleAuthor, external_roots,
};
use rsia_core::tools::fs::{
    FS_READ_ID, FS_WRITE_ID, FsRoots, FsToolConfig, FsToolProvider, ReadRecord, ReadRecordStore,
    ReadStoreError, SinkError, WriteLease, WriteLocks,
};

use rsia_core::tools::output::default_policy;
use rsia_core::tools::policy::{PolicyClock, ToolDispatch};
use rsia_extension::tool::output::{RedactionMode, RedactionPolicy, SourceKind};
use rsia_extension::{CallCtx, CancelToken, Limits, SeamFuture, ToolCall, ToolId, ToolResult};
use rsia_protocol::{PermissionRuleId, SessionId, Timestamp, ToolCallId, WorkspaceId};
use serde_json::{Value, json};

/// A read-record store that remembers nothing.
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

/// A write lease that is always available.
struct FreeLease;

impl WriteLease for FreeLease {
    fn acquire(
        &self,
        _workspace: WorkspaceId,
        _checkout_root: Option<&str>,
        _session: SessionId,
    ) -> Result<(), rsia_core::tools::fs::LeaseError> {
        Ok(())
    }
}

/// A file-change sink that records nothing.
struct NoopSink;

impl rsia_core::tools::fs::FileChangeSink for NoopSink {
    fn file_changed(&self, _session: SessionId, _canonical_path: &str) -> Result<(), SinkError> {
        Ok(())
    }
}

/// The clock every fs record stamps.
struct FixedPolicyClock;

impl PolicyClock for FixedPolicyClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(1)
    }

    fn sleep_until(&self, _deadline: Timestamp) -> SeamFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Mirrors `BuiltinDispatch`'s `fs.*` arm: the provider runs with the roots the
/// gate computed for this invocation.
struct FsDispatch {
    fs: Arc<FsToolProvider>,
}

impl ToolDispatch for FsDispatch {
    fn invoke<'a>(
        &'a self,
        call: ToolCall,
        ctx: &'a CallCtx<'_>,
        roots: &'a EffectiveRoots,
    ) -> SeamFuture<'a, Result<ToolResult, rsia_extension::ToolError>> {
        if call.tool_id.as_str().starts_with("fs.") {
            return self.fs.invoke_with_roots(call, ctx, roots);
        }
        Box::pin(async { Err(rsia_extension::ToolError::ToolNotFound) })
    }
}

fn redaction() -> RedactionPolicy {
    default_policy(SourceKind::FileRead, RedactionMode::Mask)
}

fn allow_read(path: &Path) -> PermissionRule {
    PermissionRule {
        id: PermissionRuleId::new(),
        effect: PermissionEffect::Allow,
        matcher: PermissionMatcher::Path {
            path: path.to_path_buf(),
            access: PathAccess::Read,
        },
        scope: PermissionScope::Project,
        created_at: Timestamp::from_millis(1),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

fn call(id: &str, args: Value) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new(id).expect("a static tool id"),
        args,
    )
}

async fn run(
    dispatch: &FsDispatch,
    tool_id: &str,
    args: Value,
    roots: &EffectiveRoots,
) -> ToolResult {
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    dispatch
        .invoke(call(tool_id, args), &ctx, roots)
        .await
        .expect("the fs provider answers with a result")
}

#[tokio::test]
async fn an_external_read_rule_reads_and_a_read_only_root_refuses_a_write() {
    let temp = tempfile::tempdir().expect("a temporary directory");
    let workspace = temp.path().join("ws");
    let external = temp.path().join("ext");
    std::fs::create_dir_all(&workspace).expect("the workspace root");
    std::fs::create_dir_all(&external).expect("the external root");
    std::fs::write(external.join("a.txt"), b"hello external").expect("the external file");
    let external = std::fs::canonicalize(&external).expect("a canonical external root");
    let workspace = std::fs::canonicalize(&workspace).expect("a canonical workspace root");

    let roots = vec![WorkspaceRoot {
        path: workspace.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let snapshot = PermissionSnapshot {
        generation: 1,
        user: Vec::new(),
        project: vec![allow_read(&external)],
        errors: Vec::new(),
        warnings: Vec::new(),
    };
    let effective = EffectiveRoots {
        workspace: roots.clone(),
        external: external_roots(&snapshot, &roots),
        one_shot: Vec::new(),
    };
    assert_eq!(effective.external.len(), 1);
    assert_eq!(effective.external[0].mode, RootMode::Ro);

    let config = FsToolConfig {
        roots: FsRoots::new(roots),
        cwd: workspace,
        session_id: SessionId::new(),
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        store: Arc::new(EmptyStore),
        clock: Arc::new(FixedPolicyClock),
        redaction: redaction(),
        lease: Arc::new(FreeLease),
        notifier: Arc::new(NoopSink),
        write_locks: Arc::new(WriteLocks::new()),
        missing_baseline_is_stale: false,
        full_disk_read: false,
        external_read_audit: Arc::new(rsia_core::tools::fs::NoopExternalReadSink),
    };
    let dispatch = FsDispatch {
        fs: Arc::new(FsToolProvider::new(config)),
    };

    let read = run(
        &dispatch,
        FS_READ_ID,
        json!({ "path": external.join("a.txt").to_string_lossy() }),
        &effective,
    )
    .await;
    assert!(!read.is_error, "external read failed: {}", read.output);
    assert!(
        read.output.contains("hello external"),
        "the external content is returned: {}",
        read.output
    );

    let write = run(
        &dispatch,
        FS_WRITE_ID,
        json!({
            "path": external.join("new.txt").to_string_lossy(),
            "content": "nope",
        }),
        &effective,
    )
    .await;
    assert!(write.is_error, "a write to an Ro root must fail");
    let rendered: Value = serde_json::from_str(&write.output).expect("a structured failure");
    assert_eq!(rendered["error"]["code"], "forbidden");
    assert!(!external.join("new.txt").exists());
}
