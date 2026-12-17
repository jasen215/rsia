//! The fs tool bundle for one turn (spec 44.1 §3.2).

use std::path::Path;
use std::sync::Arc;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::tools::fs::{FsRoots, FsToolConfig, FsToolProvider, write::FsWritePolicyHook};
use rsia_core::tools::output::default_policy;
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_protocol::PromptRole;
use rsia_storage::SqliteReadRecordStore;

use crate::file_change::DaemonFileChangeSink;
use crate::workspace_lease::RootLease;

use super::tooling::ToolingDeps;
use super::tooling::policy::WriteAuthorizationGate;
use super::tooling_hooks::DaemonPolicyClock;

/// The inputs one turn's fs construction reads.
pub(super) struct FsSetup<'a> {
    pub(super) deps: &'a ToolingDeps<'a>,
    pub(super) context: &'a rsia_core::context::turn_context::TurnContext,
    pub(super) roots: &'a [WorkspaceRoot],
    pub(super) cwd: &'a Path,
    pub(super) role: PromptRole,
    pub(super) one_shot: &'a [rsia_core::permissions::OneShotRoot],
}

/// The fs pieces one turn keeps alive.
pub(super) struct BuiltFs {
    pub(super) provider: Arc<FsToolProvider>,
    pub(super) hook: FsWritePolicyHook,
    pub(super) authorization: WriteAuthorizationGate,
}

/// Builds the fs provider and its write hooks for `setup`.
pub(super) fn build(setup: FsSetup<'_>) -> BuiltFs {
    let FsSetup {
        deps,
        context,
        roots,
        cwd,
        role,
        one_shot,
    } = setup;
    let effective = rsia_core::permissions::EffectiveRoots {
        workspace: roots.to_vec(),
        ..Default::default()
    }
    .with_one_shot(one_shot);
    let config = FsToolConfig {
        roots: FsRoots::new_with_external(effective.workspace.clone(), &effective.mounts()),
        cwd: cwd.to_path_buf(),
        session_id: context.session_id(),
        workspace_id: context.workspace_id(),
        store: Arc::new(SqliteReadRecordStore::new(Arc::clone(deps.index))),
        clock: Arc::new(DaemonPolicyClock {
            clock: Arc::clone(&deps.clock),
        }),
        redaction: default_policy(SourceKind::FileRead, RedactionMode::Sentinel),
        lease: Arc::new(RootLease::new(Arc::clone(deps.leases), deps.lease_holder)),
        notifier: Arc::new(DaemonFileChangeSink::new(
            Arc::clone(deps.writer),
            Arc::clone(deps.log),
        )),
        write_locks: Arc::clone(deps.write_locks),
        missing_baseline_is_stale: role == PromptRole::Subagent,
    };
    let hook = FsWritePolicyHook::from_config(&config);
    let authorization = WriteAuthorizationGate::new(
        Arc::clone(deps.write_authorizations),
        context.session_id(),
        context.workspace_id(),
        context.workspace_generation(),
        context.workspace_trust(),
        context.local_operator(),
        context.permission_preset().to_owned(),
        config.roots.clone(),
        config.cwd.clone(),
    );
    BuiltFs {
        provider: Arc::new(FsToolProvider::new(config)),
        hook,
        authorization,
    }
}
