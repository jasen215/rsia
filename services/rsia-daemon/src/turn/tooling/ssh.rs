//! Per-turn `ssh.exec` tooling construction.

use std::sync::Arc;

use rsia_core::context::turn_context::TurnContext;
use rsia_core::domain::WorkspaceRoot;
use rsia_core::host_ssh::resolve_ssh;
use rsia_core::tools::output::default_policy;
use rsia_core::tools::ssh::{
    SshExecPolicyHook, SshExecPreExecution, SshExecToolConfig, SshExecToolProvider,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};

use crate::turn::tooling_hooks::DaemonSshAuditSink;

use super::ToolingDeps;

/// The provider, policy hook, and precondition one turn shares.
pub(super) struct SshTooling {
    pub(super) provider: Arc<SshExecToolProvider>,
    pub(super) hook: SshExecPolicyHook,
    pub(super) precondition: SshExecPreExecution,
}

/// Freeze the deployment's SSH profiles and build the three adapters.
pub(super) fn build(
    deps: &ToolingDeps<'_>,
    context: &TurnContext,
    roots: &[WorkspaceRoot],
) -> SshTooling {
    let config = Arc::new(SshExecToolConfig {
        profiles: Arc::new(deps.deployment.ssh_profiles().unwrap_or_default()),
        ssh: resolve_ssh(),
        platform_supported: cfg!(unix),
        write_roots: roots.iter().map(|root| root.path.clone()).collect(),
        session_id: context.session_id(),
        audit: Arc::new(DaemonSshAuditSink {
            log: Arc::clone(deps.log),
        }),
        redaction: default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
    });
    SshTooling {
        provider: Arc::new(SshExecToolProvider::new(Arc::clone(&config))),
        hook: SshExecPolicyHook::from_config(Arc::clone(&config)),
        precondition: SshExecPreExecution::from_config(config),
    }
}
