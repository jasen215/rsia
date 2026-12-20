//! Rebuilding a turn's sandbox when an invocation mounts external roots.

use std::sync::Arc;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::ExternalRoot;
use rsia_core::sandbox::proxy::SessionProxy;
use rsia_core::sandbox::writable::EffectiveWritableRoots;
use rsia_core::sandbox::{
    HandleProtected, SandboxAuditSink, SandboxService, SandboxSession, diagnose,
};
use rsia_core::tools::shell::{
    CommandExecutor, ExecutorAudit, SandboxExecutor, SandboxRebinder, ShellError,
};
use rsia_extension::SeamFuture;
use rsia_protocol::SandboxMode;

use crate::log::DaemonLog;
use crate::turn::tooling_hooks::DaemonSandboxAudit;

/// Rebuilds the turn's sandbox when an invocation mounts external roots.
///
/// The probed report is reused and no self-test runs again. A rebuild failure
/// is reported as `ShellError::SandboxUnavailable`, so the shell fails closed
/// instead of running under a sandbox that does not grant the mount.
pub(super) struct DaemonSandboxRebinder {
    pub(super) service: Arc<SandboxService>,
    pub(super) session: Option<SandboxSession>,
    pub(super) mode: SandboxMode,
    pub(super) audit: Arc<DaemonSandboxAudit>,
    pub(super) context: ExecutorAudit,
    pub(super) log: Arc<DaemonLog>,
    pub(super) proxy: Option<Arc<dyn SessionProxy>>,
    pub(super) protected: Option<HandleProtected>,
}

impl SandboxRebinder for DaemonSandboxRebinder {
    fn rebind<'a>(
        &'a self,
        workspace_roots: &'a [WorkspaceRoot],
        external: &'a [ExternalRoot],
        writable: &'a EffectiveWritableRoots,
    ) -> SeamFuture<'a, Result<Option<Arc<dyn CommandExecutor>>, ShellError>> {
        Box::pin(async move {
            let Some(session) = &self.session else {
                return Err(ShellError::SandboxUnavailable {
                    diagnosis: diagnose(None, self.service.config(), self.mode),
                });
            };
            let rebound = match self.service.rebind_with_writable(
                session,
                workspace_roots,
                external,
                self.mode,
                self.protected.clone(),
                writable,
            ) {
                Ok(rebound) => rebound,
                Err(error) => {
                    self.log.line(&format!(
                        "turn.sandbox_unavailable reason=rebind_failed error={error}"
                    ));
                    return Err(ShellError::SandboxUnavailable {
                        diagnosis: diagnose(
                            Some(session.report.as_ref()),
                            self.service.config(),
                            self.mode,
                        ),
                    });
                }
            };
            let built = SandboxExecutor::new(
                Arc::clone(&rebound.report),
                self.service.config(),
                self.mode,
                rebound.sandbox.clone(),
                Arc::clone(&self.audit) as Arc<dyn SandboxAuditSink>,
                self.context.clone(),
            );
            let built = match (built, self.proxy.as_ref()) {
                (Ok(executor), Some(proxy)) => Ok(executor.with_proxy(Arc::clone(proxy))),
                (Ok(executor), None) => Ok(executor),
                (Err(error), _) => Err(error),
            };
            match built {
                Ok(executor) => Ok(Some(Arc::new(executor) as Arc<dyn CommandExecutor>)),
                Err(error) => {
                    self.log.line(&format!(
                        "turn.sandbox_unavailable reason=rebound_executor_refused error={error:?}"
                    ));
                    Err(ShellError::SandboxUnavailable {
                        diagnosis: diagnose(
                            Some(rebound.report.as_ref()),
                            self.service.config(),
                            self.mode,
                        ),
                    })
                }
            }
        })
    }
}
