//! One proxy per session, with an audit line for each lifecycle edge
//! (spec 139.1).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rsia_core::sandbox::proxy::SessionProxy;
use rsia_core::sandbox::{
    BackendPreference, NetworkPolicy, SandboxAuditEvent, SandboxAuditKind, SandboxAuditSink,
    SandboxBackend,
};
use rsia_extension::ProxyEndpoint;
use rsia_protocol::{CronJobId, SessionId, Timestamp};

use super::approval::NetworkApprover;
use super::engine::{
    NetworkGrantLedger, ProxyServer, ProxyStartError, cron_socket_path, session_socket_path,
};
use crate::permissions::PermissionService;
use crate::sync::lock;

/// Every proxy, keyed by the principal that owns it.
/// Who owns one proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyOwner {
    /// A session turn.
    Session(SessionId),
    /// A cron shell job, which has no session.
    Cron(CronJobId),
}

impl ProxyOwner {
    /// The session the audit event names, when there is one.
    #[must_use]
    pub const fn session(self) -> Option<SessionId> {
        match self {
            Self::Session(session) => Some(session),
            Self::Cron(_) => None,
        }
    }
}

pub struct SandboxProxyRegistry {
    audit: Arc<dyn SandboxAuditSink>,
    /// The session grant ledger every session proxy reads and writes
    /// (spec 342 C3).
    permissions: Arc<PermissionService>,
    servers: Mutex<HashMap<ProxyOwner, Arc<ProxyHandle>>>,
    socket_root: Option<PathBuf>,
}

impl SandboxProxyRegistry {
    /// An empty registry that writes lifecycle events to `audit` and hands
    /// each session proxy a handle on `permissions`.
    #[must_use]
    pub fn new(audit: Arc<dyn SandboxAuditSink>, permissions: Arc<PermissionService>) -> Self {
        Self {
            audit,
            permissions,
            servers: Mutex::new(HashMap::new()),
            socket_root: None,
        }
    }

    /// Bind each session's unix socket under `root`.
    ///
    /// Without a root the proxies serve TCP only, which is every macOS host and
    /// any Linux host that never bridges bubblewrap.
    #[must_use]
    pub fn with_socket_root(mut self, root: PathBuf) -> Self {
        self.socket_root = Some(root);
        self
    }

    /// Return the session's proxy, starting it the first time.
    ///
    /// The proxy reads and writes the network session grants of
    /// `approval_root`, which is the session itself on a root turn and the
    /// delegation root on a subagent job (spec 342 C3, D7).
    ///
    /// The policy snapshot is the one the proxy started with; a later call
    /// does not replace it. That is deliberate: a policy change is a cold
    /// path, so the daemon restarts and rebuilds the registry rather than
    /// hot-swapping a running proxy under an execution.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyStartError`] when the first start fails. The detail is
    /// the fixed `proxy_unavailable` so callers fail the tool call closed
    /// without leaking a socket error to the model.
    pub fn ensure(
        &self,
        session: SessionId,
        approval_root: SessionId,
        policy: &NetworkPolicy,
    ) -> Result<Arc<ProxyHandle>, ProxyStartError> {
        let ledger = NetworkGrantLedger::new(Arc::clone(&self.permissions), approval_root);
        self.ensure_owner(ProxyOwner::Session(session), Some(ledger), policy)
    }

    /// Return the cron proxy, starting it the first time.
    ///
    /// A cron proxy has no approver: an unattended tick cannot answer a
    /// prompt, so an `ask` policy has to be pre-authorised in the global
    /// table. It also carries no grant ledger handle, because a cron job has
    /// no session and no approval root, so a network grant never releases a
    /// cron connection (spec 342 C3). Its lifecycle is shared by every shell
    /// run, because the policy itself is a cold path.
    ///
    /// # Errors
    ///
    /// Same as [`Self::ensure`].
    pub fn ensure_cron(
        &self,
        job: CronJobId,
        policy: &NetworkPolicy,
    ) -> Result<Arc<ProxyHandle>, ProxyStartError> {
        self.ensure_owner(ProxyOwner::Cron(job), None, policy)
    }

    fn ensure_owner(
        &self,
        owner: ProxyOwner,
        ledger: Option<NetworkGrantLedger>,
        policy: &NetworkPolicy,
    ) -> Result<Arc<ProxyHandle>, ProxyStartError> {
        let mut servers = lock(&self.servers);
        if let Some(handle) = servers.get(&owner) {
            return Ok(Arc::clone(handle));
        }
        let socket = self.owner_socket(owner);
        let server =
            ProxyServer::start_with_socket(policy, socket.as_deref(), ledger).map_err(|_| {
                ProxyStartError {
                    detail: "proxy_unavailable".to_owned(),
                }
            })?;
        let handle = Arc::new(ProxyHandle {
            owner,
            server,
            audit: Arc::clone(&self.audit),
            stopped: AtomicBool::new(false),
        });
        handle.record(SandboxAuditKind::NetworkProxyStarted);
        servers.insert(owner, Arc::clone(&handle));
        Ok(handle)
    }

    /// The socket path for `owner`, or `None` when this registry binds none.
    ///
    /// A directory that cannot be created is not fatal: the proxy still serves
    /// TCP, and the absent socket makes the probe skip the bridge.
    fn owner_socket(&self, owner: ProxyOwner) -> Option<PathBuf> {
        let root: &Path = self.socket_root.as_deref()?;
        let path = match owner {
            ProxyOwner::Session(session) => session_socket_path(root, session),
            ProxyOwner::Cron(job) => cron_socket_path(root, job),
        };
        match path {
            Ok(path) => Some(path),
            Err(error) => {
                tracing::warn!(
                    root = %root.display(),
                    %error,
                    "the proxy socket directory could not be created"
                );
                None
            }
        }
    }

    /// The session's running proxy, if one was started.
    #[must_use]
    pub fn get(&self, session: SessionId) -> Option<Arc<ProxyHandle>> {
        lock(&self.servers)
            .get(&ProxyOwner::Session(session))
            .cloned()
    }

    /// The cron proxy, if one was started.
    #[must_use]
    pub fn get_cron(&self, job: CronJobId) -> Option<Arc<ProxyHandle>> {
        lock(&self.servers).get(&ProxyOwner::Cron(job)).cloned()
    }

    /// Stop and forget one session's proxy. Idempotent.
    pub fn stop(&self, session: SessionId) {
        self.stop_owner(ProxyOwner::Session(session));
    }

    /// Stop and forget the cron proxy. Idempotent.
    pub fn stop_cron(&self, job: CronJobId) {
        self.stop_owner(ProxyOwner::Cron(job));
    }

    fn stop_owner(&self, owner: ProxyOwner) {
        let handle = lock(&self.servers).remove(&owner);
        if let Some(handle) = handle {
            handle.shutdown();
        }
    }

    /// Stop every proxy. Used by the daemon shutdown path.
    pub fn stop_all(&self) {
        let handles: Vec<_> = lock(&self.servers)
            .drain()
            .map(|(_, handle)| handle)
            .collect();
        for handle in handles {
            handle.shutdown();
        }
    }

    /// Whether any session proxy is still accepting connections.
    #[must_use]
    pub fn any_listening(&self) -> bool {
        lock(&self.servers)
            .values()
            .any(|handle| handle.is_listening())
    }
}

/// A started session proxy plus the audit line that ends its life.
pub struct ProxyHandle {
    owner: ProxyOwner,
    server: ProxyServer,
    audit: Arc<dyn SandboxAuditSink>,
    stopped: AtomicBool,
}

impl ProxyHandle {
    /// The unix socket this session's proxy bound, when it bound one.
    #[must_use]
    pub fn bridge_socket(&self) -> Option<PathBuf> {
        self.server.socket_path().map(Path::to_path_buf)
    }

    /// Stop the proxy and record the stop once.
    pub fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        self.server.shutdown();
        self.record(SandboxAuditKind::NetworkProxyStopped);
    }

    fn record(&self, kind: SandboxAuditKind) {
        self.audit.record(SandboxAuditEvent {
            kind,
            requested: BackendPreference::Auto,
            selected: SandboxBackend::None,
            reasons: Vec::new(),
            turn_id: None,
            session_id: self.owner.session(),
            profile: None,
        });
    }

    /// Install the approver a later allowlist miss asks, returning a guard
    /// that clears it when the turn ends.
    pub fn install_approver(
        self: &Arc<Self>,
        approver: Arc<dyn NetworkApprover>,
    ) -> NetworkApproverGuard {
        self.server.install_approver(Arc::clone(&approver));
        NetworkApproverGuard {
            handle: Arc::clone(self),
            approver,
        }
    }

    /// Clear `approver` if it is still the installed one.
    pub fn clear_approver(&self, approver: &Arc<dyn NetworkApprover>) {
        self.server.clear_approver(approver);
    }

    /// Whether any approver is installed.
    #[must_use]
    pub fn has_approver(&self) -> bool {
        self.server.has_approver()
    }
}

/// Clears the turn's approver when the turn's tooling is dropped.
pub struct NetworkApproverGuard {
    handle: Arc<ProxyHandle>,
    approver: Arc<dyn NetworkApprover>,
}

impl Drop for NetworkApproverGuard {
    fn drop(&mut self) {
        self.handle.clear_approver(&self.approver);
    }
}

impl SessionProxy for ProxyHandle {
    fn endpoint(&self) -> ProxyEndpoint {
        self.server.endpoint()
    }

    fn is_listening(&self) -> bool {
        self.server.is_listening()
    }

    fn denials_since(&self, since: Timestamp) -> Vec<rsia_core::sandbox::proxy::ProxyDenial> {
        self.server.denials_since(since)
    }

    fn bridge_socket(&self) -> Option<PathBuf> {
        self.server.socket_path().map(Path::to_path_buf)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rsia_core::sandbox::{NetworkPolicy, NoopAudit};
    use rsia_protocol::SessionId;

    use super::SandboxProxyRegistry;
    use crate::permissions::PermissionService;

    #[tokio::test]
    async fn a_second_ensure_returns_the_running_proxy() {
        let registry = SandboxProxyRegistry::new(
            Arc::new(NoopAudit),
            Arc::new(PermissionService::for_test(
                std::env::temp_dir().join("rsia-test-permissions"),
                std::env::temp_dir().join("rsia-test-projects"),
            )),
        );
        let session = SessionId::new();
        let first = registry
            .ensure(
                session,
                session,
                &NetworkPolicy {
                    allow: vec!["first.example.com".to_owned()],
                    ..NetworkPolicy::default()
                },
            )
            .unwrap();
        let second = registry
            .ensure(
                session,
                session,
                &NetworkPolicy {
                    allow: vec!["second.example.com".to_owned()],
                    ..NetworkPolicy::default()
                },
            )
            .unwrap();
        assert!(
            Arc::ptr_eq(&first, &second),
            "a running proxy keeps the policy it started with (spec 167 AC-7)"
        );
        registry.stop(session);
    }
}
