//! The daemon-held process session registry (spec 52.7 §3 rule 10).
//!
//! One registry lives for the whole daemon process, so a resident session can
//! outlive the turn that started it. Each turn only holds a
//! [`SessionManager`] view scoped to its own `SessionId`; dropping a turn's
//! view terminates nothing.

use std::collections::HashSet;
use std::sync::Arc;

use rsia_core::config::{DEFAULT_SESSION_BUFFER_BYTES, DEFAULT_SESSION_MAX_ACTIVE};
use rsia_core::tools::output::default_policy;
use rsia_core::tools::shell::session::{
    ResidentShutdown, SessionLimits, SessionManager, SessionRegistry,
};
use rsia_extension::tool::output::{RedactionMode, RedactionPolicy, SourceKind};
use rsia_protocol::SessionId;

use crate::log::DaemonLog;

/// The redaction policy every process-session buffer uses (spec 46, spec 52.1
/// D5).
#[must_use]
pub fn session_redaction_policy() -> RedactionPolicy {
    default_policy(SourceKind::Terminal, RedactionMode::Sentinel)
}

/// The daemon's one process session registry (spec 52.7 §3 rule 10).
pub struct DaemonShellSessions {
    registry: Arc<SessionRegistry>,
    notices: Option<Arc<super::DaemonSessionNotices>>,
}

impl DaemonShellSessions {
    /// Wraps the registry the daemon starts with and its notice path.
    #[must_use]
    pub fn from_registry(
        registry: Arc<SessionRegistry>,
        notices: Option<Arc<super::DaemonSessionNotices>>,
    ) -> Self {
        Self { registry, notices }
    }

    /// A standalone registry with the daemon defaults, for tests and callers
    /// that build one turn's tooling without the daemon.
    #[must_use]
    pub fn detached() -> Self {
        Self::from_registry(
            Arc::new(SessionRegistry::new(
                SessionLimits {
                    max_active: DEFAULT_SESSION_MAX_ACTIVE as usize,
                    buffer_bytes: DEFAULT_SESSION_BUFFER_BYTES as usize,
                },
                session_redaction_policy(),
                None,
            )),
            None,
        )
    }

    /// The shared registry behind every turn's view.
    #[must_use]
    pub fn registry(&self) -> &Arc<SessionRegistry> {
        &self.registry
    }

    /// The completion notice path, when the daemon host wired one.
    #[must_use]
    pub fn notices(&self) -> Option<&Arc<super::DaemonSessionNotices>> {
        self.notices.as_ref()
    }

    /// The view one Session's turn uses (spec 52.7 §3 rule 10).
    #[must_use]
    pub fn scope(self: &Arc<Self>, owner: SessionId) -> Arc<SessionManager> {
        self.registry.scope(owner)
    }

    /// Stops the persist records that are not in memory and writes one
    /// `shell.session.estop_persist` line per attempted record (spec 52.10 §3
    /// rule 9).
    pub async fn estop_records(&self, owners: Option<&HashSet<SessionId>>, log: &DaemonLog) {
        for (id, group_kill) in self.registry.estop_persist_records(owners).await {
            let group_kill =
                group_kill.map_or_else(|| "none".to_owned(), |kill| kill.as_str().to_owned());
            log.line(&format!(
                "shell.session.estop_persist session={id} group_kill={group_kill}"
            ));
        }
    }

    /// Terminates resident sessions for a system-wide stop and writes one
    /// `shell.session.<tag>` line per attempted session (spec 52.7 §3 rule
    /// 5).
    pub async fn shutdown_resident(
        &self,
        shutdown: ResidentShutdown,
        owners: Option<&HashSet<SessionId>>,
        log: &DaemonLog,
    ) {
        for (id, group_kill) in self.registry.shutdown_resident(shutdown, owners).await {
            let group_kill =
                group_kill.map_or_else(|| "none".to_owned(), |kill| kill.as_str().to_owned());
            log.line(&format!(
                "shell.session.{} session={id} group_kill={group_kill}",
                shutdown.log_tag()
            ));
        }
    }
}
