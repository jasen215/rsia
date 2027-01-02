//! The read-only method handlers plus `client.capabilities`.
//!
//! These are the only methods the skeleton serves. They read process state and
//! the single `estop` row and never write anything, so a request can fail
//! without leaving a trace.

use std::sync::Arc;

use rsia_core::host_ssh::{capability_view, resolve_ssh};
use rsia_core::memory::{memory_slice, snapshot_tokens};
use rsia_core::sandbox::proxy::SessionProxy;
use rsia_core::sandbox::status::{PROCESS_DEFAULT_POLICY, SESSION_POLICY_SNAPSHOT, insert_reason};
use rsia_core::security::{EVALUATOR_VERSION, SnapshotError, v1_surface_reports};
use rsia_core::turn::{Clock, SystemClock};
use rsia_protocol::methods::params::{Params, validate_params};
use rsia_protocol::methods::views::{
    HostCapabilityState, PolicyNarrowingReasonView, SecurityPolicyView,
};
use rsia_protocol::security::SecuritySubject;
use rsia_protocol::{
    Ack, Capability, ClientCapabilitiesParams, DaemonHealthView, DomainError, ErrorCode,
    ErrorObject, LogSource, NetworkEgressView, NetworkProxyStatusView, RootMode, SandboxStatusView,
    SecurityStatusParams, WorkspaceListError, WorkspaceListFile, daemon_capabilities,
};
use rsia_storage::LogRecord;
use rsia_storage::registry::{Registry, RegistryError};
use serde::Serialize;
use serde_json::Value;

use crate::approval::ApprovalHub;
use crate::log::DaemonLog;
use crate::memory::MemoryStore;
use crate::router::{ConnectionContext, DaemonShared, Handler, HandlerFuture, RequestMeta};

/// A registry dependency a handler family may not have.
pub(crate) type RegistryHandle = Option<Arc<dyn Registry>>;

/// Resolve a registry dependency, or report `NotImplemented`.
pub(crate) fn registry(handle: &RegistryHandle) -> Result<Arc<dyn Registry>, ErrorObject> {
    handle.clone().ok_or_else(not_implemented)
}

/// The fallback for a method whose process dependency is absent.
pub(crate) fn not_implemented() -> ErrorObject {
    ErrorObject::from_code(
        ErrorCode::NotImplemented,
        ErrorCode::NotImplemented.default_message(),
    )
}

/// Translate a registry failure onto the frozen error codes.
pub(crate) fn wire(error: RegistryError) -> ErrorObject {
    ErrorObject::from(DomainError::from(error))
}

/// Decode a body the router already canonicalized.
pub(crate) fn decode_params<T: Params>(value: Value) -> Result<T, ErrorObject> {
    validate_params::<T>(&value).map_err(ErrorObject::from)
}

#[cfg(test)]
mod parameter_diagnostic_tests {
    use super::decode_params;
    use rsia_protocol::WorkspaceAddParams;
    use serde_json::json;

    #[test]
    fn missing_path_names_field_reason_and_detail() {
        let error = decode_params::<WorkspaceAddParams>(json!({})).unwrap_err();
        assert_eq!(error.code, rsia_protocol::ErrorCode::InvalidParams.number());
        assert_eq!(error.data.as_ref().unwrap()["details"]["field"], "path");
        assert_eq!(
            error.data.as_ref().unwrap()["details"]["reason"],
            "missing_field"
        );
        assert!(error.data.as_ref().unwrap()["details"]["detail"].is_string());
    }

    #[test]
    fn unknown_field_is_named_instead_of_ignored() {
        let error =
            decode_params::<WorkspaceAddParams>(json!({"path":"/x","bogus":1})).unwrap_err();
        assert_eq!(error.data.as_ref().unwrap()["details"]["field"], "bogus");
        assert_eq!(
            error.data.as_ref().unwrap()["details"]["reason"],
            "unknown_field"
        );
    }
}

/// Encode a handler result.
pub(crate) fn encode<T: Serialize>(value: T) -> Result<Value, ErrorObject> {
    serde_json::to_value(value).map_err(|_| opaque_internal())
}

/// The opaque internal error the wire carries.
pub(crate) fn opaque_internal() -> ErrorObject {
    ErrorObject::from_code(
        ErrorCode::InternalError,
        ErrorCode::InternalError.default_message(),
    )
}

/// `daemon.health`: the protocol version and the monotonic uptime.
pub struct HealthHandler {
    shared: Arc<DaemonShared>,
}

impl HealthHandler {
    /// A handler reading the given process state.
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        Self { shared }
    }
}

impl Handler for HealthHandler {
    fn handle<'a>(
        &'a self,
        _params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let uptime_ms =
                u64::try_from(self.shared.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            // The scan touches the disk once per listed workspace, so it runs on
            // the blocking pool rather than a runtime worker; a large data root
            // must not stall an unrelated request behind a liveness probe.
            let shared = Arc::clone(&self.shared);
            let over = tokio::task::spawn_blocking(move || workspace_memory_over_budget(&shared))
                .await
                .unwrap_or_else(|error| {
                    self.shared
                        .log
                        .warn(&format!("workspace_memory_scan_failed error={error}"));
                    Vec::new()
                });
            let view = DaemonHealthView {
                protocol_version: self.shared.protocol_version.to_string(),
                uptime_ms,
                workspace_memory_over_budget: over,
            };
            serde_json::to_value(view)
                .map_err(|error| internal(&self.shared.log, "daemon.health encode", error))
        })
    }
}

/// Fill the live listening flag into a proxy view without losing its bridge
/// facts.
///
/// The probe wrote the bridge facts; only the daemon knows whether a session
/// proxy is listening right now. Overwriting the whole view would drop a
/// `ready` bridge from the status the model reads.
pub(crate) fn merge_network_proxy(view: &mut SandboxStatusView, listening: bool) {
    let existing = view.network_proxy.take();
    view.network_proxy = Some(match existing {
        Some(mut proxy) => {
            proxy.listening = listening;
            proxy
        }
        None => NetworkProxyStatusView {
            listening,
            bridge: None,
        },
    });
}

/// The sandbox view the calling connection should see.
///
/// An attached session shows the policy snapshotted when it was created; an
/// unattached connection, or one whose session never wrote a snapshot, shows
/// the process default. A snapshot read that fails is logged and reported as no
/// view at all: falling back to the process default would misdescribe the
/// session the caller is actually on.
fn sandbox_view(shared: &DaemonShared, conn: &ConnectionContext) -> Option<SandboxStatusView> {
    let registry = shared.registry.as_deref();
    let Some(session) = conn.active_session() else {
        return global_sandbox_view(shared);
    };
    let Some(registry) = registry else {
        return global_sandbox_view(shared);
    };
    match registry.session_sandbox(session) {
        Ok(Some(config)) => {
            let mut view = shared.sandbox.for_config(&config).session_status_view();
            insert_reason(&mut view, SESSION_POLICY_SNAPSHOT);
            if view.network_egress == Some(NetworkEgressView::Proxy) {
                let listening = shared
                    .sandbox_proxy
                    .get(session)
                    .is_some_and(|handle| handle.is_listening());
                merge_network_proxy(&mut view, listening);
            }
            Some(view)
        }
        Ok(None) => global_sandbox_view(shared),
        Err(error) => {
            shared.log.warn(&format!(
                "security.status sandbox snapshot failed session={session}: {error}"
            ));
            None
        }
    }
}

/// The process-wide sandbox view, marked when sessions inherit it.
///
/// The marker is added only when a snapshot source is installed: without one no
/// session can hold a policy of its own, so the default is not a choice other
/// sessions diverge from.
fn global_sandbox_view(shared: &DaemonShared) -> Option<SandboxStatusView> {
    let mut view = shared.sandbox.status_view();
    if let Some(view) = view.as_mut() {
        if view.network_egress == Some(NetworkEgressView::Proxy) {
            merge_network_proxy(view, shared.sandbox_proxy.any_listening());
        }
        if shared
            .registry
            .as_deref()
            .is_some_and(Registry::has_sandbox_source)
        {
            insert_reason(view, PROCESS_DEFAULT_POLICY);
        }
    }
    view
}

/// Which backend serves `conn` (spec 268 §8).
///
/// A local operator sees the host backend. A channel connection sees the
/// process sandbox the probe selected; it never claims host isolation.
fn execution_view(
    shared: &DaemonShared,
    conn: &ConnectionContext,
) -> rsia_protocol::methods::views::ExecutionStatusView {
    let (uid, gid) = rsia_core::process::identity::current_uid_gid();
    if conn.is_local_operator() {
        return rsia_protocol::methods::views::ExecutionStatusView {
            requested: "host".to_owned(),
            backend: "host".to_owned(),
            fallback: false,
            isolation: "none".to_owned(),
            uid,
            gid,
            network: "unrestricted".to_owned(),
            writable_scope: "host".to_owned(),
            host_probe: shared.host_probe.clone(),
            reasons: Vec::new(),
        };
    }
    let sandbox = sandbox_view(shared, conn);
    let requested = "process".to_owned();
    match sandbox {
        Some(view) => rsia_protocol::methods::views::ExecutionStatusView {
            requested,
            backend: view.selected.as_str().to_owned(),
            fallback: view.fallback,
            isolation: view.enforcement.as_str().to_owned(),
            uid,
            gid,
            network: view
                .network_egress
                .map_or_else(|| "policy".to_owned(), |egress| egress.as_str().to_owned()),
            writable_scope: "workspace roots".to_owned(),
            host_probe: "not used".to_owned(),
            reasons: view.reasons,
        },
        None => rsia_protocol::methods::views::ExecutionStatusView {
            requested,
            backend: "process".to_owned(),
            fallback: false,
            isolation: "unavailable".to_owned(),
            uid,
            gid,
            network: "policy".to_owned(),
            writable_scope: "workspace roots".to_owned(),
            host_probe: "not used".to_owned(),
            reasons: vec!["the sandbox status is unavailable".to_owned()],
        },
    }
}

/// Workspace ids whose `MEMORY.md` exceeds the injectable memory slice.
///
/// A missing `workspace_list.json` or `MEMORY.md` contributes nothing. A
/// configuration or list parse failure, and a file that cannot be read, is not
/// UTF-8, or exceeds the 64-KiB ceiling, is logged and skipped, so health never
/// fails on local data. The list is sorted for a stable wire payload.
fn workspace_memory_over_budget(shared: &DaemonShared) -> Vec<String> {
    let (publication, _generation) = shared.config.snapshot();
    let budget = match publication.deployment.resolved_context_budget() {
        Ok(budget) => budget,
        Err(error) => {
            shared
                .log
                .warn(&format!("workspace_memory_budget_invalid error={error}"));
            return Vec::new();
        }
    };
    let list = match WorkspaceListFile::read(&shared.paths.workspace_list()) {
        Ok(list) => list,
        Err(WorkspaceListError::Io {
            kind: std::io::ErrorKind::NotFound,
            ..
        }) => return Vec::new(),
        Err(error) => {
            shared
                .log
                .warn(&format!("workspace_list_unreadable error={error}"));
            return Vec::new();
        }
    };

    let store = MemoryStore::new(shared.paths.workspaces.clone());
    let slice = memory_slice(budget.workspace_memory);
    let mut over = Vec::new();
    for entry in &list.workspaces {
        match store.load(entry.workspace_id.clone()) {
            Ok(snapshot) => {
                if snapshot_tokens(&snapshot.entries) > slice {
                    over.push(entry.workspace_id.to_string());
                }
            }
            Err(error) => shared.log.warn(&format!(
                "workspace_memory_unreadable id={} error={error}",
                entry.workspace_id
            )),
        }
    }
    over.sort();
    over
}

/// `daemon.capabilities`: the catalog tables, built once rather than per
/// request.
pub struct CapabilitiesHandler {
    capabilities: Value,
}

impl CapabilitiesHandler {
    /// Build the response body for the given process state once.
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        let view = daemon_capabilities(&shared.protocol_version.to_string());
        let capabilities =
            serde_json::to_value(view).expect("the capability catalog is serializable");
        Self { capabilities }
    }
}

impl Handler for CapabilitiesHandler {
    fn handle<'a>(
        &'a self,
        _params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move { Ok(self.capabilities.clone()) })
    }
}

/// `security.status`: the stored emergency stop, or the default when absent.
pub struct SecurityStatusHandler {
    shared: Arc<DaemonShared>,
}

impl SecurityStatusHandler {
    /// A handler reading the given process state.
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        Self { shared }
    }
}

impl Handler for SecurityStatusHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: SecurityStatusParams = decode_params(params)?;
            let stored = self.shared.estop.snapshot();
            let mut view = stored.state.status_view();
            view.sandbox = sandbox_view(&self.shared, conn);
            // The local operator connection runs its turns on the host backend
            // (`execution_view` reports `backend = "host"` for the same
            // predicate), so the `shell` row must disclose the host posture's
            // `Declared` guarantee rather than the sandbox-derived one
            // (spec 317.2 §3.2).
            let surfaces = v1_surface_reports(view.sandbox.as_ref(), conn.is_local_operator());
            view.surfaces = Some(surfaces);
            view.execution = Some(execution_view(&self.shared, conn));
            let profiles = self
                .shared
                .config
                .snapshot()
                .0
                .deployment
                .ssh_profiles()
                .unwrap_or_default();
            view.host_ssh = Some(capability_view(
                Some(&profiles),
                cfg!(unix),
                resolve_ssh().is_some(),
                if cfg!(unix) {
                    HostCapabilityState::Available
                } else {
                    HostCapabilityState::Unavailable
                },
            ));
            view.mcp = self.shared.mcp.status_view();
            // The active session's binding serves the permissions view and,
            // when no `session_id` parameter overrides it, the policy subject:
            // one binding read instead of two (`turn.registry` and
            // `shared.registry` are the same registry).
            let active_session = conn.active_session();
            let lookup_binding = |session| {
                let registry = self.shared.registry.as_ref()?;
                registry.session_binding(session).ok()
            };
            let active_binding = active_session.and_then(lookup_binding);
            if let Some(turn) = self.shared.turn.as_ref() {
                let workspace = active_binding
                    .as_ref()
                    .map(|binding| binding.workspace_id.clone());
                let read_only = workspace
                    .clone()
                    .and_then(|workspace| turn.registry.get_workspace(workspace).ok())
                    .map(|workspace| {
                        workspace
                            .roots
                            .into_iter()
                            .filter(|root| root.mode == RootMode::Ro)
                            .map(|root| root.path)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                view.permissions = Some(turn.permissions.status(workspace.clone(), &read_only));
            }
            if let (Some(session), Some(turn)) = (params.session_id, self.shared.turn.as_ref()) {
                view.posture = turn.context.latest_posture(session).map_err(|error| {
                    internal(&self.shared.log, "security.status posture", error)
                })?;
                if let Some(posture) = view.posture.as_mut() {
                    posture.execution = view.execution.clone();
                }
            }
            // The session-level policy projection (spec 315.5 §3.1). The
            // top-level epoch and evaluator version are the single authority:
            // taken from the same materialized snapshot when one exists;
            // otherwise the epoch comes from the publication (0 = not
            // published) and the evaluator from `EVALUATOR_VERSION`.
            let publication = &self.shared.security_publication;
            let policy_session = params.session_id.or(active_session);
            let subject = policy_session.and_then(|session| {
                let binding = if Some(session) == active_session {
                    active_binding
                } else {
                    lookup_binding(session)
                }?;
                Some(SecuritySubject {
                    agent_id: binding.agent_id,
                    session_id: session,
                    turn_id: None,
                })
            });
            if let Some(subject) = subject {
                let now = SystemClock.now();
                match publication.snapshot_for(&subject, now) {
                    Ok(published) => {
                        view.policy_epoch = Some(published.snapshot.policy_epoch);
                        view.evaluator_version = Some(published.snapshot.evaluator_version);
                        view.policy = Some(SecurityPolicyView {
                            snapshot: (*published.snapshot).clone(),
                            narrowed_reasons: published
                                .narrowed_reasons
                                .iter()
                                .copied()
                                .map(PolicyNarrowingReasonView::from)
                                .collect(),
                        });
                    }
                    Err(SnapshotError::PolicyNotPublished) => {}
                    Err(error) => {
                        self.shared.log.warn(&format!(
                            "security.status policy projection omitted: {error:?}"
                        ));
                    }
                }
            }
            view.policy_epoch = view.policy_epoch.or_else(|| Some(publication.epoch()));
            view.evaluator_version = view.evaluator_version.or(Some(EVALUATOR_VERSION));
            serde_json::to_value(view)
                .map_err(|error| internal(&self.shared.log, "security.status encode", error))
        })
    }
}

/// Log the detail and return the opaque `InternalError` the wire carries.
///
/// The stored document may mention file paths or operator annotations, so the
/// detail stays in the process log; the client sees only the catalog message.
pub(crate) fn internal(
    log: &DaemonLog,
    context: &str,
    detail: impl std::fmt::Display,
) -> ErrorObject {
    let detail = detail.to_string();
    log.error(&format!("{context} failed: {detail}"));
    let record = LogRecord::new(
        crate::log::LogLevel::Error,
        LogSource::Kernel,
        "handler.error",
        format!("{context} failed"),
    )
    .field("context", context)
    .field("detail", detail);
    log.record(record);
    ErrorObject::from_code(
        ErrorCode::InternalError,
        ErrorCode::InternalError.default_message(),
    )
}

/// `client.capabilities`: the handshake's second step.
///
/// The connection advertises what it understands; the daemon records the set on
/// the connection and, when a session is already bound and the approval
/// capability is declared, registers the connection as its approver. A claim
/// that arrives before `session.attach` is logged rather than refused, because
/// the real client handshake sends capabilities first.
pub struct ClientCapabilitiesHandler {
    approvals: Option<Arc<ApprovalHub>>,
    log: Arc<DaemonLog>,
}

impl ClientCapabilitiesHandler {
    /// A handler recording capabilities into `approvals`, when a turn runtime
    /// exists.
    #[must_use]
    pub fn new(approvals: Option<Arc<ApprovalHub>>, log: Arc<DaemonLog>) -> Self {
        Self { approvals, log }
    }
}

impl Handler for ClientCapabilitiesHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            // A direct caller bypasses the router's validation, so decode here.
            let params: ClientCapabilitiesParams =
                serde_json::from_value(params).map_err(|_| crate::turn::invalid_params())?;
            let accepts_approval = params.accepts.contains(&Capability::Approval);
            conn.set_capabilities(params.accepts);
            if let Some(hub) = self.approvals.as_ref() {
                match conn.active_session() {
                    Some(session) => hub.register_if_capable(conn, session),
                    None if accepts_approval => self.log.info(&format!(
                        "approval.capability_before_attach conn={} detail=capability arrived before attach",
                        conn.id
                    )),
                    None => {}
                }
            }
            serde_json::to_value(Ack {
                accepted: true,
                idempotent_replay: false,
            })
            .map_err(|_| {
                ErrorObject::from_code(
                    ErrorCode::InternalError,
                    ErrorCode::InternalError.default_message(),
                )
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use rsia_protocol::{
        BridgeStatusView, EnforcementView, SandboxBackendView, SandboxDimensionsView,
        SandboxPreferenceView,
    };
    use rsia_storage::{Overrides, PlatformEnv, SqliteIndex, resolve_with};
    use serde_json::json;
    use tokio::sync::watch;

    use super::*;
    use crate::connection::NotificationQueue;
    use crate::router::ConnectionContext;

    fn shared(index: SqliteIndex) -> Arc<DaemonShared> {
        let overrides = Overrides {
            root: Some(PathBuf::from("/tmp/rsia-daemon-handlers-unit")),
            socket: None,
        };
        let paths = resolve_with(&overrides, &PlatformEnv::default()).unwrap();
        let (shutdown, _receiver) = watch::channel(false);
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(DaemonLog::open(dir.path()).unwrap());
        std::mem::forget(dir);
        Arc::new(crate::router::test_shared(
            paths,
            Arc::new(index),
            shutdown,
            log,
        ))
    }

    fn context() -> ConnectionContext {
        let (outbound, _inbound) = NotificationQueue::channel();
        ConnectionContext::new(7, outbound)
    }

    /// A shared state whose index and registry see one on-disk database, with
    /// one session row carrying a snapshotted proxy policy.
    fn snapshot_shared() -> (Arc<DaemonShared>, rsia_protocol::SessionId) {
        use rsia_core::sandbox::{NetworkEgress, NetworkPolicy, SandboxConfig, SandboxTable};
        use rsia_storage::registry::{PresetFileSandboxSource, Registry, RegistryService};

        let root = tempfile::tempdir().unwrap();
        let paths = resolve_with(
            &Overrides {
                root: Some(root.path().to_path_buf()),
                socket: None,
            },
            &PlatformEnv::default(),
        )
        .unwrap();
        std::mem::forget(root);
        std::fs::create_dir_all(&paths.root).unwrap();

        let index = Arc::new(SqliteIndex::open(&paths.db).unwrap());
        let registry = Arc::new(RegistryService::open(paths.clone()).unwrap());
        let policy = SandboxConfig {
            network_egress: NetworkEgress::Proxy,
            policy: Some(NetworkPolicy::default()),
            ..SandboxConfig::default()
        };
        let session = rsia_protocol::SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap();
        index.with_connection(|conn| {
            conn.execute(
                "INSERT INTO sessions (id, sandbox_json) VALUES (?1, ?2)",
                rusqlite::params![session.to_string(), serde_json::to_string(&policy).unwrap()],
            )
            .unwrap();
        });
        registry.install_sandbox_source(Arc::new(PresetFileSandboxSource::new(
            paths.presets.clone(),
            SandboxTable::default(),
        )));

        let (shutdown, _receiver) = watch::channel(false);
        let log_dir = tempfile::tempdir().unwrap();
        let log = Arc::new(DaemonLog::open(log_dir.path()).unwrap());
        std::mem::forget(log_dir);
        let shared = Arc::new(crate::router::test_shared_with(
            paths,
            index,
            shutdown,
            log,
            Some(Arc::clone(&registry) as Arc<dyn Registry>),
        ));
        shared.sandbox.cheap_probe();
        (shared, session)
    }

    #[tokio::test]
    async fn security_status_uses_the_attached_sessions_snapshot() {
        let (shared, session) = snapshot_shared();
        // A different session's live proxy must not make this session look
        // bridged: the view reads the attached session's handle only.
        let other = rsia_protocol::SessionId::new();
        shared
            .sandbox_proxy
            .ensure(other, other, &rsia_core::sandbox::NetworkPolicy::default())
            .expect("the other session's proxy starts");
        let conn = context();
        conn.attach_session(session).expect("attach");
        let status = SecurityStatusHandler::new(Arc::clone(&shared))
            .handle(json!({}), &RequestMeta::default(), &conn)
            .await
            .unwrap();
        let sandbox = &status["sandbox"];
        assert_eq!(sandbox["network_egress"], json!("proxy"));
        let reasons = sandbox["reasons"].as_array().expect("reasons");
        assert!(
            reasons
                .iter()
                .any(|reason| reason == "session_policy_snapshot")
        );
        assert!(reasons.iter().any(|reason| reason == "not_probed"));
        assert!(
            !reasons
                .iter()
                .any(|reason| reason == "process_default_policy")
        );
        assert_eq!(reasons.last().expect("reasons"), "covers_shell_only");
        assert_eq!(sandbox["network_proxy"]["listening"], json!(false));

        let unattached = context();
        let status = SecurityStatusHandler::new(shared)
            .handle(json!({}), &RequestMeta::default(), &unattached)
            .await
            .unwrap();
        assert!(
            status["sandbox"]["reasons"]
                .as_array()
                .expect("reasons")
                .iter()
                .any(|reason| reason == "process_default_policy")
        );
    }

    #[tokio::test]
    async fn security_status_reports_no_sandbox_when_the_snapshot_is_corrupt() {
        let (shared, session) = snapshot_shared();
        shared.index.with_connection(|conn| {
            conn.execute(
                "UPDATE sessions SET sandbox_json = 'not json' WHERE id = ?1",
                rusqlite::params![session.to_string()],
            )
            .unwrap();
        });
        let conn = context();
        conn.attach_session(session).expect("attach");
        let status = SecurityStatusHandler::new(shared)
            .handle(json!({}), &RequestMeta::default(), &conn)
            .await
            .unwrap();
        assert!(status["sandbox"].is_null());
    }

    #[tokio::test]
    async fn security_status_marks_the_default_for_a_session_without_a_snapshot() {
        let (shared, session) = snapshot_shared();
        shared.index.with_connection(|conn| {
            conn.execute(
                "UPDATE sessions SET sandbox_json = NULL WHERE id = ?1",
                rusqlite::params![session.to_string()],
            )
            .unwrap();
        });
        let conn = context();
        conn.attach_session(session).expect("attach");
        let status = SecurityStatusHandler::new(shared)
            .handle(json!({}), &RequestMeta::default(), &conn)
            .await
            .unwrap();
        let reasons = status["sandbox"]["reasons"].as_array().expect("reasons");
        assert!(
            reasons
                .iter()
                .any(|reason| reason == "process_default_policy")
        );
        assert!(
            !reasons
                .iter()
                .any(|reason| reason == "session_policy_snapshot")
        );
    }

    fn listed_workspace(id: &str, root: &str) -> rsia_protocol::WorkspaceEntry {
        rsia_protocol::WorkspaceEntry {
            workspace_id: rsia_protocol::WorkspaceId::parse(id).unwrap(),
            name: id.to_owned(),
            path: root.to_owned(),
            added_at: rsia_protocol::Timestamp::from_millis(0),
        }
    }

    fn status_view_stub() -> SandboxStatusView {
        SandboxStatusView {
            requested: SandboxPreferenceView::Auto,
            selected: SandboxBackendView::None,
            enforcement: EnforcementView::Unavailable,
            dimensions: SandboxDimensionsView {
                files: EnforcementView::Unavailable,
                network: EnforcementView::Unavailable,
                sockets: EnforcementView::Unavailable,
                process: EnforcementView::Unavailable,
            },
            fallback: false,
            reasons: Vec::new(),
            abi: None,
            network_egress: None,
            network_proxy: None,
            scratch_tmp: None,
            read_scope: None,
            probed_at: rsia_protocol::Timestamp::from_millis(0),
        }
    }

    #[test]
    fn the_status_merges_the_bridge_with_the_live_listening_flag() {
        let mut view = SandboxStatusView {
            network_egress: Some(NetworkEgressView::Proxy),
            network_proxy: Some(NetworkProxyStatusView {
                listening: false,
                bridge: Some(BridgeStatusView {
                    listen: "127.0.0.1:3128".to_owned(),
                    ready: true,
                }),
            }),
            ..status_view_stub()
        };
        merge_network_proxy(&mut view, false);
        let proxy = view.network_proxy.unwrap();
        assert!(!proxy.listening);
        assert!(proxy.bridge.unwrap().ready);
    }

    #[test]
    fn a_status_without_bridge_facts_still_reports_listening() {
        let mut view = status_view_stub();
        merge_network_proxy(&mut view, true);
        let proxy = view.network_proxy.unwrap();
        assert!(proxy.listening);
        assert!(proxy.bridge.is_none());
    }

    #[tokio::test]
    async fn health_reports_workspace_memory_over_budget() {
        use rsia_core::memory::MEMORY_FILE_NAME;

        let root = tempfile::tempdir().unwrap();
        let paths = resolve_with(
            &Overrides {
                root: Some(root.path().to_path_buf()),
                socket: None,
            },
            &PlatformEnv::default(),
        )
        .unwrap();
        // The default `workspace_memory` budget caps the injectable body at
        // `MAX_MEMORY_TOKENS`; 10_000 ASCII characters estimate to 2500.
        let over = "a".repeat(10_000);
        let list = rsia_protocol::WorkspaceListFile {
            version: rsia_protocol::WORKSPACE_LIST_VERSION,
            revision: 1,
            workspaces: vec![
                listed_workspace("zulu", "/tmp/rsia-zulu"),
                listed_workspace("article", "/tmp/rsia-article"),
                listed_workspace("tight", "/tmp/rsia-tight"),
            ],
        };
        std::fs::create_dir_all(paths.workspaces.clone()).unwrap();
        std::fs::write(paths.workspace_list(), serde_json::to_vec(&list).unwrap()).unwrap();
        for id in ["article", "zulu"] {
            let dir = paths.workspaces.join(id);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(MEMORY_FILE_NAME), &over).unwrap();
        }
        let tight_dir = paths.workspaces.join("tight");
        std::fs::create_dir_all(&tight_dir).unwrap();
        std::fs::write(tight_dir.join(MEMORY_FILE_NAME), "short fact\n").unwrap();

        let (shutdown, _receiver) = watch::channel(false);
        let log_dir = tempfile::tempdir().unwrap();
        let log = Arc::new(DaemonLog::open(log_dir.path()).unwrap());
        std::mem::forget(log_dir);
        let shared = Arc::new(crate::router::test_shared(
            paths,
            Arc::new(SqliteIndex::open_in_memory().unwrap()),
            shutdown,
            log,
        ));
        let handler = HealthHandler::new(shared);
        let health = handler
            .handle(json!({}), &RequestMeta::default(), &context())
            .await
            .unwrap();
        assert_eq!(
            health["workspace_memory_over_budget"],
            json!(["article", "zulu"])
        );
    }

    #[tokio::test]
    async fn health_skips_a_memory_file_it_cannot_read() {
        use rsia_core::memory::MEMORY_FILE_NAME;

        let root = tempfile::tempdir().unwrap();
        let paths = resolve_with(
            &Overrides {
                root: Some(root.path().to_path_buf()),
                socket: None,
            },
            &PlatformEnv::default(),
        )
        .unwrap();
        let list = rsia_protocol::WorkspaceListFile {
            version: rsia_protocol::WORKSPACE_LIST_VERSION,
            revision: 1,
            workspaces: vec![
                listed_workspace("huge", "/tmp/rsia-huge"),
                listed_workspace("invalid", "/tmp/rsia-invalid"),
                listed_workspace("missing", "/tmp/rsia-missing"),
            ],
        };
        std::fs::create_dir_all(paths.workspaces.clone()).unwrap();
        std::fs::write(paths.workspace_list(), serde_json::to_vec(&list).unwrap()).unwrap();
        for (id, body) in [("huge", vec![b'a'; 70_000]), ("invalid", vec![0xff, 0xfe])] {
            let dir = paths.workspaces.join(id);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(MEMORY_FILE_NAME), body).unwrap();
        }

        let (shutdown, _receiver) = watch::channel(false);
        let log_dir = tempfile::tempdir().unwrap();
        let log = Arc::new(DaemonLog::open(log_dir.path()).unwrap());
        std::mem::forget(log_dir);
        let shared = Arc::new(crate::router::test_shared(
            paths,
            Arc::new(SqliteIndex::open_in_memory().unwrap()),
            shutdown,
            log,
        ));
        let handler = HealthHandler::new(shared);
        let health = handler
            .handle(json!({}), &RequestMeta::default(), &context())
            .await
            .expect("a bad memory file never fails health");
        // An empty list is omitted on the wire; decoding proves it defaults back.
        let view: DaemonHealthView = serde_json::from_value(health).unwrap();
        assert!(view.workspace_memory_over_budget.is_empty());
    }

    #[tokio::test]
    async fn a_local_status_reports_the_host_backend() {
        let index = SqliteIndex::open_in_memory().unwrap();
        let handler = SecurityStatusHandler::new(shared(index));
        let conn = context().with_local_operator();
        let status = handler
            .handle(json!({}), &RequestMeta::default(), &conn)
            .await
            .unwrap();
        assert_eq!(status["execution"]["requested"], json!("host"));
        assert_eq!(status["execution"]["backend"], json!("host"));
        assert_eq!(status["execution"]["isolation"], json!("none"));
        assert_eq!(status["execution"]["fallback"], json!(false));
        assert_eq!(status["execution"]["network"], json!("unrestricted"));
        assert_eq!(status["execution"]["writable_scope"], json!("host"));
    }

    #[tokio::test]
    async fn a_host_status_never_claims_a_sandbox_boundary() {
        let index = SqliteIndex::open_in_memory().unwrap();
        let handler = SecurityStatusHandler::new(shared(index));
        let conn = context().with_local_operator();
        let status = handler
            .handle(json!({}), &RequestMeta::default(), &conn)
            .await
            .unwrap();
        let execution = &status["execution"];
        assert_eq!(execution["backend"], json!("host"));
        assert_ne!(execution["isolation"], json!("full"));
        assert!(
            !execution["isolation"]
                .as_str()
                .unwrap()
                .contains("contained")
        );
    }

    #[tokio::test]
    async fn security_status_reports_an_engaged_estop() {
        let index = SqliteIndex::open_in_memory().unwrap();
        index.with_connection(|conn| {
            conn.execute(
                "INSERT INTO runtime_security_state (\"key\", value_json) VALUES (?1, ?2)",
                rusqlite::params![
                    "estop",
                    r#"{"engaged":true,"scope":"global","reason":"operator","engaged_at":1793232000000}"#
                ],
            )
            .unwrap();
        });
        let handler = SecurityStatusHandler::new(shared(index));
        let status = handler
            .handle(json!({}), &RequestMeta::default(), &context())
            .await
            .unwrap();
        assert_eq!(status["engaged"], json!(true));
        assert_eq!(status["scope"], json!("global"));
        assert_eq!(status["reason"], json!("operator"));
        assert_eq!(status["since"], json!(1793232000000_i64));
        assert_eq!(
            status["host_ssh"],
            json!({
                "host_git_ssh": "unavailable",
                "host_bare_ssh": "unavailable",
                "sandbox_git_https": "available",
                "sandbox_ssh": "denied",
                "execution_target": "host",
                "authentication_refs": ["host_identity_file"],
                "reasons": [
                    "ssh_host_profile_missing",
                    "git_https_provided_by_sandbox",
                    "sandbox_ssh_denied_by_policy",
                    "host_git_over_ssh_open"
                ]
            })
        );
        assert_eq!(status["execution"]["requested"], json!("process"));
    }

    #[tokio::test]
    async fn security_status_fails_closed_on_a_malformed_estop_row() {
        let index = SqliteIndex::open_in_memory().unwrap();
        index.with_connection(|conn| {
            conn.execute(
                "INSERT INTO runtime_security_state (\"key\", value_json) VALUES (?1, ?2)",
                rusqlite::params!["estop", "not json"],
            )
            .unwrap();
        });
        let handler = SecurityStatusHandler::new(shared(index));
        let status = handler
            .handle(json!({}), &RequestMeta::default(), &context())
            .await
            .expect("a corrupt row is reported, not hidden");
        assert_eq!(status["engaged"], json!(true));
        assert_eq!(status["scope"], json!("global"));
        assert_eq!(status["reason"], json!(crate::estop::UNREADABLE_REASON));
    }

    #[test]
    fn an_internal_error_emits_a_kernel_record() {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open(dir.path()).unwrap();
        let _ = internal(&log, "daemon.health encode", "boom");
        log.flush();
        let record = crate::log_record::last_record(log.records_dir());
        assert_eq!(record["source"], "kernel");
        assert_eq!(record["level"], "error");
        assert_eq!(record["category"], "handler.error");
        assert_eq!(record["fields"]["context"], "daemon.health encode");
        assert_eq!(record["fields"]["detail"], "boom");
    }
}
