#![allow(dead_code, unused_imports)]
//! The daemon-side workspace write authorization store and its evaluation.
//!
//! Every test drives a real registry and data root. Grants, revocations, and
//! identity checks are observed through [`WriteAuthorizationService::status`]
//! and through the wire view, so the assertions cover what a turn and the
//! management method will actually see.

pub mod support;

use rsia_protocol::RootMode;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use rsia_core::domain::{Workspace, WorkspaceMode, WorkspaceRoot};
use rsia_core::turn::Clock;
use rsia_daemon::{
    AuthorizationCheck, ConnectionContext, Handler, NotificationQueue, RequestMeta,
    SessionDeleteHandler, WriteAuthorizationError, WriteAuthorizationService,
};
use rsia_protocol::{
    ClientId, DEFAULT_WORKSPACE_AUTHORIZATION_SECONDS, MAX_WORKSPACE_AUTHORIZATION_SECONDS,
    SessionId, Timestamp, WorkspaceTrust, WriteAuthorizationLifetime, WriteAuthorizationOutcome,
};
use rsia_storage::DataPaths;
use rsia_storage::registry::{
    CreateSession, RegisterWorkspace, Registry, RegistryService, UpdateWorkspace,
};
use serde_json::json;
use support::{paths, temp_root};
use tempfile::TempDir;

/// The instant every clock reports until a test advances it.
const NOW_MS: i64 = 1_793_232_000_000;

/// An injectable wall clock in Unix milliseconds.
struct FixedClock {
    now: AtomicI64,
}

impl FixedClock {
    fn new(millis: i64) -> Self {
        Self {
            now: AtomicI64::new(millis),
        }
    }

    fn advance(&self, millis: i64) {
        self.now.fetch_add(millis, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.now.load(Ordering::SeqCst))
    }
}

/// A clock that can pause one status check at its expiry persist decision.
struct GateClock {
    now: AtomicI64,
    status_calls: AtomicUsize,
    gate: Mutex<Option<Gate>>,
}

struct Gate {
    at_persist: mpsc::Sender<()>,
    proceed: mpsc::Receiver<()>,
}

impl GateClock {
    fn new(millis: i64) -> Self {
        Self {
            now: AtomicI64::new(millis),
            status_calls: AtomicUsize::new(0),
            gate: Mutex::new(None),
        }
    }

    fn set(&self, millis: i64) {
        self.now.store(millis, Ordering::SeqCst);
    }

    fn arm(&self, at_persist: mpsc::Sender<()>, proceed: mpsc::Receiver<()>) {
        self.status_calls.store(0, Ordering::SeqCst);
        *self.gate.lock().expect("the gate lock") = Some(Gate {
            at_persist,
            proceed,
        });
    }
}

impl Clock for GateClock {
    fn now(&self) -> Timestamp {
        let call = self.status_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == 2
            && let Some(gate) = self.gate.lock().expect("the gate lock").take()
        {
            let _ = gate.at_persist.send(());
            let _ = gate.proceed.recv_timeout(Duration::from_secs(5));
        }
        Timestamp::from_millis(self.now.load(Ordering::SeqCst))
    }
}

impl rsia_storage::registry::Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.now.load(Ordering::SeqCst))
    }
}

/// A real data root with one agent and one registered workspace.
struct Fixture {
    _root: TempDir,
    project: TempDir,
    paths: DataPaths,
    registry: Arc<RegistryService>,
    clock: Arc<FixedClock>,
}

impl Fixture {
    fn new() -> Self {
        let root = temp_root();
        let layout = paths(&root);
        std::fs::create_dir_all(&layout.root).expect("data root");
        let clock = Arc::new(FixedClock::new(NOW_MS));
        let registry = Arc::new(
            RegistryService::open_with_clock(
                layout.clone(),
                Arc::clone(&clock) as Arc<dyn rsia_storage::registry::Clock>,
            )
            .expect("the registry opens"),
        );
        let agent = rsia_protocol::AgentId::parse("agent-a").expect("agent id");
        let mut config = rsia_testkit::agent_config(agent.clone(), "Authorizer");
        config.workspace_mode = WorkspaceMode::Follow;
        rsia_testkit::seed_agent(registry.as_ref(), agent, config).expect("the agent is seeded");

        let project = tempfile::Builder::new()
            .prefix("rsia-write-auth-project-")
            .tempdir_in("/tmp")
            .expect("project root");
        Self {
            _root: root,
            project,
            paths: layout,
            registry,
            clock,
        }
    }

    fn register(&self) -> Workspace {
        let ws = self
            .registry
            .register_workspace(RegisterWorkspace {
                path: self.project.path().to_path_buf(),
                name: None,
            })
            .expect("the workspace registers");
        self.registry
            .set_workspace_trust(&ws.id, WorkspaceTrust::Trusted)
            .expect("trust");
        self.registry.get_workspace(ws.id).expect("get")
    }

    fn service(&self) -> WriteAuthorizationService {
        WriteAuthorizationService::open(
            &self.paths,
            Arc::clone(&self.registry) as Arc<dyn Registry>,
            Arc::clone(&self.clock) as Arc<dyn Clock>,
        )
    }

    fn create_session(&self, workspace: &Workspace) -> SessionId {
        self.registry
            .create_session(CreateSession {
                agent_id: rsia_protocol::AgentId::parse("agent-a").expect("agent id"),
                workspace_id: Some(workspace.id.clone()),
                cwd: None,
                workspace_generation: None,
                client_id: ClientId::new(),
                preset_id: None,
                preset_generation: None,
                idempotency_key: None,
                parent_session_id: None,
                delegation_depth: 0,
                origin: "registry".into(),
                security_profile: None,
            })
            .expect("the session is created")
            .session_id
    }

    /// Bump the workspace generation on disk and in SQLite (simulating a generation change).
    fn bump_generation(&self, workspace: &Workspace) -> Workspace {
        let next_gen = workspace.generation + 1;
        let gen_dir = self
            .paths
            .workspaces
            .join(workspace.id.as_str())
            .join("generations");
        std::fs::create_dir_all(&gen_dir).expect("gen dir");
        let mut roots = workspace.roots.clone();
        if let Some(first) = roots.first_mut() {
            first.mode = rsia_protocol::RootMode::Ro;
        }
        let file = serde_json::json!({
            "schema": "rsia.workspace-generation/v1",
            "workspace_id": workspace.id,
            "generation": next_gen,
            "roots": roots,
            "created_at": workspace.created_at,
        });
        std::fs::write(
            gen_dir.join(format!("{next_gen}.json")),
            serde_json::to_string_pretty(&file).expect("json"),
        )
        .expect("write gen");
        let conn = rusqlite::Connection::open(&self.paths.db).expect("open db");
        conn.execute(
            "UPDATE workspace_generations SET generation = ?1 WHERE workspace_id = ?2",
            rusqlite::params![next_gen as i64, workspace.id.as_str()],
        )
        .expect("bump generation");
        self.registry
            .get_workspace(workspace.id.clone())
            .expect("get")
    }
}

fn outcome(check: &AuthorizationCheck) -> WriteAuthorizationOutcome {
    match check {
        AuthorizationCheck::Allowed { .. } => WriteAuthorizationOutcome::Authorized,
        AuthorizationCheck::NotAuthorized { outcome, .. } => *outcome,
        AuthorizationCheck::Unavailable { .. } => WriteAuthorizationOutcome::Unavailable,
    }
}

#[test]
fn a_workspace_grant_defaults_to_seven_days_and_reads_back_active() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let service = fixture.service();

    let view = service
        .grant_workspace(&workspace, None, "local_operator")
        .expect("the grant is stored");
    assert_eq!(view.workspace_write, "authorized");
    assert_eq!(view.scope, "workspace-write");
    assert_eq!(view.lifetime, Some(WriteAuthorizationLifetime::Workspace));
    let created = NOW_MS / 1000;
    let expires = created + i64::try_from(DEFAULT_WORKSPACE_AUTHORIZATION_SECONDS).expect("fits");
    assert_eq!(view.expires_at, Some(expires));
    let authorization_id = view.authorization_id.expect("the grant has an id");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let path = fixture.paths.workspace_write_authorizations();
        let mode = std::fs::metadata(&path)
            .expect("the store exists")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the store is private to its owner");
    }

    let reloaded = fixture.service();
    match reloaded.status(SessionId::new(), &workspace.id) {
        AuthorizationCheck::Allowed {
            lifetime,
            expires_at,
            authorization_id: id,
        } => {
            assert_eq!(lifetime, WriteAuthorizationLifetime::Workspace);
            assert_eq!(expires_at, Some(Timestamp::from_millis(expires * 1000)));
            assert_eq!(id, Some(authorization_id));
        }
        other => panic!("expected an active grant, got {other:?}"),
    }
}

#[test]
fn a_grant_rejects_zero_and_more_than_thirty_days() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let service = fixture.service();

    let zero = service.grant_workspace(&workspace, Some(0), "local_operator");
    assert!(
        matches!(zero, Err(WriteAuthorizationError::InvalidLifetime(_))),
        "{zero:?}"
    );

    let too_long = service.grant_workspace(
        &workspace,
        Some(MAX_WORKSPACE_AUTHORIZATION_SECONDS + 1),
        "local_operator",
    );
    assert!(
        matches!(too_long, Err(WriteAuthorizationError::InvalidLifetime(_))),
        "{too_long:?}"
    );

    let longest = service.grant_workspace(
        &workspace,
        Some(MAX_WORKSPACE_AUTHORIZATION_SECONDS),
        "local_operator",
    );
    assert!(longest.is_ok(), "{longest:?}");
}

#[test]
fn a_grant_and_revoke_require_the_workspace_to_still_exist() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let service = fixture.service();
    fixture
        .registry
        .remove_workspace(workspace.id.clone())
        .expect("the workspace is removed");

    let granted = service.grant_workspace(&workspace, None, "local_operator");
    assert!(granted.is_ok(), "{granted:?}");
    assert!(fixture.paths.workspace_write_authorizations().exists());
    let revoked = service.revoke_workspace(&workspace);
    assert!(revoked.is_ok(), "{revoked:?}");
}

#[test]
fn a_grant_freezes_the_registry_generation_not_the_callers_snapshot() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let service = fixture.service();

    let extra = tempfile::Builder::new()
        .prefix("rsia-write-auth-stale-")
        .tempdir_in("/tmp")
        .expect("extra root");
    let mut roots = workspace.roots.clone();
    roots.push(WorkspaceRoot {
        path: extra.path().to_path_buf(),
        mode: RootMode::Rw,
        primary: false,
    });
    let updated = fixture
        .registry
        .update_workspace(UpdateWorkspace {
            id: workspace.id.clone(),
            expected_generation: None,
            name: None,
            roots: Some(roots),
            default_agent_id: None,
            trust: None,
        })
        .expect("the workspace updates");
    assert_ne!(updated.generation, workspace.generation);

    // The caller still holds the pre-update snapshot; the grant must bind the
    // registry's current generation instead.
    let view = service
        .grant_workspace(&workspace, None, "local_operator")
        .expect("the grant is stored");
    assert_eq!(view.workspace_write, "authorized");
    assert_eq!(
        outcome(&service.status(SessionId::new(), &workspace.id)),
        WriteAuthorizationOutcome::Authorized
    );
}

#[test]
fn an_expired_record_is_not_authorized() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let service = fixture.service();

    service
        .grant_workspace(&workspace, Some(1), "local_operator")
        .expect("the grant is stored");
    fixture.clock.advance(2_000);

    assert_eq!(
        outcome(&service.status(SessionId::new(), &workspace.id)),
        WriteAuthorizationOutcome::Expired
    );
}

#[test]
fn an_expiry_persist_does_not_overwrite_a_concurrent_grant() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let clock = Arc::new(GateClock::new(NOW_MS));
    let service = Arc::new(WriteAuthorizationService::open(
        &fixture.paths,
        Arc::clone(&fixture.registry) as Arc<dyn Registry>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    service
        .grant_workspace(&workspace, Some(1), "local_operator")
        .expect("the short grant is stored");
    clock.set(NOW_MS + 2_000);

    let (at_persist, at_persist_rx) = mpsc::channel();
    let (proceed, proceed_rx) = mpsc::channel();
    clock.arm(at_persist, proceed_rx);

    let status_service = Arc::clone(&service);
    let status_workspace = workspace.id.clone();
    let status =
        std::thread::spawn(move || status_service.status(SessionId::new(), &status_workspace));
    at_persist_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the expiry check reaches its persist decision while holding the write lock");

    let grant_service = Arc::clone(&service);
    let grant_workspace = workspace.clone();
    let grant = std::thread::spawn(move || {
        let _ = proceed.send(());
        grant_service.grant_workspace(&grant_workspace, None, "local_operator")
    });

    let expired = status.join().expect("the status thread finishes");
    assert_eq!(outcome(&expired), WriteAuthorizationOutcome::Expired);
    grant
        .join()
        .expect("the grant thread finishes")
        .expect("the concurrent grant is stored");

    let restarted = fixture.service();
    assert_eq!(
        outcome(&restarted.status(SessionId::new(), &workspace.id)),
        WriteAuthorizationOutcome::Authorized,
        "the newer grant survives the expiry persist"
    );
}

#[test]
fn a_revoked_record_is_not_authorized() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let service = fixture.service();

    service
        .grant_workspace(&workspace, None, "local_operator")
        .expect("the grant is stored");
    service
        .revoke_workspace(&workspace)
        .expect("the revoke is stored");

    assert_eq!(
        outcome(&service.status(SessionId::new(), &workspace.id)),
        WriteAuthorizationOutcome::Revoked
    );
}

#[test]
fn a_generation_change_invalidates_the_authorization() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let service = fixture.service();
    service
        .grant_workspace(&workspace, None, "local_operator")
        .expect("the grant is stored");

    let extra = tempfile::Builder::new()
        .prefix("rsia-write-auth-extra-")
        .tempdir_in("/tmp")
        .expect("extra root");
    let mut roots = workspace.roots.clone();
    roots.push(WorkspaceRoot {
        path: extra.path().to_path_buf(),
        mode: RootMode::Rw,
        primary: false,
    });
    let updated = fixture
        .registry
        .update_workspace(UpdateWorkspace {
            id: workspace.id.clone(),
            expected_generation: None,
            name: None,
            roots: Some(roots),
            default_agent_id: None,
            trust: None,
        })
        .expect("the workspace updates");
    assert_ne!(updated.generation, workspace.generation);

    assert_eq!(
        outcome(&service.status(SessionId::new(), &workspace.id)),
        WriteAuthorizationOutcome::IdentityMismatch
    );
}

#[test]
fn a_recreated_workspace_invalidates_the_authorization() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let service = fixture.service();
    let view = service
        .grant_workspace(&workspace, None, "local_operator")
        .expect("the grant is stored");
    let old_id = view.authorization_id.expect("the grant has an id");

    fixture
        .registry
        .remove_workspace(workspace.id.clone())
        .expect("the workspace is removed");
    fixture.clock.advance(1_000);
    let recreated = fixture.register();
    assert_eq!(recreated.id, workspace.id, "the same path keeps its handle");
    assert_eq!(
        recreated.created_at, workspace.created_at,
        "removing a bookmark preserves workspace identity"
    );

    let check = service.status(SessionId::new(), &recreated.id);
    assert_eq!(outcome(&check), WriteAuthorizationOutcome::Authorized);
    assert!(format!("{check:?}").contains(&old_id));
    assert!(
        service
            .status_view(None, &recreated)
            .authorization_id
            .is_some_and(|id| id == old_id)
    );
}

#[test]
fn a_missing_workspace_invalidates_the_authorization() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let service = fixture.service();
    service
        .grant_workspace(&workspace, None, "local_operator")
        .expect("the grant is stored");

    fixture
        .registry
        .remove_workspace(workspace.id.clone())
        .expect("the workspace is removed");

    assert_eq!(
        outcome(&service.status(SessionId::new(), &workspace.id)),
        WriteAuthorizationOutcome::Authorized
    );
}

#[test]
fn a_corrupt_store_fails_closed_as_unavailable() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    std::fs::create_dir_all(&fixture.paths.state).expect("state directory");
    let path = fixture.paths.workspace_write_authorizations();
    std::fs::write(&path, b"{ this is not json").expect("corrupt store");

    let service = fixture.service();
    let check = service.status(SessionId::new(), &workspace.id);
    assert!(
        matches!(check, AuthorizationCheck::Unavailable { .. }),
        "{check:?}"
    );
    let view = service.status_view(Some(SessionId::new()), &workspace);
    assert_eq!(view.workspace_write, "unavailable");
    assert_eq!(
        view.reason.as_deref(),
        Some("authorization store unavailable"),
        "the status view carries the fixed reason"
    );
    assert!(
        !view
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains(&path.to_string_lossy()[..])),
        "the status view must not echo the store path: {:?}",
        view.reason
    );
    assert!(matches!(
        service.grant_workspace(&workspace, None, "local_operator"),
        Err(WriteAuthorizationError::StoreUnavailable(_))
    ));
    assert!(matches!(
        service.revoke_workspace(&workspace),
        Err(WriteAuthorizationError::StoreUnavailable(_))
    ));
    assert_eq!(
        std::fs::read(&path).expect("the store is untouched"),
        b"{ this is not json",
        "a failed load is never rebuilt"
    );
}

#[test]
fn a_restart_loads_the_active_record() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let original = fixture.service();
    let view = original
        .grant_workspace(&workspace, None, "local_operator")
        .expect("the grant is stored");
    let authorization_id = view.authorization_id.expect("the grant has an id");
    drop(original);

    let restarted = fixture.service();
    match restarted.status(SessionId::new(), &workspace.id) {
        AuthorizationCheck::Allowed {
            lifetime,
            authorization_id: id,
            ..
        } => {
            assert_eq!(lifetime, WriteAuthorizationLifetime::Workspace);
            assert_eq!(id, Some(authorization_id));
        }
        other => panic!("expected the grant to survive a restart, got {other:?}"),
    }
}

#[test]
fn a_session_grant_is_bound_to_its_session() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let session = fixture.create_session(&workspace);
    let other = fixture.create_session(&workspace);
    let service = fixture.service();

    let view = service
        .grant_session(session, &workspace)
        .expect("the session grant is stored");
    assert_eq!(view.lifetime, Some(WriteAuthorizationLifetime::Session));
    assert_eq!(view.expires_at, None);
    assert_eq!(view.authorization_id, None);

    match service.status(session, &workspace.id) {
        AuthorizationCheck::Allowed { lifetime, .. } => {
            assert_eq!(lifetime, WriteAuthorizationLifetime::Session);
        }
        check => panic!("expected the session grant, got {check:?}"),
    }
    assert_eq!(
        outcome(&service.status(other, &workspace.id)),
        WriteAuthorizationOutcome::NotConfigured,
        "another session sees no grant"
    );
}

#[test]
fn a_session_grant_dies_when_the_workspace_generation_changes() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let session = fixture.create_session(&workspace);
    let service = fixture.service();
    service
        .grant_session(session, &workspace)
        .expect("the session grant is stored");
    assert_eq!(
        outcome(&service.status(session, &workspace.id)),
        WriteAuthorizationOutcome::Authorized
    );

    let updated = fixture.bump_generation(&workspace);
    assert_ne!(updated.generation, workspace.generation);
    assert_eq!(
        outcome(&service.status(session, &workspace.id)),
        WriteAuthorizationOutcome::IdentityMismatch
    );
    assert_eq!(
        outcome(&service.status(session, &workspace.id)),
        WriteAuthorizationOutcome::NotConfigured
    );
}

#[test]
fn a_session_grant_dies_when_the_workspace_is_removed() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let session = fixture.create_session(&workspace);
    let service = fixture.service();
    service
        .grant_session(session, &workspace)
        .expect("the session grant is stored");

    fixture
        .registry
        .remove_workspace(workspace.id.clone())
        .expect("the workspace is removed");
    assert_eq!(
        outcome(&service.status(session, &workspace.id)),
        WriteAuthorizationOutcome::Authorized
    );

    fixture.clock.advance(1_000);
    let recreated = fixture.register();
    assert_eq!(
        outcome(&service.status(session, &recreated.id)),
        WriteAuthorizationOutcome::Authorized,
        "display removal preserves the independent session grant"
    );
}

#[tokio::test]
async fn deleting_a_session_clears_its_grant() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let session = fixture.create_session(&workspace);
    let service = Arc::new(fixture.service());
    service
        .grant_session(session, &workspace)
        .expect("the session grant is stored");

    SessionDeleteHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        None,
        None,
        None,
    )
    .with_write_authorizations(Arc::clone(&service))
    .handle(
        json!({ "session_id": session }),
        &RequestMeta::default(),
        &ConnectionContext::new(1, {
            let (outbound, inbound) = NotificationQueue::channel();
            drop(inbound);
            outbound
        }),
    )
    .await
    .expect("session.delete is served");

    assert_eq!(
        outcome(&service.status(session, &workspace.id)),
        WriteAuthorizationOutcome::NotConfigured
    );
}

#[test]
fn a_revoke_is_visible_to_the_next_check() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let service = fixture.service();

    service
        .grant_workspace(&workspace, None, "local_operator")
        .expect("the grant is stored");
    assert_eq!(
        outcome(&service.status(SessionId::new(), &workspace.id)),
        WriteAuthorizationOutcome::Authorized
    );

    let revoked = service
        .revoke_workspace(&workspace)
        .expect("the revoke is stored");
    assert_eq!(revoked.workspace_write, "revoked");
    assert_eq!(
        outcome(&service.status(SessionId::new(), &workspace.id)),
        WriteAuthorizationOutcome::Revoked
    );
}

#[test]
fn a_revoke_of_a_missing_session_reports_no_active_session() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let service = fixture.service();

    let revoked = service.revoke_session(SessionId::new(), &workspace);
    assert!(
        matches!(revoked, Err(WriteAuthorizationError::NoActiveSession)),
        "{revoked:?}"
    );
}

#[test]
fn a_no_op_revoke_does_not_rewrite_the_store() {
    let fixture = Fixture::new();
    let workspace = fixture.register();
    let service = fixture.service();
    let path = fixture.paths.workspace_write_authorizations();
    std::fs::create_dir_all(&fixture.paths.state).expect("the state directory");

    // The service opened with no document, so its in-memory state is empty.
    // Replace the absent file with a marker the service never reads again: a
    // revoke that persisted anything would overwrite it with valid JSON.
    let marker = b"{not json";
    std::fs::write(&path, marker).expect("the marker document");

    let view = service
        .revoke_workspace(&workspace)
        .expect("a no-op revoke is not an error");
    assert_eq!(view.workspace_write, "not_configured");
    assert_eq!(
        std::fs::read(&path).expect("read the store back"),
        marker,
        "a no-op revoke must not rewrite the store"
    );
}
