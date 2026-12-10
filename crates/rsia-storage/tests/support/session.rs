//! A registry fixture for the session-create tests (plan Task 5, reused by
//! Tasks 6-9).
//!
//! `fixture()` and `fixture_with_allowed` open a registry with a fixed clock,
//! create one agent and one workspace, and expose the values a `CreateSession`
//! request needs. `request()` leaves every optional field `None` so a later
//! root-mode change does not make a fresh request stale.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use rsia_core::Capability;
use rsia_protocol::{AgentId, ClientId, PresetId, RootMode, Timestamp, WorkspaceId};
use rsia_storage::registry::{
    Clock, CreateSession, EMPTY_SHA256, RegisterWorkspace, Registry, RegistryService,
    UpdateWorkspace, minimal_preset_id,
};

const NOW: i64 = 1_793_232_000_000;

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(NOW)
    }
}

/// A clock whose time a test can advance with [`Fixture::advance_minutes`].
struct AdvancingClock(Arc<AtomicI64>);

impl Clock for AdvancingClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.0.load(Ordering::SeqCst))
    }
}

pub struct Fixture {
    _dir: tempfile::TempDir,
    pub project: tempfile::TempDir,
    pub service: RegistryService,
    pub agent: AgentId,
    pub workspace: WorkspaceId,
    pub workspace_generation: u64,
    clock: Option<Arc<AtomicI64>>,
}

pub fn fixture() -> Fixture {
    fixture_with_allowed(Vec::new())
}

/// A fixture whose clock starts at [`NOW`] and can be advanced with
/// [`Fixture::advance_minutes`].
pub fn fixture_with_clock() -> Fixture {
    let dir = super::temp_dir();
    let clock = Arc::new(AtomicI64::new(NOW));
    let service = RegistryService::open_with_clock(
        super::paths_in(dir.path()),
        Arc::new(AdvancingClock(Arc::clone(&clock))),
    )
    .expect("open registry");
    let mut fixture = fixture_open(dir, service, Vec::new());
    fixture.clock = Some(clock);
    fixture
}

pub fn fixture_with_allowed(allowed: Vec<PresetId>) -> Fixture {
    let dir = super::temp_dir();
    let service =
        RegistryService::open_with_clock(super::paths_in(dir.path()), Arc::new(FixedClock))
            .expect("open registry");
    fixture_open(dir, service, allowed)
}

/// A fixture opened with an explicit capability grant. Also seeds generation 2
/// for `minimal` with `requested_capabilities = '["fs_read","code_execute"]'` so
/// the subset check has a requested capability to compare against the grant.
pub fn fixture_with_grant(grant: Vec<Capability>) -> Fixture {
    let dir = super::temp_dir();
    let service =
        RegistryService::open_with_grant(super::paths_in(dir.path()), Arc::new(FixedClock), grant)
            .expect("open registry");
    let f = fixture_open(dir, service, Vec::new());
    f.service.with_connection(|conn| {
        conn.execute(
            "INSERT INTO preset_generations \
             (preset_id, generation, content_hash, manifest_hash, prompt_hash, status, created_at, requested_capabilities) \
             VALUES (?1, 2, ?2, ?2, ?2, 'active', 0, '[\"fs_read\",\"code_execute\"]')",
            rusqlite::params![minimal_preset_id().to_string(), EMPTY_SHA256],
        )
        .expect("generation row");
        conn.execute(
            "UPDATE agent_presets SET current_generation = 2 WHERE id = ?1",
            [minimal_preset_id().to_string()],
        )
        .expect("current generation");
    });
    f
}

fn fixture_open(
    dir: tempfile::TempDir,
    service: RegistryService,
    allowed: Vec<PresetId>,
) -> Fixture {
    let mut config = super::agent_config("Scout");
    config.allowed_preset_ids = allowed;
    let agent = super::seed_agent(&service, AgentId::parse("agent-a").unwrap(), config);
    let project = super::temp_dir();
    let workspace = service
        .register_workspace(RegisterWorkspace {
            path: project.path().to_path_buf(),
            to: None,
            id: None,
            name: None,
            mode: None,
            trust: None,
        })
        .expect("workspace");
    Fixture {
        _dir: dir,
        project,
        workspace_generation: workspace.generation,
        service,
        agent: agent.id.clone(),
        workspace: workspace.id.clone(),
        clock: None,
    }
}

impl Fixture {
    /// A fresh request with every optional field left `None`.
    pub fn request(&self) -> CreateSession {
        CreateSession {
            agent_id: self.agent.clone(),
            workspace_id: Some(self.workspace.clone()),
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
        }
    }

    /// A request pinned to an explicit `(preset_id, generation)`.
    pub fn request_for(&self, preset_id: PresetId, generation: u64) -> CreateSession {
        let mut request = self.request();
        request.preset_id = Some(preset_id);
        request.preset_generation = Some(generation);
        request
    }

    /// The directories directly under `paths.sessions`, i.e. one per created
    /// session.
    pub fn session_dirs(&self) -> impl Iterator<Item = PathBuf> {
        let sessions = self.service.paths().sessions.clone();
        let entries = std::fs::read_dir(&sessions)
            .map(|read| {
                read.filter_map(|entry| entry.ok())
                    .filter(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))
                    .map(|entry| entry.path())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        entries.into_iter()
    }

    /// Advance the injected clock by `minutes` (requires `fixture_with_clock`).
    pub fn advance_minutes(&self, minutes: i64) {
        let clock = self
            .clock
            .as_ref()
            .expect("advance_minutes requires fixture_with_clock");
        clock.fetch_add(minutes * 60_000, Ordering::SeqCst);
    }
}

/// Install a `BEFORE INSERT ON sessions` trigger that aborts every row write,
/// so a session create still records its idempotency key.
pub fn fail_session_inserts(f: &Fixture) {
    f.service.with_connection(|conn| {
        conn.execute(
            "CREATE TRIGGER fail_session_inserts BEFORE INSERT ON sessions \
             BEGIN SELECT RAISE(ABORT, 'session insert blocked'); END",
            [],
        )
        .expect("install trigger");
    });
}

/// Change the primary root's mode through `update_workspace`, which bumps the
/// workspace generation.
pub fn change_root_mode(f: &Fixture, mode: RootMode) {
    let current = f
        .service
        .get_workspace(f.workspace.clone())
        .expect("workspace");
    let roots = current
        .roots
        .into_iter()
        .map(|mut root| {
            root.mode = mode;
            root
        })
        .collect();
    f.service
        .update_workspace(UpdateWorkspace {
            id: f.workspace.clone(),
            expected_generation: Some(current.generation),
            name: None,
            roots: Some(roots),
            default_agent_id: None,
            trust: None,
        })
        .expect("update");
}

/// The JSON definition file for one workspace generation.
pub fn generation_file(f: &Fixture, generation: u64) -> PathBuf {
    f.service
        .paths()
        .workspaces
        .join(f.workspace.to_string())
        .join("generations")
        .join(format!("{generation}.json"))
}

/// Insert one active preset generation and advance the preset's current
/// generation so a fresh create resolves it.
pub fn add_preset_generation(f: &Fixture, id: PresetId, generation: u64, hash: &str) {
    f.service.with_connection(|conn| {
        conn.execute(
            "INSERT INTO preset_generations \
             (preset_id, generation, content_hash, manifest_hash, prompt_hash, status, created_at, \
              requested_capabilities) \
             VALUES (?1, ?2, ?3, ?3, ?3, 'active', 0, '[]')",
            rusqlite::params![id.to_string(), generation as i64, hash],
        )
        .expect("generation row");
        conn.execute(
            "UPDATE agent_presets SET current_generation = ?2 WHERE id = ?1",
            rusqlite::params![id.to_string(), generation as i64],
        )
        .expect("current generation");
    });
}

/// Insert one active preset generation with the empty prompt hash.
pub fn bump_preset_generation(f: &Fixture, id: PresetId, generation: u64) {
    add_preset_generation(f, id, generation, EMPTY_SHA256);
}

/// Delete one preset generation row.
pub fn delete_preset_generation(f: &Fixture, id: PresetId, generation: u64) {
    f.service.with_connection(|conn| {
        conn.execute(
            "DELETE FROM preset_generations WHERE preset_id = ?1 AND generation = ?2",
            rusqlite::params![id.to_string(), generation as i64],
        )
        .expect("delete preset generation");
    });
}

/// Remove one workspace generation definition: the JSON file and its row.
pub fn delete_workspace_generation(f: &Fixture, generation: u64) {
    std::fs::remove_file(generation_file(f, generation)).expect("remove generation file");
    f.service
        .with_connection(|conn| {
            conn.execute(
                "DELETE FROM workspace_generations WHERE workspace_id = ?1 AND generation = ?2",
                rusqlite::params![f.workspace.to_string(), generation as i64],
            )
        })
        .expect("remove row");
}
