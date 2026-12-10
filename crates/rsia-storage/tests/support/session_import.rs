//! A fixture for the startup-import tests (spec 27.2 §3.2).
//!
//! `fixture()` writes a complete bound session log and deletes its row, so the
//! import must rebuild it. Every value the assertions compare against is
//! computed here from the real registry, never hard-coded twice.

#![allow(dead_code)]

use std::sync::Arc;

use rusqlite::OptionalExtension;

use rsia_protocol::{
    AgentId, Event, EventId, MessageId, PresetId, SessionEvent, SessionHeader, SessionId,
    Timestamp, TurnEndReason, TurnId, WorkspaceId,
};
use rsia_storage::registry::{
    Clock, RegisterWorkspace, Registry, RegistryService, UpdateWorkspace,
};
use rsia_storage::{JsonlEventStore, SqliteIndex};

const BASE: i64 = 1_793_232_000_000;

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(BASE)
    }
}

pub struct Fixture {
    _dir: tempfile::TempDir,
    _project: tempfile::TempDir,
    pub service: RegistryService,
    pub store: JsonlEventStore,
    pub index: SqliteIndex,
    pub agent: AgentId,
    pub workspace: WorkspaceId,
    pub workspace_generation: u64,
    pub preset_id: PresetId,
    pub preset_generation: u64,
    pub expected_prompt_hash: String,
    pub session_id: SessionId,
    pub header_created_at: Timestamp,
    pub last_turn_end_seq: u64,
    pub last_turn_end_time: Timestamp,
}

struct Base {
    dir: tempfile::TempDir,
    project: tempfile::TempDir,
    service: RegistryService,
    store: JsonlEventStore,
    index: SqliteIndex,
    agent: AgentId,
    workspace: WorkspaceId,
    workspace_generation: u64,
    preset_id: PresetId,
    preset_generation: u64,
    expected_prompt_hash: String,
}

fn base() -> Base {
    let dir = super::temp_dir();
    let service =
        RegistryService::open_with_clock(super::paths_in(dir.path()), Arc::new(FixedClock))
            .expect("open registry");
    let agent = super::seed_agent(
        &service,
        AgentId::parse("agent-a").unwrap(),
        super::agent_config("Scout"),
    );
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
    let resolved = service
        .resolve_preset(agent.id.clone(), None)
        .expect("deployment preset");
    let paths = service.paths().clone();
    let store = JsonlEventStore::open(&paths.sessions);
    let index = SqliteIndex::open(&paths.db).expect("index");
    Base {
        dir,
        project,
        service,
        store,
        index,
        agent: agent.id.clone(),
        workspace: workspace.id.clone(),
        workspace_generation: workspace.generation,
        preset_id: resolved.preset.preset_id,
        preset_generation: resolved.preset.generation,
        expected_prompt_hash: resolved.prompt_hash.as_str().to_string(),
    }
}

impl Base {
    fn header(&self, id: SessionId) -> SessionHeader {
        SessionHeader {
            id,
            format_version: 1,
            created_at: Timestamp::from_millis(BASE),
            cwd: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "test".into(),
            agent_id: Some(self.agent.clone()),
            workspace_id: Some(self.workspace.clone()),
            workspace_generation: Some(self.workspace_generation),
            preset_id: Some(self.preset_id),
            preset_generation: Some(self.preset_generation),
            security_profile: None,
        }
    }

    fn fixture(
        self,
        session_id: SessionId,
        header_created_at: Timestamp,
        last_turn_end_seq: u64,
        last_turn_end_time: Timestamp,
    ) -> Fixture {
        Fixture {
            _dir: self.dir,
            _project: self.project,
            service: self.service,
            store: self.store,
            index: self.index,
            agent: self.agent,
            workspace: self.workspace,
            workspace_generation: self.workspace_generation,
            preset_id: self.preset_id,
            preset_generation: self.preset_generation,
            expected_prompt_hash: self.expected_prompt_hash,
            session_id,
            header_created_at,
            last_turn_end_seq,
            last_turn_end_time,
        }
    }
}

fn append(store: &JsonlEventStore, id: SessionId, seq: u64, event: SessionEvent) {
    let at = Timestamp::from_millis(BASE + seq as i64 * 1_000);
    let event = Event::new(EventId::new(), id, seq, event, None, None, at).expect("event");
    store.append(event).expect("append");
}

/// A complete bound session: header, turn, and a trailing custom event.
pub fn fixture() -> Fixture {
    let base = base();
    let id = SessionId::new();
    append(&base.store, id, 1, SessionEvent::Header(base.header(id)));
    append(
        &base.store,
        id,
        2,
        SessionEvent::TurnStart {
            turn_id: TurnId::new(),
            input_message_id: MessageId::new(),
        },
    );
    append(
        &base.store,
        id,
        3,
        SessionEvent::TurnEnd {
            turn_id: TurnId::new(),
            reason: TurnEndReason::Completed,
            output_message_id: None,
            finish_reason: None,
            usage: None,
            error_code: None,
            abort_cause: None,
        },
    );
    append(
        &base.store,
        id,
        4,
        SessionEvent::Custom {
            kind: "test.note".into(),
            payload: serde_json::json!({}),
            display: false,
        },
    );
    delete_row(&base.index, id);
    base.fixture(
        id,
        Timestamp::from_millis(BASE),
        3,
        Timestamp::from_millis(BASE + 3_000),
    )
}

/// A bound session with only its header.
pub fn fixture_with_header_only() -> Fixture {
    let base = base();
    let id = SessionId::new();
    append(&base.store, id, 1, SessionEvent::Header(base.header(id)));
    delete_row(&base.index, id);
    base.fixture(
        id,
        Timestamp::from_millis(BASE),
        0,
        Timestamp::from_millis(BASE),
    )
}

/// A complete bound session whose header requests a security profile.
pub fn fixture_with_profile(profile: &str) -> Fixture {
    let base = base();
    let id = SessionId::new();
    let mut header = base.header(id);
    header.security_profile = Some(profile.to_owned());
    append(&base.store, id, 1, SessionEvent::Header(header));
    delete_row(&base.index, id);
    base.fixture(
        id,
        Timestamp::from_millis(BASE),
        0,
        Timestamp::from_millis(BASE),
    )
}

/// A header with no binding fields at all.
pub fn fixture_with_legacy_session() -> Fixture {
    let base = base();
    let id = SessionId::new();
    let mut header = base.header(id);
    header.agent_id = None;
    header.workspace_id = None;
    header.workspace_generation = None;
    header.preset_id = None;
    header.preset_generation = None;
    append(&base.store, id, 1, SessionEvent::Header(header));
    delete_row(&base.index, id);
    base.fixture(
        id,
        Timestamp::from_millis(BASE),
        0,
        Timestamp::from_millis(BASE),
    )
}

/// A complete existing row whose five binding columns are all non-`NULL`.
pub fn fixture_with_fully_bound_row(hash: Option<&str>) -> Fixture {
    let f = fixture();
    f.index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO sessions (id, agent_id, workspace_id, workspace_generation, \
                 client_id, preset_id, preset_generation, preset_prompt_hash, format_version, \
                 status, last_seq, created_at, last_active_at) \
                 VALUES (?1, ?2, ?3, ?4, 'kept', ?5, ?6, ?7, 1, 'active', ?8, ?9, ?10)",
                rusqlite::params![
                    f.session_id.to_string(),
                    f.agent.to_string(),
                    f.workspace.to_string(),
                    f.workspace_generation as i64,
                    f.preset_id.to_string(),
                    f.preset_generation as i64,
                    hash,
                    f.last_turn_end_seq as i64,
                    f.header_created_at.as_millis(),
                    f.last_turn_end_time.as_millis(),
                ],
            )
        })
        .expect("insert fully bound row");
    f
}

pub struct RowSnapshot {
    pub status: String,
    pub archived_at: Option<i64>,
    pub client_id: Option<String>,
    pub agent_id: Option<String>,
    pub workspace_id: Option<String>,
    pub workspace_generation: Option<u64>,
    pub preset_id: Option<String>,
    pub preset_generation: Option<u64>,
    pub preset_prompt_hash: Option<String>,
    pub format_version: Option<u16>,
    pub parent_session_id: Option<String>,
    pub last_seq: Option<u64>,
    pub created_at: Option<i64>,
    pub last_active_at: Option<i64>,
    pub origin: Option<String>,
    pub security_profile: Option<String>,
}

pub fn read_row_optional(index: &SqliteIndex, id: SessionId) -> Option<RowSnapshot> {
    index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT status, archived_at, client_id, agent_id, workspace_id, \
                 workspace_generation, preset_id, preset_generation, preset_prompt_hash, \
                 format_version, parent_session_id, last_seq, created_at, last_active_at, origin, \
                 security_profile FROM sessions WHERE id = ?1",
                [id.to_string()],
                |row| {
                    Ok(RowSnapshot {
                        status: row.get::<_, Option<String>>(0)?.unwrap_or_default(),
                        archived_at: row.get(1)?,
                        client_id: row.get(2)?,
                        agent_id: row.get(3)?,
                        workspace_id: row.get(4)?,
                        workspace_generation: row
                            .get::<_, Option<i64>>(5)?
                            .map(|value| value as u64),
                        preset_id: row.get(6)?,
                        preset_generation: row.get::<_, Option<i64>>(7)?.map(|value| value as u64),
                        preset_prompt_hash: row.get(8)?,
                        format_version: row.get::<_, Option<i64>>(9)?.map(|value| value as u16),
                        parent_session_id: row.get(10)?,
                        last_seq: row.get::<_, Option<i64>>(11)?.map(|value| value as u64),
                        created_at: row.get(12)?,
                        last_active_at: row.get(13)?,
                        origin: row.get(14)?,
                        security_profile: row.get(15)?,
                    })
                },
            )
            .optional()
        })
        .expect("read row")
}

pub fn read_row(index: &SqliteIndex, id: SessionId) -> RowSnapshot {
    read_row_optional(index, id).expect("row exists")
}

pub fn delete_row(index: &SqliteIndex, id: SessionId) {
    index
        .with_connection(|conn| {
            conn.execute("DELETE FROM sessions WHERE id = ?1", [id.to_string()])
        })
        .expect("delete row");
}

pub fn delete_agent(f: &Fixture, id: AgentId) {
    f.index
        .with_connection(|conn| conn.execute("DELETE FROM agents WHERE id = ?1", [id.to_string()]))
        .expect("delete agent");
}

pub fn delete_preset_generation(index: &SqliteIndex, id: PresetId, generation: u64) {
    index
        .with_connection(|conn| {
            conn.execute(
                "DELETE FROM preset_generations WHERE preset_id = ?1 AND generation = ?2",
                rusqlite::params![id.to_string(), generation as i64],
            )
        })
        .expect("delete preset generation");
}

pub fn delete_workspace_generation(f: &Fixture, generation: u64) {
    let path = f
        .service
        .paths()
        .workspaces
        .join(f.workspace.to_string())
        .join("generations")
        .join(format!("{generation}.json"));
    let _ = std::fs::remove_file(&path);
    f.index
        .with_connection(|conn| {
            conn.execute(
                "DELETE FROM workspace_generations WHERE workspace_id = ?1 AND generation = ?2",
                rusqlite::params![f.workspace.to_string(), generation as i64],
            )
        })
        .expect("delete workspace generation");
}

/// Advance the live workspace generation so reconcile no longer rewrites the
/// generation a fixture session pinned.
pub fn bump_workspace_generation(f: &Fixture) {
    use rsia_protocol::RootMode;
    let current = f
        .service
        .get_workspace(f.workspace.clone())
        .expect("workspace");
    let roots = current
        .roots
        .into_iter()
        .map(|mut root| {
            root.mode = match root.mode {
                RootMode::Rw => RootMode::Ro,
                RootMode::Ro => RootMode::Rw,
            };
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
        .expect("bump workspace generation");
}
