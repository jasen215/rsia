//! Session create, list, archive, and restore (spec 26 §3.2 rules 11-12, 16;
//! plan Task 9).

mod support;

use std::sync::Arc;

use rsia_core::EventStore;
use rsia_protocol::{AgentId, ClientId, SessionEvent, SessionId, Timestamp, TurnId};
use rsia_storage::registry::{
    Clock, CreateSession, RegisterWorkspace, Registry, RegistryError, RegistryService,
    builtin_preset_id,
};

const NOW: i64 = 1_793_232_000_000;

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(NOW)
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    _project: tempfile::TempDir,
    service: RegistryService,
    agent: AgentId,
    workspace: rsia_protocol::WorkspaceId,
}

fn fixture() -> Fixture {
    let dir = support::temp_dir();
    let service =
        RegistryService::open_with_clock(support::paths_in(dir.path()), Arc::new(FixedClock))
            .expect("open registry");
    let agent = support::seed_agent(
        &service,
        AgentId::parse("agent-a").unwrap(),
        support::agent_config("Scout"),
    );
    let project = support::temp_dir();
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
        _project: project,
        service,
        agent: agent.id.clone(),
        workspace: workspace.id.clone(),
    }
}

fn request(fixture: &Fixture) -> CreateSession {
    CreateSession {
        agent_id: fixture.agent.clone(),
        workspace_id: Some(fixture.workspace.clone()),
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

struct FixtureWithSession {
    fixture: Fixture,
    session: SessionId,
}

fn fixture_with_session() -> FixtureWithSession {
    let fixture = fixture();
    let session = fixture
        .service
        .create_session(request(&fixture))
        .expect("session")
        .session_id;
    FixtureWithSession { fixture, session }
}

fn insert_turn(service: &RegistryService, session: SessionId, state: &str) {
    service
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO turns (id, session_id, idx, state, started_at) \
                 VALUES (?1, ?2, 0, ?3, ?4)",
                rusqlite::params![TurnId::new().to_string(), session.to_string(), state, NOW],
            )
        })
        .expect("turn");
}

#[test]
fn get_session_reads_the_row_and_an_unknown_id_is_not_found() {
    let fixture = fixture_with_session();
    let row = fixture
        .fixture
        .service
        .get_session(fixture.session)
        .expect("the row exists");
    assert_eq!(row.id, fixture.session);
    assert_eq!(row.agent_id, fixture.fixture.agent);
    assert_eq!(row.workspace_id, fixture.fixture.workspace);
    assert_eq!(row.last_seq, 0);
    assert!(matches!(
        fixture
            .fixture
            .service
            .get_session(SessionId::new())
            .unwrap_err(),
        RegistryError::NotFound {
            what: "session",
            ..
        }
    ));
}

#[test]
fn a_created_session_has_a_header_and_a_row() {
    let fixture = fixture_with_session();
    let events = fixture
        .fixture
        .service
        .store()
        .read_from(fixture.session, 1, 1)
        .expect("read");
    assert!(matches!(events[0].event, SessionEvent::Header(_)));
    assert_eq!(events[0].seq, 1);
    let row = read_row(&fixture.fixture.service, fixture.session);
    assert_eq!(row.status, "active");
    assert_eq!(row.last_seq, 0);
    assert_eq!(row.archived_at, None);
    let summary = fixture
        .fixture
        .service
        .list_sessions(fixture.fixture.agent, true, None, 50)
        .expect("list")
        .items
        .remove(0);
    assert_eq!(summary.turn_count, 0);
}

#[test]
fn a_created_session_pins_the_resolved_preset() {
    let fixture = fixture_with_session();
    let row = read_row(&fixture.fixture.service, fixture.session);
    assert_eq!(row.preset_id, Some(builtin_preset_id()));
    assert_eq!(row.preset_generation, Some(1));
    assert_eq!(
        row.preset_prompt_hash.as_deref(),
        Some(rsia_storage::registry::EMPTY_SHA256)
    );
}

#[test]
fn creating_in_a_workspace_that_left_the_list_reuses_its_generation() {
    let fixture = fixture();
    let cwd = fixture
        .service
        .get_workspace(fixture.workspace.clone())
        .expect("workspace")
        .primary_root
        .to_string_lossy()
        .into_owned();
    fixture
        .service
        .remove_workspace(fixture.workspace.clone())
        .expect("remove workspace");
    let handle = fixture
        .service
        .create_session(CreateSession {
            cwd: Some(cwd),
            ..request(&fixture)
        })
        .expect("the generation is still on disk");
    assert_eq!(handle.workspace_id, fixture.workspace);
    assert!(
        fixture
            .service
            .list_workspaces(None, 10)
            .expect("list")
            .page
            .items
            .is_empty()
    );
}

#[test]
fn archiving_waits_for_an_approval_turn() {
    let fixture = fixture_with_session();
    insert_turn(
        &fixture.fixture.service,
        fixture.session,
        "waiting_approval",
    );
    let error = fixture
        .fixture
        .service
        .archive_session(fixture.session)
        .expect_err("refused");
    assert!(matches!(error, RegistryError::Conflict { reason, .. } if reason == "active_turn"));
}

#[test]
fn a_session_with_finished_turns_archives() {
    let fixture = fixture_with_session();
    insert_turn(&fixture.fixture.service, fixture.session, "finished");
    let summary = fixture
        .fixture
        .service
        .archive_session(fixture.session)
        .expect("archive");
    assert!(summary.archived);
    let row = read_row(&fixture.fixture.service, fixture.session);
    assert_eq!(row.status, "archived");
    assert_eq!(row.archived_at, Some(NOW));
}

#[test]
fn archiving_and_restoring_are_idempotent_and_keep_the_log() {
    let fixture = fixture_with_session();
    let before = fixture
        .fixture
        .service
        .store()
        .read_from(fixture.session, 1, 100)
        .expect("log")
        .len();
    fixture
        .fixture
        .service
        .archive_session(fixture.session)
        .expect("archive");
    fixture
        .fixture
        .service
        .archive_session(fixture.session)
        .expect("archive again");
    let restored = fixture
        .fixture
        .service
        .restore_session(fixture.session)
        .expect("restore");
    assert!(!restored.archived);
    assert_eq!(
        read_row(&fixture.fixture.service, fixture.session).archived_at,
        None
    );
    let after = fixture
        .fixture
        .service
        .store()
        .read_from(fixture.session, 1, 100)
        .expect("log")
        .len();
    assert_eq!(before, after);
}

#[test]
fn restoring_a_session_works_after_its_workspace_leaves_the_list() {
    let fixture = fixture_with_session();
    fixture
        .fixture
        .service
        .archive_session(fixture.session)
        .expect("archive session");
    fixture
        .fixture
        .service
        .remove_workspace(fixture.fixture.workspace)
        .expect("remove workspace");
    let restored = fixture
        .fixture
        .service
        .restore_session(fixture.session)
        .expect("restore");
    assert!(!restored.archived);
}

#[test]
fn listing_sessions_hides_archived_ones_by_default() {
    let fixture = fixture_with_session();
    let second = fixture
        .fixture
        .service
        .create_session(request(&fixture.fixture))
        .expect("second")
        .session_id;
    fixture
        .fixture
        .service
        .archive_session(fixture.session)
        .expect("archive");
    assert_eq!(
        fixture
            .fixture
            .service
            .list_sessions(fixture.fixture.agent.clone(), false, None, 50)
            .expect("active")
            .items
            .len(),
        1
    );
    assert_eq!(
        fixture
            .fixture
            .service
            .list_sessions(fixture.fixture.agent.clone(), true, None, 50)
            .expect("all")
            .items
            .len(),
        2
    );
    assert!(
        fixture
            .fixture
            .service
            .list_sessions(fixture.fixture.agent.clone(), false, None, 50)
            .expect("active")
            .items
            .iter()
            .any(|summary| summary.session_id == second)
    );
}

#[test]
fn a_cursor_from_another_filter_is_rejected() {
    let fixture = fixture_with_session();
    fixture
        .fixture
        .service
        .create_session(request(&fixture.fixture))
        .expect("second");
    let page = fixture
        .fixture
        .service
        .list_sessions(fixture.fixture.agent.clone(), false, None, 1)
        .expect("page");
    assert!(page.has_more);
    let error = fixture
        .fixture
        .service
        .list_sessions(fixture.fixture.agent.clone(), true, page.next_cursor, 1)
        .expect_err("cursor");
    assert!(matches!(error, RegistryError::CursorInvalid { .. }));
}

#[test]
fn an_explicit_preset_is_stored_on_the_session() {
    let fixture = fixture();
    let minimal =
        rsia_protocol::PresetId::parse(rsia_storage::registry::BUILTIN_MINIMAL_ID).expect("id");
    let session = fixture
        .service
        .create_session(CreateSession {
            preset_id: Some(minimal),
            preset_generation: Some(1),
            ..request(&fixture)
        })
        .expect("session");
    assert_eq!(session.preset_id, minimal);
}

struct SessionRow {
    status: String,
    last_seq: u64,
    archived_at: Option<i64>,
    preset_id: Option<rsia_protocol::PresetId>,
    preset_generation: Option<u64>,
    preset_prompt_hash: Option<String>,
}

fn read_row(service: &RegistryService, session: SessionId) -> SessionRow {
    service.with_connection(|conn| {
        conn.query_row(
            "SELECT status, last_seq, archived_at, preset_id, preset_generation, \
             preset_prompt_hash FROM sessions WHERE id = ?1",
            [session.to_string()],
            |row| {
                Ok(SessionRow {
                    status: row.get::<_, String>(0)?,
                    last_seq: row.get::<_, Option<i64>>(1)?.unwrap_or_default() as u64,
                    archived_at: row.get::<_, Option<i64>>(2)?,
                    preset_id: row
                        .get::<_, Option<String>>(3)?
                        .and_then(|text| rsia_protocol::PresetId::parse(&text).ok()),
                    preset_generation: row.get::<_, Option<i64>>(4)?.map(|value| value as u64),
                    preset_prompt_hash: row.get::<_, Option<String>>(5)?,
                })
            },
        )
        .expect("row")
    })
}

#[test]
fn rebuilding_indexes_does_not_change_archive_state() {
    let fixture = fixture_with_session();
    fixture
        .fixture
        .service
        .archive_session(fixture.session)
        .expect("archive session");
    let before = fixture
        .fixture
        .service
        .list_sessions(fixture.fixture.agent.clone(), true, None, 50)
        .expect("list");
    fixture
        .fixture
        .service
        .index()
        .rebuild_indexes(fixture.fixture.service.store())
        .expect("rebuild");
    let after = fixture
        .fixture
        .service
        .list_sessions(fixture.fixture.agent, true, None, 50)
        .expect("list");
    assert_eq!(before, after);
    assert_eq!(
        read_row(&fixture.fixture.service, fixture.session).status,
        "archived"
    );
}

#[test]
fn a_cursor_from_another_agent_is_rejected() {
    let fixture = fixture_with_session();
    fixture
        .fixture
        .service
        .create_session(request(&fixture.fixture))
        .expect("second");
    let page = fixture
        .fixture
        .service
        .list_sessions(fixture.fixture.agent, false, None, 1)
        .expect("page");
    let other = support::seed_agent(
        &fixture.fixture.service,
        AgentId::parse("agent-b").unwrap(),
        support::agent_config("Other"),
    );
    let error = fixture
        .fixture
        .service
        .list_sessions(other.id, false, page.next_cursor, 1)
        .expect_err("cursor");
    assert!(matches!(error, RegistryError::CursorInvalid { .. }));
}

#[test]
fn listing_skips_a_session_row_with_a_legacy_workspace_id() {
    let f = fixture();
    let legacy = f.service.create_session(request(&f)).expect("legacy");
    let kept = f.service.create_session(request(&f)).expect("kept");
    f.service.with_connection(|conn| {
        conn.execute(
            "UPDATE sessions SET workspace_id = '01JCE7Y8Z6QK4M2N8V3T5B9X20' WHERE id = ?1",
            [legacy.session_id.to_string()],
        )
        .expect("corrupt row");
    });

    let page = f
        .service
        .list_sessions(f.agent.clone(), false, None, 50)
        .expect("list");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].session_id, kept.session_id);
}
