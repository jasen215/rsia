#![allow(dead_code, unused_imports)]
//! The `sessions` row read seams (spec 27.2 §3.2 steps 1 and 7).

use rsia_protocol::SessionId;
use rsia_storage::SqliteIndex;
use rsia_storage::index::StoredBinding;

fn insert_raw_session(
    index: &SqliteIndex,
    id: &str,
    agent: Option<&str>,
    workspace: Option<&str>,
    workspace_generation: Option<i64>,
    preset: Option<&str>,
    preset_generation: Option<i64>,
) {
    index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO sessions (id, agent_id, workspace_id, workspace_generation, \
                 preset_id, preset_generation) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    id,
                    agent,
                    workspace,
                    workspace_generation,
                    preset,
                    preset_generation
                ],
            )
        })
        .expect("insert raw session");
}

#[test]
fn session_ids_lists_every_row_in_order() {
    let index = SqliteIndex::open_in_memory().expect("index");
    insert_raw_session(
        &index,
        "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
        None,
        None,
        None,
        None,
        None,
    );
    insert_raw_session(
        &index,
        "01JCE7Y8Z6QK4M2N8V3T5B9X1A",
        None,
        None,
        None,
        None,
        None,
    );
    let ids: Vec<String> = index
        .session_ids()
        .expect("ids")
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        ids,
        ["01JCE7Y8Z6QK4M2N8V3T5B9X1A", "01JCE7Y8Z6QK4M2N8V3T5B9X1B"]
    );
}

#[test]
fn session_binding_reads_the_binding_columns() {
    let index = SqliteIndex::open_in_memory().expect("index");
    insert_raw_session(
        &index,
        "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
        Some("agent-a"),
        Some("workspace-a"),
        Some(3),
        None,
        Some(1),
    );
    let id = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").expect("id");
    let binding: StoredBinding = index.session_binding(id).expect("read").expect("row");
    assert_eq!(binding.workspace_generation, Some(3));
    assert_eq!(binding.preset_generation, Some(1));
    assert!(!binding.is_fully_bound());
    assert_eq!(index.session_binding(SessionId::new()).expect("read"), None);
}

fn insert_status(index: &SqliteIndex, id: &str, status: Option<&str>) {
    index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO sessions (id, status) VALUES (?1, ?2)",
                rusqlite::params![id, status],
            )
        })
        .expect("insert a status row");
}

#[test]
fn session_status_reads_active() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let id = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1A").expect("id");
    insert_status(&index, &id.to_string(), Some("active"));
    assert_eq!(
        rsia_storage::session_status(&index, id).expect("read"),
        Some(rsia_core::domain::SessionStatus::Active)
    );
}

#[test]
fn session_status_reads_archived() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let id = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1A").expect("id");
    insert_status(&index, &id.to_string(), Some("archived"));
    assert_eq!(
        rsia_storage::session_status(&index, id).expect("read"),
        Some(rsia_core::domain::SessionStatus::Archived)
    );
}

#[test]
fn session_status_is_none_only_for_a_missing_row() {
    let index = SqliteIndex::open_in_memory().expect("index");
    assert_eq!(
        rsia_storage::session_status(&index, SessionId::new()).expect("read"),
        None
    );
}

#[test]
fn an_unknown_status_decodes_as_active_like_the_registry() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let unknown = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1A").expect("id");
    let null = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").expect("id");
    insert_status(&index, &unknown.to_string(), Some("from_a_newer_build"));
    insert_status(&index, &null.to_string(), None);
    for id in [unknown, null] {
        assert_eq!(
            rsia_storage::session_status(&index, id).expect("read"),
            Some(rsia_core::domain::SessionStatus::Active)
        );
    }
}

#[test]
fn stored_binding_carries_the_security_profile() {
    let index = SqliteIndex::open_in_memory().expect("index");
    index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO sessions (id, security_profile) VALUES \
                 ('01JCE7Y8Z6QK4M2N8V3T5B9X1B', 'read-only')",
                [],
            )
        })
        .expect("insert");
    let id = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").expect("id");
    assert_eq!(
        index
            .session_binding(id)
            .expect("read")
            .expect("row")
            .security_profile
            .as_deref(),
        Some("read-only")
    );
}
