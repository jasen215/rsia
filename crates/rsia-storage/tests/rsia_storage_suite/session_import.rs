#![allow(dead_code, unused_imports)]
//! Rebuilding a missing `sessions` row from its log header (spec 27.2 §3.2).

use crate::support;

use rsia_protocol::{ClientId, SessionId};
use rsia_storage::import_session_rows;

use support::broken_registry::BrokenRegistry;
use support::damaged_log::append_torn_line;
use support::session_import::{
    bump_workspace_generation, delete_agent, delete_preset_generation, delete_workspace_generation,
    fixture, fixture_with_header_only, fixture_with_legacy_session, fixture_with_profile, read_row,
    read_row_optional,
};

#[test]
fn imports_a_missing_bound_session_row() {
    let f = fixture();
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.imported, 1);
    assert!(report.legacy_unbound.is_empty());
    let row = read_row(&f.index, f.session_id);
    assert_eq!(row.workspace_generation, Some(f.workspace_generation));
    assert_eq!(row.preset_id, Some(f.preset_id.to_string()));
    assert_eq!(row.preset_generation, Some(f.preset_generation));
    assert_eq!(
        row.preset_prompt_hash.as_deref(),
        Some(f.expected_prompt_hash.as_str())
    );
    assert_eq!(
        row.last_seq,
        Some(f.last_turn_end_seq),
        "the last turn.end, not the custom event"
    );
    assert_eq!(row.last_active_at, Some(f.last_turn_end_time.as_millis()));
    assert_eq!(row.status, "active");
    assert_eq!(
        row.client_id.as_deref(),
        Some(ClientId::IMPORTED.to_string().as_str())
    );
    assert_eq!(row.created_at, Some(f.header_created_at.as_millis()));
}

#[test]
fn a_header_only_session_imports_with_a_zero_cursor() {
    let f = fixture_with_header_only();
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.imported, 1);
    let row = read_row(&f.index, f.session_id);
    assert_eq!(row.last_seq, Some(0));
    assert_eq!(row.last_active_at, Some(f.header_created_at.as_millis()));
}

#[test]
fn imports_the_requested_security_profile_from_the_header() {
    let f = fixture_with_profile("read-only");
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.imported, 1);
    let row = read_row(&f.index, f.session_id);
    assert_eq!(row.security_profile.as_deref(), Some("read-only"));
}

#[test]
fn a_second_import_is_a_noop() {
    let f = fixture();
    import_session_rows(&f.store, &f.index, &f.service).expect("first");
    let second = import_session_rows(&f.store, &f.index, &f.service).expect("second");
    assert_eq!(second.imported, 0);
    assert_eq!(second.backfilled, 0);
}

#[test]
fn a_directory_without_a_header_is_reported_not_fatal() {
    let f = fixture();
    std::fs::create_dir_all(f.store.sessions_root().join(SessionId::new().to_string()))
        .expect("dir");
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.invalid_headers.len(), 1);
    assert_eq!(report.imported, 1);
}

#[test]
fn an_unbound_legacy_session_gets_no_row() {
    let f = fixture_with_legacy_session();
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.legacy_unbound, vec![f.session_id]);
    assert!(read_row_optional(&f.index, f.session_id).is_none());
}

#[test]
fn an_orphan_agent_or_workspace_is_not_imported() {
    let f = fixture();
    delete_agent(&f, f.agent.clone());
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.orphan_bindings, vec![f.session_id]);
    assert_eq!(report.imported, 0);
}

#[test]
fn a_missing_workspace_generation_is_not_imported() {
    let f = fixture();
    bump_workspace_generation(&f);
    delete_workspace_generation(&f, f.workspace_generation);
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.missing_workspace_generation, vec![f.session_id]);
    assert_eq!(report.imported, 0);
}

#[test]
fn a_missing_preset_is_not_imported() {
    let f = fixture();
    delete_preset_generation(&f.index, f.preset_id, f.preset_generation);
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.missing_preset, vec![f.session_id]);
    assert_eq!(report.imported, 0);
}

#[test]
fn a_torn_header_is_a_read_error_not_an_invalid_header() {
    let f = fixture();
    let id = SessionId::new();
    let dir = f.store.sessions_root().join(id.to_string());
    std::fs::create_dir_all(&dir).expect("session dir");
    std::fs::write(dir.join("events-000001.jsonl"), b"{\"id\":").expect("torn header");
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.read_errors, vec![id]);
    assert!(report.invalid_headers.is_empty());
    assert!(read_row_optional(&f.index, id).is_none());
}

#[test]
fn a_torn_tail_is_reported_and_leaves_no_partial_row() {
    let f = fixture();
    append_torn_line(&f.store, f.session_id, "{\"id\":\"trunc");
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.read_errors, vec![f.session_id]);
    assert!(read_row_optional(&f.index, f.session_id).is_none());
}

#[test]
fn an_imported_row_is_listable_through_the_registry() {
    use rsia_storage::registry::Registry;

    let f = fixture();
    import_session_rows(&f.store, &f.index, &f.service).expect("import");
    f.service
        .index()
        .rebuild_indexes(&f.store)
        .expect("rebuild the index from the log");
    let page = f
        .service
        .list_sessions(f.agent, false, None, 10)
        .expect("list");
    let item = page
        .items
        .iter()
        .find(|item| item.session_id == f.session_id)
        .expect("the rebuilt row is discoverable");
    assert_eq!(item.turn_count, 1, "derived from one turn.start event");
    let row = read_row(&f.index, f.session_id);
    assert_eq!(
        row.client_id.as_deref(),
        Some(ClientId::IMPORTED.to_string().as_str())
    );
}

#[test]
fn registry_unavailable_writes_nothing_and_keeps_starting() {
    let f = fixture();
    let broken = BrokenRegistry::failing(f.service);
    let report = import_session_rows(&f.store, &f.index, &broken).expect("import");
    assert!(report.registry_unavailable);
    assert_eq!(report.imported, 0);
    assert!(read_row_optional(&f.index, f.session_id).is_none());
}
