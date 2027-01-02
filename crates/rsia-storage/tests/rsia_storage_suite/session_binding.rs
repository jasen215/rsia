#![allow(dead_code, unused_imports)]
//! The immutable session binding read (spec 27 §3.1, plan Task 9): a session
//! pins six values at creation time, later preset or workspace changes never
//! move them, archive/restore is transparent, and a missing generation is a
//! hard error rather than a fallback to the current row.

use crate::support;

use rsia_protocol::{
    ClientId, Event, EventId, RootMode, SessionEvent, SessionHeader, SessionId, Timestamp,
    WorkspaceId,
};
use rsia_storage::registry::{
    CreateSession, EMPTY_SHA256, Registry, RegistryError, RegistryService, builtin_preset_id,
};

use support::session::{
    Fixture, add_preset_generation, change_root_mode, delete_preset_generation,
    delete_workspace_generation, fail_session_inserts, fixture,
};

#[test]
fn the_binding_reads_the_six_pinned_values() {
    let f = fixture();
    let handle = f.service.create_session(f.request()).expect("create");
    let binding = f
        .service
        .session_binding(handle.session_id)
        .expect("binding");
    assert_eq!(binding.agent_id, f.agent);
    assert_eq!(binding.workspace_id, f.workspace);
    assert_eq!(binding.workspace_generation, 1);
    assert_eq!(binding.preset_id, builtin_preset_id());
    assert_eq!(binding.preset_generation, 1);
    assert_eq!(binding.preset_prompt_hash.as_str(), EMPTY_SHA256);
}

#[test]
fn a_new_preset_or_workspace_generation_does_not_change_a_session() {
    let f = fixture();
    let handle = f.service.create_session(f.request()).expect("create");
    let before = f
        .service
        .session_binding(handle.session_id)
        .expect("before");
    change_root_mode(&f, RootMode::Ro);
    add_preset_generation(
        &f,
        builtin_preset_id(),
        2,
        "1111111111111111111111111111111111111111111111111111111111111111",
    );
    let after = f.service.session_binding(handle.session_id).expect("after");
    assert_eq!(before, after);
    let fresh = f.service.create_session(f.request()).expect("fresh");
    assert_eq!(fresh.workspace_generation, 2);
    assert_eq!(fresh.preset_generation, 2);
    assert_eq!(
        fresh.preset_prompt_hash.as_str(),
        "1111111111111111111111111111111111111111111111111111111111111111"
    );
}

#[test]
fn archiving_and_restoring_do_not_change_the_binding() {
    let f = fixture();
    let handle = f.service.create_session(f.request()).expect("create");
    let before = f
        .service
        .session_binding(handle.session_id)
        .expect("before");
    f.service
        .archive_session(handle.session_id)
        .expect("archive");
    f.service
        .restore_session(handle.session_id)
        .expect("restore");
    assert_eq!(
        f.service.session_binding(handle.session_id).expect("after"),
        before
    );
}

#[test]
fn a_missing_preset_generation_is_not_found() {
    let f = fixture();
    let handle = f.service.create_session(f.request()).expect("create");
    delete_preset_generation(&f, builtin_preset_id(), 1);
    let error = f
        .service
        .session_binding(handle.session_id)
        .expect_err("missing");
    assert!(matches!(
        error,
        RegistryError::NotFound { what: "preset", .. }
    ));
}

#[test]
fn a_missing_workspace_generation_is_not_found() {
    let f = fixture();
    let handle = f.service.create_session(f.request()).expect("create");
    delete_workspace_generation(&f, 1);
    let error = f
        .service
        .session_binding(handle.session_id)
        .expect_err("missing");
    assert!(matches!(
        error,
        RegistryError::NotFound {
            what: "workspace_generation",
            ..
        }
    ));
}

#[test]
fn a_failed_row_write_returns_success_and_reconcile_reports_it() {
    let f = fixture();
    fail_session_inserts(&f);
    let handle = f.service.create_session(f.request()).expect("file wins");
    assert!(
        f.service
            .list_sessions(f.agent, true, None, 50)
            .expect("list")
            .items
            .is_empty()
    );
    let report = f.service.reconcile().expect("reconcile");
    assert_eq!(report.unbound_sessions, vec![handle.session_id]);
}

#[test]
fn session_cwd_comes_from_the_header() {
    let f = fixture();
    let (session, cwd) = seed_session_with_cwd(&f, "/tmp/proj");
    assert_eq!(
        f.service.session_cwd(session).expect("cwd").as_deref(),
        Some(cwd.as_str())
    );
}

#[test]
fn an_old_session_without_cwd_reads_as_none() {
    let f = fixture();
    let session = seed_legacy_session(&f);
    assert_eq!(f.service.session_cwd(session).expect("cwd"), None);
}

#[test]
fn a_generation_resolves_through_the_migration_alias() {
    let f = fixture();
    let old = WorkspaceId::parse("old-workspace").expect("old id");
    write_alias(&f.service, old.clone(), f.workspace.clone());
    let resolved = f
        .service
        .resolve_workspace_generation(old.clone(), f.workspace_generation)
        .expect("alias resolves");
    assert_eq!(resolved.workspace_id, old);
}

#[test]
fn import_validation_accepts_a_generation_without_a_workspace_row() {
    let f = fixture();
    let session = seed_ephemeral_session(&f);
    let report =
        rsia_storage::import_session_rows(f.service.store(), f.service.index(), &f.service)
            .expect("import");
    assert!(!report.orphan_bindings.contains(&session));
    assert!(!report.missing_workspace_generation.contains(&session));
}

fn bound_header(f: &Fixture, id: SessionId, cwd: Option<String>) -> SessionHeader {
    SessionHeader {
        id,
        format_version: if cwd.is_some() { 2 } else { 1 },
        created_at: Timestamp::from_millis(1),
        cwd,
        parent_session_id: None,
        delegation_depth: 0,
        origin: "test".into(),
        agent_id: Some(f.agent.clone()),
        workspace_id: Some(f.workspace.clone()),
        workspace_generation: Some(f.workspace_generation),
        preset_id: Some(builtin_preset_id()),
        preset_generation: Some(1),
        security_profile: None,
    }
}

fn append_header(f: &Fixture, header: SessionHeader) {
    let event = Event::new(
        EventId::new(),
        header.id,
        1,
        SessionEvent::Header(header),
        None,
        None,
        Timestamp::from_millis(1),
    )
    .expect("event");
    f.service.store().append(event).expect("append header");
}

fn seed_session_with_cwd(f: &Fixture, cwd: &str) -> (SessionId, String) {
    let id = SessionId::new();
    append_header(f, bound_header(f, id, Some(cwd.to_owned())));
    (id, cwd.to_owned())
}

fn seed_legacy_session(f: &Fixture) -> SessionId {
    let id = SessionId::new();
    append_header(f, bound_header(f, id, None));
    id
}

/// A session created against a directory that is not in the list, so its
/// workspace has a generation definition and no `workspaces` row.
fn seed_ephemeral_session(f: &Fixture) -> SessionId {
    let project = support::temp_dir();
    let cwd = std::fs::canonicalize(project.path()).expect("canonical cwd");
    let handle = f
        .service
        .create_session(CreateSession {
            agent_id: f.agent.clone(),
            workspace_id: None,
            cwd: Some(cwd.to_string_lossy().into_owned()),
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
        .expect("create ephemeral session");
    f.service
        .with_connection(|conn| {
            conn.execute(
                "DELETE FROM sessions WHERE id = ?1",
                [handle.session_id.to_string()],
            )
        })
        .expect("delete row");
    handle.session_id
}

fn write_alias(service: &RegistryService, old: WorkspaceId, new: WorkspaceId) {
    let source = service
        .paths()
        .workspaces
        .join(new.as_str())
        .join("generations/1.json");
    let target = service
        .paths()
        .workspaces
        .join(old.as_str())
        .join("generations/1.json");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(source).unwrap()).unwrap();
    value["workspace_id"] = serde_json::json!(old);
    std::fs::write(target, serde_json::to_vec(&value).unwrap()).unwrap();
}
