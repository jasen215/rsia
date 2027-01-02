#![allow(dead_code, unused_imports)]
//! `session.create`, `session.list`, and attach/detach bookkeeping at the
//! method layer (spec p27.3 AC-1, AC-2, AC-5..AC-11).

#![cfg(unix)]

use crate::support;

use std::sync::Arc;
use std::time::Duration;

use rsia_core::sandbox::NetworkPolicy;
use rsia_daemon::session::{
    SessionCreateHandler, SessionDeleteHandler, SessionDetachHandler, SessionListHandler,
};
use rsia_daemon::{
    CloseReason, ConnectionContext, Handler, NotificationQueue, RequestMeta, Router,
};
use rsia_extension::ClientEnv;
use rsia_protocol::{
    ClientId, ErrorCode, EventId, MessageId, NotificationEnvelope, Page, SessionEvent,
    SessionHandle, SessionId, SessionSummary, Timestamp, TurnEndReason, TurnId, WorkspaceId,
};
use rsia_storage::registry::Registry;
use serde_json::{Value, json};
use support::method_fixture::Fixture;
use tokio::time::timeout;

fn create_params(fixture: &Fixture, workspace: WorkspaceId) -> Value {
    json!({
        "agent_id": fixture.agent,
        "workspace_id": workspace.to_string(),
        "client_id": ClientId::new(),
    })
}

fn handler(fixture: &Fixture) -> SessionCreateHandler {
    SessionCreateHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        Arc::clone(&fixture.config),
    )
}

fn handler_with_snapshot(fixture: &Fixture) -> SessionCreateHandler {
    SessionCreateHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        Arc::clone(&fixture.config),
    )
    .with_client_env(
        Arc::clone(&fixture.runtime.client_env),
        Arc::clone(&fixture.runtime.log),
    )
}

fn log_text(fixture: &Fixture) -> String {
    fixture.runtime.log.flush();
    std::fs::read_to_string(fixture.paths.logs.join("daemon.log")).expect("daemon.log")
}

fn local_meta() -> RequestMeta {
    RequestMeta {
        local_operator: true,
        ..RequestMeta::default()
    }
}

fn non_local_meta() -> RequestMeta {
    RequestMeta {
        local_operator: false,
        ..RequestMeta::default()
    }
}

fn danger_fixture() -> Fixture {
    let config = support::method_fixture::CONFIG.replace(
        "workspace_mode = \"follow\"",
        "workspace_mode = \"follow\"\nmax_security_profile = \"danger-full-access\"",
    );
    Fixture::with_config(Vec::new(), config)
}

#[tokio::test]
async fn ac2_an_in_range_profile_is_persisted_and_echoed() {
    let fixture = Fixture::new(vec![]);
    let mut params = create_params(&fixture, fixture.workspace.clone());
    params["security_profile"] = json!("read-only");
    let handle: SessionHandle = serde_json::from_value(
        handler(&fixture)
            .handle(params, &RequestMeta::default(), &fixture.bare_conn())
            .await
            .expect("create"),
    )
    .expect("handle");
    assert_eq!(handle.security_profile.as_deref(), Some("read-only"));
    assert_eq!(
        fixture
            .registry
            .get_session(handle.session_id)
            .expect("row")
            .security_profile
            .as_deref(),
        Some("read-only")
    );
}

#[tokio::test]
async fn ac2_a_profile_above_the_ceiling_is_invalid_params() {
    let fixture = Fixture::new(vec![]);
    let mut params = create_params(&fixture, fixture.workspace.clone());
    params["security_profile"] = json!("danger-full-access");
    let error = handler(&fixture)
        .handle(params, &RequestMeta::default(), &fixture.bare_conn())
        .await
        .expect_err("above the agent ceiling");
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
    assert_eq!(error.data.unwrap()["details"]["field"], "security_profile");
}

#[tokio::test]
async fn ac2_a_non_local_danger_request_is_forbidden_and_creates_nothing() {
    let fixture = danger_fixture();
    let before = fixture
        .registry
        .list_sessions(fixture.agent.clone(), true, None, 50)
        .expect("list")
        .items
        .len();
    let mut params = create_params(&fixture, fixture.workspace.clone());
    params["security_profile"] = json!("danger-full-access");
    let error = handler(&fixture)
        .handle(params, &RequestMeta::default(), &fixture.bare_conn())
        .await
        .expect_err("danger needs a local operator");
    assert_eq!(error.code_enum(), ErrorCode::Forbidden);
    let after = fixture
        .registry
        .list_sessions(fixture.agent.clone(), true, None, 50)
        .expect("list")
        .items
        .len();
    assert_eq!(after, before, "no session was created");
}

#[tokio::test]
async fn ac2_a_local_danger_request_is_accepted() {
    let fixture = danger_fixture();
    let mut params = create_params(&fixture, fixture.workspace.clone());
    params["security_profile"] = json!("danger-full-access");
    let handle: SessionHandle = serde_json::from_value(
        handler(&fixture)
            .handle(
                params,
                &RequestMeta {
                    idempotency_key: None,
                    local_operator: true,
                },
                &fixture.bare_conn(),
            )
            .await
            .expect("a local operator may request danger"),
    )
    .expect("handle");
    assert_eq!(
        handle.security_profile.as_deref(),
        Some("danger-full-access")
    );
}

fn turn_start(turn_id: TurnId) -> SessionEvent {
    SessionEvent::TurnStart {
        turn_id,
        input_message_id: MessageId::new(),
    }
}

fn turn_end(turn_id: TurnId) -> SessionEvent {
    SessionEvent::TurnEnd {
        turn_id,
        reason: TurnEndReason::Completed,
        output_message_id: None,
        finish_reason: None,
        usage: None,
        error_code: None,
        abort_cause: None,
    }
}

/// The `(reason, display)` of every `attachment.closed` row.
fn closed_rows(fixture: &Fixture) -> Vec<(String, bool)> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Custom {
                kind,
                payload,
                display,
            } if kind == "attachment.closed" => Some((
                payload["reason"]
                    .as_str()
                    .expect("a close reason")
                    .to_owned(),
                display,
            )),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn create_returns_the_bound_handle() {
    let fixture = Fixture::new(Vec::new());
    let handle: SessionHandle = serde_json::from_value(
        handler(&fixture)
            .handle(
                create_params(&fixture, fixture.workspace.clone()),
                &RequestMeta::default(),
                &fixture.bare_conn(),
            )
            .await
            .expect("session.create is served"),
    )
    .expect("a SessionHandle");

    let row = fixture
        .registry
        .get_session(handle.session_id)
        .expect("the created row");
    assert_eq!(row.agent_id, fixture.agent);
    assert_eq!(
        row.workspace_id.to_string(),
        fixture.workspace.clone().to_string()
    );
    assert_eq!(row.workspace_generation, handle.workspace_generation);
    assert_eq!(row.preset_id, handle.preset_id);
    assert_eq!(row.preset_generation, handle.preset_generation);
    assert_eq!(row.preset_prompt_hash, handle.preset_prompt_hash.as_str());
}

#[tokio::test]
async fn same_key_same_params_replays() {
    let fixture = Fixture::new(Vec::new());
    let handler = handler(&fixture);
    let params = create_params(&fixture, fixture.workspace.clone());
    let meta = RequestMeta {
        idempotency_key: Some("session-create-key".into()),
        ..RequestMeta::default()
    };
    let first: SessionHandle = serde_json::from_value(
        handler
            .handle(params.clone(), &meta, &fixture.bare_conn())
            .await
            .expect("first create"),
    )
    .unwrap();
    let second: SessionHandle = serde_json::from_value(
        handler
            .handle(params, &meta, &fixture.bare_conn())
            .await
            .expect("idempotent replay"),
    )
    .unwrap();
    assert_eq!(first, second);
}

#[tokio::test]
async fn same_key_different_params_is_version_conflict() {
    let fixture = Fixture::new(Vec::new());
    let handler = handler(&fixture);
    let meta = RequestMeta {
        idempotency_key: Some("session-create-key".into()),
        ..RequestMeta::default()
    };
    handler
        .handle(
            create_params(&fixture, fixture.workspace.clone()),
            &meta,
            &fixture.bare_conn(),
        )
        .await
        .expect("first create");
    let mut changed: Value = create_params(&fixture, fixture.workspace.clone());
    changed["client_id"] = json!(ClientId::new());
    let error = handler
        .handle(changed, &meta, &fixture.bare_conn())
        .await
        .expect_err("a different body under the same key conflicts");
    assert_eq!(error.code_enum(), ErrorCode::VersionConflict);
}

#[tokio::test]
async fn an_invalid_workspace_id_is_invalid_params() {
    let fixture = Fixture::new(Vec::new());
    let error = handler(&fixture)
        .handle(
            json!({
                "agent_id": fixture.agent,
                "workspace_id": "not a workspace id",
                "client_id": ClientId::new(),
            }),
            &RequestMeta::default(),
            &fixture.bare_conn(),
        )
        .await
        .expect_err("an invalid workspace id is rejected");
    // The workspace id is a slug, so a malformed string fails deserialization
    // before the handler runs.
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
}

#[tokio::test]
async fn list_defaults_to_active_and_binds_the_cursor() {
    let fixture = Fixture::new(Vec::new());
    let archived = fixture.add_session();
    fixture.registry.archive_session(archived).expect("archive");
    let handler = SessionListHandler::new(Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>));
    let conn = fixture.bare_conn();

    let active = handler
        .handle(
            json!({"agent_id": fixture.agent}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("active page");
    let active: Page<SessionSummary> = serde_json::from_value(active).unwrap();
    assert!(active.items.iter().all(|item| !item.archived));
    assert!(
        active
            .items
            .iter()
            .any(|item| item.session_id == fixture.session)
    );

    let all = handler
        .handle(
            json!({"agent_id": fixture.agent, "include_archived": true}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("all page");
    let all: Page<SessionSummary> = serde_json::from_value(all).unwrap();
    assert!(
        all.items
            .iter()
            .any(|item| item.session_id == archived && item.archived)
    );

    // A cursor minted under `include_archived = true` is invalid for the
    // active-only query. The registry's prefix is `sessions:<agent>:<flag>`.
    let cursor = rsia_storage::registry::encode_cursor(
        &format!("sessions:{}:true", fixture.agent),
        &format!("0|{archived}"),
    );
    let error = handler
        .handle(
            json!({"agent_id": fixture.agent, "cursor": cursor}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::CursorInvalid);
}

#[tokio::test]
async fn from_seq_zero_is_invalid() {
    let fixture = Fixture::new(Vec::new());
    let conn = fixture.bare_conn();
    let error = fixture
        .attach_session(&conn, 0)
        .await
        .expect_err("from_seq starts at 1");
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
    assert_eq!(
        error.data.expect("details")["details"]["path"],
        json!("params.from_seq")
    );
}

#[tokio::test]
async fn attach_unknown_session_is_not_found() {
    let fixture = Fixture::new(Vec::new());
    let conn = fixture.bare_conn();
    let error = fixture
        .attach_session_to(SessionId::new(), &conn, 1)
        .await
        .expect_err("an unknown session is not found");
    assert_eq!(error.code_enum(), ErrorCode::NotFound_);
}

#[tokio::test]
async fn attach_records_the_session_workspace_in_the_skill_cache() {
    let fixture = Fixture::new(Vec::new());
    assert!(
        fixture
            .runtime
            .context
            .skills()
            .known_workspaces()
            .is_empty()
    );
    fixture
        .attach_session(&fixture.bare_conn(), 1)
        .await
        .expect("attach");
    let known = fixture.runtime.context.skills().known_workspaces();
    assert!(
        known
            .iter()
            .any(|workspace| workspace.id == fixture.workspace)
    );
    assert!(known.iter().all(|workspace| workspace.listed));
}

#[tokio::test]
async fn attach_binds_the_first_session_and_refuses_a_second() {
    let fixture = Fixture::new(Vec::new());
    let conn = fixture.bare_conn();
    let first = fixture
        .attach_session(&conn, 1)
        .await
        .expect("first attach");
    let second = fixture
        .attach_session(&conn, 1)
        .await
        .expect("the same session attaches again");
    assert_ne!(first.attachment_id, second.attachment_id);

    let other = fixture.add_session();
    let error = fixture
        .attach_session_to(other, &conn, 1)
        .await
        .expect_err("a different session conflicts");
    assert_eq!(error.code_enum(), ErrorCode::Conflict_);
    let details = &error.data.expect("details")["details"];
    assert_eq!(details["session_id"], json!(fixture.session));
    assert_eq!(details["requested_session_id"], json!(other));
}

#[tokio::test]
async fn the_ninth_attachment_is_refused() {
    let fixture = Fixture::new(Vec::new());
    let conn = fixture.bare_conn();
    let mut ids = Vec::new();
    for _ in 0..8 {
        let handle = fixture.attach_session(&conn, 1).await.expect("attach");
        ids.push(handle.attachment_id);
    }
    assert_eq!(ids.len(), 8);
    let error = fixture
        .attach_session(&conn, 1)
        .await
        .expect_err("the ninth attachment exceeds the cap");
    assert_eq!(error.code_enum(), ErrorCode::Conflict_);
}

#[tokio::test]
async fn detach_is_idempotent_for_unknown_ids() {
    let fixture = Fixture::new(Vec::new());
    let conn = fixture.bare_conn();
    let handler = SessionDetachHandler::new().with_attachments(Arc::clone(&fixture.attachment_hub));

    let unknown = rsia_protocol::AttachmentId::new();
    for _ in 0..2 {
        let ack = handler
            .handle(
                json!({"attachment_id": unknown}),
                &RequestMeta::default(),
                &conn,
            )
            .await
            .expect("unknown ids are accepted");
        assert_eq!(ack, json!({"accepted": true, "idempotent_replay": false}));
    }

    // A real attachment can be released and its slot reused.
    let handle = fixture.attach_session(&conn, 1).await.expect("attach");
    for _ in 0..2 {
        let ack = handler
            .handle(
                json!({"attachment_id": handle.attachment_id}),
                &RequestMeta::default(),
                &conn,
            )
            .await
            .expect("detach is idempotent");
        assert_eq!(ack, json!({"accepted": true, "idempotent_replay": false}));
    }
    assert_eq!(
        closed_rows(&fixture).len(),
        1,
        "the second detach writes no second close"
    );
    fixture
        .attach_session(&conn, 1)
        .await
        .expect("the slot is free again");
}

#[tokio::test]
async fn detach_appends_closed_and_notifies_the_attachment() {
    let mut fixture = Fixture::new(Vec::new());
    let conn = fixture.bare_conn();
    let handle = fixture.attach_session(&conn, 1).await.expect("attach");
    let opened = fixture.inbound.recv().await.expect("the opened frame");
    assert_eq!(opened.method, "attachment.opened");

    let handler = SessionDetachHandler::new().with_attachments(Arc::clone(&fixture.attachment_hub));
    let ack = handler
        .handle(
            json!({"attachment_id": handle.attachment_id}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("detach is served");
    assert_eq!(ack, json!({"accepted": true, "idempotent_replay": false}));
    assert!(!fixture.attachment_hub.contains(handle.attachment_id));
    assert!(
        !conn.release_attachment(handle.attachment_id),
        "the handler released the connection slot"
    );

    let closed = fixture.inbound.recv().await.expect("the closed frame");
    assert_eq!(closed.method, "attachment.closed");
    assert_eq!(closed.params["payload"]["reason"], json!("detached"));
    assert_eq!(
        closed_rows(&fixture),
        vec![("detached".to_owned(), false)],
        "exactly one non-display close row"
    );
}

#[tokio::test]
async fn detach_from_another_connection_does_not_close_the_owner() {
    let mut fixture = Fixture::new(Vec::new());
    let conn = fixture.bare_conn();
    let handle = fixture.attach_session(&conn, 1).await.expect("attach");
    let opened = fixture.inbound.recv().await.expect("the opened frame");
    assert_eq!(opened.method, "attachment.opened");
    let (other_outbound, _other_inbound) = NotificationQueue::channel();
    let other = ConnectionContext::new(2, other_outbound);

    SessionDetachHandler::new()
        .with_attachments(Arc::clone(&fixture.attachment_hub))
        .handle(
            json!({"attachment_id": handle.attachment_id}),
            &RequestMeta::default(),
            &other,
        )
        .await
        .expect("a foreign detach is an idempotent Ack");
    assert!(
        fixture.attachment_hub.contains(handle.attachment_id),
        "the owner keeps its attachment"
    );
    assert!(closed_rows(&fixture).is_empty());

    let envelope = NotificationEnvelope::session(
        "turn.started",
        "1.0",
        EventId::new(),
        fixture.session,
        2,
        Timestamp::from_millis(1),
        json!({"turn_id": TurnId::new()}),
    );
    fixture.attachment_hub.broadcast(fixture.session, envelope);
    let frame = timeout(Duration::from_secs(2), fixture.inbound.recv())
        .await
        .expect("the owner still receives within two seconds")
        .expect("the queue stays open");
    assert_eq!(frame.method, "turn.started");
}

#[tokio::test]
async fn delete_closes_every_attachment_without_removing_events() {
    let fixture = Fixture::new(Vec::new());
    let turn = TurnId::new();
    fixture.append_event(fixture.session, 2, turn_start(turn));
    fixture.append_event(fixture.session, 3, turn_end(turn));
    let before = fixture.events();
    assert_eq!(before.len(), 3, "header plus two appended events");
    let before_last_seq = fixture
        .registry
        .get_session(fixture.session)
        .expect("row")
        .last_seq;

    let (first, _first_inbound) = NotificationQueue::channel();
    let (second, _second_inbound) = NotificationQueue::channel();
    fixture
        .attachment_hub
        .attach(fixture.session, 1, ClientId::new(), 1, first, None);
    fixture
        .attachment_hub
        .attach(fixture.session, 2, ClientId::new(), 1, second, None);

    SessionDeleteHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        None,
        None,
        None,
    )
    .with_attachments(Arc::clone(&fixture.attachment_hub))
    .handle(
        json!({"session_id": fixture.session}),
        &RequestMeta::default(),
        &fixture.bare_conn(),
    )
    .await
    .expect("session.delete is served");

    let after = fixture.events();
    assert_eq!(after.len(), 5, "two closes join the original three events");
    assert_eq!(
        &after[..3],
        &before[..],
        "the original events are untouched"
    );
    assert_eq!(
        closed_rows(&fixture),
        vec![
            ("session_archived".to_owned(), false),
            ("session_archived".to_owned(), false)
        ]
    );
    assert_eq!(
        fixture
            .registry
            .get_session(fixture.session)
            .expect("row")
            .last_seq,
        before_last_seq,
        "attachment events do not advance the row cache"
    );
    assert!(fixture.attachment_hub.is_empty(fixture.session));
}

#[tokio::test]
async fn a_connection_close_closes_its_attachments() {
    let fixture = Fixture::new(Vec::new());
    let (first, _first_inbound) = NotificationQueue::channel();
    let (second, _second_inbound) = NotificationQueue::channel();
    let (other, _other_inbound) = NotificationQueue::channel();
    fixture
        .attachment_hub
        .attach(fixture.session, 7, ClientId::new(), 1, first, None);
    fixture
        .attachment_hub
        .attach(fixture.session, 7, ClientId::new(), 1, second, None);
    fixture
        .attachment_hub
        .attach(fixture.session, 8, ClientId::new(), 1, other, None);

    let closed = fixture
        .attachment_hub
        .close_connection(7, CloseReason::Closed);
    assert_eq!(closed, 2);
    assert_eq!(
        closed_rows(&fixture),
        vec![("closed".to_owned(), false), ("closed".to_owned(), false)]
    );
    assert_eq!(
        fixture.attachment_hub.len(fixture.session),
        1,
        "another connection's attachment stays live"
    );
}

#[tokio::test]
async fn delete_archives_the_session_and_clears_its_approval_scope() {
    let fixture = Fixture::new(Vec::new());
    let hub = fixture.approval_hub();
    hub.router().register_approver(fixture.session, 1);
    assert!(hub.router().has_approver(fixture.session));

    let handler = rsia_daemon::session::SessionDeleteHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        Some(Arc::clone(&hub)),
        None,
        None,
    );
    let summary: SessionSummary = serde_json::from_value(
        handler
            .handle(
                json!({"session_id": fixture.session}),
                &RequestMeta::default(),
                &fixture.bare_conn(),
            )
            .await
            .expect("session.delete is served"),
    )
    .expect("a SessionSummary");

    assert_eq!(summary.session_id, fixture.session);
    assert!(summary.archived);
    assert!(!hub.router().has_approver(fixture.session));
}

#[tokio::test]
async fn delete_leaves_another_sessions_approval_scope_alone() {
    let fixture = Fixture::new(Vec::new());
    let hub = fixture.approval_hub();
    let other = fixture.add_session();
    hub.router().register_approver(fixture.session, 1);
    hub.router().register_approver(other, 2);

    rsia_daemon::session::SessionDeleteHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        Some(Arc::clone(&hub)),
        None,
        None,
    )
    .handle(
        json!({"session_id": fixture.session}),
        &RequestMeta::default(),
        &fixture.bare_conn(),
    )
    .await
    .expect("session.delete is served");

    assert!(!hub.router().has_approver(fixture.session));
    assert!(hub.router().has_approver(other));
}

/// `session.delete` also drops the deleted root's in-memory session grants.
#[tokio::test]
async fn delete_clears_the_sessions_grants_and_leaves_another_roots_alone() {
    use rsia_core::permissions::PermissionMatcher;
    use rsia_daemon::PermissionService;
    use rsia_protocol::Timestamp;

    let fixture = Fixture::new(Vec::new());
    let hub = fixture.approval_hub();
    let service = Arc::new(PermissionService::for_test(
        fixture.paths.root.join("data"),
        fixture.paths.workspaces.clone(),
    ));
    let matcher = |token: &str| PermissionMatcher::CommandPrefix {
        argv: vec!["cargo".into(), token.into()],
    };
    let other = fixture.add_session();
    service
        .add_session_grant(
            fixture.session,
            fixture.workspace.clone(),
            std::path::PathBuf::from("/ws"),
            matcher("test"),
            Timestamp::from_millis(1),
        )
        .expect("the grant fits");
    service
        .add_session_grant(
            other,
            fixture.workspace.clone(),
            std::path::PathBuf::from("/ws"),
            matcher("publish"),
            Timestamp::from_millis(1),
        )
        .expect("the grant fits");

    rsia_daemon::session::SessionDeleteHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        Some(Arc::clone(&hub)),
        Some(Arc::clone(&service)),
        None,
    )
    .handle(
        json!({"session_id": fixture.session}),
        &RequestMeta::default(),
        &fixture.bare_conn(),
    )
    .await
    .expect("session.delete is served");

    assert!(service.session_grants(fixture.session).is_empty());
    assert_eq!(service.session_grants(other).len(), 1);
}

#[tokio::test]
async fn the_session_methods_are_wired() {
    let fixture = Fixture::new(Vec::new());
    let router = Router::from_catalog(fixture.shared(true));
    let conn = fixture.bare_conn();
    for method in [
        "session.create",
        "session.attach",
        "session.detach",
        "session.list",
        "session.delete",
    ] {
        let error = router
            .dispatch(method, json!({"bogus": 1}), &conn)
            .await
            .unwrap_err();
        assert_eq!(error.code, -32602, "{method} must be wired and validated");
    }
}

#[tokio::test]
async fn without_a_registry_the_session_methods_are_not_implemented() {
    let fixture = Fixture::new(Vec::new());
    let router = Router::from_catalog(fixture.shared_without_registry(false));
    let conn = fixture.bare_conn();

    for (method, params) in [
        (
            "session.create",
            json!({
                "agent_id": fixture.agent,
                "workspace_id": fixture.workspace.clone().to_string(),
                "client_id": ClientId::new(),
            }),
        ),
        (
            "session.attach",
            json!({"session_id": fixture.session, "from_seq": 1}),
        ),
        ("session.list", json!({"agent_id": fixture.agent})),
        ("session.delete", json!({"session_id": fixture.session})),
    ] {
        let error = router.dispatch(method, params, &conn).await.unwrap_err();
        assert_eq!(error.code_enum(), ErrorCode::NotImplemented, "{method}");
    }

    // Rule 1: detach depends on neither, so it is not a NotImplemented method.
    let ack = router
        .dispatch(
            "session.detach",
            json!({"attachment_id": rsia_protocol::AttachmentId::new()}),
            &conn,
        )
        .await
        .expect("detach needs no dependency");
    assert_eq!(ack, json!({"accepted": true, "idempotent_replay": false}));
}

/// `session.delete` stops the proxy the deleted session started.
#[tokio::test]
async fn delete_stops_the_sessions_proxy() {
    let fixture = Fixture::new(Vec::new());
    let shared = fixture.shared(true);
    let proxy = Arc::clone(&shared.sandbox_proxy);
    proxy
        .ensure(fixture.session, fixture.session, &NetworkPolicy::default())
        .expect("the session proxy starts");
    assert!(proxy.any_listening());

    rsia_daemon::session::SessionDeleteHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        None,
        None,
        Some(Arc::clone(&proxy)),
    )
    .handle(
        json!({"session_id": fixture.session}),
        &RequestMeta::default(),
        &fixture.bare_conn(),
    )
    .await
    .expect("session.delete is served");

    assert!(proxy.get(fixture.session).is_none());
    assert!(!proxy.any_listening());
}

/// The first root of the workspace the fixture's own session is bound to.
fn first_workspace_root(fixture: &Fixture) -> std::path::PathBuf {
    let binding = fixture
        .registry
        .session_binding(fixture.session)
        .expect("binding");
    let generation = fixture
        .registry
        .resolve_workspace_generation(binding.workspace_id, binding.workspace_generation)
        .expect("workspace generation");
    generation.primary_root().expect("a root").to_path_buf()
}

#[tokio::test]
async fn a_local_snapshot_is_stored_for_the_new_session() {
    let fixture = Fixture::new(Vec::new());
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("agent.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");

    let mut params = create_params(&fixture, fixture.workspace.clone());
    params["client_env"] = json!({
        "path": "/client/bin:relative:/client/bin:/usr/bin",
        "ssh_auth_sock": socket.to_string_lossy(),
    });
    let handle: SessionHandle = serde_json::from_value(
        handler_with_snapshot(&fixture)
            .handle(params, &local_meta(), &fixture.bare_conn())
            .await
            .expect("create"),
    )
    .expect("handle");

    let stored = fixture
        .runtime
        .client_env
        .get(handle.session_id)
        .expect("the snapshot is stored");
    assert_eq!(stored.path.as_deref(), Some("/client/bin:/usr/bin"));
    assert!(stored.ssh_auth_sock.is_some(), "the client socket is kept");
    let text = log_text(&fixture);
    assert!(text.contains("source=client"), "{text}");
    assert!(text.contains("ssh_agent=client"), "{text}");
}

#[tokio::test]
async fn a_non_local_request_drops_the_snapshot_and_logs() {
    let fixture = Fixture::new(Vec::new());
    let mut params = create_params(&fixture, fixture.workspace.clone());
    params["client_env"] = json!({ "path": "/client/bin" });
    let handle: SessionHandle = serde_json::from_value(
        handler_with_snapshot(&fixture)
            .handle(params, &non_local_meta(), &fixture.bare_conn())
            .await
            .expect("the session is still created"),
    )
    .expect("handle");

    assert!(fixture.runtime.client_env.get(handle.session_id).is_none());
    let text = log_text(&fixture);
    assert!(text.contains("client_env.dropped"), "{text}");
    assert!(text.contains("reason=transport"), "{text}");
    assert_eq!(
        text.lines()
            .filter(|line| line.contains("client_env.dropped"))
            .count(),
        1,
        "exactly one drop line"
    );
}

#[tokio::test]
async fn a_docker_socket_is_rejected_before_the_session_is_created() {
    let fixture = Fixture::new(Vec::new());
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("docker.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
    let before = fixture
        .registry
        .list_sessions(fixture.agent.clone(), true, None, 50)
        .expect("list")
        .items
        .len();

    let mut params = create_params(&fixture, fixture.workspace.clone());
    params["client_env"] = json!({ "ssh_auth_sock": socket.to_string_lossy() });
    let error = handler_with_snapshot(&fixture)
        .handle(params, &local_meta(), &fixture.bare_conn())
        .await
        .expect_err("a container control socket is refused");
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
    assert_eq!(
        error.data.expect("details")["details"]["reason"],
        json!("agent_forbidden_socket")
    );
    let after = fixture
        .registry
        .list_sessions(fixture.agent.clone(), true, None, 50)
        .expect("list")
        .items
        .len();
    assert_eq!(after, before, "no session was created");
    assert!(log_text(&fixture).contains("reason=agent_forbidden_socket"));
}

#[tokio::test]
async fn a_socket_inside_the_workspace_is_dropped_after_create() {
    let fixture = Fixture::new(Vec::new());
    let root = first_workspace_root(&fixture);
    let socket = root.join("agent.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");

    let mut params = create_params(&fixture, fixture.workspace.clone());
    params["client_env"] = json!({
        "path": "/client/bin:/usr/bin",
        "ssh_auth_sock": socket.to_string_lossy(),
    });
    let handle: SessionHandle = serde_json::from_value(
        handler_with_snapshot(&fixture)
            .handle(params, &local_meta(), &fixture.bare_conn())
            .await
            .expect("create"),
    )
    .expect("handle");

    let stored = fixture
        .runtime
        .client_env
        .get(handle.session_id)
        .expect("the path is stored");
    assert_eq!(stored.path.as_deref(), Some("/client/bin:/usr/bin"));
    assert!(
        stored.ssh_auth_sock.is_none(),
        "the workspace socket is dropped"
    );
    assert!(log_text(&fixture).contains("reason=workspace"));
}

#[tokio::test]
async fn deleting_a_session_removes_its_snapshot() {
    let fixture = Fixture::new(Vec::new());
    fixture.runtime.client_env.set_if_absent(
        fixture.session,
        ClientEnv {
            path: Some("/client/bin".into()),
            ssh_auth_sock: None,
        },
    );
    assert!(!fixture.runtime.client_env.is_empty());

    SessionDeleteHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        None,
        None,
        None,
    )
    .with_client_env(Arc::clone(&fixture.runtime.client_env))
    .handle(
        json!({"session_id": fixture.session}),
        &RequestMeta::default(),
        &fixture.bare_conn(),
    )
    .await
    .expect("session.delete is served");

    assert!(fixture.runtime.client_env.get(fixture.session).is_none());
}

#[tokio::test]
async fn a_null_path_target_creates_a_real_identity_and_generation_without_a_list() {
    let fixture = Fixture::new(Vec::new());
    let path = fixture.registry.paths().workspace_list();
    std::fs::remove_file(&path).unwrap();
    let repo = support::temp_root();
    std::fs::create_dir_all(repo.path().join(".git")).unwrap();
    std::fs::write(repo.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::create_dir_all(repo.path().join("sub")).unwrap();
    let cwd = std::fs::canonicalize(repo.path().join("sub")).unwrap();
    for _ in 0..2 {
        let value = handler(&fixture)
            .handle(
                json!({
                    "agent_id": fixture.agent,
                    "workspace_id": null,
                    "workspace_generation": null,
                    "cwd": cwd,
                    "client_id": ClientId::new(),
                }),
                &local_meta(),
                &fixture.bare_conn(),
            )
            .await
            .expect("path session");
        let handle: SessionHandle = serde_json::from_value(value).unwrap();
        assert_eq!(
            handle.workspace_id,
            WorkspaceId::ephemeral(
                &std::fs::canonicalize(repo.path())
                    .unwrap()
                    .to_string_lossy()
            )
        );
        assert_eq!(handle.workspace_generation, 1);
        let page = fixture
            .registry
            .store()
            .replay_page(handle.session_id, 1, 1)
            .unwrap();
        match &page.entries[0].event.event {
            SessionEvent::Header(header) => {
                assert_eq!(header.cwd.as_deref(), Some(cwd.to_str().unwrap()))
            }
            other => panic!("expected header, got {other:?}"),
        }
    }
    assert!(!path.exists());
}
