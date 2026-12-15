#![allow(dead_code, unused_imports)]
//! `workspace.write_authorization` at the method layer (spec p250).
//!
//! The method is the local operator's only way to create, read, and revoke a
//! workspace write authorization. Every test drives the real service over the
//! fixture's real registry and data root, so a grant read back here is the
//! grant the write gate evaluates.

#![cfg(unix)]

pub mod support;

use std::sync::Arc;

use rsia_daemon::{
    AuthorizationCheck, Handler, RequestMeta, Router, WorkspaceWriteAuthorizationAudit,
    WorkspaceWriteAuthorizationHandler,
};
use rsia_protocol::{ClientId, ErrorCode, SessionId, WorkspaceTrust, WriteAuthorizationOutcome};
use rsia_storage::registry::{CreateSession, RegisterWorkspace, Registry};
use serde_json::{Value, json};
use support::method_fixture::Fixture;

/// The handler the method layer wires, over the fixture's one service instance.
fn handler(fixture: &Fixture) -> WorkspaceWriteAuthorizationHandler {
    WorkspaceWriteAuthorizationHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        Arc::clone(&fixture.runtime.write_authorizations),
    )
    .with_audit(WorkspaceWriteAuthorizationAudit::new(
        Arc::clone(&fixture.connections),
        Arc::clone(&fixture.runtime.log),
    ))
}

fn local_meta() -> RequestMeta {
    RequestMeta {
        local_operator: true,
        ..RequestMeta::default()
    }
}

fn handle(fixture: &Fixture) -> String {
    fixture.workspace.to_string()
}

async fn call(
    handler: &WorkspaceWriteAuthorizationHandler,
    _fixture: &Fixture,
    conn: &rsia_daemon::ConnectionContext,
    params: Value,
) -> Result<Value, rsia_protocol::ErrorObject> {
    handler.handle(params, &local_meta(), conn).await
}

#[tokio::test]
async fn a_local_operator_grants_and_reads_back_a_workspace_authorization() {
    let fixture = Fixture::new(vec![]);
    // The router serves the method: a local operator connection grants through
    // the same wiring a client reaches.
    let router = Router::from_catalog(fixture.shared(true));
    let conn = fixture.conn().with_local_operator();
    let granted = router
        .dispatch(
            "workspace.write_authorization",
            json!({
                "handle": handle(&fixture),
                "action": "grant",
                "lifetime": "workspace",
                "expires_in_seconds": 3600,
            }),
            &conn,
        )
        .await
        .expect("workspace.write_authorization is wired");
    assert_eq!(granted["workspace_write"], json!("authorized"));
    assert_eq!(granted["scope"], json!("workspace-write"));
    assert_eq!(granted["lifetime"], json!("workspace"));
    assert!(granted["expires_at"].as_i64().is_some());
    assert!(granted["authorization_id"].as_str().is_some());

    let status = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({"handle": handle(&fixture), "action": "status"}),
    )
    .await
    .expect("status is served");
    assert_eq!(status["workspace_write"], json!("authorized"));
    assert_eq!(status["lifetime"], json!("workspace"));
    assert_eq!(status["authorization_id"], granted["authorization_id"]);
}

#[tokio::test]
async fn an_unlisted_directory_can_be_granted_and_revoked() {
    let fixture = Fixture::new(vec![]);
    let project = tempfile::tempdir().unwrap();
    let path = std::fs::canonicalize(project.path()).unwrap();
    let params = json!({"handle": path, "action":"grant", "lifetime":"workspace"});
    let conn = fixture.bare_conn();
    let granted = call(&handler(&fixture), &fixture, &conn, params)
        .await
        .unwrap();
    assert_eq!(granted["workspace_write"], "authorized");
    let status = call(
        &handler(&fixture),
        &fixture,
        &conn,
        json!({"handle":path,"action":"status"}),
    )
    .await
    .unwrap();
    assert_eq!(status["workspace_write"], "authorized");
    let revoked = call(
        &handler(&fixture),
        &fixture,
        &conn,
        json!({"handle":path,"action":"revoke"}),
    )
    .await
    .unwrap();
    assert_eq!(revoked["workspace_write"], "revoked");
}

#[tokio::test]
async fn a_grant_without_a_lifetime_is_invalid_params() {
    let fixture = Fixture::new(vec![]);
    let error = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({"handle": handle(&fixture), "action": "grant"}),
    )
    .await
    .expect_err("a grant must name a lifetime");
    assert_eq!(error.code, ErrorCode::InvalidParams.number());
    assert_eq!(
        error.data.as_ref().expect("data")["details"]["field"],
        json!("expires_in_seconds"),
        "the binding contract names the missing lifetime after its field"
    );

    let fixture = Fixture::new(vec![]);
    let error = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({
            "handle": handle(&fixture),
            "action": "grant",
            "lifetime": "workspace",
            "expires_in_seconds": 0,
        }),
    )
    .await
    .expect_err("a zero lifetime is invalid");
    assert_eq!(error.code, ErrorCode::InvalidParams.number());
    assert_eq!(
        error.data.as_ref().expect("data")["details"]["field"],
        json!("expires_in_seconds")
    );
}

#[tokio::test]
async fn a_session_grant_requires_an_attached_session_for_the_same_workspace() {
    let fixture = Fixture::new(vec![]);
    let other_root = tempfile::tempdir().expect("second workspace root");

    // A session bound to another workspace is refused.
    let other = fixture
        .registry
        .register_workspace(RegisterWorkspace {
            path: other_root.path().to_path_buf(),
            name: None,
        })
        .expect("the second workspace registers");
    fixture
        .registry
        .set_workspace_trust(&other.id, WorkspaceTrust::Trusted)
        .expect("trust");
    let elsewhere = create_session(&fixture, &other.id);

    let error = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn_for(elsewhere),
        json!({
            "handle": handle(&fixture),
            "action": "grant",
            "lifetime": "session",
            "session_id": elsewhere.to_string(),
        }),
    )
    .await
    .expect_err("the session is bound elsewhere");
    assert_eq!(error.code, ErrorCode::InvalidParams.number());
    assert_eq!(
        error.data.as_ref().expect("data")["details"]["field"],
        json!("session_id")
    );

    // With no attached session and no explicit id, the request names no
    // session at all.
    let error = call(
        &handler(&fixture),
        &fixture,
        &fixture.bare_conn(),
        json!({"handle": handle(&fixture), "action": "grant", "lifetime": "session"}),
    )
    .await
    .expect_err("no session is attached");
    assert_eq!(error.code, ErrorCode::InvalidParams.number());
    assert_eq!(
        error.data.as_ref().expect("data")["details"]["field"],
        json!("session_id")
    );

    // The fixture connection's attached session is the same workspace, so the
    // grant succeeds and is read back as a session grant.
    let granted = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn_for(fixture.session),
        json!({"handle": handle(&fixture), "action": "grant", "lifetime": "session"}),
    )
    .await
    .expect("the session grant is served");
    assert_eq!(granted["workspace_write"], json!("authorized"));
    assert_eq!(granted["lifetime"], json!("session"));
    assert!(granted["expires_at"].is_null());
}

#[tokio::test]
async fn a_remote_request_is_forbidden_and_writes_nothing() {
    let fixture = Fixture::new(vec![]);
    let remote = RequestMeta::default();
    let error = handler(&fixture)
        .handle(
            json!({
                "handle": handle(&fixture),
                "action": "grant",
                "lifetime": "workspace",
            }),
            &remote,
            &fixture.conn(),
        )
        .await
        .expect_err("a remote request may not grant");
    assert_eq!(error.code, ErrorCode::Forbidden.number());
    assert_eq!(
        error.message,
        "workspace write authorization is local-operator only"
    );

    // Nothing was written: a local status still reports no configuration.
    let status = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({"handle": handle(&fixture), "action": "status"}),
    )
    .await
    .expect("status");
    assert_eq!(status["workspace_write"], json!("not_configured"));
}

#[tokio::test]
async fn revoke_returns_the_revoked_view_and_the_next_status_is_revoked() {
    let fixture = Fixture::new(vec![]);
    call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({
            "handle": handle(&fixture),
            "action": "grant",
            "lifetime": "workspace",
            "expires_in_seconds": 3600,
        }),
    )
    .await
    .expect("grant");

    let revoked = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({
            "handle": handle(&fixture),
            "action": "revoke",
            "lifetime": "workspace",
        }),
    )
    .await
    .expect("revoke");
    assert_eq!(revoked["workspace_write"], json!("revoked"));

    let status = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({"handle": handle(&fixture), "action": "status"}),
    )
    .await
    .expect("status");
    assert_eq!(status["workspace_write"], json!("revoked"));
}

#[tokio::test]
async fn a_grant_broadcasts_security_state_changed_area_write_authorization() {
    let mut fixture = Fixture::new(vec![]);
    call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({
            "handle": handle(&fixture),
            "action": "grant",
            "lifetime": "workspace",
            "expires_in_seconds": 3600,
        }),
    )
    .await
    .expect("grant");

    let note = fixture.notification("security.state_changed").await;
    let payload = &note.params["payload"];
    assert_eq!(payload["area"], json!("write_authorization"));
    assert_eq!(payload["handle"], json!(handle(&fixture)));
    assert_eq!(payload["action"], json!("grant"));
    assert_eq!(payload["lifetime"], json!("workspace"));
    assert_eq!(payload["actor"], json!("connection:1"));
    assert_eq!(payload["transport"], json!("local"));

    let text = payload.to_string();
    for forbidden in ["args", "content", "token", "url"] {
        assert!(!text.contains(forbidden), "{forbidden} leaked into {text}");
    }
}

#[tokio::test]
async fn the_audit_line_names_no_arguments_or_content() {
    let fixture = Fixture::new(vec![]);
    call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({
            "handle": handle(&fixture),
            "action": "grant",
            "lifetime": "workspace",
            "expires_in_seconds": 3600,
        }),
    )
    .await
    .expect("grant");
    call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({"handle": handle(&fixture), "action": "revoke"}),
    )
    .await
    .expect("revoke");

    fixture.runtime.log.flush();
    let text = std::fs::read_to_string(fixture.runtime.log.path()).expect("daemon log");
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("area=write_authorization"))
        .collect();
    assert!(!lines.is_empty(), "the grant and revoke are audited");

    for line in &lines {
        for forbidden in ["args", "content", "token", "url", "sk-do-not-log"] {
            assert!(!line.contains(forbidden), "{forbidden} leaked into {line}");
        }
    }
    assert!(
        lines.iter().any(|line| line.contains("action=grant")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|line| line.contains("action=revoke")
            && line.contains("lifetime=all")
            && line.contains("actor=connection:1")
            && line.contains("transport=local")),
        "{lines:?}"
    );
}

#[tokio::test]
async fn a_remote_request_is_forbidden_through_the_router_and_writes_nothing() {
    let fixture = Fixture::new(vec![]);
    let router = Router::from_catalog(fixture.shared(true));
    // The fixture connection is not the local operator, so this is the wired
    // remote path rather than a direct handler call.
    let remote = fixture.conn();
    let error = router
        .dispatch(
            "workspace.write_authorization",
            json!({
                "handle": handle(&fixture),
                "action": "grant",
                "lifetime": "workspace",
            }),
            &remote,
        )
        .await
        .expect_err("a remote request may not grant");
    assert_eq!(error.code, ErrorCode::Forbidden.number());
    assert_eq!(
        error.message,
        "workspace write authorization is local-operator only"
    );

    // The router canonicalizes parameters before the handler runs, so a
    // structurally malformed body is refused by the router with
    // `InvalidParams` instead of reaching the handler's `Forbidden`. It still
    // touches no service, registry, or store.
    let error = router
        .dispatch(
            "workspace.write_authorization",
            json!({"handle": 5, "action": "grant"}),
            &remote,
        )
        .await
        .expect_err("a malformed body never reaches the handler");
    assert_eq!(error.code, ErrorCode::InvalidParams.number());

    // Neither request wrote anything: a local status still reports no
    // configuration.
    let status = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({"handle": handle(&fixture), "action": "status"}),
    )
    .await
    .expect("status");
    assert_eq!(status["workspace_write"], json!("not_configured"));
}

#[tokio::test]
async fn a_session_grant_on_another_workspace_cannot_be_revoked_through_this_one() {
    let fixture = Fixture::new(vec![]);
    let (_other_root, other, elsewhere) = second_workspace(&fixture);

    call(
        &handler(&fixture),
        &fixture,
        &fixture.conn_for(elsewhere),
        json!({
            "handle": other.to_string(),
            "action": "grant",
            "lifetime": "session",
        }),
    )
    .await
    .expect("the session grant on the other workspace is stored");

    // Naming workspace A cannot revoke the session grant recorded for B.
    let error = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn_for(elsewhere),
        json!({
            "handle": handle(&fixture),
            "action": "revoke",
            "lifetime": "session",
            "session_id": elsewhere.to_string(),
        }),
    )
    .await
    .expect_err("workspace A may not revoke B's session grant");
    assert_eq!(error.code, ErrorCode::InvalidParams.number());
    assert_eq!(
        error.data.as_ref().expect("data")["details"]["field"],
        json!("session_id")
    );

    // B's grant survived.
    let status = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn_for(elsewhere),
        json!({
            "handle": other.to_string(),
            "action": "status",
            "session_id": elsewhere.to_string(),
        }),
    )
    .await
    .expect("status on B");
    assert_eq!(status["workspace_write"], json!("authorized"));
    assert_eq!(status["lifetime"], json!("session"));
}

#[tokio::test]
async fn a_no_lifetime_revoke_on_one_workspace_leaves_the_other_session_grant_alone() {
    let fixture = Fixture::new(vec![]);
    let (_other_root, other, elsewhere) = second_workspace(&fixture);

    // B holds a session grant; A holds a workspace and a session grant.
    call(
        &handler(&fixture),
        &fixture,
        &fixture.conn_for(elsewhere),
        json!({
            "handle": other.to_string(),
            "action": "grant",
            "lifetime": "session",
        }),
    )
    .await
    .expect("B's session grant is stored");
    call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({
            "handle": handle(&fixture),
            "action": "grant",
            "lifetime": "workspace",
            "expires_in_seconds": 3600,
        }),
    )
    .await
    .expect("A's workspace grant is stored");
    call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({"handle": handle(&fixture), "action": "grant", "lifetime": "session"}),
    )
    .await
    .expect("A's session grant is stored");

    // A revoke with no lifetime clears A only.
    let revoked = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({"handle": handle(&fixture), "action": "revoke"}),
    )
    .await
    .expect("the no-lifetime revoke on A is served");
    assert_eq!(revoked["workspace_write"], json!("revoked"));
    assert!(matches!(
        fixture
            .runtime
            .write_authorizations
            .status(fixture.session, &fixture.workspace),
        AuthorizationCheck::NotAuthorized { .. }
    ));

    // B's session grant is untouched.
    let status = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn_for(elsewhere),
        json!({
            "handle": other.to_string(),
            "action": "status",
            "session_id": elsewhere.to_string(),
        }),
    )
    .await
    .expect("status on B");
    assert_eq!(status["workspace_write"], json!("authorized"));
    assert_eq!(status["lifetime"], json!("session"));
}

#[tokio::test]
async fn a_no_lifetime_revoke_clears_both_the_session_and_workspace_grants() {
    let fixture = Fixture::new(vec![]);
    call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({"handle": handle(&fixture), "action": "grant", "lifetime": "session"}),
    )
    .await
    .expect("the session grant is stored");
    call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({
            "handle": handle(&fixture),
            "action": "grant",
            "lifetime": "workspace",
            "expires_in_seconds": 3600,
        }),
    )
    .await
    .expect("the workspace grant is stored");

    let revoked = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({"handle": handle(&fixture), "action": "revoke"}),
    )
    .await
    .expect("the no-lifetime revoke is served");
    assert_eq!(revoked["workspace_write"], json!("revoked"));

    // Both grants are gone: the status view reads `revoked` (a surviving
    // session grant would have reported `authorized/session`) and the next
    // turn's check refuses the write.
    let status = call(
        &handler(&fixture),
        &fixture,
        &fixture.conn(),
        json!({"handle": handle(&fixture), "action": "status"}),
    )
    .await
    .expect("status");
    assert_eq!(status["workspace_write"], json!("revoked"));
    match fixture
        .runtime
        .write_authorizations
        .status(fixture.session, &fixture.workspace)
    {
        AuthorizationCheck::NotAuthorized { outcome, .. } => {
            assert_eq!(outcome, WriteAuthorizationOutcome::Revoked);
        }
        other => panic!("the next turn must not be allowed, got {other:?}"),
    }
}

/// Register a second read-write workspace and one session bound to it.
fn second_workspace(
    fixture: &Fixture,
) -> (tempfile::TempDir, rsia_protocol::WorkspaceId, SessionId) {
    let root = tempfile::tempdir().expect("second workspace root");
    let other = fixture
        .registry
        .register_workspace(RegisterWorkspace {
            path: root.path().to_path_buf(),
            name: None,
        })
        .expect("the second workspace registers");
    fixture
        .registry
        .set_workspace_trust(&other.id, WorkspaceTrust::Trusted)
        .expect("trust");
    let session = create_session(fixture, &other.id);
    (root, other.id, session)
}

fn create_session(fixture: &Fixture, workspace: &rsia_protocol::WorkspaceId) -> SessionId {
    fixture
        .registry
        .create_session(CreateSession {
            agent_id: fixture.agent.clone(),
            workspace_id: Some(workspace.clone()),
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
