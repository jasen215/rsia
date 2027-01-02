#![allow(dead_code, unused_imports)]
use crate::support;
use rsia_daemon::router::{ConnectionContext, Handler, RequestMeta};
use rsia_daemon::workspace_trust::{WorkspaceTrustGetHandler, WorkspaceTrustSetHandler};
use rsia_protocol::{WorkspaceTrust, WorkspaceTrustSource};
use rsia_storage::registry::RegistryService;
use serde_json::json;
use std::sync::Arc;

fn registry() -> (tempfile::TempDir, Arc<RegistryService>) {
    let dir = tempfile::tempdir().unwrap();
    let paths = rsia_storage::paths::resolve_with(
        &rsia_storage::paths::Overrides {
            root: Some(dir.path().join("root")),
            socket: None,
        },
        &rsia_storage::paths::PlatformEnv::default(),
    )
    .unwrap();
    let service = Arc::new(RegistryService::open(paths).unwrap());
    (dir, service)
}

#[tokio::test]
async fn an_unlisted_local_workspace_gets_interactive_default_and_trust_can_be_set() {
    let (_dir, registry) = registry();
    let project = tempfile::tempdir().unwrap();
    let path = std::fs::canonicalize(project.path()).unwrap();
    let conn = ConnectionContext::new(1, rsia_daemon::connection::NotificationQueue::channel().0);
    let meta = RequestMeta {
        local_operator: true,
        ..Default::default()
    };
    let view = WorkspaceTrustGetHandler::new(Some(registry.clone()))
        .handle(json!({"path": path}), &meta, &conn)
        .await
        .unwrap();
    assert_eq!(view["trust"], "trusted");
    assert_eq!(view["source"], "interactive_default");
    let changed = WorkspaceTrustSetHandler::new(Some(registry.clone()))
        .handle(json!({"path":path,"trust":"untrusted"}), &meta, &conn)
        .await
        .unwrap();
    assert_eq!(changed["trust"], "untrusted");
    assert_eq!(changed["effective_from"], "next_turn");
    let view = WorkspaceTrustGetHandler::new(Some(registry))
        .handle(json!({"path":path}), &meta, &conn)
        .await
        .unwrap();
    assert_eq!(view["trust"], "untrusted");
    assert_eq!(view["source"], "explicit");
}

#[tokio::test]
async fn noninteractive_trust_is_fail_closed_and_remote_cannot_set() {
    let (_dir, registry) = registry();
    let project = tempfile::tempdir().unwrap();
    let path = std::fs::canonicalize(project.path()).unwrap();
    let conn = ConnectionContext::new(1, rsia_daemon::connection::NotificationQueue::channel().0);
    let view = WorkspaceTrustGetHandler::new(Some(registry.clone()))
        .handle(json!({"path":path}), &RequestMeta::default(), &conn)
        .await
        .unwrap();
    assert_eq!(view["trust"], "untrusted");
    assert_eq!(view["source"], "fail_closed_default");
    let error = WorkspaceTrustSetHandler::new(Some(registry))
        .handle(
            json!({"path":path,"trust":"trusted"}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, rsia_protocol::ErrorCode::Forbidden.number());
}
