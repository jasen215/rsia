//! The `workspace.*` display-list handlers (spec 40 §4, spec 280).
//!
//! The registry owns validation, uniqueness, revision bumps, and list ordering.
//! This module only parses the wire handle, maps the pure-display wire views,
//! and translates `RegistryError` onto the frozen error codes.

use rsia_core::domain::{Workspace, WorkspaceHandle};
use rsia_protocol::{
    Page, WorkspaceAddParams, WorkspaceListParams, WorkspaceListValue, WorkspaceRemoveParams,
    WorkspaceRemovedView, WorkspaceRenameParams, WorkspaceReorderParams, WorkspaceSummary,
};
use rsia_storage::registry::{
    MAX_LIMIT, RegisterWorkspace, Registry, RegistryError, ReorderWorkspaces, WorkspacePage,
};
use serde_json::Value;
use std::path::PathBuf;

use crate::handlers::{RegistryHandle, decode_params, encode, registry, wire};
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};

/// The pure-display `WorkspaceSummary` projection every list/add/rename shares.
#[must_use]
pub fn summary(workspace: &Workspace) -> WorkspaceSummary {
    WorkspaceSummary {
        handle: workspace.id.to_string(),
        name: workspace.name.clone(),
        path: workspace.primary_root.display().to_string(),
    }
}

/// One page of the list file plus the revision it was read at.
fn list_value(page: WorkspacePage) -> WorkspaceListValue {
    WorkspaceListValue {
        revision: page.revision,
        page: Page {
            items: page.page.items.iter().map(summary).collect(),
            next_cursor: page.page.next_cursor,
            has_more: page.page.has_more,
        },
    }
}

fn looks_like_path(raw: &str) -> bool {
    let separator = std::path::MAIN_SEPARATOR;
    raw.starts_with('/')
        || raw.starts_with('~')
        || raw.starts_with("./")
        || raw.starts_with("../")
        || (separator != '/' && raw.contains(separator))
}

/// Resolve a wire handle: id first, then name, then a path when the name lookup
/// misses (spec 40 §4 handle rules).
pub(crate) fn resolve(registry: &dyn Registry, raw: &str) -> Result<Workspace, RegistryError> {
    if let Ok(id) = rsia_protocol::WorkspaceId::parse(raw) {
        match registry.get_workspace(id) {
            Ok(workspace) => return Ok(workspace),
            Err(RegistryError::NotFound { .. }) => {}
            Err(error) => return Err(error),
        }
    }
    match registry.resolve_workspace(&WorkspaceHandle::Name(raw.to_string())) {
        Err(RegistryError::NotFound { .. }) if looks_like_path(raw) => {
            let identity = registry.resolve_workspace_identity(std::path::Path::new(raw))?;
            registry.get_workspace(identity.id)
        }
        other => other,
    }
}

/// `workspace.list`.
pub struct WorkspaceListHandler {
    registry: RegistryHandle,
}

impl WorkspaceListHandler {
    #[must_use]
    pub fn new(registry: RegistryHandle) -> Self {
        Self { registry }
    }
}

impl Handler for WorkspaceListHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let params: WorkspaceListParams = decode_params(params)?;
            let page = registry
                .list_workspaces(params.cursor, MAX_LIMIT)
                .map_err(wire)?;
            encode(list_value(page))
        })
    }
}

/// `workspace.add`.
pub struct WorkspaceAddHandler {
    registry: RegistryHandle,
}

impl WorkspaceAddHandler {
    #[must_use]
    pub fn new(registry: RegistryHandle) -> Self {
        Self { registry }
    }
}

impl Handler for WorkspaceAddHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let params: WorkspaceAddParams = decode_params(params)?;
            let workspace = registry
                .register_workspace(RegisterWorkspace {
                    path: PathBuf::from(params.path),
                    name: params.name,
                })
                .map_err(wire)?;
            encode(summary(&workspace))
        })
    }
}

/// `workspace.rename`.
pub struct WorkspaceRenameHandler {
    registry: RegistryHandle,
}

impl WorkspaceRenameHandler {
    #[must_use]
    pub fn new(registry: RegistryHandle) -> Self {
        Self { registry }
    }
}

impl Handler for WorkspaceRenameHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let params: WorkspaceRenameParams = decode_params(params)?;
            let workspace = resolve(registry.as_ref(), &params.handle).map_err(wire)?;
            let updated = registry
                .rename_workspace(workspace.id, params.name)
                .map_err(wire)?;
            encode(summary(&updated))
        })
    }
}

/// `workspace.remove`.
pub struct WorkspaceRemoveHandler {
    registry: RegistryHandle,
}

impl WorkspaceRemoveHandler {
    #[must_use]
    pub fn new(registry: RegistryHandle) -> Self {
        Self { registry }
    }
}

impl Handler for WorkspaceRemoveHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let params: WorkspaceRemoveParams = decode_params(params)?;
            let workspace = resolve(registry.as_ref(), &params.handle).map_err(wire)?;
            let removed = registry.remove_workspace(workspace.id).map_err(wire)?;
            encode(WorkspaceRemovedView {
                workspace_id: removed.workspace_id,
                path: removed.path.display().to_string(),
            })
        })
    }
}

/// `workspace.reorder`.
pub struct WorkspaceReorderHandler {
    registry: RegistryHandle,
}

impl WorkspaceReorderHandler {
    #[must_use]
    pub fn new(registry: RegistryHandle) -> Self {
        Self { registry }
    }
}

impl Handler for WorkspaceReorderHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let params: WorkspaceReorderParams = decode_params(params)?;
            let page = registry
                .reorder_workspaces(ReorderWorkspaces {
                    workspace_ids: params.workspace_ids,
                    expected_revision: params.expected_revision,
                })
                .map_err(wire)?;
            encode(list_value(page))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use super::*;
    use crate::connection::NotificationQueue;
    use rsia_protocol::ErrorCode;
    use rsia_storage::registry::RegistryService;
    use rsia_storage::{Overrides, resolve as resolve_paths};
    use serde_json::json;
    use tempfile::TempDir;

    struct Fixture {
        temp: TempDir,
        project: PathBuf,
        registry: Arc<dyn Registry>,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::tempdir().expect("tempdir");
            let paths = resolve_paths(&Overrides {
                root: Some(temp.path().join("data")),
                socket: None,
            })
            .expect("paths");
            let registry: Arc<dyn Registry> =
                Arc::new(RegistryService::open(paths).expect("registry"));
            let project = temp.path().join("project");
            std::fs::create_dir_all(&project).expect("project");
            Self {
                temp,
                project,
                registry,
            }
        }

        fn project(&self) -> String {
            std::fs::canonicalize(&self.project)
                .expect("canonical project")
                .to_str()
                .expect("utf8")
                .to_string()
        }

        fn dir(&self, name: &str) -> String {
            let path = self.temp.path().join(name);
            std::fs::create_dir_all(&path).expect("dir");
            std::fs::canonicalize(path)
                .expect("canonical")
                .to_str()
                .expect("utf8")
                .to_string()
        }

        fn list(&self) -> WorkspaceListHandler {
            WorkspaceListHandler::new(Some(Arc::clone(&self.registry)))
        }
        fn add(&self) -> WorkspaceAddHandler {
            WorkspaceAddHandler::new(Some(Arc::clone(&self.registry)))
        }
        fn rename(&self) -> WorkspaceRenameHandler {
            WorkspaceRenameHandler::new(Some(Arc::clone(&self.registry)))
        }
        fn remove(&self) -> WorkspaceRemoveHandler {
            WorkspaceRemoveHandler::new(Some(Arc::clone(&self.registry)))
        }
        fn reorder(&self) -> WorkspaceReorderHandler {
            WorkspaceReorderHandler::new(Some(Arc::clone(&self.registry)))
        }
    }

    async fn call<H: Handler>(
        handler: &H,
        params: Value,
    ) -> Result<Value, rsia_protocol::ErrorObject> {
        let (outbound, _inbound) = NotificationQueue::channel();
        let conn = ConnectionContext::new(1, outbound);
        handler.handle(params, &RequestMeta::default(), &conn).await
    }

    #[tokio::test]
    async fn list_returns_revision_and_pure_display_fields_only() {
        let fixture = Fixture::new();
        let path = fixture.project();
        call(&fixture.add(), json!({"path": path})).await.unwrap();
        let value = call(&fixture.list(), json!({})).await.unwrap();
        assert_eq!(value["revision"], 1);
        let items = value["page"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        let obj = items[0].as_object().unwrap();
        assert_eq!(obj.len(), 3);
        assert_eq!(items[0]["path"], path);
        for removed in [
            "roots",
            "trust",
            "default_agent_id",
            "generation",
            "aliases",
        ] {
            assert!(obj.get(removed).is_none(), "{removed}");
        }
    }

    #[tokio::test]
    async fn add_writes_nothing_into_the_project_directory() {
        let fixture = Fixture::new();
        let path = fixture.project();
        call(&fixture.add(), json!({"path": path})).await.unwrap();
        assert_eq!(
            std::fs::read_dir(&fixture.project).unwrap().count(),
            0,
            "workspace.add must not write into the project directory"
        );
    }

    #[tokio::test]
    async fn add_is_idempotent_and_rename_updates_display_name() {
        let fixture = Fixture::new();
        let path = fixture.project();
        let first = call(&fixture.add(), json!({"path": path})).await.unwrap();
        let second = call(&fixture.add(), json!({"path": path})).await.unwrap();
        assert_eq!(first, second);

        let renamed = call(
            &fixture.rename(),
            json!({"handle": first["handle"], "name": "renamed"}),
        )
        .await
        .unwrap();
        assert_eq!(renamed["handle"], first["handle"]);
        assert_eq!(renamed["name"], "renamed");
        assert_eq!(renamed["path"], path);
    }

    #[tokio::test]
    async fn remove_returns_the_id_and_path_and_the_list_is_empty() {
        let fixture = Fixture::new();
        let path = fixture.project();
        let added = call(&fixture.add(), json!({"path": path})).await.unwrap();
        let removed = call(&fixture.remove(), json!({"handle": added["handle"]}))
            .await
            .unwrap();
        assert_eq!(removed["workspace_id"], added["handle"]);
        assert_eq!(removed["path"], path);
        let value = call(&fixture.list(), json!({})).await.unwrap();
        assert!(value["page"]["items"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn reorder_returns_the_new_order_and_rejects_a_stale_revision() {
        let fixture = Fixture::new();
        let a = call(&fixture.add(), json!({"path": fixture.dir("a")}))
            .await
            .unwrap();
        let b = call(&fixture.add(), json!({"path": fixture.dir("b")}))
            .await
            .unwrap();
        let value = call(&fixture.list(), json!({})).await.unwrap();
        let revision = value["revision"].as_u64().unwrap();
        let reordered = call(
            &fixture.reorder(),
            json!({
                "workspace_ids": [b["handle"], a["handle"]],
                "expected_revision": revision
            }),
        )
        .await
        .unwrap();
        assert_eq!(reordered["page"]["items"][0]["handle"], b["handle"]);
        let error = call(
            &fixture.reorder(),
            json!({
                "workspace_ids": [a["handle"], b["handle"]],
                "expected_revision": revision
            }),
        )
        .await
        .expect_err("stale revision");
        assert_eq!(error.code, ErrorCode::VersionConflict.number());
    }

    #[tokio::test]
    async fn an_unwired_registry_is_not_implemented() {
        let handler = WorkspaceListHandler::new(None);
        let error = call(&handler, json!({})).await.expect_err("unwired");
        assert_eq!(error.code, ErrorCode::NotImplemented.number());
    }
}
