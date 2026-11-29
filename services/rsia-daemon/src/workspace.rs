//! The five `workspace.*` handlers (spec 40 §4, workspace-list design §4).
//!
//! The registry already owns validation, uniqueness, overlap, generation
//! bumps, and list ordering. This module only parses the wire handle, maps the
//! wire views, and translates `RegistryError` onto the frozen error codes.

use rsia_core::domain::{Workspace, WorkspaceHandle, WorkspaceRoot};
use rsia_protocol::{
    Page, WorkspaceAddParams, WorkspaceGetParams, WorkspaceId, WorkspaceListParams,
    WorkspaceListValue, WorkspaceRemoveParams, WorkspaceRemovedView, WorkspaceReorderParams,
    WorkspaceRootView, WorkspaceSummary, WorkspaceUpdateParams, WorkspaceView,
};
use rsia_storage::registry::{
    MAX_LIMIT, RegisterWorkspace, Registry, RegistryError, ReorderWorkspaces, UpdateWorkspace,
    WorkspacePage,
};
use serde_json::Value;
use std::path::PathBuf;

use crate::handlers::{RegistryHandle, decode_params, encode, registry, wire};
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};

/// The `Workspace` projection every summary shares.
#[must_use]
pub fn summary(workspace: &Workspace) -> WorkspaceSummary {
    WorkspaceSummary {
        handle: workspace.id.to_string(),
        name: workspace.name.clone(),
        roots: workspace.roots.iter().map(root_view).collect(),
    }
}

/// A summary plus the two view-only fields.
#[must_use]
pub fn view(workspace: &Workspace) -> WorkspaceView {
    WorkspaceView {
        handle: workspace.id.to_string(),
        name: workspace.name.clone(),
        roots: workspace.roots.iter().map(root_view).collect(),
        default_agent_id: workspace.default_agent_id.clone(),
        generation: workspace.generation,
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

fn root_view(root: &WorkspaceRoot) -> WorkspaceRootView {
    WorkspaceRootView {
        path: root.path.display().to_string(),
        mode: root.mode,
        primary: root.primary,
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
fn resolve(registry: &dyn Registry, raw: &str) -> Result<Workspace, RegistryError> {
    if let Ok(id) = WorkspaceId::parse(raw) {
        match registry.resolve_workspace(&WorkspaceHandle::Id(id)) {
            Ok(workspace) => return Ok(workspace),
            Err(RegistryError::NotFound { .. }) => {}
            Err(error) => return Err(error),
        }
    }
    match registry.resolve_workspace(&WorkspaceHandle::Name(raw.to_string())) {
        Err(RegistryError::NotFound { .. }) if looks_like_path(raw) => {
            registry.resolve_workspace(&WorkspaceHandle::Path(PathBuf::from(raw)))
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

/// `workspace.get`.
pub struct WorkspaceGetHandler {
    registry: RegistryHandle,
}

impl WorkspaceGetHandler {
    #[must_use]
    pub fn new(registry: RegistryHandle) -> Self {
        Self { registry }
    }
}

impl Handler for WorkspaceGetHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let params: WorkspaceGetParams = decode_params(params)?;
            let workspace = resolve(registry.as_ref(), &params.handle).map_err(wire)?;
            encode(view(&workspace))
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
            let to = match &params.to {
                Some(handle) => Some(resolve(registry.as_ref(), handle).map_err(wire)?.id),
                None => None,
            };
            let workspace = registry
                .register_workspace(RegisterWorkspace {
                    path: PathBuf::from(params.path),
                    to,
                    id: params.id,
                    name: params.name,
                    mode: params.mode,
                    write_marker: params.marker.unwrap_or(false),
                })
                .map_err(wire)?;
            encode(view(&workspace))
        })
    }
}

/// `workspace.update`.
pub struct WorkspaceUpdateHandler {
    registry: RegistryHandle,
}

impl WorkspaceUpdateHandler {
    #[must_use]
    pub fn new(registry: RegistryHandle) -> Self {
        Self { registry }
    }
}

impl Handler for WorkspaceUpdateHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let params: WorkspaceUpdateParams = decode_params(params)?;
            let workspace = resolve(registry.as_ref(), &params.handle).map_err(wire)?;
            let roots = params.roots.map(|roots| {
                roots
                    .into_iter()
                    .map(|root| WorkspaceRoot {
                        path: PathBuf::from(root.path),
                        mode: root.mode,
                        primary: root.primary,
                    })
                    .collect::<Vec<_>>()
            });
            let updated = registry
                .update_workspace(UpdateWorkspace {
                    id: workspace.id,
                    expected_generation: params.expected_generation,
                    name: params.name,
                    roots,
                    default_agent_id: params.default_agent,
                })
                .map_err(wire)?;
            encode(view(&updated))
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
    use rsia_protocol::{ErrorCode, ErrorObject};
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
        fn get(&self) -> WorkspaceGetHandler {
            WorkspaceGetHandler::new(Some(Arc::clone(&self.registry)))
        }
        fn add(&self) -> WorkspaceAddHandler {
            WorkspaceAddHandler::new(Some(Arc::clone(&self.registry)))
        }
        fn update(&self) -> WorkspaceUpdateHandler {
            WorkspaceUpdateHandler::new(Some(Arc::clone(&self.registry)))
        }
        fn remove(&self) -> WorkspaceRemoveHandler {
            WorkspaceRemoveHandler::new(Some(Arc::clone(&self.registry)))
        }
        fn reorder(&self) -> WorkspaceReorderHandler {
            WorkspaceReorderHandler::new(Some(Arc::clone(&self.registry)))
        }
    }

    async fn call<H: Handler>(handler: &H, params: Value) -> Result<Value, ErrorObject> {
        let (outbound, _inbound) = NotificationQueue::channel();
        let conn = ConnectionContext::new(1, outbound);
        handler.handle(params, &RequestMeta::default(), &conn).await
    }

    #[tokio::test]
    async fn list_returns_revision_and_no_archived_field() {
        let fixture = Fixture::new();
        let path = fixture.project();
        call(&fixture.add(), json!({"path": path})).await.unwrap();
        let value = call(&fixture.list(), json!({})).await.unwrap();
        assert_eq!(value["revision"], 1);
        assert_eq!(value["page"]["items"].as_array().unwrap().len(), 1);
        assert!(value["page"]["items"][0].get("archived").is_none());
    }

    #[tokio::test]
    async fn add_returns_a_primary_root_view() {
        let fixture = Fixture::new();
        let path = fixture.project();
        let view = call(&fixture.add(), json!({"path": path, "name": "my proj"}))
            .await
            .unwrap();
        assert_eq!(view["name"], "my proj");
        assert_eq!(view["roots"][0]["path"], path);
        assert_eq!(view["roots"][0]["primary"], true);
        assert_eq!(view["generation"], 1);
    }

    #[tokio::test]
    async fn add_with_marker_writes_only_the_marker() {
        let fixture = Fixture::new();
        let path = fixture.project();
        let view = call(&fixture.add(), json!({"path": path, "marker": true}))
            .await
            .unwrap();
        let marker = fixture.project.join(".rsia/WORKSPACE.md");
        let text = std::fs::read_to_string(marker).expect("marker");
        assert!(text.contains(view["handle"].as_str().unwrap()));
        assert_eq!(std::fs::read_dir(&fixture.project).unwrap().count(), 1);
        assert!(!fixture.project.join("Cargo.toml").exists());
    }

    #[tokio::test]
    async fn a_name_handle_resolves() {
        let fixture = Fixture::new();
        let path = fixture.project();
        call(&fixture.add(), json!({"path": path, "name": "my proj"}))
            .await
            .unwrap();
        let view = call(&fixture.get(), json!({"handle": "my proj"}))
            .await
            .unwrap();
        assert_eq!(view["name"], "my proj");
    }

    #[tokio::test]
    async fn a_path_handle_resolves() {
        let fixture = Fixture::new();
        let path = fixture.project();
        call(&fixture.add(), json!({"path": path})).await.unwrap();
        let view = call(&fixture.get(), json!({"handle": path})).await.unwrap();
        assert_eq!(view["roots"][0]["path"], path);
    }

    #[tokio::test]
    async fn an_id_takes_precedence_over_a_name() {
        let fixture = Fixture::new();
        let first = call(
            &fixture.add(),
            json!({"path": fixture.dir("a"), "id": "shared", "name": "first"}),
        )
        .await
        .unwrap();
        call(
            &fixture.add(),
            json!({"path": fixture.dir("b"), "id": "other", "name": "shared"}),
        )
        .await
        .unwrap();
        let view = call(&fixture.get(), json!({"handle": "shared"}))
            .await
            .unwrap();
        assert_eq!(view["handle"], first["handle"]);
        assert_eq!(view["name"], "first");
    }

    #[tokio::test]
    async fn a_slug_handle_falls_back_to_a_name() {
        let fixture = Fixture::new();
        let path = fixture.project();
        call(
            &fixture.add(),
            json!({"path": path, "id": "actual", "name": "named"}),
        )
        .await
        .unwrap();
        let view = call(&fixture.get(), json!({"handle": "named"}))
            .await
            .unwrap();
        assert_eq!(view["handle"], "actual");
        assert_eq!(view["name"], "named");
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
    async fn an_overlapping_root_is_a_conflict_with_reason_root_overlap() {
        let fixture = Fixture::new();
        let path = fixture.project();
        call(&fixture.add(), json!({"path": path})).await.unwrap();
        let before = call(&fixture.list(), json!({})).await.unwrap();
        assert_eq!(before["page"]["items"].as_array().unwrap().len(), 1);

        let nested = format!("{path}/nested");
        std::fs::create_dir_all(&nested).expect("nested");
        let error = call(&fixture.add(), json!({"path": nested}))
            .await
            .expect_err("overlap");
        assert_eq!(error.code, ErrorCode::Conflict_.number());
        assert_eq!(error.data.unwrap()["details"]["reason"], "root_overlap");

        let after = call(&fixture.list(), json!({})).await.unwrap();
        assert_eq!(
            after["page"]["items"].as_array().unwrap().len(),
            1,
            "a rejected root must not enter the list"
        );
    }

    #[tokio::test]
    async fn update_returns_version_conflict() {
        let fixture = Fixture::new();
        let path = fixture.project();
        let view = call(&fixture.add(), json!({"path": path})).await.unwrap();
        let id = view["handle"].as_str().unwrap().to_string();
        let error = call(
            &fixture.update(),
            json!({
                "handle": id,
                "roots": [{"path": path, "mode": "ro", "primary": true}],
                "expected_generation": 99
            }),
        )
        .await
        .expect_err("stale generation");
        assert_eq!(error.code, ErrorCode::VersionConflict.number());
        assert_eq!(error.data.unwrap()["details"]["actual"], 1);
    }

    #[tokio::test]
    async fn an_unwired_registry_is_not_implemented() {
        let handler = WorkspaceListHandler::new(None);
        let error = call(&handler, json!({})).await.expect_err("unwired");
        assert_eq!(error.code, ErrorCode::NotImplemented.number());
    }
}
