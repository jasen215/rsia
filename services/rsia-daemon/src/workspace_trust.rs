//! Workspace trust as a turn reads it (spec 240.3 §3.3, §3.5).
//!
//! Trust is a property of the workspace, read once when a turn starts and
//! frozen with the rest of the context. Trust gates workspace-origin sources
//! only; execution authorization stays with the security profile, roots, deny
//! rules, and approvals.

use crate::handlers::{RegistryHandle, decode_params, encode, registry, wire};
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};
use rsia_protocol::{
    ErrorCode, ErrorObject, WorkspaceId, WorkspaceTrust, WorkspaceTrustGetParams,
    WorkspaceTrustSetParams, WorkspaceTrustSetView, WorkspaceTrustSource, WorkspaceTrustView,
};
use rsia_storage::registry::Registry;
use serde_json::Value;

/// Read the workspace trust a new turn freezes.
///
/// A missing workspace, an ephemeral workspace (never listed), a read failure,
/// or a row without the field all read as [`WorkspaceTrust::Untrusted`]. The
/// fallback is fail-closed on purpose: a storage problem must never grant
/// more than the workspace was proven to have.
pub(crate) fn read(registry: &dyn Registry, workspace: &WorkspaceId) -> WorkspaceTrust {
    read_for(registry, workspace, WorkspaceTrust::Untrusted)
}

pub(crate) fn read_for(
    registry: &dyn Registry,
    workspace: &WorkspaceId,
    default: WorkspaceTrust,
) -> WorkspaceTrust {
    match registry.get_workspace_trust(workspace) {
        Ok(Some(trust)) => trust,
        Ok(None) => default,
        Err(error) => {
            tracing::warn!(workspace = %workspace, %error, "workspace_trust_read_failed");
            WorkspaceTrust::Untrusted
        }
    }
}

pub struct WorkspaceTrustGetHandler {
    registry: RegistryHandle,
}
impl WorkspaceTrustGetHandler {
    pub fn new(registry: RegistryHandle) -> Self {
        Self { registry }
    }
}
impl Handler for WorkspaceTrustGetHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: WorkspaceTrustGetParams = decode_params(params)?;
            let registry = registry(&self.registry)?;
            let (id, root) = resolve(
                registry.as_ref(),
                params.workspace_id,
                params.path,
                conn.active_session(),
            )
            .map_err(wire)?;
            let explicit = registry.get_workspace_trust(&id).map_err(wire)?;
            let interactive = meta.local_operator;
            let trust = explicit.unwrap_or(if interactive {
                WorkspaceTrust::Trusted
            } else {
                WorkspaceTrust::Untrusted
            });
            let source = if explicit.is_some() {
                WorkspaceTrustSource::Explicit
            } else if interactive {
                WorkspaceTrustSource::InteractiveDefault
            } else {
                WorkspaceTrustSource::FailClosedDefault
            };
            let has_project_resources = project_resources(&root);
            encode(WorkspaceTrustView {
                workspace_id: id,
                trust,
                source,
                has_project_resources,
            })
        })
    }
}

pub struct WorkspaceTrustSetHandler {
    registry: RegistryHandle,
}
impl WorkspaceTrustSetHandler {
    pub fn new(registry: RegistryHandle) -> Self {
        Self { registry }
    }
}
impl Handler for WorkspaceTrustSetHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            if !meta.local_operator {
                return Err(ErrorObject::from_code(
                    ErrorCode::Forbidden,
                    "workspace trust is local-operator only",
                ));
            }
            let params: WorkspaceTrustSetParams = decode_params(params)?;
            let registry = registry(&self.registry)?;
            let (id, _) = resolve(
                registry.as_ref(),
                params.workspace_id,
                params.path,
                conn.active_session(),
            )
            .map_err(wire)?;
            let old_trust = registry
                .set_workspace_trust(&id, params.trust)
                .map_err(wire)?
                .unwrap_or_default();
            encode(WorkspaceTrustSetView {
                workspace_id: id,
                old_trust,
                trust: params.trust,
                effective_from: "next_turn".into(),
            })
        })
    }
}

fn resolve(
    registry: &dyn Registry,
    id: Option<WorkspaceId>,
    path: Option<String>,
    session: Option<rsia_protocol::SessionId>,
) -> Result<(WorkspaceId, std::path::PathBuf), rsia_storage::registry::RegistryError> {
    let id = match (id, path) {
        (Some(_), Some(_)) => {
            return Err(rsia_storage::registry::RegistryError::InvalidParams {
                field: "workspace_id",
                detail: "mutually_exclusive".into(),
            });
        }
        (Some(id), None) => id,
        (None, Some(path)) => {
            let identity = registry.resolve_workspace_identity(std::path::Path::new(&path))?;
            return Ok((identity.id, identity.primary_root));
        }
        (None, None) => session
            .and_then(|session| {
                registry
                    .session_binding(session)
                    .ok()
                    .map(|binding| binding.workspace_id)
            })
            .ok_or_else(|| rsia_storage::registry::RegistryError::InvalidParams {
                field: "workspace_id",
                detail: "workspace_or_session_required".into(),
            })?,
    };
    let workspace = registry.get_workspace(id.clone())?;
    Ok((id, workspace.primary_root))
}

fn project_resources(root: &std::path::Path) -> bool {
    let mut current = Some(root);
    while let Some(path) = current {
        if path.join(".rsia").exists() || path.join(".agents/skills").is_dir() {
            return true;
        }
        current = path.parent();
    }
    false
}
