//! A registry decorator whose `project_agents` always fails with a storage
//! error, so the publication paths' projection-failure mapping is testable.
//!
//! Every other method delegates, which keeps the fixture's real rows readable
//! before and after the failed projection.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsia_core::Capability;
use rsia_core::StorageError;
use rsia_core::config::AgentConfig;
use rsia_core::domain::{
    Agent, ResolvedWorkspace, Session, SessionBinding, Workspace, WorkspaceHandle,
};
use rsia_core::sandbox::SandboxConfig;
use rsia_protocol::{
    AgentId, BlobRef, Cursor, Page, PresetRef, PresetSummary, PresetView, ResolvedPresetView,
    SessionHandle, SessionId, SessionSummary, WorkspaceId,
};
use rsia_storage::registry::{
    CreateSession, CreateSubagentSession, ReconcileReport, RegisterWorkspace, Registry,
    RegistryError, ReorderWorkspaces, SandboxSnapshotSource, WorkspacePage, WorkspaceRemoved,
};

/// A registry whose Agent projection always fails.
pub struct FailingProjection {
    inner: Arc<dyn Registry>,
}

impl FailingProjection {
    /// Wrap `inner` so only `project_agents` differs.
    pub fn new(inner: Arc<dyn Registry>) -> Self {
        Self { inner }
    }
}

impl Registry for FailingProjection {
    fn project_agents(
        &self,
        _agents: &BTreeMap<AgentId, AgentConfig>,
    ) -> Result<(), RegistryError> {
        Err(RegistryError::Storage(StorageError::Database {
            detail: "injected projection failure".to_owned(),
        }))
    }

    fn update_workspace(
        &self,
        req: rsia_storage::registry::UpdateWorkspace,
    ) -> Result<rsia_core::domain::Workspace, RegistryError> {
        self.inner.update_workspace(req)
    }

    fn get_agent(&self, id: AgentId) -> Result<Agent, RegistryError> {
        self.inner.get_agent(id)
    }

    fn list_agents(
        &self,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<Page<Agent>, RegistryError> {
        self.inner.list_agents(cursor, limit)
    }

    fn register_workspace(&self, req: RegisterWorkspace) -> Result<Workspace, RegistryError> {
        self.inner.register_workspace(req)
    }

    fn get_workspace(&self, id: WorkspaceId) -> Result<Workspace, RegistryError> {
        self.inner.get_workspace(id)
    }
    fn resolve_workspace_identity(
        &self,
        cwd: &std::path::Path,
    ) -> Result<rsia_core::domain::WorkspaceIdentity, RegistryError> {
        self.inner.resolve_workspace_identity(cwd)
    }
    fn get_workspace_trust(
        &self,
        id: &WorkspaceId,
    ) -> Result<Option<rsia_protocol::WorkspaceTrust>, RegistryError> {
        self.inner.get_workspace_trust(id)
    }
    fn set_workspace_trust(
        &self,
        id: &WorkspaceId,
        trust: rsia_protocol::WorkspaceTrust,
    ) -> Result<Option<rsia_protocol::WorkspaceTrust>, RegistryError> {
        self.inner.set_workspace_trust(id, trust)
    }

    fn is_workspace_listed(&self, id: WorkspaceId) -> Result<bool, RegistryError> {
        self.inner.is_workspace_listed(id)
    }

    fn resolve_workspace(&self, handle: &WorkspaceHandle) -> Result<Workspace, RegistryError> {
        self.inner.resolve_workspace(handle)
    }

    fn list_workspaces(
        &self,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<WorkspacePage, RegistryError> {
        self.inner.list_workspaces(cursor, limit)
    }

    fn rename_workspace(&self, id: WorkspaceId, name: String) -> Result<Workspace, RegistryError> {
        self.inner.rename_workspace(id, name)
    }

    fn remove_workspace(&self, id: WorkspaceId) -> Result<WorkspaceRemoved, RegistryError> {
        self.inner.remove_workspace(id)
    }

    fn reorder_workspaces(&self, req: ReorderWorkspaces) -> Result<WorkspacePage, RegistryError> {
        self.inner.reorder_workspaces(req)
    }

    fn resolve_workspace_generation(
        &self,
        workspace: WorkspaceId,
        generation: u64,
    ) -> Result<ResolvedWorkspace, RegistryError> {
        self.inner
            .resolve_workspace_generation(workspace, generation)
    }

    fn get_preset(&self, preset: PresetRef) -> Result<PresetView, RegistryError> {
        self.inner.get_preset(preset)
    }

    fn prompt_hash(&self, preset: PresetRef) -> Result<BlobRef, RegistryError> {
        self.inner.prompt_hash(preset)
    }

    fn list_presets(
        &self,
        agent: AgentId,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<Page<PresetSummary>, RegistryError> {
        self.inner.list_presets(agent, cursor, limit)
    }

    fn resolve_preset(
        &self,
        agent: AgentId,
        want: Option<PresetRef>,
    ) -> Result<ResolvedPresetView, RegistryError> {
        self.inner.resolve_preset(agent, want)
    }

    fn tool_capabilities(&self, preset: PresetRef) -> Result<Vec<Capability>, RegistryError> {
        self.inner.tool_capabilities(preset)
    }

    fn install_sandbox_source(&self, source: Arc<dyn SandboxSnapshotSource>) {
        self.inner.install_sandbox_source(source);
    }

    fn has_sandbox_source(&self) -> bool {
        self.inner.has_sandbox_source()
    }

    fn session_sandbox(&self, id: SessionId) -> Result<Option<SandboxConfig>, RegistryError> {
        self.inner.session_sandbox(id)
    }

    fn create_session(&self, req: CreateSession) -> Result<SessionHandle, RegistryError> {
        self.inner.create_session(req)
    }

    fn create_subagent_session(
        &self,
        req: CreateSubagentSession,
    ) -> Result<SessionHandle, RegistryError> {
        self.inner.create_subagent_session(req)
    }

    fn active_child_sessions(&self) -> Result<Vec<SessionId>, RegistryError> {
        self.inner.active_child_sessions()
    }

    fn list_sessions(
        &self,
        agent: AgentId,
        include_archived: bool,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<Page<SessionSummary>, RegistryError> {
        self.inner
            .list_sessions(agent, include_archived, cursor, limit)
    }

    fn archive_session(&self, id: SessionId) -> Result<SessionSummary, RegistryError> {
        self.inner.archive_session(id)
    }

    fn restore_session(&self, id: SessionId) -> Result<SessionSummary, RegistryError> {
        self.inner.restore_session(id)
    }

    fn session_binding(&self, id: SessionId) -> Result<SessionBinding, RegistryError> {
        self.inner.session_binding(id)
    }

    fn session_cwd(&self, id: SessionId) -> Result<Option<String>, RegistryError> {
        self.inner.session_cwd(id)
    }

    fn get_session(&self, id: SessionId) -> Result<Session, RegistryError> {
        self.inner.get_session(id)
    }

    fn reconcile(&self) -> Result<ReconcileReport, RegistryError> {
        self.inner.reconcile()
    }
}
