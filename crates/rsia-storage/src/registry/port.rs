//! The `Registry` port implemented by delegation to the per-domain modules.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsia_core::Capability;
use rsia_core::config::AgentConfig;
use rsia_core::domain::Session;
use rsia_core::domain::{Agent, ResolvedWorkspace, SessionBinding, Workspace, WorkspaceHandle};
use rsia_core::sandbox::SandboxConfig;
use rsia_protocol::{
    AgentId, BlobRef, Cursor, Page, PresetRef, PresetSummary, PresetView, ResolvedPresetView,
    SessionHandle, SessionId, SessionSummary, WorkspaceId,
};

use super::{
    CreateSession, CreateSubagentSession, ReconcileReport, RegisterWorkspace, Registry,
    RegistryError, RegistryService, ReorderWorkspaces, SandboxSnapshotSource, UpdateWorkspace,
    WorkspacePage, WorkspaceRemoved,
};

impl Registry for RegistryService {
    fn project_agents(&self, agents: &BTreeMap<AgentId, AgentConfig>) -> Result<(), RegistryError> {
        self.project_agents(agents)
    }

    fn get_agent(&self, id: AgentId) -> Result<Agent, RegistryError> {
        self.agent_get(id)
    }

    fn list_agents(
        &self,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<Page<Agent>, RegistryError> {
        self.agent_list(cursor, limit)
    }

    fn register_workspace(&self, req: RegisterWorkspace) -> Result<Workspace, RegistryError> {
        self.workspace_register(req)
    }
    fn update_workspace(&self, req: UpdateWorkspace) -> Result<Workspace, RegistryError> {
        self.workspace_update(req)
    }

    fn get_workspace(&self, id: WorkspaceId) -> Result<Workspace, RegistryError> {
        self.workspace_get(id)
    }
    fn resolve_workspace_identity(
        &self,
        cwd: &std::path::Path,
    ) -> Result<rsia_core::domain::WorkspaceIdentity, RegistryError> {
        self.workspace_identity(cwd)
    }

    fn get_workspace_trust(
        &self,
        id: &WorkspaceId,
    ) -> Result<Option<rsia_protocol::WorkspaceTrust>, RegistryError> {
        self.workspace_trust_get(id)
    }

    fn set_workspace_trust(
        &self,
        id: &WorkspaceId,
        trust: rsia_protocol::WorkspaceTrust,
    ) -> Result<Option<rsia_protocol::WorkspaceTrust>, RegistryError> {
        self.workspace_trust_set(id, trust)
    }

    fn is_workspace_listed(&self, id: WorkspaceId) -> Result<bool, RegistryError> {
        self.workspace_is_listed(id)
    }

    fn resolve_workspace(&self, handle: &WorkspaceHandle) -> Result<Workspace, RegistryError> {
        self.workspace_resolve(handle)
    }

    fn list_workspaces(
        &self,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<WorkspacePage, RegistryError> {
        self.workspace_list(cursor, limit)
    }

    fn rename_workspace(&self, id: WorkspaceId, name: String) -> Result<Workspace, RegistryError> {
        self.workspace_rename(id, name)
    }

    fn remove_workspace(&self, id: WorkspaceId) -> Result<WorkspaceRemoved, RegistryError> {
        self.workspace_remove(id)
    }

    fn reorder_workspaces(&self, req: ReorderWorkspaces) -> Result<WorkspacePage, RegistryError> {
        self.workspace_reorder(req)
    }

    fn resolve_workspace_generation(
        &self,
        workspace: WorkspaceId,
        generation: u64,
    ) -> Result<ResolvedWorkspace, RegistryError> {
        self.resolve_workspace_generation(workspace, generation)
    }

    fn get_preset(&self, preset: PresetRef) -> Result<PresetView, RegistryError> {
        self.preset_get(preset)
    }

    fn prompt_hash(&self, preset: PresetRef) -> Result<BlobRef, RegistryError> {
        self.prompt_hash_of_generation(preset.preset_id, preset.generation)
    }

    fn list_presets(
        &self,
        agent: AgentId,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<Page<PresetSummary>, RegistryError> {
        self.preset_list(agent, cursor, limit)
    }

    fn resolve_preset(
        &self,
        agent: AgentId,
        want: Option<PresetRef>,
    ) -> Result<ResolvedPresetView, RegistryError> {
        self.preset_resolve(agent, want)
    }

    fn tool_capabilities(&self, preset: PresetRef) -> Result<Vec<Capability>, RegistryError> {
        let requested = self.preset_capabilities(preset.preset_id, preset.generation)?;
        if requested.is_empty() {
            return Ok(self.grant.clone());
        }
        let mut seen = std::collections::HashSet::new();
        Ok(requested
            .into_iter()
            .filter(|capability| self.grant.contains(capability) && seen.insert(*capability))
            .collect())
    }

    fn install_sandbox_source(&self, source: Arc<dyn SandboxSnapshotSource>) {
        *self
            .sandbox_source
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(source);
    }

    fn has_sandbox_source(&self) -> bool {
        self.sandbox_source
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    fn session_sandbox(&self, id: SessionId) -> Result<Option<SandboxConfig>, RegistryError> {
        RegistryService::session_sandbox(self, id)
    }

    fn create_session(&self, req: CreateSession) -> Result<SessionHandle, RegistryError> {
        self.session_create(req)
    }

    fn create_subagent_session(
        &self,
        req: CreateSubagentSession,
    ) -> Result<SessionHandle, RegistryError> {
        self.subagent_session_create(req)
    }

    fn active_child_sessions(&self) -> Result<Vec<SessionId>, RegistryError> {
        self.active_child_sessions()
    }

    fn list_sessions(
        &self,
        agent: AgentId,
        include_archived: bool,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<Page<SessionSummary>, RegistryError> {
        self.session_list(agent, include_archived, cursor, limit)
    }

    fn archive_session(&self, id: SessionId) -> Result<SessionSummary, RegistryError> {
        self.session_archive(id)
    }

    fn restore_session(&self, id: SessionId) -> Result<SessionSummary, RegistryError> {
        self.session_restore(id)
    }

    fn session_binding(&self, id: SessionId) -> Result<SessionBinding, RegistryError> {
        self.session_binding(id)
    }

    fn session_cwd(&self, id: SessionId) -> Result<Option<String>, RegistryError> {
        self.session_cwd(id)
    }

    fn get_session(&self, id: SessionId) -> Result<Session, RegistryError> {
        self.session_row(id)?
            .ok_or_else(|| RegistryError::NotFound {
                what: "session",
                id: id.to_string(),
            })
    }

    fn reconcile(&self) -> Result<ReconcileReport, RegistryError> {
        self.reconcile_scan()
    }
}
