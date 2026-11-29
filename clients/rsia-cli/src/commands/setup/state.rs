//! The local files the setup planner reads (spec 134 §3.3).
//!
//! Two documents describe what already exists: `config.toml` (including every
//! `[agents.<id>]` table) and `workspaces/workspace_list.json`. A missing
//! document is not an error; a document that exists but does not parse is
//! recorded in the matching `*_error` field so the planner can mark the
//! affected steps `Invalid` instead of treating them as empty.

use std::path::Path;

use rsia_protocol::{
    AgentId, AgentView, ConfigStatusView, ModelCatalogView, PresetId, ResolvedPresetView,
    WorkspaceId, WorkspaceView,
};
use rsia_provider::config::{DeploymentReadError, DeploymentView, read_deployment};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::commands::CliError;
use crate::workspace::Catalog;

use super::plan::VerifyFacts;

/// Everything the planner knows about the data root before it connects.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalState {
    /// The `config.toml` projection, when the file exists and parses.
    pub deployment: Option<DeploymentView>,
    /// A `config.toml` that exists but does not parse. The planner marks
    /// Provider/Model/Secret `Invalid`; a normal run maps it to Conflict 6
    /// before connecting, while `--check` prints it.
    pub config_error: Option<String>,
    /// Every Agent the deployment configures.
    pub agents: Vec<AgentDoc>,
    /// The local registry snapshot.
    pub catalog: Catalog,
    /// A `workspace_list.json` that exists but does not parse (same split as
    /// `config_error`).
    pub catalog_error: Option<String>,
}

/// One Agent as the deployment declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentDoc {
    /// The Agent identity.
    pub agent_id: AgentId,
    /// The Agent display name.
    pub name: String,
    /// The Workspace new sessions inherit, when pinned.
    pub default_workspace_id: Option<WorkspaceId>,
    /// The Preset the Agent runs, when pinned.
    pub default_preset_id: Option<PresetId>,
}

/// Read the local documents under `root`.
///
/// Unreadable files (permissions, I/O) are `Err`; missing files are not.
/// Parse failures are recorded in the `*_error` fields, never as `Err`.
///
/// # Errors
///
/// [`CliError::Io`] when a document exists but cannot be read or the
/// directory cannot be listed.
pub fn read_local(root: &Path) -> Result<LocalState, CliError> {
    let mut state = LocalState::default();

    match read_deployment(&crate::commands::config::config_file(root)) {
        Ok(Some(view)) => state.deployment = Some(view),
        Ok(None) => {}
        Err(error) => {
            let message = error.to_string();
            match error {
                DeploymentReadError::Parse(_) => state.config_error = Some(message),
                DeploymentReadError::Io(_) => return Err(CliError::Io(message)),
            }
        }
    }

    state.agents = state
        .deployment
        .as_ref()
        .map(|view| {
            view.agents
                .iter()
                .map(|(agent_id, agent)| AgentDoc {
                    agent_id: agent_id.clone(),
                    name: agent.name.clone(),
                    default_workspace_id: agent.default_workspace_id.clone(),
                    default_preset_id: agent.default_preset_id,
                })
                .collect()
        })
        .unwrap_or_default();

    match Catalog::load(root) {
        Ok(catalog) => state.catalog = catalog,
        Err(error) => {
            let message = error.to_string();
            match error {
                crate::workspace::CatalogError::InvalidDocument { .. }
                | crate::workspace::CatalogError::AmbiguousAgent { .. } => {
                    state.catalog_error = Some(message);
                }
                crate::workspace::CatalogError::Unavailable { .. } => {
                    return Err(CliError::Io(message));
                }
            }
        }
    }

    Ok(state)
}

/// Every read-only daemon request `--check` and `Verify` need.
///
/// `agent` is the selected Agent and `workspace` the selected handle; a `None`
/// skips that read because the id is unknown. Request errors are collected in
/// [`VerifyFacts::errors`] instead of being returned.
pub async fn daemon_reads(
    client: &rsia_client::Client,
    agent: Option<AgentId>,
    workspace: Option<&str>,
) -> VerifyFacts {
    let mut facts = VerifyFacts::default();

    match read::<ConfigStatusView>(client, "config.status", json!({})).await {
        Ok(view) => facts.config = Some(view),
        Err(message) => facts.errors.push(message),
    }

    if let Some(agent_id) = agent {
        match read::<AgentView>(client, "agent.get", json!({ "agent_id": agent_id })).await {
            Ok(view) => facts.agent = Some(view),
            Err(message) => facts.errors.push(message),
        }
        match read::<ModelCatalogView>(client, "config.models", json!({ "agent_id": agent_id }))
            .await
        {
            Ok(view) => facts.models = Some(view),
            Err(message) => facts.errors.push(message),
        }
        match read::<ResolvedPresetView>(client, "preset.resolve", json!({ "agent_id": agent_id }))
            .await
        {
            Ok(view) => facts.preset = Some(view),
            Err(message) => facts.errors.push(message),
        }
    }

    if let Some(handle) = workspace {
        // `workspace.get` is the narrow read; Verify only needs presence.
        match read::<WorkspaceView>(client, "workspace.get", json!({ "handle": handle })).await {
            Ok(view) => facts.workspace = Some(view.handle),
            Err(message) => facts.errors.push(message),
        }
    }

    facts
}

/// One request whose result must decode into `T`.
async fn read<T: DeserializeOwned>(
    client: &rsia_client::Client,
    method: &str,
    params: Value,
) -> Result<T, String> {
    let value = client
        .request(method, params)
        .await
        .map_err(|error| format!("{method}: {error}"))?;
    serde_json::from_value(value).map_err(|error| format!("{method}: invalid result: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::init_content::{ConfigContent, config_toml};

    const AGENT: &str = "agent-a";
    const WORKSPACE: &str = "workspace-a";

    fn agent_id() -> AgentId {
        AgentId::parse(AGENT).expect("agent id")
    }

    fn workspace_id() -> WorkspaceId {
        WorkspaceId::parse(WORKSPACE).expect("workspace id")
    }

    #[test]
    fn reads_the_canonical_init_config_and_the_agent_table() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("config.toml"),
            config_toml(&ConfigContent {
                provider_id: "moonshot",
                model: "kimi-k2.7-code-highspeed",
                base_url: "https://api.moonshot.cn/v1",
                secret_ref: Some("keychain:moonshot"),
                agent_id: agent_id(),
                agent_name: Some("Scout"),
                workspace_id: workspace_id(),
                default_preset_id: PresetId::standard(),
                time_zone: "UTC",
            }),
        )
        .expect("config document");

        let state = read_local(dir.path()).expect("read_local");

        assert!(state.config_error.is_none());
        let deployment = state.deployment.expect("deployment");
        assert_eq!(deployment.default_provider.as_deref(), Some("moonshot"));
        assert_eq!(
            deployment.providers[0].secret_ref.as_deref(),
            Some("keychain:moonshot")
        );
        assert_eq!(state.agents.len(), 1);
        assert_eq!(state.agents[0].agent_id, agent_id());
        assert_eq!(state.agents[0].name, "Scout");
        assert_eq!(state.agents[0].default_workspace_id, Some(workspace_id()));
        assert_eq!(
            state.agents[0].default_preset_id,
            Some(PresetId::standard())
        );
        assert!(state.catalog.entries().is_empty());
        assert!(state.catalog_error.is_none());
        assert!(!dir.path().join("agents").exists());
    }

    #[test]
    fn an_invalid_agent_table_is_a_config_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("config.toml"),
            "[agents.agent-a]\nworkspace_mode = \"sometimes\"\n",
        )
        .expect("config document");

        let state = read_local(dir.path()).expect("read_local records parse errors");

        assert!(state.deployment.is_none());
        assert!(state.config_error.is_some());
        assert!(state.agents.is_empty());
    }

    #[test]
    fn a_corrupt_config_is_recorded_not_treated_as_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("config.toml"), "[model\n").expect("config document");

        let state = read_local(dir.path()).expect("read_local records parse errors");

        assert!(state.deployment.is_none());
        assert!(
            state
                .config_error
                .as_deref()
                .expect("config error")
                .contains("config.toml")
        );
    }

    #[test]
    fn a_corrupt_workspace_list_is_recorded() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("workspaces")).expect("workspace directory");
        std::fs::write(dir.path().join("workspaces/workspace_list.json"), "{")
            .expect("workspace list");

        let state = read_local(dir.path()).expect("read_local records parse errors");

        assert!(state.catalog_error.is_some());
        assert!(state.catalog.entries().is_empty());
    }

    #[test]
    fn a_workspace_entry_records_its_default_agent() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("workspaces")).expect("workspace directory");
        std::fs::write(
            dir.path().join("workspaces/workspace_list.json"),
            serde_json::json!({
                "version": 1,
                "revision": 1,
                "workspaces": [{
                    "workspace_id": WORKSPACE,
                    "name": "project",
                    "primary_root": "/tmp/project",
                    "roots": [{ "path": "/tmp/project", "mode": "rw", "primary": true }],
                    "default_agent_id": AGENT,
                    "generation": 1,
                    "created_at": 0
                }]
            })
            .to_string(),
        )
        .expect("workspace list");

        let state = read_local(dir.path()).expect("read_local");

        assert!(state.catalog_error.is_none());
        assert_eq!(
            state.catalog.entries()[0].default_agent_id,
            Some(agent_id())
        );
    }
}
