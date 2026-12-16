//! The agent profile fields resolution reads from `config.toml` (spec 40 §3).

use std::path::{Path, PathBuf};

use rsia_protocol::{AgentId, WorkspaceId};
use rsia_provider::config::{DeploymentReadError, read_deployment};

use super::catalog::CatalogError;

/// How the agent picks its workspace when the caller does not name one.
pub use rsia_provider::config::AgentWorkspaceMode as WorkspaceMode;

/// The profile slice the resolver needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Profile {
    pub agent_id: Option<AgentId>,
    pub default_workspace_id: Option<WorkspaceId>,
    pub default_workspace: Option<PathBuf>,
    pub workspace_mode: WorkspaceMode,
}

impl Profile {
    /// Read one configured Agent, or the only one present.
    ///
    /// With no explicit id, zero or several agents yield [`Profile::default`]:
    /// v1 `init` creates one agent, and guessing among several would be worse
    /// than falling through to the registry order.
    ///
    /// # Errors
    ///
    /// [`CatalogError::InvalidDocument`] when an explicit agent is missing or
    /// `[agent].default_agent` names an absent Agent, or `config.toml` is not
    /// a valid deployment; [`CatalogError::AmbiguousAgent`] when several
    /// Agents are configured without a default; [`CatalogError::Unavailable`]
    /// when `config.toml` exists but cannot be read.
    pub fn load(root: &Path, agent: Option<AgentId>) -> Result<Self, CatalogError> {
        let path = root.join("config.toml");
        let view = match read_deployment(&path) {
            Ok(view) => view,
            Err(DeploymentReadError::Parse(detail)) => {
                return Err(CatalogError::InvalidDocument { path, detail });
            }
            Err(DeploymentReadError::Io(detail)) => {
                return Err(CatalogError::Unavailable { path, detail });
            }
        };
        let invalid = |detail: String| CatalogError::InvalidDocument {
            path: path.clone(),
            detail,
        };
        if let Some(agent) = agent {
            let configured = view
                .as_ref()
                .and_then(|view| view.agents.get(&agent))
                .ok_or_else(|| invalid(format!("no [agents.{agent}] table")))?;
            return Ok(profile_of(root, agent, configured));
        }
        let Some(view) = view else {
            return Ok(Self::default());
        };
        if let Some(default) = view.default_agent {
            let configured = view.agents.get(&default).ok_or_else(|| {
                invalid(format!(
                    "agent.default_agent names {default}, which is not configured"
                ))
            })?;
            return Ok(profile_of(root, default, configured));
        }
        let mut agents = view.agents.into_iter();
        let Some((agent, configured)) = agents.next() else {
            return Ok(Self::default());
        };
        if agents.next().is_some() {
            return Err(CatalogError::AmbiguousAgent {
                detail: "multiple agents configured; set [agent].default_agent".into(),
            });
        }
        Ok(profile_of(root, agent, &configured))
    }
}

fn profile_of(
    root: &Path,
    agent: AgentId,
    configured: &rsia_provider::config::DeploymentAgentView,
) -> Profile {
    Profile {
        agent_id: Some(agent),
        default_workspace_id: configured.default_workspace_id.clone(),
        default_workspace: configured.default_workspace.as_ref().map(|path| {
            if path.is_relative() {
                root.join(path)
            } else {
                path.clone()
            }
        }),
        workspace_mode: configured.workspace_mode,
    }
}
