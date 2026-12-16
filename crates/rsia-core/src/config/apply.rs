//! Apply-time validation seams (spec 28.2 §3.3, §3.7).
//!
//! `config.apply` and the publication path call these checks; this module owns
//! their error fields.

use std::collections::BTreeMap;

use serde_yaml_ng::Value;

use super::ConfigError;
use super::name::name_key;
use super::schema::{AgentConfig, MAX_ROUTE_ATTEMPTS, MAX_ROUTE_CANDIDATES, ModelDefault};
use rsia_extension::git_author_value_is_valid;
use rsia_protocol::AgentId;

/// Keys owned by feature 26. A save request may not carry them.
pub const RUNTIME_KEYS: &[&str] = &["generation"];

/// The largest configured tool-round limit (spec 44.3 §3.1).
pub const MAX_TOOL_ROUNDS_CEILING: u32 = 10_000;

/// Refuse a save request that tries to write a runtime-owned key.
pub fn reject_runtime_keys(value: &Value) -> Result<(), ConfigError> {
    let Some(mapping) = value.as_mapping() else {
        return Ok(());
    };
    for key in RUNTIME_KEYS {
        let key = Value::String((*key).to_string());
        if mapping.contains_key(&key) {
            let name = key.as_str().unwrap_or_default().to_string();
            return Err(ConfigError::invalid(
                name,
                "this key is owned by the registry, not by config.apply",
            ));
        }
    }
    Ok(())
}

/// The provider catalog feature 32 owns; this feature only reads it.
pub trait ModelCatalog {
    fn provider_exists(&self, provider_id: &str) -> bool;
    fn has_model(&self, provider_id: &str, model: &str) -> bool;
}

/// Validate every `[agents.<id>]` entry (spec 28.2 §3.7).
///
/// Entries are checked in table-key order so the first reported failure is
/// stable. Provider/model existence and effective-name uniqueness block
/// publication; cross-document references (workspace, preset) do not.
///
/// # Errors
///
/// Returns `ConfigInvalid` with a dotted `agents.<id>.<field>` path.
pub fn validate_agents(
    agents: &BTreeMap<AgentId, AgentConfig>,
    catalog: &dyn ModelCatalog,
) -> Result<(), ConfigError> {
    for (id, agent) in agents {
        let name = agent.name.as_str();
        if name.is_empty() || name.trim() != name || name.chars().any(char::is_control) {
            return Err(ConfigError::invalid(
                format!("agents.{id}.name"),
                format!(
                    "agent {id} has an invalid display name {name:?}: it must be non-empty, trimmed, and control-free"
                ),
            ));
        }
        validate_git_author(id, agent)?;
        if agent.workspace_mode == crate::domain::WorkspaceMode::Fixed
            && agent.default_workspace_id.is_none()
            && agent.default_workspace.is_none()
        {
            return Err(ConfigError::invalid(
                format!("agents.{id}.default_workspace_id"),
                format!(
                    "agent {id} uses workspace_mode = \"fixed\" but has no default_workspace_id"
                ),
            ));
        }
        if agent.default_workspace_id.is_some() && agent.default_workspace.is_some() {
            return Err(ConfigError::invalid(
                format!("agents.{id}.default_workspace"),
                format!("agent {id} must set only one workspace binding"),
            ));
        }
        if let Some(rounds) = agent.max_tool_rounds
            && rounds > MAX_TOOL_ROUNDS_CEILING
        {
            return Err(ConfigError::invalid(
                format!("agents.{id}.max_tool_rounds"),
                format!(
                    "agent {id} sets max_tool_rounds = {rounds}, above the ceiling {MAX_TOOL_ROUNDS_CEILING}"
                ),
            ));
        }
        agent.security_profiles(id)?;
        if let Some(binding) = &agent.model {
            if !catalog.provider_exists(&binding.provider_id) {
                return Err(ConfigError::invalid(
                    format!("agents.{id}.model.provider_id"),
                    format!(
                        "agent {id} references provider {:?}, which does not exist",
                        binding.provider_id
                    ),
                ));
            }
            if !catalog.has_model(&binding.provider_id, &binding.model) {
                return Err(ConfigError::invalid(
                    format!("agents.{id}.model"),
                    format!(
                        "agent {id} references model {}/{}, which is not listed under that provider",
                        binding.provider_id, binding.model
                    ),
                ));
            }
        }
        validate_agent_route(id, agent, catalog)?;
        validate_allowed_provider_ids(id, agent, catalog)?;
    }

    let mut seen: BTreeMap<String, &AgentId> = BTreeMap::new();
    for (id, agent) in agents {
        let key = name_key(&agent.name);
        if let Some(first) = seen.get(&key) {
            return Err(ConfigError::invalid(
                format!("agents.{id}.name"),
                format!(
                    "agents {first} and {id} have the same effective name {:?}",
                    agent.name
                ),
            ));
        }
        seen.insert(key, id);
    }
    Ok(())
}

/// Validate one agent's optional git identity.
///
/// # Errors
///
/// Returns `ConfigInvalid` naming `agents.<id>.git_author.<field>`.
fn validate_git_author(id: &AgentId, agent: &AgentConfig) -> Result<(), ConfigError> {
    let Some(author) = &agent.git_author else {
        return Ok(());
    };
    for (field, value) in [("name", &author.name), ("email", &author.email)] {
        if !git_author_value_is_valid(value) {
            return Err(ConfigError::invalid(
                format!("agents.{id}.git_author.{field}"),
                format!("agent {id} has an invalid git_author.{field}"),
            ));
        }
    }
    Ok(())
}

/// Validate one agent's `route` policy (spec 124 rule 6).
fn validate_agent_route(
    id: &AgentId,
    agent: &AgentConfig,
    catalog: &dyn ModelCatalog,
) -> Result<(), ConfigError> {
    let Some(route) = &agent.route else {
        return Ok(());
    };
    let field = format!("agents.{id}.route");
    if agent.model.is_some() {
        return Err(ConfigError::invalid(
            field,
            format!("agent {id} sets both model and route, which are mutually exclusive"),
        ));
    }
    if route.max_attempts == 0 || route.max_attempts > MAX_ROUTE_ATTEMPTS {
        return Err(ConfigError::invalid(
            field,
            format!(
                "agent {id} sets max_attempts = {}, outside 1..={MAX_ROUTE_ATTEMPTS}",
                route.max_attempts
            ),
        ));
    }
    if route.candidates.is_empty() || route.candidates.len() > MAX_ROUTE_CANDIDATES {
        return Err(ConfigError::invalid(
            field,
            format!(
                "agent {id} has {} candidates, outside 1..={MAX_ROUTE_CANDIDATES}",
                route.candidates.len()
            ),
        ));
    }
    let mut seen = BTreeMap::new();
    for candidate in &route.candidates {
        if candidate.provider_id.trim().is_empty() {
            return Err(ConfigError::invalid(
                field,
                format!("agent {id} has a candidate with an empty provider_id"),
            ));
        }
        if candidate.model.trim().is_empty() {
            return Err(ConfigError::invalid(
                field,
                format!("agent {id} has a candidate with an empty model"),
            ));
        }
        if candidate.min_context_window == Some(0) {
            return Err(ConfigError::invalid(
                field,
                format!("agent {id} sets min_context_window = 0, which no model can satisfy"),
            ));
        }
        let key = (candidate.provider_id.as_str(), candidate.model.as_str());
        if seen.insert(key, ()).is_some() {
            return Err(ConfigError::invalid(
                format!("agents.{id}.route.candidates"),
                format!(
                    "agent {id} lists candidate {}/{} more than once",
                    candidate.provider_id, candidate.model
                ),
            ));
        }
    }
    for candidate in &route.candidates {
        if !catalog.provider_exists(&candidate.provider_id) {
            return Err(ConfigError::invalid(
                format!("agents.{id}.route.candidates.provider_id"),
                format!(
                    "agent {id} references provider {:?}, which does not exist",
                    candidate.provider_id
                ),
            ));
        }
        if !catalog.has_model(&candidate.provider_id, &candidate.model) {
            return Err(ConfigError::invalid(
                format!("agents.{id}.route.candidates.model"),
                format!(
                    "agent {id} references model {}/{}, which is not listed under that provider",
                    candidate.provider_id, candidate.model
                ),
            ));
        }
    }
    Ok(())
}

/// Validate one agent's `allowed_provider_ids` (spec 124 rule 6).
fn validate_allowed_provider_ids(
    id: &AgentId,
    agent: &AgentConfig,
    catalog: &dyn ModelCatalog,
) -> Result<(), ConfigError> {
    let field = format!("agents.{id}.allowed_provider_ids");
    let mut seen = BTreeMap::new();
    for provider_id in &agent.allowed_provider_ids {
        if seen.insert(provider_id, ()).is_some() {
            return Err(ConfigError::invalid(
                field,
                format!("agent {id} lists provider {provider_id:?} more than once"),
            ));
        }
        if !catalog.provider_exists(provider_id) {
            return Err(ConfigError::invalid(
                field,
                format!("agent {id} allows provider {provider_id:?}, which does not exist"),
            ));
        }
    }
    Ok(())
}

/// Validate the top-level `[agent].default_agent` reference.
///
/// # Errors
///
/// Returns `ConfigInvalid` with `field = agent.default_agent` when the id is
/// not one of the configured `[agents.<id>]` tables.
pub fn validate_agent_default(
    agents: &BTreeMap<AgentId, AgentConfig>,
    default_agent: Option<&AgentId>,
) -> Result<(), ConfigError> {
    let Some(id) = default_agent else {
        return Ok(());
    };
    if agents.contains_key(id) {
        return Ok(());
    }
    Err(ConfigError::invalid(
        "agent.default_agent",
        format!("agent {id} is not configured in [agents]"),
    ))
}

/// When `[model]` exists both strings are required.
pub fn validate_deployment_defaults(model: Option<&ModelDefault>) -> Result<(), ConfigError> {
    let Some(model) = model else {
        return Ok(());
    };
    if model.default_provider.trim().is_empty() {
        return Err(ConfigError::invalid(
            "model.default_provider",
            "default_provider must not be empty",
        ));
    }
    if model.default_model.trim().is_empty() {
        return Err(ConfigError::invalid(
            "model.default_model",
            "default_model must not be empty",
        ));
    }
    Ok(())
}
