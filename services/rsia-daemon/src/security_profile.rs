//! Security profile selection (spec 240.1 §3.4).

use rsia_core::StorageError;
use rsia_core::config::{AgentConfig, ConfigError, DeploymentConfig, SecurityProfile};
use rsia_protocol::{AgentId, SessionId};
use rsia_storage::SqliteIndex;
use rsia_storage::registry::Registry;

use crate::turn_context::TurnContextError;

/// The profile a session asked for at create, or `None` for the agent default.
///
/// # Errors
///
/// A stored value outside the three seeds is a damaged row, not a default: the
/// turn fails closed rather than running under the legacy `workspace-write`.
pub(crate) fn requested_profile(
    raw: Option<&str>,
) -> Result<Option<SecurityProfile>, StorageError> {
    match raw {
        None => Ok(None),
        Some(raw) => SecurityProfile::parse(raw)
            .map(Some)
            .ok_or_else(|| StorageError::Database {
                detail: format!("sessions.security_profile is not a known profile: {raw:?}"),
            }),
    }
}

/// Pick the turn's effective profile.
///
/// The inherited value wins for a subagent, then the session request, then the
/// agent default. Every candidate is clamped to the agent ceiling, and a
/// non-local turn never keeps `danger-full-access`.
///
/// # Errors
///
/// The agent's configured default or ceiling is invalid.
pub(crate) fn select_profile(
    requested: Option<SecurityProfile>,
    inherited: Option<SecurityProfile>,
    agent: &AgentConfig,
    agent_id: &AgentId,
    non_local: bool,
) -> Result<SecurityProfile, ConfigError> {
    let (default, ceiling) = agent.security_profiles(agent_id)?;
    let chosen = inherited.or(requested).unwrap_or(default).min(ceiling);
    if non_local && chosen == SecurityProfile::DangerFullAccess {
        return Ok(SecurityProfile::WorkspaceWrite);
    }
    Ok(chosen)
}

/// The parent's request or agent default, for a child whose frozen parent
/// context is unavailable (spec 240.1 §3.4 rule 1).
///
/// The parent session request wins. When it has none, the parent agent's
/// default applies; the caller still clamps the result to the child agent
/// ceiling, so a missing parent row can never widen the child.
///
/// # Errors
///
/// A damaged parent request row, a registry failure, or an invalid parent
/// agent configuration.
pub(crate) fn fallback_profile(
    index: &SqliteIndex,
    registry: &dyn Registry,
    session: SessionId,
    deployment: &DeploymentConfig,
) -> Result<Option<SecurityProfile>, TurnContextError> {
    let Some(parent) = registry.get_session(session)?.parent_session_id else {
        return Ok(None);
    };
    let Some(binding) = index.session_binding(parent)? else {
        return Ok(None);
    };
    if let Some(requested) = requested_profile(binding.security_profile.as_deref())? {
        return Ok(Some(requested));
    }
    let Some(agent_id) = binding.agent_id else {
        return Ok(None);
    };
    let Some(agent) = deployment.agents.get(&agent_id) else {
        return Ok(None);
    };
    Ok(Some(agent.security_profiles(&agent_id)?.0))
}
