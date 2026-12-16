//! Test support for RSIA: temporary roots, scripted providers, memory transport,
//! event assertions, and a network-denial probe.
//!
//! This crate is dev-only. No production crate may depend on it; the boundary
//! check enforces that rule.

use std::collections::BTreeMap;

use rsia_core::config::AgentConfig;
use rsia_core::domain::WorkspaceMode;
use rsia_protocol::AgentId;
use rsia_storage::registry::{MAX_LIMIT, Registry, RegistryError};

pub mod contract;
pub mod event_assert;
#[cfg(feature = "harness")]
pub mod harness;
pub mod net;
pub mod rig;
pub mod scripted;
pub mod sse;
pub mod temp;
pub mod transport;

pub use contract::{ContractCase, assert_provider_contract};
pub use rig::TestRig;
pub use scripted::{CallOutcome, CallRecord, ScriptedOptions, ScriptedProvider, ScriptedTurn};
pub use sse::{ScriptedChunk, ScriptedResponse, ScriptedTransport};
pub use temp::TempDataDir;
pub use transport::MemoryTransport;

/// A minimal published Agent configuration.
///
/// An empty `name` fills from `id`, the same rule the deployment
/// deserializer applies to an empty `[agents.<id>]` name.
pub fn agent_config(id: AgentId, name: &str) -> AgentConfig {
    AgentConfig {
        name: if name.is_empty() {
            id.to_string()
        } else {
            name.to_owned()
        },
        workspace_mode: WorkspaceMode::Follow,
        default_workspace: None,
        default_workspace_id: None,
        default_preset_id: None,
        allowed_preset_ids: Vec::new(),
        model: None,
        route: None,
        allowed_provider_ids: Vec::new(),
        max_tool_rounds: None,
        budget: None,
        session_budget: None,
        git_author: None,
        security_profile: None,
        max_security_profile: None,
    }
}

/// Add or replace one Agent in the registry, for tests that need a row without
/// a full publication.
///
/// The id is separate because [`AgentConfig`] is the deployment table body and
/// the table name is the identity. The projection replaces the whole row set,
/// so the helper replays the rows already there before adding this one.
///
/// The replay can only restore what `agent.list` returns: `model`,
/// `max_tool_rounds`, `budget`, `session_budget`, and `git_author` are dropped
/// for every pre-existing row. A fixture that pins those fields must call
/// [`seed_agents`] (or `project_agents`) with the complete map.
pub fn seed_agent(
    registry: &dyn Registry,
    id: AgentId,
    agent: AgentConfig,
) -> Result<(), RegistryError> {
    let mut agents = projected(registry)?;
    agents.insert(id, agent);
    registry.project_agents(&agents)
}

/// Project a complete Agent map in one call.
///
/// Use this when a fixture needs fields the projection does not expose back
/// (`model`, `max_tool_rounds`, `budget`, `session_budget`, `git_author`);
/// [`seed_agent`] would drop them on the next seed.
pub fn seed_agents(
    registry: &dyn Registry,
    agents: &BTreeMap<AgentId, AgentConfig>,
) -> Result<(), RegistryError> {
    registry.project_agents(agents)
}

/// The current rows as deployment configurations, reading every page.
fn projected(registry: &dyn Registry) -> Result<BTreeMap<AgentId, AgentConfig>, RegistryError> {
    let mut agents = BTreeMap::new();
    let mut cursor = None;
    loop {
        let page = registry.list_agents(cursor, MAX_LIMIT)?;
        for row in page.items {
            let config = AgentConfig {
                name: row.name,
                workspace_mode: row.workspace_mode,
                default_workspace: None,
                default_workspace_id: row.default_workspace_id,
                default_preset_id: row.default_preset_id,
                allowed_preset_ids: row.allowed_preset_ids,
                model: None,
                route: None,
                allowed_provider_ids: Vec::new(),
                max_tool_rounds: None,
                budget: None,
                session_budget: None,
                git_author: None,
                security_profile: None,
                max_security_profile: None,
            };
            agents.insert(row.id, config);
        }
        if !page.has_more {
            return Ok(agents);
        }
        cursor = page.next_cursor;
    }
}

/// Internal re-exports used by exported macros.
#[doc(hidden)]
pub mod __private {
    pub use crate::event_assert::check_event_sequence;
    pub use rsia_core::EventStore;
    pub use rsia_protocol::EventKind;
}
