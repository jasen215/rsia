//! Builders shared by the layout tests.
#![allow(dead_code, unused_imports)]

pub mod broken_registry;
pub mod damaged_log;
pub mod events;
pub mod index;
pub mod search;
pub mod session;
pub mod session_import;

use std::collections::BTreeMap;
use std::path::Path;

use rsia_core::config::AgentConfig;
use rsia_core::domain::{Agent, WorkspaceMode};
use rsia_protocol::AgentId;
use rsia_storage::paths::{DataPaths, Overrides, Platform, PlatformEnv, resolve_with};
use rsia_storage::registry::{Registry, RegistryService};

pub fn temp_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("temp dir")
}

pub fn env() -> PlatformEnv {
    PlatformEnv {
        platform: Platform::Unix,
        home: Some(std::path::PathBuf::from("/home/tester")),
        local_app_data: None,
        rsia_home: None,
    }
}

/// A `DataPaths` whose root is `<dir>/root`, so the temp dir itself stays writable.
pub fn paths_in(dir: impl AsRef<Path>) -> DataPaths {
    let overrides = Overrides {
        root: Some(dir.as_ref().join("root")),
        socket: None,
    };
    resolve_with(&overrides, &env()).expect("resolve")
}

/// A minimal published Agent configuration, fixed to `name`.
///
/// Storage tests pinned `workspace_mode = fixed` before the projection existed,
/// so the helper keeps that shape unless a test overrides it.
pub fn agent_config(name: &str) -> AgentConfig {
    AgentConfig {
        name: name.to_owned(),
        workspace_mode: WorkspaceMode::Fixed,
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

/// Add or replace one Agent in the projection and read the row back.
///
/// `project_agents` replaces the whole row set, so the helper replays the rows
/// already projected before adding the new one. The replay can only restore
/// what `agent.list` returns: `model`, `max_tool_rounds`, `budget`,
/// `session_budget`, and `git_author` are dropped for every pre-existing row,
/// so a test that needs those fields must call [`seed_agents`] with the
/// complete map.
pub fn seed_agent(registry: &RegistryService, id: AgentId, config: AgentConfig) -> Agent {
    let mut agents = projected(registry);
    agents.insert(id.clone(), config);
    seed_agents(registry, &agents);
    registry.get_agent(id).expect("read projected agent")
}

/// Project a complete Agent map in one call.
pub fn seed_agents(registry: &RegistryService, agents: &BTreeMap<AgentId, AgentConfig>) {
    registry.project_agents(agents).expect("project agent");
}

/// The current rows as deployment configurations, reading every page.
fn projected(registry: &RegistryService) -> BTreeMap<AgentId, AgentConfig> {
    let mut agents = BTreeMap::new();
    let mut cursor = None;
    loop {
        let page = registry
            .list_agents(cursor, rsia_storage::registry::MAX_LIMIT)
            .expect("list projected agents");
        for agent in page.items {
            let config = AgentConfig {
                name: agent.name,
                workspace_mode: agent.workspace_mode,
                default_workspace: None,
                default_workspace_id: agent.default_workspace_id,
                default_preset_id: agent.default_preset_id,
                allowed_preset_ids: agent.allowed_preset_ids,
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
            agents.insert(agent.id, config);
        }
        if !page.has_more {
            return agents;
        }
        cursor = page.next_cursor;
    }
}
