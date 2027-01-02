#![allow(dead_code, unused_imports)]
//! The registry projects the deployment `AgentConfig` without a second
//! parser (spec 28.2 §3.3).

use crate::support;

use std::collections::BTreeMap;

use rsia_core::domain::WorkspaceMode;
use rsia_protocol::{AgentId, PresetId, WorkspaceId};
use rsia_storage::registry::Registry;

#[test]
fn a_published_agent_projects_its_full_configuration() {
    let dir = support::temp_dir();
    let service =
        rsia_storage::registry::RegistryService::open(support::paths_in(dir.path())).expect("open");
    let id = AgentId::parse("agent-a").unwrap();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let mut config = support::agent_config("Scout");
    config.default_workspace_id = Some(workspace.clone());
    config.default_preset_id = Some(PresetId::standard());
    config.allowed_preset_ids = vec![PresetId::standard()];
    config.max_tool_rounds = Some(4);

    service
        .project_agents(&BTreeMap::from([(id.clone(), config)]))
        .expect("project");

    let agent = service.get_agent(id).expect("read back");
    assert_eq!(agent.name, "Scout");
    assert_eq!(agent.workspace_mode, WorkspaceMode::Fixed);
    assert_eq!(agent.default_workspace_id, Some(workspace));
    assert_eq!(agent.default_preset_id, Some(PresetId::standard()));
    assert_eq!(agent.allowed_preset_ids, vec![PresetId::standard()]);
}

#[test]
fn a_dangling_workspace_reference_does_not_block_the_projection() {
    let dir = support::temp_dir();
    let service =
        rsia_storage::registry::RegistryService::open(support::paths_in(dir.path())).expect("open");
    let id = AgentId::parse("agent-a").unwrap();
    let mut config = support::agent_config("Scout");
    config.default_workspace_id = Some(WorkspaceId::parse("never-registered").unwrap());

    service
        .project_agents(&BTreeMap::from([(id.clone(), config)]))
        .expect("project a dangling reference");

    assert!(service.get_agent(id).is_ok());
}
