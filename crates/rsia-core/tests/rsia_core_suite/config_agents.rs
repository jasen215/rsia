#![allow(dead_code, unused_imports)]
//! The `[agents.<id>]` table: defaults, structural rejections, and
//! publication-time validation (spec 28.2 §3.1-§3.7).

use std::collections::BTreeMap;

use rsia_core::config::{
    AgentConfig, MAX_TOOL_ROUNDS_CEILING, ModelBinding, ModelCatalog, SecurityProfile,
    WorkspaceMode, load_deployment, name_key, validate_agent_default, validate_agents,
};
use rsia_extension::GitAuthor;
use rsia_protocol::AgentId;

struct Catalog;

impl ModelCatalog for Catalog {
    fn provider_exists(&self, provider: &str) -> bool {
        provider == "moonshot"
    }

    fn has_model(&self, provider: &str, model: &str) -> bool {
        provider == "moonshot" && model == "kimi-k2"
    }
}

fn agent(name: &str) -> AgentConfig {
    AgentConfig {
        name: name.into(),
        workspace_mode: WorkspaceMode::Follow,
        default_workspace_id: None,
        default_workspace: None,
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

/// Parse one `[agents.scout]` document and return that agent.
fn profile_agent(source: &str) -> AgentConfig {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), source).unwrap();
    load_deployment(dir.path())
        .unwrap()
        .agents
        .remove(&AgentId::parse("scout").unwrap())
        .unwrap()
}

#[test]
fn an_absent_security_profile_defaults_to_workspace_write() {
    let scout = agent("Scout");
    let id = AgentId::parse("scout").unwrap();
    assert_eq!(
        scout.security_profiles(&id).unwrap(),
        (
            SecurityProfile::WorkspaceWrite,
            SecurityProfile::WorkspaceWrite
        )
    );
}

#[test]
fn security_profiles_are_ordered_from_read_only_to_danger() {
    assert!(SecurityProfile::ReadOnly < SecurityProfile::WorkspaceWrite);
    assert!(SecurityProfile::WorkspaceWrite < SecurityProfile::DangerFullAccess);
}

#[test]
fn an_absent_ceiling_uses_the_default_profile() {
    let scout = profile_agent("[agents.scout]\nsecurity_profile = \"read-only\"\n");
    let id = AgentId::parse("scout").unwrap();
    assert_eq!(
        scout.security_profiles(&id).unwrap(),
        (SecurityProfile::ReadOnly, SecurityProfile::ReadOnly)
    );
}

#[test]
fn a_bad_default_or_ceiling_is_rejected_with_its_own_field() {
    for (source, field) in [
        (
            "[agents.scout]\nsecurity_profile = \"danger-full-access\"\n",
            "agents.scout.security_profile",
        ),
        (
            "[agents.scout]\nmax_security_profile = \"root\"\n",
            "agents.scout.max_security_profile",
        ),
        (
            "[agents.scout]\nsecurity_profile = \"workspace-write\"\nmax_security_profile = \"read-only\"\n",
            "agents.scout.security_profile",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), source).unwrap();
        let deployment = load_deployment(dir.path()).unwrap();
        let error = validate_agents(&deployment.agents, &Catalog).unwrap_err();
        assert_eq!(error.field(), Some(field), "{source}");
    }
}

#[test]
fn a_ceiling_may_be_danger_while_the_default_stays_narrow() {
    let scout = profile_agent(
        "[agents.scout]\nsecurity_profile = \"workspace-write\"\nmax_security_profile = \"danger-full-access\"\n",
    );
    let id = AgentId::parse("scout").unwrap();
    assert_eq!(
        scout.security_profiles(&id).unwrap(),
        (
            SecurityProfile::WorkspaceWrite,
            SecurityProfile::DangerFullAccess
        )
    );
}

#[test]
fn a_minimal_agent_table_uses_the_table_name_and_follow_mode() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "[agents.scout]\n").unwrap();
    let deployment = load_deployment(dir.path()).unwrap();
    let id = AgentId::parse("scout").unwrap();
    let agent = &deployment.agents[&id];
    assert_eq!(agent.name, "scout");
    assert_eq!(agent.workspace_mode, WorkspaceMode::Follow);
    assert_eq!(agent.model, None);
}

#[test]
fn a_legacy_agent_key_is_config_invalid_with_field_agents() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.scout]\nrole = \"x\"\n",
    )
    .unwrap();
    let error = load_deployment(dir.path()).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agents"));
    assert!(
        error.message.starts_with("agents.scout:"),
        "{}",
        error.message
    );
    assert!(error.message.contains("role"), "{}", error.message);
}

#[test]
fn an_unknown_workspace_mode_names_its_own_field() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.scout]\nworkspace_mode = \"sometimes\"\n",
    )
    .unwrap();
    let error = load_deployment(dir.path()).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agents.scout.workspace_mode"));
}

#[test]
fn a_non_string_workspace_mode_reports_the_offending_value() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.scout]\nworkspace_mode = 3\n",
    )
    .unwrap();
    let error = load_deployment(dir.path()).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agents.scout.workspace_mode"));
    assert!(
        error.message.contains("expected a string"),
        "{}",
        error.message
    );
    assert!(error.message.contains('3'), "{}", error.message);
}

#[test]
fn an_invalid_id_is_rejected_with_a_suggestion() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "[agents.Scout]\n").unwrap();
    let error = load_deployment(dir.path()).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agents"));
    assert!(error.message.contains("Scout"), "{}", error.message);
    assert!(error.message.contains("scout"), "{}", error.message);
}

#[test]
fn a_half_written_model_is_a_structural_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.scout.model]\nprovider_id = \"moonshot\"\n",
    )
    .unwrap();
    let error = load_deployment(dir.path()).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agents"));
    assert!(
        error.message.starts_with("agents.scout:"),
        "{}",
        error.message
    );
}

#[test]
fn fixed_without_a_workspace_names_the_workspace_field() {
    let mut scout = agent("Scout");
    scout.workspace_mode = WorkspaceMode::Fixed;
    let agents = BTreeMap::from([(AgentId::parse("scout").unwrap(), scout)]);
    let error = validate_agents(&agents, &Catalog).unwrap_err();
    assert_eq!(
        error.field.as_deref(),
        Some("agents.scout.default_workspace_id")
    );
}

#[test]
fn a_git_author_table_parses_both_fields() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.scout.git_author]\nname = \"Scout\"\nemail = \"scout@rsia.invalid\"\n",
    )
    .unwrap();
    let deployment = load_deployment(dir.path()).unwrap();
    let agent = &deployment.agents[&AgentId::parse("scout").unwrap()];
    assert_eq!(
        agent.git_author,
        Some(GitAuthor {
            name: "Scout".into(),
            email: "scout@rsia.invalid".into(),
        })
    );
}

#[test]
fn a_half_written_git_author_is_a_structural_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.scout.git_author]\nname = \"Scout\"\n",
    )
    .unwrap();
    let error = load_deployment(dir.path()).unwrap_err();
    assert!(
        error.message.starts_with("agents.scout:"),
        "{}",
        error.message
    );
    assert!(error.message.contains("email"), "{}", error.message);
}

#[test]
fn invalid_git_author_config_is_rejected() {
    let long = "a".repeat(257);
    let cases = [
        ("name", "  ", "agents.scout.git_author.name"),
        ("name", "a\nb", "agents.scout.git_author.name"),
        ("name", long.as_str(), "agents.scout.git_author.name"),
        ("email", "", "agents.scout.git_author.email"),
        ("email", "a\tb", "agents.scout.git_author.email"),
    ];
    for (field, value, expected) in cases {
        let mut scout = agent("Scout");
        let mut author = GitAuthor {
            name: "Scout".into(),
            email: "scout@rsia.invalid".into(),
        };
        match field {
            "name" => author.name = value.to_owned(),
            _ => author.email = value.to_owned(),
        }
        scout.git_author = Some(author);
        let agents = BTreeMap::from([(AgentId::parse("scout").unwrap(), scout)]);
        let error = validate_agents(&agents, &Catalog).unwrap_err();
        assert_eq!(error.field.as_deref(), Some(expected), "{field} {value:?}");
    }
}

#[test]
fn an_unknown_git_author_key_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.scout.git_author]\nname = \"Scout\"\nemail = \"s@example.com\"\nrole = \"x\"\n",
    )
    .unwrap();
    let error = load_deployment(dir.path()).unwrap_err();
    assert!(error.message.contains("role"), "{}", error.message);
}

#[test]
fn an_effective_name_collision_names_both_agents() {
    let agents = BTreeMap::from([
        (AgentId::parse("scout").unwrap(), agent("Scout")),
        (AgentId::parse("scout-2").unwrap(), agent("scout")),
    ]);
    let error = validate_agents(&agents, &Catalog).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agents.scout-2.name"));
    assert!(error.message.contains("scout"), "{}", error.message);
    assert!(error.message.contains("scout-2"), "{}", error.message);
}

#[test]
fn a_binding_must_name_an_existing_provider_and_model() {
    let mut scout = agent("Scout");
    scout.model = Some(ModelBinding {
        provider_id: "gone".into(),
        model: "kimi-k2".into(),
    });
    let agents = BTreeMap::from([(AgentId::parse("scout").unwrap(), scout)]);
    let error = validate_agents(&agents, &Catalog).unwrap_err();
    assert_eq!(
        error.field.as_deref(),
        Some("agents.scout.model.provider_id")
    );
    assert!(error.message.contains("scout"), "{}", error.message);
}

#[test]
fn a_binding_must_name_a_model_the_provider_lists() {
    let mut scout = agent("Scout");
    scout.model = Some(ModelBinding {
        provider_id: "moonshot".into(),
        model: "gpt-x".into(),
    });
    let agents = BTreeMap::from([(AgentId::parse("scout").unwrap(), scout)]);
    let error = validate_agents(&agents, &Catalog).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agents.scout.model"));
    assert!(error.message.contains("gpt-x"), "{}", error.message);
    assert!(error.message.contains("scout"), "{}", error.message);
}

#[test]
fn an_explicitly_empty_name_fills_from_the_table_name() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.scout]\nname = \"\"\n",
    )
    .unwrap();
    let deployment = load_deployment(dir.path()).unwrap();
    let agent = &deployment.agents[&AgentId::parse("scout").unwrap()];
    assert_eq!(agent.name, "scout");
}

#[test]
fn an_empty_budget_table_folds_into_no_override() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.scout]\n[agents.scout.budget]\n",
    )
    .unwrap();
    let deployment = load_deployment(dir.path()).unwrap();
    let agent = &deployment.agents[&AgentId::parse("scout").unwrap()];
    assert_eq!(agent.budget, None);
}

#[test]
fn name_key_folds_case_and_nfc() {
    assert_eq!(name_key("Caf\u{e9}"), name_key("CAFE\u{301}"));
    assert_eq!(name_key("Scout"), "scout");
}

#[test]
fn a_tool_round_limit_above_the_ceiling_names_its_field() {
    assert_eq!(MAX_TOOL_ROUNDS_CEILING, 10_000);
    let mut scout = agent("Scout");
    scout.max_tool_rounds = Some(MAX_TOOL_ROUNDS_CEILING + 1);
    let agents = BTreeMap::from([(AgentId::parse("scout").unwrap(), scout)]);
    let error = validate_agents(&agents, &Catalog).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agents.scout.max_tool_rounds"));
}

#[test]
fn an_untrimmed_name_names_its_field() {
    let agents = BTreeMap::from([(AgentId::parse("scout").unwrap(), agent(" Scout "))]);
    let error = validate_agents(&agents, &Catalog).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agents.scout.name"));
}

#[test]
fn the_agent_table_selects_a_default_agent() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agent]\ndefault_agent = \"scout\"\n\n[agents.scout]\n\n[agents.reviewer]\n",
    )
    .unwrap();
    let deployment = load_deployment(dir.path()).unwrap();
    let default = deployment
        .agent
        .and_then(|agent| agent.default_agent)
        .expect("the default agent is parsed");
    assert_eq!(default, AgentId::parse("scout").unwrap());
}

#[test]
fn an_empty_agent_table_folds_into_absence() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agent]\n\n[agents.scout]\n",
    )
    .unwrap();
    let deployment = load_deployment(dir.path()).unwrap();
    assert_eq!(deployment.agent, None);
}

#[test]
fn a_default_agent_must_name_a_configured_agent() {
    let agents = BTreeMap::from([(AgentId::parse("scout").unwrap(), agent("Scout"))]);
    let missing = AgentId::parse("reviewer").unwrap();
    let error = validate_agent_default(&agents, Some(&missing)).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agent.default_agent"));
    assert!(error.message.contains("reviewer"), "{}", error.message);
}

#[test]
fn an_unknown_agent_default_key_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agent]\ndefault_agent = \"scout\"\ntypo = true\n\n[agents.scout]\n",
    )
    .unwrap();
    let error = load_deployment(dir.path()).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agent.typo"));
    assert!(
        error.message.contains("unregistered key"),
        "{}",
        error.message
    );
}
