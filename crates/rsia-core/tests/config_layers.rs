#![allow(dead_code, unused_imports)]
//! Layer locations, `config.toml` tables, and path containment (spec 28
//! §3.4; 28.2 §3.2).

use std::collections::BTreeSet;

use rsia_core::config::*;
use rsia_protocol::AgentId;

fn id() -> AgentId {
    AgentId::parse("agent-a").unwrap()
}

#[test]
fn a_session_table_is_registered_but_not_merged() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[session]\nidle_reclaim_secs = 60\n",
    )
    .unwrap();
    let layer = read_deployment(dir.path()).unwrap().expect("layer");
    assert!(layer.deployment.as_ref().unwrap().get("session").is_none());
}

#[test]
fn an_unregistered_table_is_rejected_by_name() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "[foo]\nbar = 1\n").unwrap();
    let error = read_deployment(dir.path()).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("foo"));
}

#[test]
fn an_unregistered_key_in_a_registered_table_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[session]\nidle_reclaim_secs = 60\nbogus = 1\n",
    )
    .unwrap();
    let error = read_deployment(dir.path()).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("session.bogus"));
}

#[test]
fn a_model_table_becomes_the_deployment_layer() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[model]\ndefault_provider = \"openai\"\ndefault_model = \"gpt-x\"\n",
    )
    .unwrap();
    let layer = read_deployment(dir.path()).unwrap().unwrap();
    assert_eq!(
        layer.deployment.unwrap()["model"]["default_model"].as_str(),
        Some("gpt-x")
    );
}

#[test]
fn an_agents_table_becomes_the_deployment_layer() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.scout]\nname = \"Scout\"\n",
    )
    .unwrap();
    let layer = read_deployment(dir.path()).unwrap().unwrap();
    assert_eq!(
        layer.deployment.unwrap()["agents"]["scout"]["name"].as_str(),
        Some("Scout")
    );
}

#[test]
fn a_non_table_agents_value_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "agents = 1\n").unwrap();
    let error = read_deployment(dir.path()).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agents"));
}

#[test]
fn a_non_table_agent_entry_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "[agents]\nscout = 1\n").unwrap();
    let error = read_deployment(dir.path()).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("agents.scout"));
}

#[test]
fn only_one_key_in_the_model_table_is_invalid() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[model]\ndefault_provider = \"openai\"\n",
    )
    .unwrap();
    let error = read_deployment(dir.path()).unwrap_err();
    assert!(error.field.as_deref().unwrap().starts_with("model"));
}

#[cfg(unix)]
#[test]
fn a_symlinked_config_outside_the_root_is_path_escaped() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("config.toml"), "[model]\n").unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("config.toml"),
        root.path().join("config.toml"),
    )
    .unwrap();
    let error = read_deployment(root.path()).unwrap_err();
    assert_eq!(error.code, rsia_protocol::ErrorCode::PathEscaped);
}

#[test]
fn a_non_string_model_value_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[model]\ndefault_provider = \"openai\"\ndefault_model = 42\n",
    )
    .unwrap();
    let error = read_deployment(dir.path()).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("model.default_model"));
}

#[test]
fn a_missing_file_is_not_a_layer_and_not_an_error() {
    let dir = tempfile::tempdir().unwrap();
    assert!(read_deployment(dir.path()).unwrap().is_none());
}

#[test]
fn the_layer_set_reads_only_builtin_and_deployment() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.agent-a]\nname = \"Scout\"\n",
    )
    .unwrap();
    let set = read_layer_set(dir.path());
    assert!(set.errors.is_empty());
    assert_eq!(set.layers.len(), 2);
    assert!(set.layers.contains_key(&ConfigSource::Builtin));
    assert!(set.layers.contains_key(&ConfigSource::Deployment));
    assert!(!set.layers.contains_key(&ConfigSource::Env));
}

#[test]
fn the_builtin_layer_has_only_the_deployment_schema() {
    let deployment = builtin_layer().deployment.expect("the builtin deployment");
    let mapping = deployment.as_mapping().expect("a mapping");
    assert_eq!(mapping.len(), 1);
    assert_eq!(mapping["schema"].as_str(), Some(DEPLOYMENT_SCHEMA));
}

#[test]
fn deployment_accepts_an_array_of_provider_tables() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        r#"
[model]
default_provider = "local"
default_model = "m"

[[providers]]
provider_id = "local"
kind = "openai_compatible"
base_url = "http://127.0.0.1:8080/v1"

[[providers.models]]
model = "m"
context_window = 4096
max_output_tokens = 512
"#,
    )
    .unwrap();
    let deployment = rsia_core::config::load_deployment(dir.path()).unwrap();
    assert_eq!(deployment.schema, "rsia.deployment/v1");
    assert_eq!(deployment.providers.len(), 1);
    assert_eq!(deployment.providers[0].provider_id, "local");
}

#[test]
fn a_non_array_providers_value_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.toml"), "providers = 1\n").unwrap();
    let error = rsia_core::config::load_deployment(dir.path()).unwrap_err();
    assert_eq!(error.field(), Some("providers"));
}

#[test]
fn resolve_layers_rejects_permissions_outside_their_closed_sets() {
    for (line, field) in [
        ("workspace_write = \"deny\"", "permissions.workspace_write"),
        ("external = \"maybe\"", "permissions.external"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            format!("[permissions]\n{line}\n\n[agents.agent-a]\nname = \"Scout\"\n"),
        )
        .unwrap();
        let deployment = read_deployment(dir.path()).unwrap().expect("a layer");
        let mut layers = std::collections::BTreeMap::new();
        layers.insert(ConfigSource::Builtin, builtin_layer());
        layers.insert(ConfigSource::Deployment, deployment);
        let error = resolve_layers(&layers, Vec::new(), BTreeSet::new(), &id()).unwrap_err();
        assert_eq!(
            error.code,
            rsia_protocol::ErrorCode::ConfigInvalid,
            "{line}"
        );
        assert_eq!(error.field(), Some(field), "{line}");
    }
}
