#![allow(dead_code, unused_imports)]
//! Layer resolution and previous-value fallback (spec 28 rules 7, 21;
//! 28.2 §3.3).

use std::collections::BTreeMap;

use rsia_core::config::*;
use rsia_protocol::AgentId;

const A: &str = "agent-a";

fn store(dir: &std::path::Path) -> ConfigStore {
    ConfigStore::new(
        dir.to_path_buf(),
        ConfigRequest {
            agent_id: AgentId::parse(A).unwrap(),
        },
    )
}

fn resolved(outcome: LoadOutcome) -> ResolvedConfig {
    match outcome {
        LoadOutcome::Resolved(config) => *config,
        LoadOutcome::SafeDefaults { errors } => panic!("expected config, got errors {errors:?}"),
    }
}

fn write_config(dir: &std::path::Path) {
    std::fs::write(
        dir.join("config.toml"),
        format!(
            "[model]\ndefault_provider = \"openai\"\ndefault_model = \"gpt-x\"\n\n\
             [[providers]]\nprovider_id = \"openai\"\nkind = \"openai_compatible\"\n\
             base_url = \"https://openai.test/v1\"\n\n\
             [[providers.models]]\nmodel = \"gpt-x\"\ncontext_window = 200000\nmax_output_tokens = 8192\n\n\
             [[providers]]\nprovider_id = \"local\"\nkind = \"openai_compatible\"\n\
             base_url = \"https://local.test/v1\"\n\n\
             [[providers.models]]\nmodel = \"gpt-x\"\ncontext_window = 200000\nmax_output_tokens = 8192\n\n\
             [agents.{A}]\nname = \"Scout\"\n"
        ),
    )
    .unwrap();
}

#[test]
fn three_layers_produce_the_final_value_and_its_provenance() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path());
    let mut store = store(dir.path());
    let config = resolved(store.reload(&BTreeMap::new()));
    assert_eq!(
        config.deployment.model.as_ref().unwrap().default_model,
        "gpt-x"
    );
    assert_eq!(config.agent.name, "Scout");
    assert_eq!(
        config.provenance["model.default_model"],
        ConfigSource::Deployment
    );
    assert_eq!(
        config.provenance[&format!("agents.{A}.name")],
        ConfigSource::Deployment
    );
    assert_eq!(config.origins["model.default_model"], "config.toml");
    assert_eq!(config.origins[&format!("agents.{A}.name")], "config.toml");
}

#[test]
fn the_session_table_never_reaches_provenance() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path());
    std::fs::write(
        dir.path().join("config.toml"),
        format!(
            "[session]\nidle_reclaim_secs = 60\n\n\
             [agents.{A}]\nname = \"Scout\"\n"
        ),
    )
    .unwrap();
    let mut store = store(dir.path());
    let config = resolved(store.reload(&BTreeMap::new()));
    assert!(
        !config
            .provenance
            .keys()
            .any(|key| key.contains("idle_reclaim_secs"))
    );
}

#[test]
fn with_no_config_at_all_the_outcome_is_safe_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = store(dir.path());
    assert!(matches!(
        store.reload(&BTreeMap::new()),
        LoadOutcome::SafeDefaults { .. }
    ));
}

#[test]
fn an_absent_agent_table_yields_safe_defaults() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.agent-b]\nname = \"Other\"\n",
    )
    .unwrap();
    let mut store = store(dir.path());
    match store.reload(&BTreeMap::new()) {
        LoadOutcome::SafeDefaults { errors } => {
            assert_eq!(errors.len(), 1);
            let expected = format!("agents.{A}");
            assert_eq!(errors[0].field.as_deref(), Some(expected.as_str()));
        }
        LoadOutcome::Resolved(_) => panic!("a missing agent table must not resolve"),
    }
}

#[test]
fn a_broken_layer_keeps_the_previous_generation() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path());
    let mut store = store(dir.path());
    let first = resolved(store.reload(&BTreeMap::new()));
    std::fs::write(dir.path().join("config.toml"), "[agents.agent-a\n").unwrap();
    let second = resolved(store.reload(&BTreeMap::new()));
    assert_eq!(second.agent.name, first.agent.name);
    assert_eq!(second.errors.len(), 1);
    assert_eq!(second.errors[0].source, ConfigSource::Deployment);
}

#[test]
fn env_changes_the_value_and_provenance_without_touching_the_file() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path());
    let before = std::fs::read(dir.path().join("config.toml")).unwrap();
    let mut store = store(dir.path());
    let env = BTreeMap::from([(
        "RSIA_MODEL_DEFAULT_PROVIDER".to_string(),
        "local".to_string(),
    )]);
    let config = resolved(store.reload(&env));
    assert_eq!(
        config.provenance["model.default_provider"],
        ConfigSource::Env
    );
    assert_eq!(config.origins["model.default_provider"], "");
    assert_eq!(
        std::fs::read(dir.path().join("config.toml")).unwrap(),
        before
    );
}

#[test]
fn the_resolved_agent_binding_is_expanded() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[model_aliases.fast]\nprovider_id = \"openai\"\nmodel = \"gpt-x\"\n\n\
         [agents.agent-a]\nmodel = { provider_id = \"openai\", model = \"fast\" }\n\n\
         [[providers]]\nprovider_id = \"openai\"\nkind = \"openai_compatible\"\n\
         base_url = \"https://example.test/v1\"\n\n\
         [[providers.models]]\nmodel = \"gpt-x\"\ncontext_window = 200000\nmax_output_tokens = 8192\n",
    )
    .unwrap();
    let mut store = store(dir.path());
    let config = resolved(store.reload(&BTreeMap::new()));
    assert_eq!(config.agent.model.as_ref().unwrap().model, "gpt-x");
    assert_eq!(config.deployment.model_aliases["fast"].model, "gpt-x");
}
