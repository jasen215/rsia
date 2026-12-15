#![allow(dead_code, unused_imports)]
//! The env override layer and its dotted path grammar (spec 28.2 §3.3).

use std::collections::BTreeMap;

use rsia_core::config::{ConfigSource, LayerSet, apply_env, env_name};

#[test]
fn the_env_name_is_the_uppercased_dotted_path() {
    assert_eq!(
        env_name("model.default_provider"),
        "RSIA_MODEL_DEFAULT_PROVIDER"
    );
    assert_eq!(env_name("model.default_model"), "RSIA_MODEL_DEFAULT_MODEL");
}

#[test]
fn a_registered_env_path_lands_in_the_deployment_tree() {
    let mut set = LayerSet::default();
    let env = BTreeMap::from([(
        "RSIA_MODEL_DEFAULT_PROVIDER".to_string(),
        "openai".to_string(),
    )]);
    apply_env(&mut set, &env).unwrap();
    let layer = set.layers.get(&ConfigSource::Env).unwrap();
    assert_eq!(
        layer.deployment.as_ref().unwrap()["model"]["default_provider"].as_str(),
        Some("openai")
    );
}

#[test]
fn an_unregistered_model_env_path_is_rejected() {
    let mut set = LayerSet::default();
    let env = BTreeMap::from([("RSIA_MODEL_FOO".to_string(), "1".to_string())]);
    let error = apply_env(&mut set, &env).unwrap_err();
    assert_eq!(error.field.as_deref(), Some("model.foo"));
    assert!(!set.layers.contains_key(&ConfigSource::Env));
}

#[test]
fn agent_and_workspace_namespaces_are_ignored() {
    let mut set = LayerSet::default();
    let env = BTreeMap::from([
        ("RSIA_AGENT_NAME".to_string(), "Nope".to_string()),
        (
            "RSIA_AGENT_MODEL_PROVIDER_ID".to_string(),
            "nope".to_string(),
        ),
        ("RSIA_WORKSPACE_DEFAULT".to_string(), "nope".to_string()),
    ]);
    apply_env(&mut set, &env).unwrap();
    assert!(!set.layers.contains_key(&ConfigSource::Env));
}

#[test]
fn non_config_rsia_variables_are_ignored() {
    let mut set = LayerSet::default();
    let env = BTreeMap::from([
        ("RSIA_IDLE_RECLAIM_SECS".to_string(), "60".to_string()),
        ("RSIA_HOME".to_string(), "/tmp/x".to_string()),
    ]);
    apply_env(&mut set, &env).unwrap();
    assert!(!set.layers.contains_key(&ConfigSource::Env));
}
