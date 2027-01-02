#![allow(dead_code, unused_imports)]
//! Apply-time validation seams (spec 28.2 §3.3, §3.7).

use std::collections::BTreeMap;

use rsia_core::config::*;

#[test]
fn runtime_keys_may_not_appear_in_an_apply_request() {
    let key = "generation";
    let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(&format!("{key}: 1")).unwrap();
    let error = reject_runtime_keys(&value).unwrap_err();
    assert_eq!(error.field.as_deref(), Some(key));
    assert!(reject_runtime_keys(&serde_yaml_ng::from_str("name: Scout").unwrap()).is_ok());
}

#[test]
fn agent_and_workspace_env_names_are_ignored() {
    let mut set = rsia_core::config::LayerSet::default();
    set.layers.insert(
        rsia_core::config::ConfigSource::Builtin,
        rsia_core::config::builtin_layer(),
    );
    let env = BTreeMap::from([
        ("RSIA_AGENT_NAME".to_string(), "Nope".to_string()),
        ("RSIA_AGENT_MODEL_MODEL".to_string(), "nope".to_string()),
        ("RSIA_WORKSPACE_DEFAULT".to_string(), "nope".to_string()),
    ]);
    rsia_core::config::apply_env(&mut set, &env).unwrap();
    assert!(
        !set.layers
            .contains_key(&rsia_core::config::ConfigSource::Env)
    );
}

#[test]
fn a_model_table_needs_both_keys() {
    assert!(validate_deployment_defaults(None).is_ok());
    let error = validate_deployment_defaults(Some(&ModelDefault {
        default_provider: "openai".into(),
        default_model: String::new(),
    }))
    .unwrap_err();
    assert_eq!(error.field.as_deref(), Some("model.default_model"));
}
