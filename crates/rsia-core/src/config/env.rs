//! The env override layer (spec 28.2 §3.3).
//!
//! Env values are always text; every registered path is a string, so no YAML
//! type inference happens here.

use std::collections::BTreeMap;

use serde_yaml_ng::{Mapping, Value};

use super::{ConfigError, ConfigSource, LayerSet};

/// Leaf paths that may be overridden through the environment. The list is
/// closed for `RSIA_MODEL_*`: an unregistered name is `ConfigInvalid`.
/// `RSIA_AGENT_*` and `RSIA_WORKSPACE_*` are ignored, not errors.
pub const ENV_PATHS: &[&str] = &["model.default_provider", "model.default_model"];

/// `model.default_provider` -> `RSIA_MODEL_DEFAULT_PROVIDER`.
pub fn env_name(path: &str) -> String {
    format!("RSIA_{}", path.replace('.', "_").to_uppercase())
}

/// Apply every registered `RSIA_MODEL_*` variable to the env layer.
///
/// The layer is built locally and inserted only when every variable succeeds,
/// so a failure leaves the set untouched (the caller records one `LayerError`).
pub fn apply_env(set: &mut LayerSet, env: &BTreeMap<String, String>) -> Result<(), ConfigError> {
    let mut deployment = Mapping::new();

    for (name, text) in env {
        if !name.starts_with("RSIA_MODEL_") {
            continue;
        }
        let Some(path) = ENV_PATHS.iter().find(|path| env_name(path) == *name) else {
            return Err(ConfigError::invalid(
                dotted_from_env_name(name),
                "unregistered env path",
            ));
        };
        let segments: Vec<&str> = path.split('.').collect();
        insert(&mut deployment, &segments, Value::String(text.clone()));
    }

    if deployment.is_empty() {
        return Ok(());
    }
    set.layers.entry(ConfigSource::Env).or_default().deployment = Some(Value::Mapping(deployment));
    Ok(())
}

fn insert(root: &mut Mapping, segments: &[&str], value: Value) {
    let Some((first, rest)) = segments.split_first() else {
        return;
    };
    if rest.is_empty() {
        root.insert(Value::String((*first).to_string()), value);
        return;
    }
    let entry = root
        .entry(Value::String((*first).to_string()))
        .or_insert_with(|| Value::Mapping(Mapping::new()));
    if !entry.is_mapping() {
        *entry = Value::Mapping(Mapping::new());
    }
    let mapping = entry.as_mapping_mut().expect("mapping just ensured");
    insert(mapping, rest, value);
}

fn dotted_from_env_name(name: &str) -> String {
    name.strip_prefix("RSIA_")
        .unwrap_or(name)
        .to_lowercase()
        .replace('_', ".")
}
