//! Resolve the chosen layers and remember the last good tree per source
//! (spec 28 rules 7, 21; 28.2 §3.3).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde_yaml_ng::{Mapping, Value};

use super::env::apply_env;
use super::layers::{ConfigRequest, Layer, read_layer_set};
use super::merge::merge_document;
use super::schema::{
    DeploymentConfig, document_error_field, normalize_agent, normalize_goal, normalize_power,
    normalize_tui,
};
use super::validate_agent_default;
use super::{ConfigError, ConfigSource, LayerError, ResolvedConfig, expand_model_aliases};
use rsia_protocol::AgentId;

/// The result of one reload.
#[derive(Debug, Clone, PartialEq)]
pub enum LoadOutcome {
    /// A usable configuration was produced.
    Resolved(Box<ResolvedConfig>),
    /// No layer yielded the requested agent configuration. Error diagnostics
    /// only; tool availability is decided by features 37 and 44.
    SafeDefaults { errors: Vec<LayerError> },
}

/// Holds the last good tree per source so a broken file does not discard the
/// value that was effective before (spec 28 rule 7).
#[derive(Debug)]
pub struct ConfigStore {
    root: PathBuf,
    request: ConfigRequest,
    last_good: BTreeMap<ConfigSource, Layer>,
}

impl ConfigStore {
    pub fn new(root: PathBuf, request: ConfigRequest) -> Self {
        Self {
            root,
            request,
            last_good: BTreeMap::new(),
        }
    }

    /// Read every layer, merge the ones that survive, and return the result.
    pub fn reload(&mut self, env: &BTreeMap<String, String>) -> LoadOutcome {
        let mut set = read_layer_set(&self.root);
        if let Err(error) = apply_env(&mut set, env) {
            set.errors
                .push(LayerError::from_config(ConfigSource::Env, "env", error));
        }

        let mut chosen = BTreeMap::new();
        for source in ConfigSource::ALL {
            if let Some(layer) = set.layers.get(source) {
                // Env is per-call and must not be remembered.
                if *source != ConfigSource::Env {
                    self.last_good.insert(*source, layer.clone());
                }
                chosen.insert(*source, layer.clone());
            } else if *source != ConfigSource::Env
                && let Some(previous) = self.last_good.get(source)
            {
                chosen.insert(*source, previous.clone());
            }
        }

        let mut errors = set.errors;
        let deprecated: BTreeSet<String> = chosen
            .values()
            .flat_map(|layer| layer.deprecated.iter().cloned())
            .collect();

        // A merged value can still fail (an env override can make a pair
        // incomplete). Drop the layer that is least privileged and retry.
        loop {
            match resolve_layers(
                &chosen,
                errors.clone(),
                deprecated.clone(),
                &self.request.agent_id,
            ) {
                Ok(config) => return LoadOutcome::Resolved(Box::new(config)),
                Err(error) => {
                    if chosen.remove(&ConfigSource::Env).is_some() {
                        errors.push(LayerError::from_config(ConfigSource::Env, "env", error));
                        continue;
                    }
                    errors.push(LayerError::from_config(
                        ConfigSource::Deployment,
                        "config.toml",
                        error,
                    ));
                    return LoadOutcome::SafeDefaults { errors };
                }
            }
        }
    }
}

/// Merge and deserialize the chosen layers, then select one agent table.
///
/// # Errors
///
/// Returns `ConfigInvalid` for an invalid deployment document, a closed
/// `[permissions]` value, or an `agent_id` with no `[agents.<id>]` table.
pub fn resolve_layers(
    layers: &BTreeMap<ConfigSource, Layer>,
    errors: Vec<LayerError>,
    deprecated: BTreeSet<String>,
    agent_id: &AgentId,
) -> Result<ResolvedConfig, ConfigError> {
    let mut provenance = BTreeMap::new();

    let mut deployment_tree = merge_namespace(
        layers,
        |layer| layer.deployment.as_ref(),
        "",
        &mut provenance,
    );
    super::layers::expand_mcp_server_map(&mut deployment_tree)?;
    let mut deployment: DeploymentConfig =
        serde_yaml_ng::from_value(deployment_tree).map_err(|error| {
            let message = error.to_string();
            match document_error_field(&message) {
                Some(field) => ConfigError::invalid(field, message),
                None => ConfigError::invalid("", message),
            }
        })?;
    normalize_agent(&mut deployment);
    normalize_tui(&mut deployment);
    normalize_goal(&mut deployment);
    normalize_power(&mut deployment);
    // The live layer path ships concrete pairs too: an agent binding is
    // expanded before the selected agent entry is cloned, so runtime consumers
    // never see an alias (spec 148 §3.5).
    expand_model_aliases(&mut deployment)?;
    validate_agent_default(&deployment.agents, deployment.default_agent())?;
    // The layer path is the live one (the daemon's `ConfigStore`), so the
    // closed `[permissions]` value sets must be checked here, not only in the
    // standalone loaders.
    if let Some(permissions) = &deployment.permissions {
        permissions.resolve()?;
    }
    if let Some(goal) = &deployment.goal {
        goal.resolve()?;
    }
    if let Some(shell) = &deployment.shell {
        shell.resolve()?;
    }

    let agent = deployment.agents.get(agent_id).cloned().ok_or_else(|| {
        ConfigError::invalid(
            format!("agents.{agent_id}"),
            "agent is not configured".to_string(),
        )
    })?;

    let origins = provenance
        .iter()
        .map(|(path, source)| {
            let origin = layers
                .get(source)
                .and_then(|layer| layer.origin.clone())
                .unwrap_or_default();
            (path.clone(), origin)
        })
        .collect();

    Ok(ResolvedConfig {
        deployment,
        agent,
        provenance,
        origins,
        errors,
        deprecated,
    })
}

pub(crate) fn merge_namespace<'a>(
    layers: &'a BTreeMap<ConfigSource, Layer>,
    pick: impl Fn(&'a Layer) -> Option<&'a Value>,
    prefix: &str,
    provenance: &mut BTreeMap<String, ConfigSource>,
) -> Value {
    let mut tree = Value::Mapping(Mapping::new());
    for source in ConfigSource::ALL {
        if let Some(layer) = layers.get(source)
            && let Some(value) = pick(layer)
        {
            merge_document(&mut tree, value, *source, prefix, provenance);
        }
    }
    tree
}
