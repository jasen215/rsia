//! Read the deployment layer from `RSIA_HOME` (spec 28 §3.4, 28.2 §3.2).

use std::collections::BTreeMap;
use std::path::Path;

use serde_yaml_ng::{Mapping, Value};

use super::apply::reject_runtime_keys;
use super::paths::realpath_within;
use super::{ConfigError, ConfigSource, LayerError};
use rsia_protocol::AgentId;

/// Which agent the configuration is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigRequest {
    pub agent_id: AgentId,
}

/// One layer, split by the document it belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Layer {
    pub origin: Option<String>,
    pub deployment: Option<Value>,
    /// Deprecated keys this layer used, for `config explain`.
    pub deprecated: Vec<String>,
}

/// The layers that were read, plus one error per dropped layer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LayerSet {
    pub layers: BTreeMap<ConfigSource, Layer>,
    pub errors: Vec<LayerError>,
}

/// `config.toml` table registry (spec 28 §3.4). `[agents]` and
/// `[model_aliases]` are keyed tables: only their table-ness is checked here,
/// and each entry's own type is the key whitelist. They are deliberately not
/// listed below because the branches in `deployment_layer_from_toml` handle
/// them before the lookup.
pub const DEPLOYMENT_TABLES: &[(&str, &[&str])] = &[
    ("agent", &["default_agent"]),
    ("model", &["default_provider", "default_model"]),
    (
        "context",
        &[
            "base_prompt",
            "agent_instructions",
            "preset_instructions",
            "skill_catalog",
            "experience",
            "workspace_memory",
            "user_memory",
            "external_knowledge",
            "runtime_context",
            "compaction_summary",
            "policy_context",
            "goal_round",
            "tool_result",
            "total",
        ],
    ),
    (
        "sandbox",
        &[
            "backend",
            "require_full_for",
            "allow_unavailable",
            "extra_read_paths",
            "extra_write_paths",
            "network",
            "fs",
            "probe_timeout_ms",
        ],
    ),
    ("session", &["idle_reclaim_secs"]),
    ("mcp", &["servers"]),
    ("ssh", &["hosts"]),
    ("git", &["remotes"]),
    (
        "permissions",
        &["workspace_write", "external", "policy_baseline_reconfirm"],
    ),
    ("channels", &["feishu", "telegram"]),
    (
        "cron",
        &[
            "enabled",
            "max_concurrent_runs",
            "poll_interval_ms",
            "time_zone",
            "shell",
        ],
    ),
    (
        "goal",
        &[
            "enabled",
            "max_rounds",
            "blocked_after_rounds",
            "token_budget",
        ],
    ),
    ("power", &["prevent_sleep_while_active"]),
    (
        "shell",
        &[
            "session_max_active",
            "session_buffer_bytes",
            "foreground_budget_ms",
            "sticky_shell",
            "git",
        ],
    ),
    ("tui", &["keybindings", "theme", "notifications"]),
];

/// The builtin layer: only the deployment schema.
pub fn builtin_layer() -> Layer {
    let deployment: Value =
        serde_yaml_ng::from_str("schema: rsia.deployment/v1").expect("builtin deployment");
    Layer {
        origin: None,
        deployment: Some(deployment),
        deprecated: Vec::new(),
    }
}

/// Read and validate `<root>/config.toml`.
pub fn read_deployment(root: &Path) -> Result<Option<Layer>, ConfigError> {
    let relative = "config.toml";
    let Some(path) = resolve(root, relative)? else {
        return Ok(None);
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            return Err(ConfigError::invalid(
                relative,
                format!("{}: {error}", path.display()),
            ));
        }
    };
    let mut layer = deployment_layer_from_toml(&text)?;
    layer.origin = Some(relative.to_string());
    Ok(Some(layer))
}

/// Parse and validate the TOML text of one `config.toml` document.
///
/// Both the on-disk `config.toml` and a save request's `content` go through
/// this function, so both refuse runtime keys before the table registry runs
/// (spec 29 rule 1). The returned layer has no origin; the caller knows which
/// document it read.
pub fn deployment_layer_from_toml(text: &str) -> Result<Layer, ConfigError> {
    let relative = "config.toml";
    let table: toml::Value =
        toml::from_str(text).map_err(|error| ConfigError::invalid(relative, error.to_string()))?;
    let table = table
        .as_table()
        .ok_or_else(|| ConfigError::invalid(relative, "expected a TOML table"))?;
    let root = serde_yaml_ng::to_value(table)
        .map_err(|error| ConfigError::invalid(relative, error.to_string()))?;
    reject_runtime_keys(&root)?;

    let mut deployment = Mapping::new();
    for (name, value) in table {
        if name == "providers" {
            value
                .as_array()
                .ok_or_else(|| ConfigError::invalid("providers", "expected an array of tables"))?;
            let providers = serde_yaml_ng::to_value(value)
                .map_err(|error| ConfigError::invalid("providers", error.to_string()))?;
            deployment.insert(Value::String("providers".into()), providers);
            continue;
        }
        if name == "agents" || name == "model_aliases" {
            let converted = keyed_table(name, value)?;
            deployment.insert(Value::String(name.clone()), converted);
            continue;
        }
        let Some((_, keys)) = DEPLOYMENT_TABLES.iter().find(|(table, _)| table == name) else {
            return Err(ConfigError::invalid(name, "unregistered table"));
        };
        let body = value
            .as_table()
            .ok_or_else(|| ConfigError::invalid(name, "expected a table"))?;
        for key in body.keys() {
            if !keys.contains(&key.as_str()) {
                return Err(ConfigError::invalid(
                    format!("{name}.{key}"),
                    "unregistered key",
                ));
            }
        }
        match name.as_str() {
            "model" => {
                for key in ["default_provider", "default_model"] {
                    match body.get(key) {
                        Some(toml::Value::String(value)) if !value.trim().is_empty() => {}
                        Some(_) => {
                            return Err(ConfigError::invalid(
                                format!("model.{key}"),
                                "[model] values must be non-empty strings",
                            ));
                        }
                        None => {
                            return Err(ConfigError::invalid(
                                format!("model.{key}"),
                                "[model] needs both keys",
                            ));
                        }
                    }
                }
                let model = serde_yaml_ng::to_value(value)
                    .map_err(|error| ConfigError::invalid("model", error.to_string()))?;
                deployment.insert(Value::String("model".into()), model);
            }
            // The TOML table is `[context]`; the deployment field it fills is
            // `context_budget` (spec 37 rule 18 names the field, not the file
            // spelling).
            "context" => {
                let context = serde_yaml_ng::to_value(value)
                    .map_err(|error| ConfigError::invalid("context", error.to_string()))?;
                deployment.insert(Value::String("context_budget".into()), context);
            }
            // Tables whose TOML shape matches the deployment field map verbatim.
            // `[channels]` and `[tui]` keep their authored shape and validate in
            // `channel.rs` / `tui.rs`.
            name @ ("agent" | "sandbox" | "mcp" | "permissions" | "channels" | "tui" | "cron"
            | "goal" | "power" | "shell" | "ssh" | "git") => {
                let table = serde_yaml_ng::to_value(value)
                    .map_err(|error| ConfigError::invalid(name, error.to_string()))?;
                deployment.insert(Value::String(name.to_owned()), table);
            }
            _ => {}
        }
    }

    Ok(Layer {
        origin: None,
        deployment: Some(Value::Mapping(deployment)),
        deprecated: Vec::new(),
    })
}

/// Convert one table whose entries are themselves tables, such as `[agents]`
/// or `[model_aliases]`, naming a non-table entry by its dotted path.
fn keyed_table(name: &str, value: &toml::Value) -> Result<Value, ConfigError> {
    let body = value
        .as_table()
        .ok_or_else(|| ConfigError::invalid(name, "expected a table"))?;
    for key in body.keys() {
        if !body.get(key).is_some_and(toml::Value::is_table) {
            return Err(ConfigError::invalid(
                format!("{name}.{key}"),
                "expected a table",
            ));
        }
    }
    serde_yaml_ng::to_value(value).map_err(|error| ConfigError::invalid(name, error.to_string()))
}

/// Expand `[mcp.servers.<name>]` into the array form the typed model expects.
///
/// The typed model, its validation, and its serialization stay unchanged, so an
/// authored mapping and the equivalent array form produce the same value and the
/// same publication digest. Runs before every `serde_yaml_ng::from_value` of a
/// deployment tree; keep the call-site list in sync: `load_deployment`,
/// `deserialize_deployment`, and `resolve_layers`.
pub(crate) fn expand_mcp_server_map(tree: &mut Value) -> Result<(), ConfigError> {
    let Value::Mapping(root) = tree else {
        return Ok(());
    };
    let Some(Value::Mapping(mcp)) = root.get_mut("mcp") else {
        return Ok(());
    };
    let Some(servers) = mcp.get_mut("servers") else {
        return Ok(());
    };
    let Value::Mapping(entries) = servers else {
        return Ok(());
    };

    let mut expanded = Vec::with_capacity(entries.len());
    for (key, value) in std::mem::take(entries) {
        let Some(name) = key.as_str() else {
            return Err(ConfigError::invalid(
                "mcp.servers",
                "server names must be strings",
            ));
        };
        let field = format!("mcp.servers.{name}");
        if !super::schema::is_mcp_server_name(name) {
            return Err(super::schema::mcp_server_name_error(field, name));
        }
        let Value::Mapping(mut body) = value else {
            return Err(ConfigError::invalid(field, "expected a table"));
        };
        match body.get("name") {
            Some(Value::String(explicit)) if explicit == name => {}
            Some(Value::String(explicit)) => {
                return Err(ConfigError::invalid(
                    format!("mcp.servers.{name}.name"),
                    format!("name {explicit:?} must match its key {name:?}"),
                ));
            }
            Some(_) => {
                return Err(ConfigError::invalid(
                    format!("mcp.servers.{name}.name"),
                    "name must be a string",
                ));
            }
            None => {
                let _ = body.insert(Value::String("name".into()), Value::String(name.to_owned()));
            }
        }
        expanded.push(Value::Mapping(body));
    }
    *servers = Value::Sequence(expanded);
    Ok(())
}

/// Read every v1 layer: the builtin defaults and `config.toml`.
///
/// A failed deployment layer is recorded and omitted; the function does not
/// stop at the first failure (spec 28 rule 7).
pub fn read_layer_set(root: &Path) -> LayerSet {
    let mut set = LayerSet::default();
    set.layers.insert(ConfigSource::Builtin, builtin_layer());

    match read_deployment(root) {
        Ok(Some(layer)) => {
            set.layers.insert(ConfigSource::Deployment, layer);
        }
        Ok(None) => {}
        Err(error) => set.errors.push(LayerError::from_config(
            ConfigSource::Deployment,
            "config.toml",
            error,
        )),
    }

    set
}

fn resolve(root: &Path, relative: &str) -> Result<Option<std::path::PathBuf>, ConfigError> {
    let path = root.join(relative);
    realpath_within(root, &path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ContextBudgetTable;
    use crate::context::ContextBudget;

    #[test]
    fn a_context_table_resolves_over_the_builtin_defaults() {
        let table = ContextBudgetTable {
            agent_instructions: Some(4_000),
            total: Some(50_000),
            ..Default::default()
        };
        let budget = table.resolve_context_budget().unwrap();
        assert_eq!(budget.agent_instructions, 4_000);
        assert_eq!(budget.total, Some(50_000));
        assert_eq!(budget.base_prompt, ContextBudget::default().base_prompt);
        assert_eq!(budget.tool_table, 0);
    }

    #[test]
    fn an_out_of_range_preset_instruction_cap_is_config_invalid() {
        let table = ContextBudgetTable {
            preset_instructions: Some(4_001),
            ..Default::default()
        };
        let error = table.resolve_context_budget().unwrap_err();
        assert_eq!(error.code, rsia_protocol::ErrorCode::ConfigInvalid);
        assert_eq!(error.field(), Some("context.preset_instructions"));
    }

    #[test]
    fn context_table_is_registered_and_reaches_the_deployment_config() {
        let root = tempfile::tempdir().unwrap();
        let text = "[model]\ndefault_provider = \"p\"\ndefault_model = \"m\"\n[context]\nagent_instructions = 4000\n";
        std::fs::write(root.path().join("config.toml"), text).unwrap();
        let deployment = crate::config::load_deployment(root.path()).unwrap();
        assert_eq!(
            deployment.context_budget.unwrap().agent_instructions,
            Some(4_000)
        );
    }

    #[test]
    fn an_unregistered_context_key_is_config_invalid() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("config.toml"), "[context]\nhistory = 10\n").unwrap();
        let error = read_deployment(root.path()).unwrap_err();
        assert_eq!(error.code, rsia_protocol::ErrorCode::ConfigInvalid);
        assert_eq!(error.field(), Some("context.history"));
    }
}
