//! Overlay a preset's `[sandbox]` table on the deployment table (spec 146).
//!
//! The function is pure: it validates one parsed preset document, merges its
//! `[sandbox]` table over the deployment table frozen at startup, and resolves
//! the result. I/O lives in the preset file reader, not here.

use std::collections::BTreeMap;

use serde_yaml_ng::Value;

use super::{SandboxConfig, SandboxTable};
use crate::config::{ConfigError, ConfigSource, merge_document};

/// The only top-level key a preset document may carry.
const SANDBOX_KEY: &str = "sandbox";

/// Overlay a preset document's `[sandbox]` table on `base`.
///
/// Returns `Ok(None)` when the document has no `[sandbox]` table, leaving the
/// deployment configuration in force. Otherwise the preset's table is validated
/// (unknown subkeys, bad enums) and merged over `base`: maps merge recursively,
/// sequences replace as a whole, and unwritten keys inherit.
///
/// The one extra rule: when the preset writes a non-`proxy` `network.egress`
/// without writing `network.policy`, the inherited `policy` is dropped, so a
/// preset can leave the global proxy policy behind. Writing both is rejected by
/// [`SandboxTable::resolve`].
///
/// # Errors
///
/// Returns `ConfigInvalid` naming `field` (or `field.sandbox...`) for an
/// unregistered top-level key, a non-table `[sandbox]`, an unknown subkey or
/// bad enum value, and for any failure of [`SandboxTable::resolve`].
pub fn preset_sandbox(
    base: &SandboxTable,
    document: &toml::Value,
    field: &str,
) -> Result<Option<SandboxConfig>, ConfigError> {
    let Some(table) = document.as_table() else {
        return Err(ConfigError::invalid(field, "expected a table"));
    };
    for key in table.keys() {
        if key != SANDBOX_KEY {
            return Err(ConfigError::invalid(
                field,
                format!("unregistered key {key}"),
            ));
        }
    }
    let Some(sandbox) = document.get(SANDBOX_KEY) else {
        return Ok(None);
    };
    if sandbox.as_table().is_none() {
        return Err(ConfigError::invalid(
            format!("{field}.sandbox"),
            "expected a table",
        ));
    }
    // Build the overlay from the written value, not from the parsed table:
    // re-serializing `SandboxTable` would emit `null` for every absent field,
    // and the merge treats `null` as "clear".
    let overlay = to_yaml(sandbox, field)?;
    let _: SandboxTable = from_yaml(overlay.clone(), field)?;

    let mut merged = to_yaml(base, field)?;
    merge_document(
        &mut merged,
        &overlay,
        ConfigSource::Deployment,
        "",
        &mut BTreeMap::new(),
    );
    drop_inherited_policy(&mut merged, &overlay);

    let table: SandboxTable = from_yaml(merged, field)?;
    table
        .resolve()
        .map(Some)
        .map_err(|error| attribute(error, field))
}

/// Serialize a `toml` value into the YAML tree the merge operates on.
fn to_yaml<T: serde::Serialize + ?Sized>(value: &T, field: &str) -> Result<Value, ConfigError> {
    serde_yaml_ng::to_value(value)
        .map_err(|error| ConfigError::invalid(format!("{field}.sandbox"), error.to_string()))
}

/// Deserialize a YAML tree into a `SandboxTable`.
fn from_yaml(value: Value, field: &str) -> Result<SandboxTable, ConfigError> {
    serde_yaml_ng::from_value(value)
        .map_err(|error| ConfigError::invalid(format!("{field}.sandbox"), error.to_string()))
}

/// Drop the inherited `network.policy` when the preset moved to a non-proxy
/// egress without writing its own policy.
fn drop_inherited_policy(merged: &mut Value, overlay: &Value) {
    let network = overlay.get("network");
    let egress = network
        .and_then(|network| network.get("egress"))
        .and_then(Value::as_str);
    let writes_policy = network.and_then(|network| network.get("policy")).is_some();
    if egress.is_some_and(|egress| egress != "proxy")
        && !writes_policy
        && let Some(network) = merged.get_mut("network").and_then(Value::as_mapping_mut)
    {
        network.remove("policy");
    }
}

/// Rewrite a resolution error so its field names the preset key path.
fn attribute(error: ConfigError, field: &str) -> ConfigError {
    let path = error
        .field
        .as_deref()
        .filter(|path| path.starts_with("sandbox"));
    let field = match path {
        Some(path) => format!("{field}.{path}"),
        None => field.to_owned(),
    };
    ConfigError::with_field(error.code, field, error.message)
}
