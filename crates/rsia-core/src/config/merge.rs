//! Merge untyped YAML trees with three-state semantics (spec 28 rules 5, 8).
//!
//! Missing keys inherit, a value replaces, `null` clears. Sequences replace as
//! a whole and maps merge recursively. Provenance records the last source of
//! every leaf, plus the path of an empty map and of a `null`.

use std::collections::BTreeMap;

use serde_yaml_ng::{Mapping, Value};

use super::ConfigSource;

/// Merge `incoming` into `target`, recording the source of every effective
/// leaf under `prefix` (`""` for the deployment document).
pub fn merge_document(
    target: &mut Value,
    incoming: &Value,
    source: ConfigSource,
    prefix: &str,
    provenance: &mut BTreeMap<String, ConfigSource>,
) {
    merge_at(target, incoming, source, prefix, provenance);
}

fn merge_at(
    target: &mut Value,
    incoming: &Value,
    source: ConfigSource,
    path: &str,
    provenance: &mut BTreeMap<String, ConfigSource>,
) {
    if let (Some(target_map), Some(incoming_map)) = (target.as_mapping_mut(), incoming.as_mapping())
    {
        if incoming_map.is_empty() {
            if !path.is_empty() {
                provenance.insert(path.to_string(), source);
            }
            return;
        }
        for (key, value) in incoming_map {
            let name = key
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| format!("{key:?}"));
            let child = join(path, &name);
            if !target_map.contains_key(key) {
                let empty = if value.is_mapping() {
                    Value::Mapping(Mapping::new())
                } else {
                    Value::Null
                };
                target_map.insert(key.clone(), empty);
            }
            let entry = target_map.get_mut(key).expect("just inserted");
            merge_at(entry, value, source, &child, provenance);
        }
        return;
    }

    remove_under(provenance, path);
    if incoming.is_mapping() {
        *target = Value::Mapping(Mapping::new());
        merge_at(target, incoming, source, path, provenance);
    } else {
        *target = incoming.clone();
        if !path.is_empty() {
            provenance.insert(path.to_string(), source);
        }
    }
}

fn remove_under(provenance: &mut BTreeMap<String, ConfigSource>, path: &str) {
    if path.is_empty() {
        return;
    }
    let nested = format!("{path}.");
    provenance.retain(|key, _| key != path && !key.starts_with(&nested));
}

fn join(prefix: &str, path: &str) -> String {
    match (prefix.is_empty(), path.is_empty()) {
        (true, _) => path.to_string(),
        (false, true) => prefix.to_string(),
        (false, false) => format!("{prefix}.{path}"),
    }
}
