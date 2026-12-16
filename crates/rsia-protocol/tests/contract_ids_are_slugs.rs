#![allow(dead_code, unused_imports)]
//! Every contract fixture that names an agent or workspace id must use the
//! slug form (spec p24.1 §7 AC-1, AC-8).

use std::path::{Path, PathBuf};

use rsia_protocol::{AgentId, WorkspaceId};
use serde_json::Value;

const CONTRACT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/contract");

fn json_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read contract directory") {
        let entry = entry.expect("contract entry");
        let path = entry.path();
        if path.is_dir() {
            json_files(&path, files);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            files.push(path);
        }
    }
}

fn audit(value: &Value, file: &Path, failures: &mut Vec<String>) {
    match value {
        Value::Object(object) => {
            for (key, value) in object {
                if let Some(text) = value.as_str() {
                    let parsed = match key.as_str() {
                        "agent_id" | "default_agent_id" => AgentId::parse(text).is_ok(),
                        "workspace_id" => WorkspaceId::parse(text).is_ok(),
                        _ => true,
                    };
                    if !parsed {
                        failures.push(format!("{}: {key} = {text:?}", file.display()));
                    }
                }
                audit(value, file, failures);
            }
        }
        Value::Array(items) => {
            for item in items {
                audit(item, file, failures);
            }
        }
        _ => {}
    }
}

#[test]
fn contract_ids_are_slugs() {
    let mut files = Vec::new();
    json_files(Path::new(CONTRACT), &mut files);
    assert!(!files.is_empty(), "the contract tree has fixtures");

    let mut failures = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("read fixture");
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        audit(&value, &file, &mut failures);
    }
    assert!(
        failures.is_empty(),
        "non-slug ids remain in contract fixtures:\n{}",
        failures.join("\n")
    );
}
