use rsia_core::context::canonical_json;
use rsia_core::security::{CanonicalPolicyInput, POLICY_DIGEST_PREFIX, policy_digest};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const GOLDEN: &str = include_str!("fixtures/policy_digest_golden.json");

#[test]
fn policy_digest_golden_cases_are_frozen() {
    let fixture: Value = serde_json::from_str(GOLDEN).expect("golden fixture is JSON");
    assert_eq!(
        fixture["domain_prefix"],
        Value::String(POLICY_DIGEST_PREFIX.to_owned())
    );
    let cases = fixture["cases"].as_array().expect("golden cases array");
    assert_eq!(cases.len(), 7);
    for case in cases {
        let name = case["name"].as_str().expect("case name");
        let input: CanonicalPolicyInput =
            serde_json::from_value(case["input"].clone()).expect("case input");
        let digest = policy_digest(&input).expect("case digest");
        assert_eq!(
            Value::String(digest.as_str().to_owned()),
            case["digest"],
            "digest mismatch for {name}"
        );
        let expected_json = oracle_canonical(&case["input"]);
        assert_eq!(
            Value::String(expected_json.clone()),
            case["canonical_json"],
            "canonical bytes mismatch for {name}"
        );
        let mut bytes = POLICY_DIGEST_PREFIX.as_bytes().to_vec();
        bytes.extend_from_slice(&(expected_json.len() as u64).to_le_bytes());
        bytes.extend_from_slice(expected_json.as_bytes());
        let expected_digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            Value::String(expected_digest),
            case["digest"],
            "independent digest mismatch for {name}"
        );
    }
}

fn oracle_path(raw: &str) -> String {
    let unified = raw.replace('\\', "/");
    assert!(unified.starts_with('/'), "golden paths are absolute");
    let mut segments: Vec<&str> = Vec::new();
    for segment in unified.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segments.join("/"))
    }
}

fn oracle_canonical(input: &Value) -> String {
    let mut value = input.clone();
    let roots = value["policy"]["resources"]["workspace_roots"]
        .as_array_mut()
        .expect("workspace roots");
    for root in roots.iter_mut() {
        root["path"] = json!(oracle_path(root["path"].as_str().expect("root path")));
    }
    let denied = value["policy"]["resources"]["denied_paths"]
        .as_array_mut()
        .expect("denied paths");
    for path in denied.iter_mut() {
        *path = json!(oracle_path(path.as_str().expect("denied path")));
    }
    for grant in value["grants"].as_array_mut().expect("grants") {
        if grant["resource"]["type"] == "path" {
            grant["resource"]["path"] = json!(oracle_path(
                grant["resource"]["path"].as_str().expect("grant path")
            ));
        }
        grant["constraints"]["cwd"] = json!(oracle_path(
            grant["constraints"]["cwd"].as_str().expect("grant cwd")
        ));
    }
    value["policy"]["actions"]
        .as_array_mut()
        .expect("actions")
        .sort_by_key(|action| match action.as_str() {
            Some("fs_read") => 0,
            Some("fs_write") => 1,
            Some("shell_exec") => 2,
            other => panic!("unknown action {other:?}"),
        });
    value["policy"]["resources"]["workspace_roots"]
        .as_array_mut()
        .expect("workspace roots")
        .sort_by(|left, right| {
            left["path"]
                .as_str()
                .cmp(&right["path"].as_str())
                .then_with(|| left["mode"].as_str().cmp(&right["mode"].as_str()))
                .then_with(|| left["primary"].as_bool().cmp(&right["primary"].as_bool()))
        });
    value["policy"]["resources"]["denied_paths"]
        .as_array_mut()
        .expect("denied paths")
        .sort_by(|left, right| left.as_str().cmp(&right.as_str()));
    value["grants"]
        .as_array_mut()
        .expect("grants")
        .sort_by(|left, right| left["id"].as_str().cmp(&right["id"].as_str()));
    canonical_json(&value)
}
