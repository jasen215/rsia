//! `security.status` carries the startup sandbox probe to the client.

#![cfg(unix)]
// The shared fixture module is used only partly by this target.
#![allow(dead_code)]

mod support;

use serde_json::{Value, json};
use support::{call, spawn_ready, temp_root};

#[test]
fn security_status_carries_the_sandbox_report() {
    let temp = temp_root();
    let socket = temp.path().join("rsia.sock");
    let daemon = spawn_ready(temp.path(), &socket);
    let response = call(&socket, "security.status", json!({}));
    let result: Value = response.result.expect("security.status result");
    let sandbox = &result["sandbox"];
    assert!(sandbox.is_object(), "sandbox field missing: {result}");
    assert!(sandbox["requested"].is_string());
    assert!(sandbox["selected"].is_string());
    assert!(sandbox["enforcement"].is_string());
    assert!(sandbox["dimensions"]["files"].is_string());
    assert!(sandbox["fallback"].is_boolean());
    let reasons: Vec<&str> = sandbox["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert_eq!(reasons.last(), Some(&"covers_shell_only"));
    let _ = daemon;
}

#[test]
fn security_status_omits_mcp_without_an_mcp_table() {
    let temp = temp_root();
    let socket = temp.path().join("rsia.sock");
    let daemon = spawn_ready(temp.path(), &socket);
    let response = call(&socket, "security.status", json!({}));
    let result: Value = response.result.expect("security.status result");
    assert!(
        result.get("mcp").is_none(),
        "no [mcp] table means no mcp key: {result}"
    );
    let _ = daemon;
}

#[test]
fn security_status_reports_a_disabled_mcp_server() {
    let temp = temp_root();
    let config = r#"
[[mcp.servers]]
name = "srv"
command = ["/bin/sh"]
capabilities = ["mcp_connect"]
enabled = false
"#;
    std::fs::create_dir_all(temp.path()).expect("data root");
    std::fs::write(temp.path().join("config.toml"), config).expect("config.toml");
    let socket = temp.path().join("rsia.sock");
    let daemon = spawn_ready(temp.path(), &socket);
    let response = call(&socket, "security.status", json!({}));
    let result: Value = response.result.expect("security.status result");
    let mcp = result["mcp"].as_array().expect("mcp list");
    assert_eq!(mcp.len(), 1, "one configured server: {result}");
    assert_eq!(mcp[0]["name"], json!("srv"));
    assert_eq!(mcp[0]["state"], json!("disabled"));
    assert_eq!(mcp[0]["tool_count"], json!(0));
    let _ = daemon;
}
