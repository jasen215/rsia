//! `security.status` carries the startup sandbox probe to the client.

#![cfg(unix)]
// The shared fixture module is used only partly by this target.
#![allow(dead_code)]

mod support;

use rsia_protocol::TurnId;
use serde_json::{Value, json};
use support::method_fixture::Fixture;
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

#[tokio::test]
async fn ac5_a_session_id_reports_the_last_frozen_posture() {
    let fixture = Fixture::new(vec![]);
    fixture
        .runtime
        .context
        .start(fixture.session, TurnId::new())
        .expect("start");
    let router = rsia_daemon::Router::from_catalog(fixture.shared(true));
    let value = router
        .dispatch(
            "security.status",
            serde_json::json!({"session_id": fixture.session.to_string()}),
            &fixture.conn(),
        )
        .await
        .expect("status");
    assert_eq!(value["posture"]["profile"], "workspace-write");
    assert_eq!(value["posture"]["sandbox"], "workspace_write");
    assert_eq!(value["posture"]["approval"], "ask");
    // Backward compatibility: the fixture installs no write authorization
    // service, so the four fields stay absent rather than reporting a default.
    for field in [
        "workspace_write",
        "workspace_write_scope",
        "workspace_write_expires_at",
        "workspace_write_reason",
    ] {
        assert!(
            value["posture"].get(field).is_none(),
            "{field} must stay absent without a service: {value}"
        );
    }
}

#[tokio::test]
async fn ac5_no_session_id_omits_posture() {
    let fixture = Fixture::new(vec![]);
    let router = rsia_daemon::Router::from_catalog(fixture.shared(true));
    let value = router
        .dispatch("security.status", serde_json::json!({}), &fixture.conn())
        .await
        .expect("status");
    assert!(value.get("posture").is_none());
}

#[tokio::test]
async fn ac5_a_session_without_a_turn_omits_posture() {
    let fixture = Fixture::new(vec![]);
    let router = rsia_daemon::Router::from_catalog(fixture.shared(true));
    let global = router
        .dispatch("security.status", serde_json::json!({}), &fixture.conn())
        .await
        .expect("status");
    let with_session = router
        .dispatch(
            "security.status",
            serde_json::json!({"session_id": fixture.session.to_string()}),
            &fixture.conn(),
        )
        .await
        .expect("status");
    assert!(with_session.get("posture").is_none());
    assert_eq!(
        with_session.get("sandbox"),
        global.get("sandbox"),
        "the probe view is not polluted by the session profile"
    );
}

#[tokio::test]
async fn ac5_an_untrusted_session_reports_its_execution_profile_and_untrusted() {
    let fixture = Fixture::new(vec![]);
    fixture.set_workspace_trust(rsia_protocol::WorkspaceTrust::Untrusted);
    fixture
        .runtime
        .context
        .start(fixture.session, TurnId::new())
        .expect("start");
    let router = rsia_daemon::Router::from_catalog(fixture.shared(true));
    let value = router
        .dispatch(
            "security.status",
            serde_json::json!({"session_id": fixture.session.to_string()}),
            &fixture.conn(),
        )
        .await
        .expect("status");
    assert_eq!(value["posture"]["profile"], "workspace-write");
    assert_eq!(value["posture"]["sandbox"], "workspace_write");
    assert_eq!(value["posture"]["trust"], "untrusted");
}
