#![allow(dead_code, unused_imports)]
//! Smoke tests for the scriptable fake daemon test harness (spec 41).

#![cfg(unix)]

mod support;

use std::time::Duration;

use rsia_cli::workspace::{Catalog, Profile};
use rsia_client::{Client, ConnectOptions, Transport};
use rsia_protocol::{Capability, WriteAuthorizationLifetime, WriteAuthorizationOutcome};
use serde_json::json;
use support::fake_daemon::{
    Reply, Script, forbid_write_authorization, on_write_authorization, write_authorization_view,
};
use support::write_catalog;

#[tokio::test]
async fn the_fake_daemon_answers_the_handshake() {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    script.on("status", |_, _| Reply::Value(json!({"ok": true})));
    let daemon = script.start(dir.path());
    let client = Client::connect(
        Transport::Unix(daemon.socket()),
        ConnectOptions {
            accepts: vec![Capability::Approval],
            ..ConnectOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(daemon.client_accepts(), vec![Capability::Approval]);
    assert_eq!(
        client.request("status", json!({})).await.unwrap(),
        json!({"ok": true})
    );
    client.close().await.unwrap();
    daemon.stop();
}

#[tokio::test]
async fn close_after_reply_accepts_a_second_connection() {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    script.on("status", |_, conn| {
        conn.close_after_reply();
        Reply::Value(json!({"ok": true}))
    });
    let daemon = script.start(dir.path());

    let first = Client::connect(Transport::Unix(daemon.socket()), ConnectOptions::default())
        .await
        .unwrap();
    assert_eq!(
        first.request("status", json!({})).await.unwrap(),
        json!({"ok": true})
    );
    // The daemon closed the connection after the reply; let the close land.
    tokio::time::sleep(Duration::from_millis(50)).await;
    first.close().await.unwrap();

    // A second connection is accepted by the still-running listener.
    let second = Client::connect(Transport::Unix(daemon.socket()), ConnectOptions::default())
        .await
        .unwrap();
    assert_eq!(
        second.request("status", json!({})).await.unwrap(),
        json!({"ok": true})
    );
    second.close().await.unwrap();
    daemon.stop();
}

#[test]
fn write_catalog_is_readable_by_catalog_and_profile() {
    let dir = tempfile::tempdir().unwrap();
    let (agent_id, workspace_id) = write_catalog(dir.path());

    let catalog = Catalog::load(dir.path()).expect("catalog");
    let entry = catalog.get(workspace_id.clone()).expect("workspace");
    assert_eq!(entry.roots.len(), 1);
    assert!(entry.roots[0].primary);

    let profile = Profile::load(dir.path(), None).expect("profile");
    assert_eq!(profile.agent_id, Some(agent_id));
    assert_eq!(profile.default_workspace_id, Some(workspace_id));
}

#[tokio::test]
async fn the_fake_daemon_answers_write_authorization_by_action() {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    on_write_authorization(
        &mut script,
        write_authorization_view(
            WriteAuthorizationOutcome::Authorized,
            Some(WriteAuthorizationLifetime::Workspace),
            Some(1_793_836_800),
            None,
        ),
        write_authorization_view(
            WriteAuthorizationOutcome::NotConfigured,
            None,
            None,
            Some("no grant"),
        ),
        write_authorization_view(
            WriteAuthorizationOutcome::Revoked,
            None,
            None,
            Some("revoked"),
        ),
    );
    let daemon = script.start(dir.path());
    let client = Client::connect(Transport::Unix(daemon.socket()), ConnectOptions::default())
        .await
        .unwrap();
    let granted = client
        .request(
            "workspace.write_authorization",
            json!({"action": "grant", "handle": "proj"}),
        )
        .await
        .unwrap();
    assert_eq!(granted["workspace_write"], json!("authorized"));
    assert_eq!(granted["expires_at"], json!(1_793_836_800));
    let status = client
        .request(
            "workspace.write_authorization",
            json!({"action": "status", "handle": "proj"}),
        )
        .await
        .unwrap();
    assert_eq!(status["workspace_write"], json!("not_configured"));
    assert_eq!(status["reason"], json!("no grant"));
    client.close().await.unwrap();

    // Every request is recorded with its exact params.
    let recorded = daemon.requests_named("workspace.write_authorization");
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].params["action"], json!("grant"));
    assert_eq!(recorded[1].params["handle"], json!("proj"));
    daemon.stop();
}

#[tokio::test]
async fn the_fake_daemon_can_forbid_write_authorization() {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    forbid_write_authorization(&mut script);
    let daemon = script.start(dir.path());
    let client = Client::connect(Transport::Unix(daemon.socket()), ConnectOptions::default())
        .await
        .unwrap();
    let error = client
        .request(
            "workspace.write_authorization",
            json!({"action": "status", "handle": "proj"}),
        )
        .await
        .expect_err("forbidden");
    assert!(error.to_string().contains("local-operator only"), "{error}");
    client.close().await.unwrap();
    daemon.stop();
}
