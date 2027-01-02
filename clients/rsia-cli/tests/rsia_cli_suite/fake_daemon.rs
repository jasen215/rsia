#![allow(dead_code, unused_imports)]
//! Smoke tests for the scriptable fake daemon test harness (spec 41).

#![cfg(unix)]

use crate::support;

use std::time::Duration;

use rsia_cli::workspace::{Catalog, Profile};
use rsia_client::{Client, ConnectOptions, Transport};
use rsia_protocol::Capability;
use serde_json::json;
use support::fake_daemon::{Reply, Script};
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
async fn the_fake_daemon_records_custom_method_params() {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    script.on("echo", |request, _| {
        Reply::Value(json!({"value": request.params["value"].clone()}))
    });
    let daemon = script.start(dir.path());
    let client = Client::connect(Transport::Unix(daemon.socket()), ConnectOptions::default())
        .await
        .unwrap();
    let reply = client
        .request("echo", json!({"value": "hello"}))
        .await
        .unwrap();
    assert_eq!(reply, json!({"value": "hello"}));
    client.close().await.unwrap();

    // Every request is recorded with its exact params.
    let recorded = daemon.requests_named("echo");
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].params["value"], json!("hello"));
    assert_eq!(recorded[0].params["protocol_version"], json!("1.0"));
    daemon.stop();
}
