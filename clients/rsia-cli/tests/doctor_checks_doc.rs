//! The doctor checklist doc must name every check the command prints
//! (spec 74: the checklist is a deliverable, and doc drift is the risk).

#![cfg(unix)]

mod support;

use rsia_protocol::ErrorCode;
use serde_json::json;
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

/// A daemon answering every method doctor consults, so the run prints the
/// full check list instead of waiting out a request timeout.
fn full_daemon(dir: &std::path::Path) -> FakeDaemon {
    let mut script = Script::new();
    script.on("daemon.health", |_, _| {
        Reply::Value(json!({"protocol_version": "1.0", "uptime_ms": 1}))
    });
    script.on("security.status", |_, _| {
        Reply::Value(json!({"engaged": false, "scope": "global"}))
    });
    script.on("credential.status", |_, _| {
        Reply::Value(json!({"entries": []}))
    });
    script.on("cron.status", |_, _| Reply::Error {
        code: ErrorCode::MethodNotFound,
        message: ErrorCode::MethodNotFound.default_message().to_string(),
    });
    script.start(dir)
}

#[tokio::test]
async fn every_printed_check_is_in_the_doc() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = full_daemon(dir.path());
    // The fake daemon's listener registered with this test's runtime, so the
    // child must run on `spawn_blocking`: a blocking `.output()` on the
    // current-thread runtime would starve the reactor and every connect would
    // time out in the accept backlog.
    let root = daemon.root();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(BIN)
            .args(["doctor", "--root", root.to_str().unwrap()])
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    // The check name is the second whitespace field of each `status name detail` line.
    let printed: Vec<&str> = text
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .collect();
    assert!(printed.contains(&"socket"), "the run must be full: {text}");

    let doc = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/doctor-checks.md"),
    )
    .unwrap();
    for name in &printed {
        assert!(
            doc.contains(&format!("`{name}`")),
            "missing check in doc: {name}"
        );
    }
}
