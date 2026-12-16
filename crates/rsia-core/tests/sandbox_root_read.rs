#![allow(dead_code, unused_imports)]
#![cfg(target_os = "macos")]
mod support;

use rsia_protocol::SandboxMode;
use support::sandbox::{fixture, program, run, session};

#[tokio::test]
async fn ac5_enforced_read_outside_every_root_is_denied() {
    if std::process::Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg("(version 1)(allow default)")
        .arg("true")
        .output()
        .is_err()
    {
        panic!("sandbox-exec is required for the AC-5 sandbox invariant");
    }
    let fixture = fixture(rsia_core::sandbox::Platform::MacOs);
    let canary = fixture.root.path().join("outside-canary.txt");
    std::fs::write(&canary, "CANARY-142").unwrap();
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let python = program("python3");
    let output = run(
        &session,
        &[
            &python,
            "-c",
            &format!("print(open({:?}).read())", canary.display().to_string()),
        ],
        &fixture.workspace,
    )
    .await;
    assert_ne!(
        output.status, 0,
        "an outside read must fail inside Enforced"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY-142"));
}
