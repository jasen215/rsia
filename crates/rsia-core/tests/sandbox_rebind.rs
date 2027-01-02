#![allow(dead_code, unused_imports)]
//! A rebound sandbox grows exactly the external root an approval granted
//! (spec 45.7 §3.3, AC-2).
//!
//! The daemon's unit fixture installs a sandbox double that denies every
//! command, so it can prove the card, the audit and the single execution but
//! not that the mount is actually enforced. This test uses the real backend to
//! show the contrast: the same read fails under the unrebound session and
//! succeeds once `rebind` mounts the root read-only.
#![cfg(target_os = "macos")]

#[path = "rsia_core_suite/support/mod.rs"]
mod support;

use rsia_core::permissions::ExternalRoot;
use rsia_core::sandbox::Platform;
use rsia_protocol::{PermissionRuleId, RootMode, SandboxMode};
use support::sandbox::{fixture, program, roots, run, session};

#[tokio::test]
async fn a_rebound_read_root_is_readable_and_was_denied_before() {
    if std::process::Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg("(version 1)(allow default)")
        .arg("true")
        .output()
        .is_err()
    {
        panic!("sandbox-exec is required to prove the escalated mount");
    }
    let fixture = fixture(Platform::MacOs);
    let outside = fixture.root.path().join("outside");
    std::fs::create_dir_all(&outside).expect("the external root");
    let source = outside.join("source");
    std::fs::write(&source, "PAYLOAD-45.7").expect("the external source");
    let parser = program("cat");
    let target = source.display().to_string();
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;

    let before = run(&session, &[&parser, &target], &fixture.workspace).await;
    assert_ne!(
        before.status, 0,
        "a read outside every root must fail before the rebind"
    );
    assert!(!String::from_utf8_lossy(&before.stdout).contains("PAYLOAD-45.7"));

    let external = [ExternalRoot {
        path: outside.clone(),
        mode: RootMode::Ro,
        rule_id: PermissionRuleId::new(),
    }];
    let rebound = fixture
        .service
        .rebind(
            &session,
            &roots(&fixture),
            &external,
            SandboxMode::WorkspaceWrite,
        )
        .expect("the external root rebinds");

    let after = run(&rebound, &[&parser, &target], &fixture.workspace).await;
    assert_eq!(
        after.status,
        0,
        "the rebound read root must be readable: {}",
        String::from_utf8_lossy(&after.stderr)
    );
    assert!(String::from_utf8_lossy(&after.stdout).contains("PAYLOAD-45.7"));
}
