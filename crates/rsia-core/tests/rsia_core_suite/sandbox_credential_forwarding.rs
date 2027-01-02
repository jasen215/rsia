#![allow(dead_code, unused_imports)]
#![cfg(unix)]
use crate::support;

use rsia_core::sandbox::{Platform, SandboxConfig};
use rsia_protocol::SandboxMode;
use support::sandbox::{fixture_with_forwarding, run, session};

const TOKEN: &str = "rsia-test-token";

fn platform() -> Platform {
    if cfg!(target_os = "macos") {
        Platform::MacOs
    } else {
        Platform::Linux
    }
}

fn require_launcher() {
    if cfg!(target_os = "macos") {
        assert!(
            std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", "(version 1)(allow default)", "true"])
                .output()
                .is_ok(),
            "sandbox-exec is required"
        );
    } else {
        let ok = std::process::Command::new("unshare")
            .args(["-Ur", "true"])
            .status()
            .is_ok_and(|status| status.success());
        assert!(ok, "unprivileged user namespaces are required");
    }
}

fn rsia_binary() -> Option<std::path::PathBuf> {
    rsia_core::sandbox::bridge::locate_supervisor()
}

/// Feed git one credential request and print what the helper answered.
fn fill_script(git: &str) -> String {
    format!("printf 'protocol=https\\nhost=github.com\\n\\n' | {git} credential fill")
}

#[tokio::test]
async fn sandboxed_git_reads_the_host_token_through_the_helper() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let fixture = fixture_with_forwarding(platform(), SandboxConfig::default(), cli, TOKEN);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let git = support::sandbox::git_program();
    let output = run(
        &session,
        &["/bin/sh", "-c", &fill_script(&git)],
        &fixture.workspace,
    )
    .await;
    assert_eq!(
        output.status,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("username=x-access-token"), "{stdout}");
    assert!(stdout.contains(&format!("password={TOKEN}")), "{stdout}");

    let probe = run(
        &session,
        &[
            "/bin/sh",
            "-c",
            &format!(
                "printf '%s|%s' \"${{GH_TOKEN-unset}}\" \"${{GITHUB_TOKEN-unset}}\"; grep -r {TOKEN} \"$HOME\" || true"
            ),
        ],
        &fixture.workspace,
    )
    .await;
    assert_eq!(
        String::from_utf8_lossy(&probe.stdout).trim(),
        format!("{TOKEN}|unset"),
        "the host gh token must be injected as GH_TOKEN and never as GITHUB_TOKEN, \
         and must not be written into any home file"
    );
}

#[tokio::test]
async fn the_socket_is_gone_after_an_execution() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let fixture = fixture_with_forwarding(platform(), SandboxConfig::default(), cli, TOKEN);
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let git = support::sandbox::git_program();
    let first = run(
        &session,
        &["/bin/sh", "-c", &fill_script(&git)],
        &fixture.workspace,
    )
    .await;
    assert_eq!(
        first.status,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let exec_root = fixture.data.join("tmp/exec");
    assert!(
        exec_root.exists(),
        "the execution must have created the exec root"
    );
    let leftovers = std::fs::read_dir(&exec_root)
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(
        leftovers, 0,
        "the exec directory and its socket must be gone"
    );
}
