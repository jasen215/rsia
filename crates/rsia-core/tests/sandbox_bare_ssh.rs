#![cfg(unix)]

mod support;

use rsia_core::sandbox::ssh_agent::HostSsh;
use rsia_core::sandbox::{NetworkEgress, NetworkPolicy, SandboxConfig};
use rsia_protocol::SandboxMode;
use support::proxy::ConnectProxy;
use support::sandbox::{
    Fixture, fixture_with_ssh, platform, require_launcher, roots, rsia_binary,
    run_with_proxy_and_env,
};
use support::ssh::{SshdFixture, ssh_add_path, start_empty_agent, start_sshd};

/// Prepare a workspace-write sandbox whose SSH seam uses `host_ssh`.
async fn prepare_ssh(
    cli: std::path::PathBuf,
    proxy: &ConnectProxy,
    host_ssh: HostSsh,
) -> (Fixture, rsia_core::sandbox::SandboxSession) {
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let fixture = fixture_with_ssh(platform(), config, cli, host_ssh);
    let session = fixture
        .service
        .prepare_with_proxy(
            &roots(&fixture),
            SandboxMode::WorkspaceWrite,
            Some(proxy.session()),
        )
        .await
        .expect("prepare the sandbox");
    (fixture, session)
}

/// The sshd log; a missing log is a test failure, not an absent assertion.
fn sshd_log(sshd: &SshdFixture) -> String {
    std::fs::read_to_string(&sshd.log).expect("the sshd log is readable")
}

#[tokio::test]
async fn bare_ssh_reaches_the_local_sshd_through_the_proxy() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd(root.path()) else {
        return;
    };
    let proxy = ConnectProxy::new(Some(sshd.addr), false);
    let (fixture, session) = prepare_ssh(cli, &proxy, sshd.host_ssh()).await;
    let script = format!(
        "set -e\n\
         test -x \"$HOME/.rsia/bin/ssh\" && echo wrapper=present\n\
         printf 'path=%s\\n' \"$PATH\"\n\
         ssh -p {port} {user}@127.0.0.1 'printf bare-ssh'\n",
        port = sshd.port,
        user = sshd.user,
    );
    let output = run_with_proxy_and_env(
        &session,
        &["/bin/sh", "-c", &script],
        &fixture.workspace,
        &proxy.session(),
        &[],
        Some(rsia_extension::ClientEnv {
            path: Some("/usr/bin:/bin".to_owned()),
            ssh_auth_sock: None,
        }),
    )
    .await;
    assert_eq!(
        output.status,
        0,
        "stderr: {}\nsshd: {}",
        String::from_utf8_lossy(&output.stderr),
        sshd_log(&sshd)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("wrapper=present"), "{stdout}");
    assert!(stdout.contains("bare-ssh"), "{stdout}");
    let path = stdout
        .lines()
        .find_map(|line| line.strip_prefix("path="))
        .unwrap_or_default();
    assert!(
        path.ends_with("/.rsia/bin:/usr/bin:/bin"),
        "unexpected PATH: {path}"
    );
    assert!(
        proxy
            .seen()
            .iter()
            .any(|line| line == &format!("CONNECT 127.0.0.1:{}", sshd.port)),
        "{:?}",
        proxy.seen()
    );
    let log = sshd_log(&sshd);
    assert!(log.contains("Accepted publickey"), "{log}");
}

#[tokio::test]
async fn an_absolute_ssh_binary_cannot_reach_the_sshd_directly() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd(root.path()) else {
        return;
    };
    let proxy = ConnectProxy::new(Some(sshd.addr), false);
    let (fixture, session) = prepare_ssh(cli, &proxy, sshd.host_ssh()).await;
    let script = format!(
        "# Ignore the host ssh config so the failure is the sandbox, not the image.\n\
         test -x /usr/bin/ssh || exit 77\n\
         /usr/bin/ssh -F /dev/null -p {port} {user}@127.0.0.1 true\n",
        port = sshd.port,
        user = sshd.user,
    );
    let output = run_with_proxy_and_env(
        &session,
        &["/bin/sh", "-c", &script],
        &fixture.workspace,
        &proxy.session(),
        &[],
        Some(rsia_extension::ClientEnv {
            path: Some("/usr/bin:/bin".to_owned()),
            ssh_auth_sock: None,
        }),
    )
    .await;
    if output.status == 77 {
        eprintln!("skipping: /usr/bin/ssh is missing");
        return;
    }
    assert_ne!(
        output.status,
        0,
        "the absolute ssh binary must not reach the sshd; stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let network_failure = [
        "Operation not permitted",
        "Network is unreachable",
        "Connection refused",
        "Could not resolve hostname",
    ]
    .iter()
    .any(|needle| {
        stderr
            .lines()
            .any(|line| line.contains("ssh:") && line.contains(needle))
    });
    assert!(
        network_failure,
        "expected a network or connection failure from ssh, got: {stderr}"
    );
    let log = sshd_log(&sshd);
    assert!(!log.contains("Accepted publickey"), "{log}");
}

#[tokio::test]
async fn the_remote_exit_code_is_returned_unchanged() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd(root.path()) else {
        return;
    };
    let proxy = ConnectProxy::new(Some(sshd.addr), false);
    let (fixture, session) = prepare_ssh(cli, &proxy, sshd.host_ssh()).await;
    let script = format!(
        "set +e\n\
         ssh -p {port} {user}@127.0.0.1 'exit 7'\n\
         printf 'status=%s\\n' \"$?\"\n",
        port = sshd.port,
        user = sshd.user,
    );
    let output = run_with_proxy_and_env(
        &session,
        &["/bin/sh", "-c", &script],
        &fixture.workspace,
        &proxy.session(),
        &[],
        Some(rsia_extension::ClientEnv {
            path: Some("/usr/bin:/bin".to_owned()),
            ssh_auth_sock: None,
        }),
    )
    .await;
    assert_eq!(
        output.status,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("status=7"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[tokio::test]
async fn every_forwarding_or_configuration_option_exits_125_inside_the_sandbox() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd(root.path()) else {
        return;
    };
    let proxy = ConnectProxy::new(Some(sshd.addr), false);
    let (fixture, session) = prepare_ssh(cli, &proxy, sshd.host_ssh()).await;
    // `prepare` probes the proxy once with a GET; the rejection loop must add
    // nothing to that log.
    let seen_before = proxy.seen();
    for flag in [
        "-L 1:127.0.0.1:22",
        "-R 1:127.0.0.1:22",
        "-D 1080",
        "-A",
        "-oProxyCommand=x",
        "-F /tmp/x",
        "-i /tmp/x",
        "-J jump",
        "-W 127.0.0.1:22",
    ] {
        let script = format!("ssh {flag} 127.0.0.1 true");
        let output = run_with_proxy_and_env(
            &session,
            &["/bin/sh", "-c", &script],
            &fixture.workspace,
            &proxy.session(),
            &[("PATH", "/usr/bin:/bin")],
            None,
        )
        .await;
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.status, 125, "{flag}: {combined}");
        assert!(combined.contains("rejected option="), "{flag}: {combined}");
    }
    assert_eq!(proxy.seen(), seen_before, "{:?}", proxy.seen());
    assert!(
        proxy
            .seen()
            .iter()
            .all(|line| !line.starts_with("CONNECT ")),
        "{:?}",
        proxy.seen()
    );
    let log = sshd_log(&sshd);
    assert!(!log.contains("Accepted publickey"), "{log}");
}

#[tokio::test]
async fn an_unknown_host_key_fails_closed() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd(root.path()) else {
        return;
    };
    std::fs::write(&sshd.known_hosts, b"").unwrap();
    let proxy = ConnectProxy::new(Some(sshd.addr), false);
    let (fixture, session) = prepare_ssh(cli, &proxy, sshd.host_ssh()).await;
    let script = format!(
        "ssh -p {port} {user}@127.0.0.1 true\n",
        port = sshd.port,
        user = sshd.user,
    );
    let output = run_with_proxy_and_env(
        &session,
        &["/bin/sh", "-c", &script],
        &fixture.workspace,
        &proxy.session(),
        &[("PATH", "/usr/bin:/bin")],
        None,
    )
    .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(output.status, 0, "{stderr}");
    assert!(stderr.contains("Host key verification failed"), "{stderr}");
    let log = sshd_log(&sshd);
    assert!(!log.contains("Accepted publickey"), "{log}");
    assert_eq!(std::fs::read(&sshd.known_hosts).unwrap(), b"");
}

#[tokio::test]
async fn a_denied_target_fails_without_a_direct_connection() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd(root.path()) else {
        return;
    };
    let proxy = ConnectProxy::new(None, true);
    let (fixture, session) = prepare_ssh(cli, &proxy, sshd.host_ssh()).await;
    let script = format!(
        "ssh -p {port} {user}@127.0.0.1 true\n",
        port = sshd.port,
        user = sshd.user,
    );
    let output = run_with_proxy_and_env(
        &session,
        &["/bin/sh", "-c", &script],
        &fixture.workspace,
        &proxy.session(),
        &[("PATH", "/usr/bin:/bin")],
        None,
    )
    .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(output.status, 0, "{stderr}");
    assert!(
        proxy
            .seen()
            .iter()
            .any(|line| line == &format!("CONNECT 127.0.0.1:{}", sshd.port)),
        "{:?}",
        proxy.seen()
    );
    let log = sshd_log(&sshd);
    assert!(!log.contains("Accepted publickey"), "{log}");
}

#[tokio::test]
async fn an_empty_agent_fails_with_permission_denied() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd(root.path()) else {
        return;
    };
    let Some(empty) = start_empty_agent(root.path()) else {
        return;
    };
    if let Some(ssh_add) = ssh_add_path() {
        let output = std::process::Command::new(ssh_add)
            .arg("-l")
            .env("SSH_AUTH_SOCK", &empty.socket)
            .output()
            .expect("ssh-add on the host");
        assert!(!output.status.success(), "the empty agent has identities");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(text.contains("no identities"), "{text}");
    }
    let proxy = ConnectProxy::new(Some(sshd.addr), false);
    let host_ssh = HostSsh {
        auth_sock: Some(empty.socket.clone()),
        known_hosts: Some(sshd.known_hosts.clone()),
    };
    let (fixture, session) = prepare_ssh(cli, &proxy, host_ssh).await;
    let script = format!(
        "test ! -e \"$HOME/.ssh\" && echo no-ssh-dir\n\
         ssh -p {port} {user}@127.0.0.1 true\n",
        port = sshd.port,
        user = sshd.user,
    );
    let output = run_with_proxy_and_env(
        &session,
        &["/bin/sh", "-c", &script],
        &fixture.workspace,
        &proxy.session(),
        &[("PATH", "/usr/bin:/bin")],
        None,
    )
    .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_ne!(output.status, 0, "{stderr}");
    assert!(stderr.contains("Permission denied (publickey)"), "{stderr}");
    assert!(stdout.contains("no-ssh-dir"), "{stdout}");
}

#[tokio::test]
async fn an_unreachable_agent_fails_closed() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let Some(mut sshd) = start_sshd(root.path()) else {
        return;
    };
    let proxy = ConnectProxy::new(Some(sshd.addr), false);
    let (fixture, session) = prepare_ssh(cli, &proxy, sshd.host_ssh()).await;
    sshd.stop_agent();
    let script = format!(
        "ssh -p {port} {user}@127.0.0.1 true\n",
        port = sshd.port,
        user = sshd.user,
    );
    let output = run_with_proxy_and_env(
        &session,
        &["/bin/sh", "-c", &script],
        &fixture.workspace,
        &proxy.session(),
        &[("PATH", "/usr/bin:/bin")],
        None,
    )
    .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(output.status, 0, "{stderr}");
    // The relay is a live socket at prepare and dies afterwards; OpenSSH on
    // this platform reports the dead relay as the generic publickey failure.
    // The property under test is fail-closed, not a distinct sentence.
    let agent_failure = [
        "Could not open a connection to your authentication agent",
        "Error connecting to agent",
        "Permission denied (publickey)",
    ]
    .iter()
    .any(|needle| stderr.contains(needle));
    assert!(agent_failure, "{stderr}");
    let log = sshd_log(&sshd);
    assert!(!log.contains("Accepted publickey"), "{log}");
}

#[tokio::test]
async fn without_242_the_wrapper_is_absent() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd(root.path()) else {
        return;
    };
    let proxy = ConnectProxy::new(Some(sshd.addr), false);
    let host_ssh = HostSsh {
        auth_sock: None,
        known_hosts: Some(sshd.known_hosts.clone()),
    };
    let (fixture, session) = prepare_ssh(cli, &proxy, host_ssh).await;
    let output = run_with_proxy_and_env(
        &session,
        &[
            "/bin/sh",
            "-c",
            "test ! -e \"$HOME/.rsia/bin/ssh\" && echo wrapper=absent\n\
             printf 'path=%s\\n' \"${PATH-}\"\n",
        ],
        &fixture.workspace,
        &proxy.session(),
        &[("PATH", "/usr/bin:/bin")],
        None,
    )
    .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("wrapper=absent"), "{stdout}");
    let path = stdout
        .lines()
        .find_map(|line| line.strip_prefix("path="))
        .unwrap_or_default();
    assert!(!path.contains(".rsia/bin"), "{path}");
}

#[test]
fn the_builtin_tool_count_is_unchanged() {
    assert_eq!(rsia_core::tools::wire::MAX_BUILTIN_TOOLS, 18);
}
