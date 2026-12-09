#![cfg(unix)]

mod support;

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Output;

use rsia_core::sandbox::ssh_agent::HostSsh;
use rsia_core::sandbox::{NetworkEgress, NetworkPolicy, SandboxConfig};
use rsia_protocol::SandboxMode;
use support::proxy::ConnectProxy;
use support::sandbox::{
    executable, fixture_with_ssh, git_program, host_git, init_git_repository, platform, program,
    require_launcher, roots, rsia_binary, run, run_with_proxy, session,
};
use support::ssh::{SshdFixture, start_sshd};

fn git(args: &[&str], cwd: &Path) -> Output {
    let mut command = std::process::Command::new(git_program());
    command
        .args(args)
        .current_dir(cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    command
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_SSH")
        .env_remove("GIT_SSH_COMMAND")
        .env_remove("SSH_AUTH_SOCK")
        .output()
        .expect("run git")
}

fn git_ok(args: &[&str], cwd: &Path) {
    let output = git(args, cwd);
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn init_repos(root: &Path, sshd: &SshdFixture) -> (PathBuf, PathBuf) {
    let host = root.join("host");
    let seed = root.join("seed");
    std::fs::create_dir_all(&host).unwrap();
    git_ok(&["init"], &host);
    git_ok(&["symbolic-ref", "HEAD", "refs/heads/main"], &host);
    std::fs::write(host.join("README.md"), "seed\n").unwrap();
    git_ok(&["config", "user.name", "Host"], &host);
    git_ok(&["config", "user.email", "host@example.invalid"], &host);
    git_ok(&["add", "."], &host);
    git_ok(&["commit", "-m", "seed"], &host);
    git_ok(&["init", "--bare", seed.to_str().expect("seed path")], root);
    git_ok(
        &["remote", "add", "seed", seed.to_str().expect("seed path")],
        &host,
    );
    git_ok(&["push", "seed", "main"], &host);
    git_ok(&["symbolic-ref", "HEAD", "refs/heads/main"], &seed);
    if sshd.created_account {
        let status = std::process::Command::new("chown")
            .args(["-R", &sshd.user])
            .arg(&seed)
            .status()
            .expect("chown the seed repository");
        assert!(status.success(), "chown the seed repository");
    }
    (host, seed)
}

#[tokio::test]
async fn git_fetch_and_push_reach_the_ssh_remote_through_the_proxy() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd(root.path()) else {
        return;
    };
    let (_, seed) = init_repos(root.path(), &sshd);
    let proxy = ConnectProxy::new(Some(sshd.addr), false);
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let fixture = fixture_with_ssh(platform(), config, cli.clone(), sshd.host_ssh());
    let session = fixture
        .service
        .prepare_with_proxy(
            &roots(&fixture),
            SandboxMode::WorkspaceWrite,
            Some(proxy.session()),
        )
        .await
        .expect("prepare the sandbox");
    let git_bin = git_program();
    let script = format!(
        "set -e\n\
         printf '[url \"ssh://{user}@127.0.0.1:{port}\"]\\n\\tinsteadOf = rsia-ssh://\\n[safe]\\n\\tdirectory = *\\n' >> \"$HOME/.gitconfig\"\n\
         '{git}' init\n\
         '{git}' config user.name 'Sandbox User'\n\
         '{git}' config user.email 'sandbox@example.invalid'\n\
         '{git}' remote add origin rsia-ssh://{seed}\n\
         '{git}' fetch origin\n\
         '{git}' checkout -b main origin/main\n\
         printf 'sandbox\\n' > pushed.txt\n\
         '{git}' add pushed.txt\n\
         '{git}' commit -m 'sandbox commit'\n\
         '{git}' push origin main\n\
         '{git}' log -1 --format=%s\n\
         '{git}' fetch origin\n\
         printf 'fetch=ok\\n'\n",
        port = sshd.port,
        user = sshd.user,
        seed = seed.display(),
        git = git_bin,
    );
    let output = run_with_proxy(
        &session,
        &["/bin/sh", "-c", &script],
        &fixture.workspace,
        &proxy.session(),
    )
    .await;
    assert_eq!(
        output.status,
        0,
        "stderr: {}\nsshd: {}",
        String::from_utf8_lossy(&output.stderr),
        std::fs::read_to_string(&sshd.log).unwrap_or_default()
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("sandbox commit"), "{stdout}");
    assert!(stdout.contains("fetch=ok"), "{stdout}");
    let log = git(&["log", "-1", "--format=%s", "main"], &seed);
    assert_eq!(
        String::from_utf8_lossy(&log.stdout).trim(),
        "sandbox commit"
    );
    assert!(
        proxy
            .seen()
            .iter()
            .any(|line| line == &format!("CONNECT 127.0.0.1:{}", sshd.port)),
        "{:?}",
        proxy.seen()
    );
}

#[tokio::test]
async fn ssh_stays_disabled_without_a_proxied_workspace_write() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let agent = root.path().join("agent.sock");
    let _agent = UnixListener::bind(&agent).unwrap();
    let known_hosts = root.path().join("known_hosts");
    std::fs::write(&known_hosts, b"[127.0.0.1]:22 ssh-ed25519 AAAA\n").unwrap();
    let config = SandboxConfig {
        network_egress: NetworkEgress::Deny,
        ..SandboxConfig::default()
    };
    let fixture = fixture_with_ssh(
        platform(),
        config,
        cli,
        HostSsh {
            auth_sock: Some(agent),
            known_hosts: Some(known_hosts),
        },
    );
    let session = session(&fixture, SandboxMode::WorkspaceWrite).await;
    let git = git_program();
    let script = format!(
        "set -e\n\
         if env | grep -q '^SSH_AUTH_SOCK='; then exit 1; fi\n\
         test \"$('{git}' config --get core.sshCommand)\" = false\n\
         printf 'disabled=ok\\n'\n"
    );
    let output = run(&session, &["/bin/sh", "-c", &script], &fixture.workspace).await;
    assert_eq!(
        output.status,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("disabled=ok"));
}

#[tokio::test]
async fn the_relay_serializes_concurrent_agent_clients_without_dropping_any() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let agent = root.path().join("agent.sock");
    let agent_thread = echo_agent_many(&agent, 32);
    let known_hosts = root.path().join("known_hosts");
    std::fs::write(&known_hosts, b"[127.0.0.1]:22 ssh-ed25519 AAAA\n").unwrap();
    let proxy = ConnectProxy::new(None, true);
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let fixture = fixture_with_ssh(
        platform(),
        config,
        cli,
        HostSsh {
            auth_sock: Some(agent),
            known_hosts: Some(known_hosts),
        },
    );
    std::fs::write(
        fixture.workspace.join("agent_clients.py"),
        r#"import concurrent.futures, os, socket

def exchange(index):
    client = socket.socket(socket.AF_UNIX)
    client.connect(os.environ["SSH_AUTH_SOCK"])
    payload = f"{index:04d}".encode()
    client.sendall(payload)
    reply = client.recv(4)
    client.close()
    return reply

with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
    replies = list(pool.map(exchange, range(32)))
assert len(set(replies)) == 32, replies
print("concurrent=ok")
"#,
    )
    .unwrap();
    let session = fixture
        .service
        .prepare_with_proxy(
            &roots(&fixture),
            SandboxMode::WorkspaceWrite,
            Some(proxy.session()),
        )
        .await
        .expect("prepare the sandbox");
    let python = program("python3");
    let output = run_with_proxy(
        &session,
        &[python.as_str(), "agent_clients.py"],
        &fixture.workspace,
        &proxy.session(),
    )
    .await;
    assert_eq!(
        output.status,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("concurrent=ok"));
    agent_thread.join().unwrap();
}

fn echo_agent_many(path: &Path, count: usize) -> std::thread::JoinHandle<()> {
    let listener = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        let mut handles = Vec::new();
        for _ in 0..count {
            let (mut stream, _) = listener.accept().unwrap();
            handles.push(std::thread::spawn(move || {
                let mut buffer = [0_u8; 4];
                stream.read_exact(&mut buffer).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(10));
                stream.write_all(&buffer).unwrap();
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
    })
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
    let (_, seed) = init_repos(root.path(), &sshd);
    let proxy = ConnectProxy::new(None, true);
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let fixture = fixture_with_ssh(platform(), config, cli, sshd.host_ssh());
    let session = fixture
        .service
        .prepare_with_proxy(
            &roots(&fixture),
            SandboxMode::WorkspaceWrite,
            Some(proxy.session()),
        )
        .await
        .expect("prepare the sandbox");
    let git = git_program();
    let url = format!(
        "ssh://{}@127.0.0.1:{}{}",
        sshd.user,
        sshd.port,
        seed.display()
    );
    let output = run_with_proxy(
        &session,
        &[git.as_str(), "ls-remote", &url],
        &fixture.workspace,
        &proxy.session(),
    )
    .await;
    assert_ne!(output.status, 0, "the denied target must fail");
    assert!(
        proxy
            .seen()
            .iter()
            .any(|line| line == &format!("CONNECT 127.0.0.1:{}", sshd.port)),
        "{:?}",
        proxy.seen()
    );
    let log = std::fs::read_to_string(&sshd.log).unwrap_or_default();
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
    let (_, seed) = init_repos(root.path(), &sshd);
    let empty = root.path().join("empty-known_hosts");
    std::fs::write(&empty, b"").unwrap();
    let proxy = ConnectProxy::new(Some(sshd.addr), false);
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let fixture = fixture_with_ssh(
        platform(),
        config,
        cli,
        HostSsh {
            auth_sock: Some(sshd.agent_sock.clone()),
            known_hosts: Some(empty.clone()),
        },
    );
    let session = fixture
        .service
        .prepare_with_proxy(
            &roots(&fixture),
            SandboxMode::WorkspaceWrite,
            Some(proxy.session()),
        )
        .await
        .expect("prepare the sandbox");
    let git = git_program();
    let url = format!(
        "ssh://{}@127.0.0.1:{}{}",
        sshd.user,
        sshd.port,
        seed.display()
    );
    let output = run_with_proxy(
        &session,
        &[git.as_str(), "ls-remote", &url],
        &fixture.workspace,
        &proxy.session(),
    )
    .await;
    assert_ne!(output.status, 0, "an unknown host key must fail");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Host key verification failed"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let log = std::fs::read_to_string(&sshd.log).unwrap_or_default();
    assert!(!log.contains("Accepted publickey"), "{log}");
    assert_eq!(std::fs::metadata(&empty).expect("known_hosts").len(), 0);
}

#[tokio::test]
async fn the_repository_ssh_command_cannot_override_the_block() {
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
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let fixture = fixture_with_ssh(platform(), config, cli, sshd.host_ssh());
    let marker = fixture.workspace.join("marker.sh");
    executable(
        &marker,
        &format!("touch {:?}", fixture.workspace.join("marker-ran")),
    );
    init_git_repository(&fixture.workspace, &[]);
    host_git(
        &fixture.workspace,
        &[
            "config",
            "core.sshCommand",
            marker.to_str().expect("marker"),
        ],
    );
    let session = fixture
        .service
        .prepare_with_proxy(
            &roots(&fixture),
            SandboxMode::WorkspaceWrite,
            Some(proxy.session()),
        )
        .await
        .expect("prepare the sandbox");
    let git = git_program();
    let configured = run_with_proxy(
        &session,
        &[git.as_str(), "config", "--get", "core.sshCommand"],
        &fixture.workspace,
        &proxy.session(),
    )
    .await;
    assert_eq!(configured.status, 0);
    let configured = String::from_utf8_lossy(&configured.stdout);
    assert!(configured.contains("__sandbox-connect"), "{configured}");
    assert!(!configured.contains("marker.sh"), "{configured}");
    let url = format!("ssh://{}@127.0.0.1:{}/does-not-exist", sshd.user, sshd.port);
    let output = run_with_proxy(
        &session,
        &[git.as_str(), "ls-remote", &url],
        &fixture.workspace,
        &proxy.session(),
    )
    .await;
    assert_ne!(output.status, 0);
    assert!(
        !fixture.workspace.join("marker-ran").exists(),
        "the repository core.sshCommand must not run"
    );
}

#[tokio::test]
async fn no_host_agent_fails_before_connecting() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let Some(sshd) = start_sshd(root.path()) else {
        return;
    };
    let (_, seed) = init_repos(root.path(), &sshd);
    let proxy = ConnectProxy::new(Some(sshd.addr), false);
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let fixture = fixture_with_ssh(
        platform(),
        config,
        cli,
        HostSsh {
            auth_sock: None,
            known_hosts: Some(sshd.known_hosts.clone()),
        },
    );
    let session = fixture
        .service
        .prepare_with_proxy(
            &roots(&fixture),
            SandboxMode::WorkspaceWrite,
            Some(proxy.session()),
        )
        .await
        .expect("prepare the sandbox");
    let git = git_program();
    let url = format!(
        "ssh://{}@127.0.0.1:{}{}",
        sshd.user,
        sshd.port,
        seed.display()
    );
    let output = run_with_proxy(
        &session,
        &[git.as_str(), "ls-remote", &url],
        &fixture.workspace,
        &proxy.session(),
    )
    .await;
    assert_ne!(output.status, 0, "a missing host agent must fail");
    let configured = run_with_proxy(
        &session,
        &[git.as_str(), "config", "--get", "core.sshCommand"],
        &fixture.workspace,
        &proxy.session(),
    )
    .await;
    assert_eq!(String::from_utf8_lossy(&configured.stdout).trim(), "false");
    assert!(
        !proxy.seen().iter().any(|line| line.starts_with("CONNECT ")),
        "{:?}",
        proxy.seen()
    );
    let log = std::fs::read_to_string(&sshd.log).unwrap_or_default();
    assert!(!log.contains("Accepted publickey"), "{log}");
}

#[test]
fn the_builtin_tool_count_is_unchanged() {
    assert_eq!(rsia_core::tools::wire::MAX_BUILTIN_TOOLS, 18);
}
