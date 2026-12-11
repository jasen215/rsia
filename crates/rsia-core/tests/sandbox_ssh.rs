#![cfg(unix)]

mod support;

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::Path;

use rsia_core::sandbox::ssh_agent::HostSsh;
use rsia_core::sandbox::{NetworkEgress, NetworkPolicy, SandboxConfig};
use rsia_extension::ClientEnv;
use rsia_protocol::SandboxMode;
use support::proxy::ConnectProxy;
use support::sandbox::{
    fixture_with_ssh, platform, program, require_launcher, roots, rsia_binary, run_with_proxy,
    run_with_proxy_and_env,
};

fn echo_target() -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).unwrap();
        stream.write_all(&buffer).unwrap();
    });
    (address, handle)
}

fn echo_agent(path: &Path) -> std::thread::JoinHandle<()> {
    let listener = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).unwrap();
        stream.write_all(&buffer).unwrap();
    })
}

fn replying_agent(path: &Path, reply: &'static [u8]) -> std::thread::JoinHandle<()> {
    let listener = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).unwrap();
        stream.write_all(reply).unwrap();
    })
}

#[test]
fn the_proxy_relays_a_connect_tunnel_and_denies_unknown_targets() {
    let (target, target_thread) = echo_target();
    let proxy = ConnectProxy::new(Some(target), false);
    let mut client = TcpStream::connect(SocketAddr::new(proxy.endpoint.host, proxy.endpoint.port))
        .expect("connect the proxy");
    write!(
        client,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
    )
    .unwrap();
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&head).contains("200"));
    client.write_all(b"ping").unwrap();
    let mut reply = [0_u8; 4];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"ping");
    target_thread.join().unwrap();

    let denied = ConnectProxy::new(None, true);
    let mut client =
        TcpStream::connect(SocketAddr::new(denied.endpoint.host, denied.endpoint.port))
            .expect("connect the denying proxy");
    write!(
        client,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
    )
    .unwrap();
    let mut status = String::new();
    client.read_to_string(&mut status).unwrap();
    assert!(status.contains("403"), "{status}");
    assert!(
        denied
            .seen()
            .iter()
            .any(|line| line == &format!("CONNECT {target}"))
    );
}

#[tokio::test]
async fn the_sandboxed_helper_reaches_the_proxy_and_the_relay_reaches_the_agent() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let agent = root.path().join("agent.sock");
    let agent_thread = echo_agent(&agent);
    let known_hosts = root.path().join("known_hosts");
    std::fs::write(&known_hosts, b"[127.0.0.1]:22 ssh-ed25519 AAAA\n").unwrap();
    let (target, target_thread) = echo_target();
    let proxy = ConnectProxy::new(Some(target), false);
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let fixture = fixture_with_ssh(
        platform(),
        config,
        cli.clone(),
        HostSsh {
            auth_sock: Some(agent),
            known_hosts: Some(known_hosts),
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
    let python = program("python3");
    let script = format!(
        "set -e\n\
         test -f \"$HOME/known_hosts\" && echo known=present\n\
         test -S \"$SSH_AUTH_SOCK\" && echo relay=present\n\
         printf ping | '{cli}' __sandbox-connect 127.0.0.1 {port}\n\
         printf '\\n'\n\
         '{python}' -c 'import os,socket; s=socket.socket(socket.AF_UNIX); s.connect(os.environ[\"SSH_AUTH_SOCK\"]); s.sendall(b\"pong\"); print(s.recv(4).decode())'\n",
        cli = cli.display(),
        port = target.port(),
        python = python,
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
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("known=present"), "{stdout}");
    assert!(stdout.contains("relay=present"), "{stdout}");
    assert!(stdout.contains("ping"), "{stdout}");
    assert!(stdout.contains("pong"), "{stdout}");
    assert!(
        proxy
            .seen()
            .iter()
            .any(|line| line == &format!("CONNECT 127.0.0.1:{}", target.port())),
        "{:?}",
        proxy.seen()
    );
    target_thread.join().unwrap();
    agent_thread.join().unwrap();
    let exec_root = fixture.data.join("tmp/exec");
    let leftovers = std::fs::read_dir(&exec_root)
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(leftovers, 0, "the exec directory must be removed");
}

#[tokio::test]
async fn the_sandbox_relay_uses_the_session_agent_socket() {
    require_launcher();
    let Some(cli) = rsia_binary() else {
        eprintln!("skipping: rsia binary is not built");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let host_agent = root.path().join("host-agent.sock");
    let _host_thread = replying_agent(&host_agent, b"HOST");
    let client_agent = root.path().join("client-agent.sock");
    let client_thread = replying_agent(&client_agent, b"CLNT");
    let known_hosts = root.path().join("known_hosts");
    std::fs::write(&known_hosts, b"[127.0.0.1]:22 ssh-ed25519 AAAA\n").unwrap();
    let proxy = ConnectProxy::new(None, false);
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let fixture = fixture_with_ssh(
        platform(),
        config,
        cli.clone(),
        HostSsh {
            auth_sock: Some(host_agent.clone()),
            known_hosts: Some(known_hosts),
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
    let python = program("python3");
    let script = format!(
        "set -e\n\
         printf 'sock=%s\\n' \"$SSH_AUTH_SOCK\"\n\
         '{python}' -c 'import os,socket; s=socket.socket(socket.AF_UNIX); s.connect(os.environ[\"SSH_AUTH_SOCK\"]); s.sendall(b\"cnlt\"); print(s.recv(4).decode())'\n",
        python = python,
    );
    let output = run_with_proxy_and_env(
        &session,
        &["/bin/sh", "-c", &script],
        &fixture.workspace,
        &proxy.session(),
        &[],
        Some(ClientEnv {
            path: None,
            ssh_auth_sock: Some(client_agent.clone()),
        }),
    )
    .await;
    assert_eq!(
        output.status,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("CLNT"), "{stdout}");
    assert!(!stdout.contains("HOST"), "{stdout}");
    let sock = stdout
        .lines()
        .find_map(|line| line.strip_prefix("sock="))
        .unwrap_or_default();
    assert!(sock.ends_with("/.a"), "{sock}");
    assert!(
        !stdout.contains(&host_agent.display().to_string()),
        "the host socket path must never reach the child: {stdout}"
    );
    client_thread.join().unwrap();
}
