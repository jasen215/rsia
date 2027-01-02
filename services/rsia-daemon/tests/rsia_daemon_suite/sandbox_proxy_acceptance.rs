#![allow(dead_code, unused_imports)]
//! Acceptance evidence for the `proxy` egress target policy (spec 139.1).

use rsia_protocol::RootMode;
use std::path::PathBuf;
use std::sync::Arc;

use rsia_core::domain::WorkspaceRoot;
#[cfg(target_os = "macos")]
use rsia_core::sandbox::proxy::NetworkTarget;
use rsia_core::sandbox::{
    HostTools, NetworkEgress, NetworkOnDenied, NetworkPolicy, NoopAudit, Platform, PlatformInfo,
    ProxySession, SandboxConfig, SandboxPaths, SandboxService,
};
#[cfg(target_os = "macos")]
use rsia_daemon::sandbox_proxy::{NetworkApproval, NetworkApprover};
use rsia_daemon::sandbox_proxy::{ProxyEnv, ProxyServer, ProxyStartError};
#[cfg(target_os = "macos")]
use rsia_extension::SeamFuture;
use rsia_extension::{CallCtx, CancelToken, Limits, SandboxOutput, SandboxRequest};
use rsia_protocol::SandboxMode;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(target_os = "macos")]
use std::time::Duration;
#[cfg(target_os = "macos")]
use tokio::io::AsyncWriteExt;

fn proxy_policy(allow: &[&str], allow_local_bind: bool) -> NetworkPolicy {
    NetworkPolicy {
        allow: allow.iter().map(|entry| (*entry).to_owned()).collect(),
        deny: Vec::new(),
        on_denied: NetworkOnDenied::Deny,
        allow_local_bind,
    }
}

#[derive(Debug, Default)]
struct NoUpstream;

impl ProxyEnv for NoUpstream {
    fn var(&self, _name: &str) -> Option<String> {
        None
    }
}

#[cfg(target_os = "macos")]
fn start_without_upstream(policy: &NetworkPolicy) -> Result<ProxyServer, ProxyStartError> {
    ProxyServer::start_with_env(policy, None, Arc::new(NoUpstream))
}

#[cfg(target_os = "linux")]
fn start_without_upstream_on_socket(
    policy: &NetworkPolicy,
    socket: Option<&std::path::Path>,
) -> Result<ProxyServer, ProxyStartError> {
    ProxyServer::start_with_env(policy, socket, Arc::new(NoUpstream))
}

fn proxy_config(allow: &[&str], allow_local_bind: bool) -> SandboxConfig {
    SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(proxy_policy(allow, allow_local_bind)),
        ..SandboxConfig::default()
    }
}

struct Fixture {
    _root: tempfile::TempDir,
    workspace: PathBuf,
    service: SandboxService,
}

fn fixture(config: SandboxConfig, platform: Platform) -> Fixture {
    let root = tempfile::tempdir().expect("temp root");
    let workspace = root.path().join("workspace");
    let data = root.path().join("data");
    std::fs::create_dir_all(&workspace).expect("workspace");
    std::fs::create_dir_all(data.join("tmp")).expect("data tmp");
    std::fs::create_dir_all(data.join("run")).expect("data run");
    std::fs::write(data.join("run/daemon.sock"), b"").expect("socket placeholder");
    let service = SandboxService::new(
        config,
        SandboxPaths {
            data_root: data.clone(),
            socket: data.join("run/daemon.sock"),
        },
        PlatformInfo {
            platform,
            kernel: None,
            os: std::env::consts::OS.to_owned(),
            container: None,
        },
        Arc::new(NoopAudit),
        HostTools::default(),
    );
    Fixture {
        _root: root,
        workspace,
        service,
    }
}

impl Fixture {
    fn roots(&self) -> Vec<WorkspaceRoot> {
        vec![WorkspaceRoot {
            path: self.workspace.clone(),
            mode: RootMode::Rw,
            primary: true,
        }]
    }

    #[cfg(target_os = "macos")]
    async fn run(
        &self,
        session: &rsia_core::sandbox::SandboxSession,
        script: &str,
        args: &[&str],
        cwd: &std::path::Path,
        proxy: rsia_extension::ProxyEndpoint,
    ) -> SandboxOutput {
        let sandbox = session.sandbox.as_ref().expect("a selected backend");
        let mut argv = vec![
            "/usr/bin/perl".to_owned(),
            "-e".to_owned(),
            script.to_owned(),
        ];
        argv.extend(args.iter().map(|arg| (*arg).to_owned()));
        let limits = Limits::new(30_000, 64 * 1024);
        let cancel = CancelToken::new();
        let ctx = CallCtx::new(None, None, &limits, &cancel);
        let request = SandboxRequest::new(argv, cwd.display().to_string()).with_proxy(proxy);
        sandbox
            .execute(request, &ctx)
            .await
            .expect("sandbox execution")
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;

    #[derive(Default)]
    struct RecordingApprover {
        asks: AtomicUsize,
    }

    impl NetworkApprover for RecordingApprover {
        fn approve<'a>(&'a self, _target: &'a NetworkTarget) -> SeamFuture<'a, NetworkApproval> {
            self.asks.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                // A human would take longer than the probe's two-second
                // ceiling. The reserved probe host must never reach this.
                tokio::time::sleep(Duration::from_secs(3)).await;
                NetworkApproval::Denied
            })
        }
    }

    fn require_seatbelt() {
        let status = std::process::Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg("(version 1)(allow default)")
            .arg("true")
            .status()
            .expect("sandbox-exec is required for macOS acceptance tests");
        assert!(status.success(), "sandbox-exec cannot run");
    }

    /// Connect through the proxy and read the upstream's payload.
    const CONNECT_THROUGH_PROXY: &str = "use IO::Socket::INET; \
        my $s = IO::Socket::INET->new(PeerAddr=>'127.0.0.1',PeerPort=>$ARGV[0],Proto=>'tcp') or die $!; \
        print $s \"CONNECT 127.0.0.1:$ARGV[1] HTTP/1.1\\r\\nHost: 127.0.0.1:$ARGV[1]\\r\\n\\r\\n\"; \
        my $line = <$s>; die \"status: $line\" unless $line =~ m{^HTTP/1.1 200}; \
        my $blank = <$s>; my $payload; read($s,$payload,4); print $payload;";

    /// Exit 0 only when a direct TCP connect fails.
    const DIRECT_CONNECT_MUST_FAIL: &str = "use IO::Socket::INET; \
        IO::Socket::INET->new(PeerAddr=>'127.0.0.1',PeerPort=>$ARGV[0],Proto=>'tcp') ? exit 1 : exit 0;";

    /// Bind, listen, publish the port, and accept one connection.
    ///
    /// The client runs on the host: the profile deliberately grants no
    /// loopback egress, so a sandbox-to-self connect is exactly what the
    /// target policy must not allow.
    const LOOPBACK_ACCEPT: &str = "use IO::Socket::INET; \
        my $l = IO::Socket::INET->new(LocalAddr=>'127.0.0.1',LocalPort=>0,Proto=>'tcp',Listen=>5,ReuseAddr=>1) or exit 1; \
        $l->timeout(15); \
        open(my $f, '>', $ARGV[0]) or exit 3; print $f $l->sockport; close $f; \
        my $a = $l->accept() or exit 1; print $a 'ok';";

    async fn upstream() -> (tokio::net::TcpListener, u16) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("upstream binds");
        let port = listener.local_addr().expect("upstream addr").port();
        (listener, port)
    }

    #[tokio::test]
    async fn a_proxy_daemon_sandbox_uses_only_the_endpoint() {
        require_seatbelt();
        let proxy =
            start_without_upstream(&proxy_policy(&["127.0.0.1"], false)).expect("proxy starts");
        let endpoint = proxy.endpoint();
        let (listener, upstream_port) = upstream().await;
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("upstream accept");
            socket.write_all(b"pong").await.expect("upstream write");
        });
        let fixture = fixture(proxy_config(&["127.0.0.1"], false), Platform::MacOs);
        let session = fixture
            .service
            .prepare_with_proxy(
                &fixture.roots(),
                SandboxMode::WorkspaceWrite,
                Some(ProxySession {
                    endpoint,
                    bridge_socket: None,
                }),
            )
            .await
            .expect("the proxy probe selects seatbelt");
        assert!(
            session.sandbox.is_some(),
            "{:?} {:?} {:?}",
            session.report.selected,
            session.report.enforcement,
            session.report.attempts
        );

        let through = fixture
            .run(
                &session,
                CONNECT_THROUGH_PROXY,
                &[&endpoint.port.to_string(), &upstream_port.to_string()],
                &fixture.workspace,
                endpoint,
            )
            .await;
        assert_eq!(
            through.status,
            0,
            "{}",
            String::from_utf8_lossy(&through.stderr)
        );
        assert_eq!(through.stdout, b"pong".to_vec());

        let direct = fixture
            .run(
                &session,
                DIRECT_CONNECT_MUST_FAIL,
                &[&upstream_port.to_string()],
                &fixture.workspace,
                endpoint,
            )
            .await;
        assert_eq!(direct.status, 0, "the direct loopback connect must fail");
    }

    #[tokio::test]
    async fn the_selftest_probe_host_never_asks_an_approver() {
        require_seatbelt();
        let mut policy = proxy_policy(&[], false);
        policy.on_denied = NetworkOnDenied::Ask;
        let proxy = start_without_upstream(&policy).expect("proxy starts");
        let approver = Arc::new(RecordingApprover::default());
        proxy.install_approver(approver.clone());
        let config = SandboxConfig {
            network_egress: NetworkEgress::Proxy,
            policy: Some(policy),
            ..SandboxConfig::default()
        };
        let fixture = fixture(config, Platform::MacOs);
        let session = fixture
            .service
            .prepare_with_proxy(
                &fixture.roots(),
                SandboxMode::WorkspaceWrite,
                Some(ProxySession {
                    endpoint: proxy.endpoint(),
                    bridge_socket: None,
                }),
            )
            .await
            .expect("the proxy probe selects seatbelt");
        assert_eq!(
            session.report.selected,
            rsia_core::sandbox::SandboxBackend::Seatbelt,
            "attempts: {:?}",
            session.report.attempts
        );
        assert!(session.sandbox.is_some());
        assert_eq!(
            approver.asks.load(Ordering::SeqCst),
            0,
            "the probe host reached the approver"
        );
    }

    #[tokio::test]
    async fn two_executions_use_their_own_endpoint_over_one_report() {
        require_seatbelt();
        let first = start_without_upstream(&proxy_policy(&["127.0.0.1"], false)).expect("proxy a");
        let second = start_without_upstream(&proxy_policy(&["127.0.0.1"], false)).expect("proxy b");
        assert_ne!(first.endpoint().port, second.endpoint().port);
        let (listener, upstream_port) = upstream().await;
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("upstream accept");
            socket.write_all(b"pong").await.expect("upstream write");
        });
        let fixture = fixture(proxy_config(&["127.0.0.1"], false), Platform::MacOs);
        let session = fixture
            .service
            .prepare_with_proxy(
                &fixture.roots(),
                SandboxMode::WorkspaceWrite,
                Some(ProxySession {
                    endpoint: first.endpoint(),
                    bridge_socket: None,
                }),
            )
            .await
            .expect("one report serves both executions");
        assert!(
            session.sandbox.is_some(),
            "{:?} {:?} {:?}",
            session.report.selected,
            session.report.enforcement,
            session.report.attempts
        );

        let allowed = fixture
            .run(
                &session,
                CONNECT_THROUGH_PROXY,
                &[
                    &first.endpoint().port.to_string(),
                    &upstream_port.to_string(),
                ],
                &fixture.workspace,
                first.endpoint(),
            )
            .await;
        assert_eq!(
            allowed.status,
            0,
            "{}",
            String::from_utf8_lossy(&allowed.stderr)
        );

        let other = fixture
            .run(
                &session,
                DIRECT_CONNECT_MUST_FAIL,
                &[&first.endpoint().port.to_string()],
                &fixture.workspace,
                second.endpoint(),
            )
            .await;
        assert_eq!(
            other.status, 0,
            "the second execution must not reach the first proxy port"
        );
    }

    #[tokio::test]
    async fn allow_local_bind_controls_bind_listen_accept() {
        require_seatbelt();
        let (denied_fixture, denied_session, denied_endpoint) = bind_session(false).await;
        let denied_port = denied_fixture.workspace.join("denied-port");
        let denied_arg = denied_port.display().to_string();
        let output = denied_fixture
            .run(
                &denied_session,
                LOOPBACK_ACCEPT,
                &[&denied_arg],
                &denied_fixture.workspace,
                denied_endpoint,
            )
            .await;
        assert_ne!(
            output.status, 0,
            "bind+listen must fail when allow_local_bind is false"
        );

        let (allowed_fixture, allowed_session, allowed_endpoint) = bind_session(true).await;
        let port_file = allowed_fixture.workspace.join("allowed-port");
        let allowed_arg = port_file.display().to_string();
        let allowed_args = [allowed_arg.as_str()];
        let run = allowed_fixture.run(
            &allowed_session,
            LOOPBACK_ACCEPT,
            &allowed_args,
            &allowed_fixture.workspace,
            allowed_endpoint,
        );
        let accept = async {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
            loop {
                if let Ok(text) = std::fs::read_to_string(&port_file)
                    && let Ok(port) = text.trim().parse::<u16>()
                {
                    let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
                        .await
                        .expect("the host connects into the sandbox listener");
                    let mut payload = [0u8; 2];
                    tokio::io::AsyncReadExt::read_exact(&mut socket, &mut payload)
                        .await
                        .expect("the sandbox answers");
                    return payload;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the sandbox never published its port"
                );
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        let (output, payload) = tokio::join!(run, accept);
        assert_eq!(
            output.status,
            0,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(&payload, b"ok");
    }

    async fn bind_session(
        allow_local_bind: bool,
    ) -> (
        Fixture,
        rsia_core::sandbox::SandboxSession,
        rsia_extension::ProxyEndpoint,
    ) {
        let proxy = start_without_upstream(&proxy_policy(&["127.0.0.1"], allow_local_bind))
            .expect("proxy starts");
        let fixture = fixture(
            proxy_config(&["127.0.0.1"], allow_local_bind),
            Platform::MacOs,
        );
        let session = fixture
            .service
            .prepare_with_proxy(
                &fixture.roots(),
                SandboxMode::WorkspaceWrite,
                Some(ProxySession {
                    endpoint: proxy.endpoint(),
                    bridge_socket: None,
                }),
            )
            .await
            .expect("the proxy probe selects seatbelt");
        let endpoint = proxy.endpoint();
        (fixture, session, endpoint)
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_proxy_offers_bubblewrap_for_selftest() {
    use rsia_core::sandbox::SandboxBackend;

    let fixture = fixture(proxy_config(&["127.0.0.1"], false), Platform::Linux);
    let report = fixture.service.cheap_probe();
    assert_eq!(report.selected, SandboxBackend::None);
    assert_eq!(
        report.enforcement,
        rsia_extension::SandboxEnforcement::Unavailable
    );
    let bubblewrap = report
        .attempts
        .iter()
        .find(|attempt| attempt.backend == SandboxBackend::Bubblewrap)
        .expect("the bubblewrap attempt is recorded");
    assert_eq!(bubblewrap.detail, "selftest_pending");
}

/// End-to-end acceptance for the bridged bubblewrap path (spec 139.2 §4).
///
/// Every case runs the real supervisor: the probe, the relay, and the payload
/// are the production ones, and the only fixture is the host proxy.
#[cfg(target_os = "linux")]
mod linux {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use rsia_core::sandbox::bridge::BRIDGE_SUBCOMMAND;
    use rsia_core::sandbox::{SandboxBackend, SandboxSession};
    use rsia_extension::{Sandbox, SandboxError};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn require_bwrap() {
        let status = std::process::Command::new("/usr/bin/bwrap")
            .arg("--version")
            .output()
            .expect("bubblewrap is required for the Linux bridge acceptance tests");
        assert!(status.status.success(), "bwrap --version failed");
    }

    /// Whether this kernel lets an unprivileged process build a namespace.
    ///
    /// A restricted kernel is not a test failure: the probe must record
    /// `proxy_bridge_unavailable` there, which the unit tests already pin.
    fn userns_available() -> bool {
        std::process::Command::new("unshare")
            .args(["-Ur", "true"])
            .status()
            .is_ok_and(|status| status.success())
    }

    /// The executable that hosts `__sandbox-bridge`, when the build has one.
    fn supervisor() -> Option<PathBuf> {
        rsia_core::sandbox::bridge::locate_supervisor()
    }

    fn bridge_request(argv: &[&str], cwd: &Path, bridge_socket: Option<&Path>) -> SandboxRequest {
        let mut request = SandboxRequest::new(
            argv.iter().map(|arg| (*arg).to_owned()).collect(),
            cwd.display().to_string(),
        );
        if let Some(socket) = bridge_socket {
            request.env.push((
                "RSIA_BRIDGE_SOCKET".to_owned(),
                socket.display().to_string(),
            ));
        }
        request
    }

    /// Run one command the way `SandboxExecutor` does, minus the audit layer.
    async fn run_in(
        session: &SandboxSession,
        bridge_socket: Option<&Path>,
        argv: &[&str],
        cwd: &Path,
    ) -> SandboxOutput {
        let sandbox = session.sandbox.as_ref().expect("a selected backend");
        let request = bridge_request(argv, cwd, bridge_socket);
        let limits = Limits::new(30_000, 64 * 1024);
        let cancel = CancelToken::new();
        let ctx = CallCtx::new(None, None, &limits, &cancel);
        sandbox
            .execute(request, &ctx)
            .await
            .expect("sandbox execution")
    }

    /// Spawn one command and hand back the token that cancels it.
    fn spawn_in(
        sandbox: Arc<dyn Sandbox>,
        request: SandboxRequest,
    ) -> (
        CancelToken,
        tokio::task::JoinHandle<Result<SandboxOutput, SandboxError>>,
    ) {
        let cancel = CancelToken::new();
        let token = cancel.clone();
        let handle = tokio::spawn(async move {
            let limits = Limits::new(30_000, 64 * 1024);
            let ctx = CallCtx::new(None, None, &limits, &cancel);
            sandbox.execute(request, &ctx).await
        });
        (token, handle)
    }

    /// One HTTP origin on host loopback that answers every request with `body`.
    async fn origin(body: &'static str) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("origin binds");
        let port = listener.local_addr().expect("origin addr").port();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                // Consume the request head before answering. A server that
                // shuts down without reading resets the peer's write side, and
                // the bridge proxy's `write_all` then fails with EPIPE instead
                // of relaying a response.
                let mut head = Vec::new();
                let mut chunk = [0_u8; 512];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => head.extend_from_slice(&chunk[..read]),
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (port, task)
    }

    /// Prepare a session whose probe runs through a live bridge socket.
    async fn bridged_session(fixture: &Fixture, proxy: &ProxyServer) -> SandboxSession {
        let socket = proxy
            .socket_path()
            .expect("the acceptance proxy binds a socket")
            .to_path_buf();
        fixture
            .service
            .prepare_with_proxy(
                &fixture.roots(),
                SandboxMode::WorkspaceWrite,
                Some(ProxySession {
                    endpoint: proxy.endpoint(),
                    bridge_socket: Some(socket),
                }),
            )
            .await
            .expect("the bridge probe selects bubblewrap")
    }

    #[tokio::test]
    async fn ac1_the_bridge_has_no_route_and_no_bypass() {
        require_bwrap();
        if supervisor().is_none() || !userns_available() {
            eprintln!("skipping: no supervisor binary or unprivileged user namespaces");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("proxy")).unwrap();
        let socket = root.path().join("proxy/proxy.sock");
        let proxy =
            start_without_upstream_on_socket(&proxy_policy(&["127.0.0.1"], false), Some(&socket))
                .expect("proxy starts");
        let fixture = fixture(proxy_config(&["127.0.0.1"], false), Platform::Linux);
        let session = bridged_session(&fixture, &proxy).await;
        assert_eq!(session.report.selected, SandboxBackend::Bubblewrap);
        assert_eq!(
            session.report.bridge.as_ref().map(|bridge| bridge.ready),
            Some(true)
        );
        let socket = proxy.socket_path().map(Path::to_path_buf);

        let routes = run_in(
            &session,
            socket.as_deref(),
            &["/bin/cat", "/proc/net/route"],
            &fixture.workspace,
        )
        .await;
        assert_eq!(
            String::from_utf8_lossy(&routes.stdout).lines().count(),
            1,
            "only the header: no interface has a route"
        );

        // A raw TCP connect ignores the proxy environment, so this is the
        // direct path the namespace must not have.
        let direct = run_in(
            &session,
            socket.as_deref(),
            &[
                "/usr/bin/perl",
                "-e",
                "use IO::Socket::INET; \
                 my $c = IO::Socket::INET->new(PeerAddr=>'1.1.1.1',PeerPort=>80,Proto=>'tcp',Timeout=>2); \
                 exit($c ? 42 : 0);",
            ],
            &fixture.workspace,
        )
        .await;
        assert_eq!(
            direct.status,
            0,
            "a direct connection must fail: {}",
            String::from_utf8_lossy(&direct.stderr)
        );
    }

    #[tokio::test]
    async fn ac2_only_the_bridge_endpoint_is_reachable() {
        require_bwrap();
        if supervisor().is_none() || !userns_available() {
            eprintln!("skipping: no supervisor binary or unprivileged user namespaces");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("proxy")).unwrap();
        let socket = root.path().join("proxy/proxy.sock");
        let proxy =
            start_without_upstream_on_socket(&proxy_policy(&["127.0.0.1"], false), Some(&socket))
                .expect("proxy starts");
        let fixture = fixture(proxy_config(&["127.0.0.1"], false), Platform::Linux);
        let session = bridged_session(&fixture, &proxy).await;
        let socket = proxy.socket_path().map(Path::to_path_buf);
        let (origin_port, _origin) = origin("ok").await;

        let through = run_in(
            &session,
            socket.as_deref(),
            &[
                "/usr/bin/curl",
                "-sS",
                "--max-time",
                "5",
                &format!("http://127.0.0.1:{origin_port}/"),
            ],
            &fixture.workspace,
        )
        .await;
        assert_eq!(
            through.status,
            0,
            "{}",
            String::from_utf8_lossy(&through.stderr)
        );
        assert_eq!(through.stdout, b"ok".to_vec());

        // A loopback port the supervisor does not relay must stay unreachable
        // to a raw TCP connect. Curl would use the proxy and reach the host's
        // loopback instead, which is not the question this case asks.
        let (other_port, _other) = origin("no").await;
        let direct = run_in(
            &session,
            socket.as_deref(),
            &[
                "/usr/bin/perl",
                "-e",
                &format!(
                    "use IO::Socket::INET; \
                     my $c = IO::Socket::INET->new(PeerAddr=>'127.0.0.1',PeerPort=>{other_port},Proto=>'tcp',Timeout=>2); \
                     exit($c ? 42 : 0);"
                ),
            ],
            &fixture.workspace,
        )
        .await;
        assert_eq!(
            direct.status,
            0,
            "an unrelayed loopback port must fail: {}",
            String::from_utf8_lossy(&direct.stderr)
        );

        let denied = run_in(
            &session,
            socket.as_deref(),
            &[
                "/usr/bin/curl",
                "-f",
                "-sS",
                "--max-time",
                "5",
                "http://rsia-probe.invalid/",
            ],
            &fixture.workspace,
        )
        .await;
        assert_ne!(denied.status, 0, "an allowlist miss must be refused");
        assert!(
            String::from_utf8_lossy(&denied.stderr).contains("403"),
            "{}",
            String::from_utf8_lossy(&denied.stderr)
        );
    }

    #[tokio::test]
    async fn ac3_a_stopped_proxy_refuses_before_the_payload_runs() {
        require_bwrap();
        if supervisor().is_none() || !userns_available() {
            eprintln!("skipping: no supervisor binary or unprivileged user namespaces");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("proxy")).unwrap();
        let socket = root.path().join("proxy/proxy.sock");
        let proxy =
            start_without_upstream_on_socket(&proxy_policy(&["127.0.0.1"], false), Some(&socket))
                .expect("proxy starts");
        let endpoint = proxy.endpoint();
        proxy.shutdown();
        assert!(!proxy.is_listening());
        let fixture = fixture(proxy_config(&["127.0.0.1"], false), Platform::Linux);
        // The daemon only offers a session proxy while it is listening; a stopped
        // one becomes `None`, which the probe must refuse.
        let session = proxy.is_listening().then(|| ProxySession {
            endpoint,
            bridge_socket: socket.exists().then(|| socket.clone()),
        });
        let error = match fixture
            .service
            .prepare_with_proxy(&fixture.roots(), SandboxMode::WorkspaceWrite, session)
            .await
        {
            Ok(_) => panic!("a stopped proxy must not serve a proxy session"),
            Err(error) => error,
        };
        assert!(
            format!("{error:?}").contains("proxy_unavailable"),
            "{error:?}"
        );
        let marker = fixture.workspace.join("payload-ran");
        assert!(!marker.exists(), "the payload must not have run");
    }

    #[tokio::test]
    async fn ac4_the_payload_status_and_cancellation_cross_the_bridge() {
        require_bwrap();
        if supervisor().is_none() || !userns_available() {
            eprintln!("skipping: no supervisor binary or unprivileged user namespaces");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("proxy")).unwrap();
        let socket = root.path().join("proxy/proxy.sock");
        let proxy =
            start_without_upstream_on_socket(&proxy_policy(&["127.0.0.1"], false), Some(&socket))
                .expect("proxy starts");
        let fixture = fixture(proxy_config(&["127.0.0.1"], false), Platform::Linux);
        let session = bridged_session(&fixture, &proxy).await;
        let socket = proxy.socket_path().map(Path::to_path_buf);

        let exit = run_in(
            &session,
            socket.as_deref(),
            &["/bin/sh", "-c", "exit 7"],
            &fixture.workspace,
        )
        .await;
        assert_eq!(exit.status, 7, "the payload status must cross the bridge");

        let sandbox = Arc::clone(session.sandbox.as_ref().expect("a selected backend"));
        let request = bridge_request(&["/bin/sleep", "30"], &fixture.workspace, socket.as_deref());
        let (cancel, handle) = spawn_in(sandbox, request);
        tokio::time::sleep(Duration::from_millis(500)).await;
        cancel.cancel();
        let finished = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("cancellation must stop the execution within two seconds")
            .expect("the execution task joins");
        // The normal path is `SandboxError::Cancelled`. A payload that sees the
        // forwarded SIGTERM first can exit with a signal status before the
        // token is observed, and a cancelled execution must never report 0.
        match finished {
            Ok(output) => assert!(
                output.status != 0,
                "a cancelled execution must not report success"
            ),
            Err(SandboxError::Cancelled) => {}
            Err(error) => panic!("unexpected cancellation failure: {error:?}"),
        }
        // The supervisor exits with its payload, so neither is left behind.
        let mut left = supervisors();
        for _ in 0..20 {
            if left.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            left = supervisors();
        }
        assert!(left.is_empty(), "supervisors left behind: {left:?}");
    }

    /// Every live process whose argv still carries the supervisor subcommand.
    fn supervisors() -> Vec<i32> {
        let marker = BRIDGE_SUBCOMMAND;
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        entries
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
            .filter(|pid| *pid != std::process::id() as i32)
            .filter(|pid| {
                std::fs::read(format!("/proc/{pid}/cmdline"))
                    .is_ok_and(|argv| String::from_utf8_lossy(&argv).contains(marker))
            })
            .collect()
    }
}
