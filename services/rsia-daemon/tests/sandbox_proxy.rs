#![allow(dead_code, unused_imports)]
//! The loopback proxy refuses and forwards exactly what the policy says
//! (spec 139.1).

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use rsia_core::sandbox::proxy::{NetworkTarget, SessionProxy, format_authority};
use rsia_core::sandbox::{
    BackendPreference, NetworkOnDenied, NetworkPolicy, NoopAudit, SandboxAuditEvent,
    SandboxAuditKind, SandboxAuditSink, SandboxBackend,
};
use rsia_daemon::PermissionService;
use rsia_daemon::sandbox_proxy::{
    NetworkApproval, NetworkApprover, NetworkGrantLedger, ProxyEnv, ProxyHandle, ProxyServer,
    ProxyStartError, SandboxProxyRegistry,
};
use rsia_extension::SeamFuture;
use rsia_protocol::{CronJobId, SessionId, Timestamp};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn proxy_policy(allow: &[&str], deny: &[&str]) -> NetworkPolicy {
    NetworkPolicy {
        allow: allow.iter().map(|entry| (*entry).to_owned()).collect(),
        deny: deny.iter().map(|entry| (*entry).to_owned()).collect(),
        on_denied: NetworkOnDenied::Deny,
        allow_local_bind: false,
    }
}

fn asking_policy(allow: &[&str], deny: &[&str]) -> NetworkPolicy {
    NetworkPolicy {
        on_denied: NetworkOnDenied::Ask,
        ..proxy_policy(allow, deny)
    }
}

#[derive(Debug, Default)]
struct NoUpstream;

impl ProxyEnv for NoUpstream {
    fn var(&self, _name: &str) -> Option<String> {
        None
    }
}

fn start_without_upstream(policy: &NetworkPolicy) -> Result<ProxyServer, ProxyStartError> {
    ProxyServer::start_with_env(policy, None, Arc::new(NoUpstream))
}

fn start_without_upstream_on_socket(
    policy: &NetworkPolicy,
    socket: Option<&std::path::Path>,
) -> Result<ProxyServer, ProxyStartError> {
    ProxyServer::start_with_env(policy, socket, Arc::new(NoUpstream))
}

/// One network target of a session grant.
fn target(host: &str, port: u16) -> NetworkTarget {
    NetworkTarget {
        host: host.to_owned(),
        port,
    }
}

/// A session grant ledger over a fresh service, with the approval root it
/// belongs to (spec 342 C3).
fn ledger_fixture() -> (tempfile::TempDir, Arc<PermissionService>, SessionId) {
    let data = tempfile::tempdir().expect("a data root");
    let service = Arc::new(PermissionService::for_test(
        data.path().join("data"),
        data.path().join("projects"),
    ));
    let root = SessionId::new();
    (data, service, root)
}

/// A standalone proxy that reads and writes the session grant ledger.
fn start_with_ledger(
    policy: &NetworkPolicy,
    ledger: NetworkGrantLedger,
) -> Result<ProxyServer, ProxyStartError> {
    ProxyServer::start_with_ledger(policy, None, Arc::new(NoUpstream), Some(ledger))
}

/// A permission service for a registry test that never reads or writes a
/// network grant.
fn no_grant_permissions() -> Arc<PermissionService> {
    Arc::new(PermissionService::for_test(
        std::env::temp_dir().join("rsia-test-permissions"),
        std::env::temp_dir().join("rsia-test-projects"),
    ))
}

/// Read the whole reply one proxy handle gives for `authority`.
async fn connect_and_read_handle(handle: &ProxyHandle, authority: &str) -> String {
    let mut client =
        tokio::net::TcpStream::connect((handle.endpoint().host, handle.endpoint().port))
            .await
            .unwrap();
    client
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut body = Vec::new();
    client.read_to_end(&mut body).await.unwrap();
    String::from_utf8_lossy(&body).into_owned()
}

#[derive(Default)]
struct RecordingAudit {
    events: Mutex<Vec<SandboxAuditEvent>>,
}

impl RecordingAudit {
    fn kinds(&self) -> Vec<&'static str> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .map(|event| event.kind.as_str())
            .collect()
    }
}

impl SandboxAuditSink for RecordingAudit {
    fn record(&self, event: SandboxAuditEvent) {
        self.events.lock().unwrap().push(event);
    }
}

async fn connect_and_read(proxy: &ProxyServer, authority: &str) -> String {
    let mut client = tokio::net::TcpStream::connect((proxy.endpoint().host, proxy.endpoint().port))
        .await
        .unwrap();
    client
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut body = Vec::new();
    client.read_to_end(&mut body).await.unwrap();
    String::from_utf8_lossy(&body).into_owned()
}

#[tokio::test]
async fn connect_to_an_allowed_host_reaches_the_upstream() {
    let upstream = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = upstream.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = upstream.accept().await.unwrap();
        socket.write_all(b"pong").await.unwrap();
    });
    let policy = proxy_policy(&["127.0.0.1"], &[]);
    let proxy = start_without_upstream(&policy).unwrap();
    let mut client = tokio::net::TcpStream::connect((proxy.endpoint().host, proxy.endpoint().port))
        .await
        .unwrap();
    client
        .write_all(
            format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = [0u8; 64];
    let read = client.read(&mut response).await.unwrap();
    assert!(
        String::from_utf8_lossy(&response[..read]).starts_with("HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&response[..read])
    );
    let mut payload = [0u8; 4];
    client.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"pong");
}

#[tokio::test]
async fn connect_headers_are_not_forwarded_into_the_tunnel() {
    let upstream = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = upstream.local_addr().unwrap().port();
    let (sent, received) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut socket, _) = upstream.accept().await.unwrap();
        let mut first = [0u8; 4];
        socket.read_exact(&mut first).await.unwrap();
        let _ = sent.send(first);
    });
    let policy = proxy_policy(&["127.0.0.1"], &[]);
    let proxy = start_without_upstream(&policy).unwrap();
    let mut client = tokio::net::TcpStream::connect((proxy.endpoint().host, proxy.endpoint().port))
        .await
        .unwrap();
    client
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Connection: Keep-Alive\r\n\r\nPING"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    while !String::from_utf8_lossy(&response).contains("\r\n\r\n") {
        let mut chunk = [0u8; 64];
        let read = client.read(&mut chunk).await.unwrap();
        assert!(read > 0, "proxy closed before its response");
        response.extend_from_slice(&chunk[..read]);
    }
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    assert_eq!(
        received.await.unwrap(),
        *b"PING",
        "the CONNECT header block leaked into the tunnel"
    );
}

#[tokio::test]
async fn a_host_outside_the_allowlist_gets_403_allowlist() {
    let proxy = start_without_upstream(&proxy_policy(&["github.com"], &[])).unwrap();
    let body = connect_and_read(&proxy, "outside.example:443").await;
    assert!(body.starts_with("HTTP/1.1 403"), "{body}");
    assert!(body.contains("blocked-by-allowlist"), "{body}");
    assert_eq!(
        proxy.denials_since(Timestamp::from_millis(0))[0].host,
        "outside.example"
    );
}

#[tokio::test]
async fn the_selftest_probe_host_is_denied_without_asking() {
    let proxy = start_without_upstream(&asking_policy(&[], &[])).unwrap();
    let approver = Arc::new(FakeApprover::default());
    proxy.install_approver(approver.clone());
    let body = connect_and_read(&proxy, "rsia-probe.invalid:80").await;
    assert!(body.contains("blocked-by-denylist"), "{body}");
    assert_eq!(approver.ask_count(), 0);
}

#[tokio::test]
async fn deny_beats_allow_on_the_wire() {
    let proxy = start_without_upstream(&proxy_policy(&["github.com"], &["github.com"])).unwrap();
    let body = connect_and_read(&proxy, "github.com:443").await;
    assert!(body.contains("blocked-by-denylist"), "{body}");
}

#[tokio::test]
async fn metadata_is_403_private_even_when_exact_allowed_and_listed() {
    let proxy = start_without_upstream(&proxy_policy(&["169.254.169.254"], &[])).unwrap();
    let body = connect_and_read(&proxy, "169.254.169.254:80").await;
    assert!(body.contains("blocked-by-private-target"), "{body}");
}

#[tokio::test]
async fn an_http_absolute_uri_is_rewritten_to_origin_form() {
    let upstream = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = upstream.local_addr().unwrap().port();
    let seen = tokio::spawn(async move {
        let (mut socket, _) = upstream.accept().await.unwrap();
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            socket.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
        }
        socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        String::from_utf8(request).unwrap()
    });
    let proxy = start_without_upstream(&proxy_policy(&["127.0.0.1"], &[])).unwrap();
    let mut client = tokio::net::TcpStream::connect((proxy.endpoint().host, proxy.endpoint().port))
        .await
        .unwrap();
    client
        .write_all(
            format!("GET http://127.0.0.1:{port}/hello HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"));
    let request = seen.await.unwrap();
    assert!(request.starts_with("GET /hello HTTP/1.1\r\n"), "{request}");
}

#[tokio::test]
async fn an_https_absolute_uri_is_refused_without_mitm() {
    let proxy = start_without_upstream(&proxy_policy(&["github.com"], &[])).unwrap();
    let mut client = tokio::net::TcpStream::connect((proxy.endpoint().host, proxy.endpoint().port))
        .await
        .unwrap();
    client
        .write_all(b"GET https://github.com/ HTTP/1.1\r\nHost: github.com\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 400"));
}

#[tokio::test]
async fn a_hostile_request_line_gets_400_and_leaves_no_denial() {
    let proxy = start_without_upstream(&proxy_policy(&["github.com"], &[])).unwrap();
    let body = connect_and_read(&proxy, "evil@github.com:443").await;
    assert!(body.starts_with("HTTP/1.1 400"), "{body}");
    assert!(proxy.denials_since(Timestamp::from_millis(0)).is_empty());
}

#[tokio::test]
async fn an_overlong_request_line_gets_400() {
    let proxy = start_without_upstream(&proxy_policy(&["github.com"], &[])).unwrap();
    let mut client = tokio::net::TcpStream::connect((proxy.endpoint().host, proxy.endpoint().port))
        .await
        .unwrap();
    let mut line = b"CONNECT github.com:443 HTTP/1.1 ".to_vec();
    line.resize(9 * 1024, b'a');
    line.extend_from_slice(b"\r\n\r\n");
    client.write_all(&line).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 400"));
}

#[tokio::test]
async fn shutdown_stops_listening_and_refuses_new_connections() {
    let proxy = start_without_upstream(&proxy_policy(&["github.com"], &[])).unwrap();
    let endpoint = proxy.endpoint();
    proxy.shutdown();
    assert!(!proxy.is_listening());
    // The accept task closes the socket when it observes the shutdown; the
    // caller's `shutdown` returns first.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match tokio::net::TcpStream::connect((endpoint.host, endpoint.port)).await {
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                break;
            }
            Ok(_) => {}
            Err(error) => panic!("unexpected connect error: {error}"),
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the listener never closed"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn the_endpoint_binds_loopback_only() {
    let proxy = start_without_upstream(&proxy_policy(&[], &[])).unwrap();
    assert_eq!(
        proxy.endpoint().host,
        "127.0.0.1".parse::<IpAddr>().unwrap()
    );
    assert_ne!(proxy.endpoint().port, 0);
}

#[tokio::test]
async fn ensure_is_idempotent_and_stop_removes_the_session_proxy() {
    let audit = Arc::new(RecordingAudit::default());
    let registry = SandboxProxyRegistry::new(audit.clone(), no_grant_permissions());
    let session = SessionId::new();
    let first = registry
        .ensure(session, session, &proxy_policy(&["github.com"], &[]))
        .unwrap();
    let second = registry
        .ensure(session, session, &proxy_policy(&["github.com"], &[]))
        .unwrap();
    assert_eq!(first.endpoint(), second.endpoint());
    assert!(registry.any_listening());
    registry.stop(session);
    assert!(!registry.any_listening());
    assert!(registry.get(session).is_none());
    assert_eq!(
        audit.kinds(),
        vec!["network_proxy_started", "network_proxy_stopped"]
    );
}

#[tokio::test]
async fn two_sessions_get_different_ports() {
    let registry = SandboxProxyRegistry::new(Arc::new(NoopAudit), no_grant_permissions());
    let first_session = SessionId::new();
    let second_session = SessionId::new();
    let a = registry
        .ensure(first_session, first_session, &NetworkPolicy::default())
        .unwrap();
    let b = registry
        .ensure(second_session, second_session, &NetworkPolicy::default())
        .unwrap();
    assert_ne!(a.endpoint().port, b.endpoint().port);
    assert_eq!(a.endpoint().host, "127.0.0.1".parse::<IpAddr>().unwrap());
}

#[tokio::test]
async fn stop_all_stops_every_session_once() {
    let audit = Arc::new(RecordingAudit::default());
    let registry = SandboxProxyRegistry::new(audit.clone(), no_grant_permissions());
    let first = SessionId::new();
    let second = SessionId::new();
    registry
        .ensure(first, first, &NetworkPolicy::default())
        .unwrap();
    registry
        .ensure(second, second, &NetworkPolicy::default())
        .unwrap();
    registry.stop(first);
    registry.stop_all();
    assert!(!registry.any_listening());
    assert_eq!(
        audit.kinds(),
        vec![
            "network_proxy_started",
            "network_proxy_started",
            "network_proxy_stopped",
            "network_proxy_stopped"
        ]
    );
}

#[tokio::test]
async fn the_lifecycle_audit_carries_the_session() {
    let audit = Arc::new(RecordingAudit::default());
    let registry = SandboxProxyRegistry::new(audit.clone(), no_grant_permissions());
    let session = SessionId::new();
    registry
        .ensure(session, session, &NetworkPolicy::default())
        .unwrap();
    registry.stop(session);
    let events = audit.events.lock().unwrap();
    assert_eq!(events[0].session_id, Some(session));
    assert_eq!(events[0].turn_id, None);
    assert_eq!(events[0].kind, SandboxAuditKind::NetworkProxyStarted);
    assert_eq!(events[0].requested, BackendPreference::Auto);
    assert_eq!(events[0].selected, SandboxBackend::None);
}

struct FakeApprover {
    asks: Mutex<Vec<NetworkTarget>>,
    decisions: Mutex<std::collections::VecDeque<NetworkApproval>>,
    hold: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
}

impl Default for FakeApprover {
    fn default() -> Self {
        Self {
            asks: Mutex::new(Vec::new()),
            decisions: Mutex::new(std::collections::VecDeque::new()),
            hold: Mutex::new(None),
        }
    }
}

impl FakeApprover {
    fn with(decisions: impl IntoIterator<Item = NetworkApproval>) -> Self {
        Self {
            decisions: Mutex::new(decisions.into_iter().collect()),
            ..Self::default()
        }
    }

    fn holding(semaphore: Arc<tokio::sync::Semaphore>) -> Self {
        Self {
            hold: Mutex::new(Some(semaphore)),
            ..Self::default()
        }
    }

    fn ask_count(&self) -> usize {
        self.asks.lock().unwrap().len()
    }

    /// Every ask as `host:port`, in ask order (spec 309.3 §3.2).
    fn asked(&self) -> Vec<String> {
        self.asks
            .lock()
            .unwrap()
            .iter()
            .map(|target| format_authority(&target.host, target.port))
            .collect()
    }
}

impl NetworkApprover for FakeApprover {
    fn approve<'a>(&'a self, target: &'a NetworkTarget) -> SeamFuture<'a, NetworkApproval> {
        self.asks.lock().unwrap().push(target.clone());
        let decision = self
            .decisions
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(NetworkApproval::Unavailable);
        let hold = self.hold.lock().unwrap().clone();
        Box::pin(async move {
            if let Some(semaphore) = hold {
                let _permit = semaphore.acquire().await;
            }
            decision
        })
    }
}

async fn write_connect(proxy: &ProxyServer, authority: &str) -> tokio::net::TcpStream {
    write_connect_to(proxy.endpoint().host, proxy.endpoint().port, authority).await
}

async fn write_connect_to(host: IpAddr, port: u16, authority: &str) -> tokio::net::TcpStream {
    let mut client = tokio::net::TcpStream::connect((host, port)).await.unwrap();
    client
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    client
}

async fn wait_for_asks(approver: &FakeApprover, count: usize) {
    for _ in 0..200 {
        if approver.ask_count() >= count {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!(
        "the approver was asked {} times, wanted {count}",
        approver.ask_count()
    );
}

#[tokio::test]
async fn a_static_allow_entry_still_covers_every_port() {
    let first = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let first_port = first.local_addr().unwrap().port();
    let second = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let second_port = second.local_addr().unwrap().port();
    for listener in [first, second] {
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(b"pong").await.unwrap();
        });
    }

    // A deny-mode proxy installs no approver, so a 200 proves the static
    // entry alone released the target on both ports (spec 309.3 §3.1 D1).
    let proxy = start_without_upstream(&proxy_policy(&["127.0.0.1"], &[])).unwrap();
    for port in [first_port, second_port] {
        let body = connect_and_read(&proxy, &format!("127.0.0.1:{port}")).await;
        assert!(body.starts_with("HTTP/1.1 200"), "{port}: {body}");
        assert!(body.ends_with("pong"), "{port}: {body}");
    }
}

#[tokio::test]
async fn a_static_deny_entry_still_covers_every_port() {
    let proxy = start_without_upstream(&asking_policy(&[], &["127.0.0.1"])).unwrap();
    let approver = Arc::new(FakeApprover::default());
    proxy.install_approver(approver.clone());
    for port in [22, 443] {
        let body = connect_and_read(&proxy, &format!("127.0.0.1:{port}")).await;
        assert!(body.contains("blocked-by-denylist"), "{port}: {body}");
    }
    assert_eq!(approver.ask_count(), 0, "a deny entry never asks");
}

#[tokio::test]
async fn on_denied_deny_never_asks() {
    let proxy = start_without_upstream(&proxy_policy(&[], &[])).unwrap();
    let approver = Arc::new(FakeApprover::default());
    proxy.install_approver(approver.clone());
    let body = connect_and_read(&proxy, "192.0.2.1:9").await;
    assert!(body.starts_with("HTTP/1.1 403"), "{body}");
    assert_eq!(approver.ask_count(), 0);
}

#[tokio::test]
async fn ac1_an_asking_proxy_without_an_approver_refuses_the_connection() {
    let proxy = start_without_upstream(&asking_policy(&[], &[])).unwrap();
    let body = connect_and_read(&proxy, "192.0.2.9:9").await;
    assert!(body.starts_with("HTTP/1.1 403"), "{body}");
    assert!(body.contains("blocked-by-allowlist"), "{body}");
    assert!(!proxy.has_approver());
}

#[tokio::test]
async fn an_approved_connection_is_dialed_once_and_does_not_retry() {
    let proxy = start_without_upstream(&asking_policy(&[], &[])).unwrap();
    let approver = Arc::new(FakeApprover::with([NetworkApproval::Once]));
    proxy.install_approver(approver.clone());
    let _client = write_connect(&proxy, "192.0.2.1:9").await;
    wait_for_asks(&approver, 1).await;
    assert!(proxy.denials_since(Timestamp::from_millis(0)).is_empty());
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(approver.ask_count(), 1);
}

#[tokio::test]
async fn a_session_grant_is_not_asked_twice() {
    let (_data, service, root) = ledger_fixture();
    let proxy = start_with_ledger(
        &asking_policy(&[], &[]),
        NetworkGrantLedger::new(service, root),
    )
    .unwrap();
    let approver = Arc::new(FakeApprover::with([NetworkApproval::Session]));
    proxy.install_approver(approver.clone());
    let _first = write_connect(&proxy, "192.0.2.1:9").await;
    wait_for_asks(&approver, 1).await;
    let _second = write_connect(&proxy, "192.0.2.1:9").await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(approver.ask_count(), 1);
}

#[tokio::test]
async fn a_session_grant_lands_in_the_ledger_and_clears_with_it() {
    let (_data, service, root) = ledger_fixture();
    let proxy = start_with_ledger(
        &asking_policy(&[], &[]),
        NetworkGrantLedger::new(Arc::clone(&service), root),
    )
    .unwrap();
    let approver = Arc::new(FakeApprover::with([NetworkApproval::Session]));
    proxy.install_approver(approver.clone());
    let granted = target("192.0.2.1", 9);

    let _first = write_connect(&proxy, "192.0.2.1:9").await;
    wait_for_asks(&approver, 1).await;
    assert!(
        service.has_network_session_grant(root, &granted),
        "the s answer lands in the ledger (spec 342 AC-4)"
    );

    let _second = write_connect(&proxy, "192.0.2.1:9").await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        approver.ask_count(),
        1,
        "the ledger entry serves the next connection"
    );

    service.clear_session_grants(Some(root));
    assert!(!service.has_network_session_grant(root, &granted));
    let _third = write_connect(&proxy, "192.0.2.1:9").await;
    wait_for_asks(&approver, 2).await;
}

#[tokio::test]
async fn clearing_one_root_keeps_another_roots_network_grant() {
    let (_data, service, root) = ledger_fixture();
    let peer_root = SessionId::new();
    let granted = target("192.0.2.12", 9);
    service.add_network_session_grant(peer_root, &granted);
    let proxy = start_with_ledger(
        &asking_policy(&[], &[]),
        NetworkGrantLedger::new(Arc::clone(&service), root),
    )
    .unwrap();
    let approver = Arc::new(FakeApprover::with([NetworkApproval::Session]));
    proxy.install_approver(approver.clone());
    let _first = write_connect(&proxy, "192.0.2.12:9").await;
    wait_for_asks(&approver, 1).await;

    service.clear_session_grants(Some(root));
    assert!(
        service.has_network_session_grant(peer_root, &granted),
        "another root keeps its network grant (spec 342 AC-4)"
    );
    let _second = write_connect(&proxy, "192.0.2.12:9").await;
    wait_for_asks(&approver, 2).await;

    let peer = start_with_ledger(
        &asking_policy(&[], &[]),
        NetworkGrantLedger::new(Arc::clone(&service), peer_root),
    )
    .unwrap();
    let peer_approver = Arc::new(FakeApprover::default());
    peer.install_approver(peer_approver.clone());
    let _peer = write_connect(&peer, "192.0.2.12:9").await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        peer_approver.ask_count(),
        0,
        "the peer root's grant still serves"
    );
}

#[tokio::test]
async fn clearing_every_grant_revokes_a_network_grant() {
    let (_data, service, root) = ledger_fixture();
    let other_root = SessionId::new();
    let granted = target("192.0.2.13", 9);
    let proxy = start_with_ledger(
        &asking_policy(&[], &[]),
        NetworkGrantLedger::new(Arc::clone(&service), root),
    )
    .unwrap();
    let approver = Arc::new(FakeApprover::with([NetworkApproval::Session]));
    proxy.install_approver(approver.clone());
    let _first = write_connect(&proxy, "192.0.2.13:9").await;
    wait_for_asks(&approver, 1).await;
    service.add_network_session_grant(other_root, &granted);

    service.clear_session_grants(None);
    assert!(!service.has_network_session_grant(root, &granted));
    assert!(!service.has_network_session_grant(other_root, &granted));
    let _second = write_connect(&proxy, "192.0.2.13:9").await;
    wait_for_asks(&approver, 2).await;
}

#[tokio::test]
async fn a_denied_target_stays_denied_after_the_ledger_is_cleared() {
    let (_data, service, root) = ledger_fixture();
    let proxy = start_with_ledger(
        &asking_policy(&[], &[]),
        NetworkGrantLedger::new(Arc::clone(&service), root),
    )
    .unwrap();
    let approver = Arc::new(FakeApprover::with([NetworkApproval::Denied]));
    proxy.install_approver(approver.clone());
    let first = connect_and_read(&proxy, "192.0.2.7:22").await;
    assert!(first.contains("blocked-by-allowlist"), "{first}");
    assert_eq!(approver.ask_count(), 1);

    service.clear_session_grants(Some(root));
    let second = connect_and_read(&proxy, "192.0.2.7:22").await;
    assert!(
        second.contains("blocked-by-allowlist"),
        "the denial memory is not in the ledger (spec 342 AC-5): {second}"
    );
    assert_eq!(
        approver.ask_count(),
        1,
        "clearing the ledger does not ask again"
    );
}

#[tokio::test]
async fn the_denial_memory_wins_over_a_ledger_entry() {
    let (_data, service, root) = ledger_fixture();
    let proxy = start_with_ledger(
        &asking_policy(&[], &[]),
        NetworkGrantLedger::new(Arc::clone(&service), root),
    )
    .unwrap();
    let approver = Arc::new(FakeApprover::with([NetworkApproval::Denied]));
    proxy.install_approver(approver.clone());
    let first = connect_and_read(&proxy, "192.0.2.7:22").await;
    assert!(first.contains("blocked-by-allowlist"), "{first}");

    let denied = target("192.0.2.7", 22);
    service.add_network_session_grant(root, &denied);
    assert!(service.has_network_session_grant(root, &denied));
    let second = connect_and_read(&proxy, "192.0.2.7:22").await;
    assert!(
        second.contains("blocked-by-allowlist"),
        "the denial memory is checked before the ledger (spec 342 AC-5): {second}"
    );
    assert_eq!(approver.ask_count(), 1);
}

#[tokio::test]
async fn a_ledger_entry_does_not_skip_a_static_deny_or_a_private_target() {
    let (_data, service, root) = ledger_fixture();
    let proxy = start_with_ledger(
        &asking_policy(&[], &["denied.example.com"]),
        NetworkGrantLedger::new(Arc::clone(&service), root),
    )
    .unwrap();
    let approver = Arc::new(FakeApprover::default());
    proxy.install_approver(approver.clone());
    service.add_network_session_grant(root, &target("denied.example.com", 443));
    service.add_network_session_grant(root, &target("169.254.169.254", 80));

    let denied = connect_and_read(&proxy, "denied.example.com:443").await;
    assert!(denied.contains("blocked-by-denylist"), "{denied}");
    let metadata = connect_and_read(&proxy, "169.254.169.254:80").await;
    assert!(metadata.contains("blocked-by-private-target"), "{metadata}");
    assert_eq!(
        approver.ask_count(),
        0,
        "a ledger hit skips no decision (spec 342 AC-5)"
    );
}

#[tokio::test]
async fn a_ledger_entry_survives_a_missing_approver() {
    let (_data, service, root) = ledger_fixture();
    let proxy = start_with_ledger(
        &asking_policy(&[], &[]),
        NetworkGrantLedger::new(Arc::clone(&service), root),
    )
    .unwrap();
    let fake = Arc::new(FakeApprover::with([NetworkApproval::Session]));
    let approver: Arc<dyn NetworkApprover> = fake.clone();
    proxy.install_approver(Arc::clone(&approver));
    let first = connect_and_read(&proxy, "localhost:9").await;
    assert!(!first.contains("403"), "{first}");
    assert_eq!(fake.asked(), ["localhost:9"]);

    // The turn is over, or it was a `Never` turn: no approver is installed and
    // the handle lives on with the proxy (spec 342 AC-6).
    proxy.clear_approver(&approver);
    assert!(!proxy.has_approver());
    let second = connect_and_read(&proxy, "localhost:9").await;
    assert!(
        !second.contains("403"),
        "the ledger entry outlives the turn's approver: {second}"
    );
}

#[tokio::test]
async fn a_proxy_without_a_ledger_never_hits_a_grant() {
    let proxy = start_without_upstream(&asking_policy(&[], &[])).unwrap();
    let approver = Arc::new(FakeApprover::with([
        NetworkApproval::Session,
        NetworkApproval::Once,
    ]));
    proxy.install_approver(approver.clone());
    let _first = write_connect(&proxy, "192.0.2.9:9").await;
    wait_for_asks(&approver, 1).await;
    let _second = write_connect(&proxy, "192.0.2.9:9").await;
    wait_for_asks(&approver, 2).await;
    assert_eq!(
        approver.asked(),
        ["192.0.2.9:9", "192.0.2.9:9"],
        "a handle-less proxy remembers nothing (spec 342 C3)"
    );
}

#[tokio::test]
async fn a_new_proxy_for_the_same_session_reuses_the_session_grant() {
    let (_data, service, root) = ledger_fixture();
    let registry = SandboxProxyRegistry::new(Arc::new(NoopAudit), Arc::clone(&service));
    let session = SessionId::new();
    let first = registry
        .ensure(session, root, &asking_policy(&[], &[]))
        .unwrap();
    let grant = Arc::new(FakeApprover::with([NetworkApproval::Session]));
    let _first_guard = first.install_approver(grant.clone());
    let _client =
        write_connect_to(first.endpoint().host, first.endpoint().port, "192.0.2.6:9").await;
    wait_for_asks(&grant, 1).await;
    assert!(service.has_network_session_grant(root, &target("192.0.2.6", 9)));

    // The grant lives in the session grant ledger, not in the proxy: a new
    // proxy for the same approval root still finds it (spec 342 §4 item 3).
    registry.stop(session);
    let second = registry
        .ensure(session, root, &asking_policy(&[], &[]))
        .unwrap();
    let fresh = Arc::new(FakeApprover::default());
    let _second_guard = second.install_approver(fresh.clone());
    let _client = write_connect_to(
        second.endpoint().host,
        second.endpoint().port,
        "192.0.2.6:9",
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        fresh.ask_count(),
        0,
        "a restarted proxy reads the session grant from the ledger"
    );
}

#[tokio::test]
async fn a_session_grant_from_one_session_serves_its_root_peer() {
    let (_data, service, root) = ledger_fixture();
    let registry = SandboxProxyRegistry::new(Arc::new(NoopAudit), Arc::clone(&service));
    let first_session = SessionId::new();
    let peer_session = SessionId::new();
    let first = registry
        .ensure(first_session, root, &asking_policy(&[], &[]))
        .unwrap();
    let peer = registry
        .ensure(peer_session, root, &asking_policy(&[], &[]))
        .unwrap();
    let grant = Arc::new(FakeApprover::with([NetworkApproval::Session]));
    let _grant_guard = first.install_approver(grant.clone());
    let _client =
        write_connect_to(first.endpoint().host, first.endpoint().port, "192.0.2.30:9").await;
    wait_for_asks(&grant, 1).await;

    let peer_approver = Arc::new(FakeApprover::default());
    let _peer_guard = peer.install_approver(peer_approver.clone());
    let _peer_client =
        write_connect_to(peer.endpoint().host, peer.endpoint().port, "192.0.2.30:9").await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        peer_approver.ask_count(),
        0,
        "the approval root shares its network grant (spec 342 AC-7, D7)"
    );
}

#[tokio::test]
async fn a_session_grant_does_not_cross_roots() {
    let (_data, service, root) = ledger_fixture();
    let other_root = SessionId::new();
    let registry = SandboxProxyRegistry::new(Arc::new(NoopAudit), Arc::clone(&service));
    let first = registry
        .ensure(SessionId::new(), root, &asking_policy(&[], &[]))
        .unwrap();
    let other = registry
        .ensure(SessionId::new(), other_root, &asking_policy(&[], &[]))
        .unwrap();
    let grant = Arc::new(FakeApprover::with([NetworkApproval::Session]));
    let _grant_guard = first.install_approver(grant.clone());
    let _client =
        write_connect_to(first.endpoint().host, first.endpoint().port, "192.0.2.31:9").await;
    wait_for_asks(&grant, 1).await;
    assert!(service.has_network_session_grant(root, &target("192.0.2.31", 9)));

    let other_approver = Arc::new(FakeApprover::default());
    let _other_guard = other.install_approver(other_approver.clone());
    let _other_client =
        write_connect_to(other.endpoint().host, other.endpoint().port, "192.0.2.31:9").await;
    wait_for_asks(&other_approver, 1).await;
    assert_eq!(other_approver.asked(), ["192.0.2.31:9"]);
}

#[tokio::test]
async fn another_sessions_denial_does_not_stop_the_grant() {
    let (_data, service, root) = ledger_fixture();
    let registry = SandboxProxyRegistry::new(Arc::new(NoopAudit), Arc::clone(&service));
    let first = registry
        .ensure(SessionId::new(), root, &asking_policy(&[], &[]))
        .unwrap();
    let peer = registry
        .ensure(SessionId::new(), root, &asking_policy(&[], &[]))
        .unwrap();
    let denial = Arc::new(FakeApprover::with([NetworkApproval::Denied]));
    let _denial_guard = first.install_approver(denial.clone());
    let refused = connect_and_read_handle(&first, "192.0.2.32:9").await;
    assert!(refused.contains("blocked-by-allowlist"), "{refused}");
    assert_eq!(denial.ask_count(), 1);

    let grant = Arc::new(FakeApprover::with([NetworkApproval::Session]));
    let _grant_guard = peer.install_approver(grant.clone());
    let _client =
        write_connect_to(peer.endpoint().host, peer.endpoint().port, "192.0.2.32:9").await;
    wait_for_asks(&grant, 1).await;
    assert!(
        service.has_network_session_grant(root, &target("192.0.2.32", 9)),
        "one proxy's denial does not block another session's s (spec 342 AC-7)"
    );

    let still_refused = connect_and_read_handle(&first, "192.0.2.32:9").await;
    assert!(
        still_refused.contains("blocked-by-allowlist"),
        "{still_refused}"
    );
    assert_eq!(
        denial.ask_count(),
        1,
        "the denial memory is per proxy and wins over the ledger"
    );
}

#[tokio::test]
async fn the_cron_proxy_never_hits_a_network_grant() {
    let (_data, service, root) = ledger_fixture();
    let registry = SandboxProxyRegistry::new(Arc::new(NoopAudit), Arc::clone(&service));
    service.add_network_session_grant(root, &target("192.0.2.33", 9));
    let cron = registry
        .ensure_cron(CronJobId::new(), &asking_policy(&[], &[]))
        .unwrap();
    let approver = Arc::new(FakeApprover::default());
    let _guard = cron.install_approver(approver.clone());
    let body = connect_and_read_handle(&cron, "192.0.2.33:9").await;
    assert!(
        body.contains("403"),
        "a cron proxy carries no ledger handle (spec 342 AC-6): {body}"
    );
    assert_eq!(
        approver.ask_count(),
        1,
        "the cron proxy still asks its own question"
    );
}

#[tokio::test]
async fn a_human_denial_is_remembered_while_unavailable_is_not() {
    let proxy = start_without_upstream(&asking_policy(&["127.0.0.1"], &[])).unwrap();
    let approver = Arc::new(FakeApprover::with([NetworkApproval::Denied]));
    proxy.install_approver(approver.clone());

    let first = connect_and_read(&proxy, "192.0.2.2:9").await;
    assert!(first.contains("blocked-by-allowlist"), "{first}");
    let second = connect_and_read(&proxy, "192.0.2.2:9").await;
    assert!(second.contains("blocked-by-allowlist"), "{second}");

    let _ = connect_and_read(&proxy, "192.0.2.4:9").await;
    let _ = connect_and_read(&proxy, "192.0.2.4:9").await;

    let private = connect_and_read(&proxy, "169.254.169.254:80").await;
    assert!(private.contains("blocked-by-private-target"), "{private}");

    assert_eq!(
        approver.asked(),
        ["192.0.2.2:9", "192.0.2.4:9", "192.0.2.4:9"]
    );
}

#[tokio::test]
async fn two_concurrent_requests_for_one_host_share_one_ask() {
    let proxy = start_without_upstream(&asking_policy(&[], &[])).unwrap();
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let approver = Arc::new(FakeApprover::holding(Arc::clone(&release)));
    proxy.install_approver(approver.clone());

    let first = write_connect(&proxy, "192.0.2.3:9").await;
    let second = write_connect(&proxy, "192.0.2.3:9").await;
    wait_for_asks(&approver, 1).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(approver.ask_count(), 1);

    release.add_permits(8);
    drop(first);
    drop(second);
}

#[tokio::test]
async fn the_ninth_pending_host_is_refused_without_queueing() {
    let proxy = start_without_upstream(&asking_policy(&[], &[])).unwrap();
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let approver = Arc::new(FakeApprover::holding(Arc::clone(&release)));
    proxy.install_approver(approver.clone());

    let mut held = Vec::new();
    for index in 1..=8 {
        held.push(write_connect(&proxy, &format!("192.0.2.{index}:9")).await);
    }
    wait_for_asks(&approver, 8).await;

    let ninth = connect_and_read(&proxy, "198.51.100.9:9").await;
    assert!(ninth.contains("blocked-by-allowlist"), "{ninth}");

    release.add_permits(16);
    drop(held);
}

#[tokio::test]
async fn the_ninth_pending_target_is_refused_by_host_and_port() {
    let proxy = start_without_upstream(&asking_policy(&[], &[])).unwrap();
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let approver = Arc::new(FakeApprover::holding(Arc::clone(&release)));
    proxy.install_approver(approver.clone());

    // Eight ports of one host fill the pending table (spec 309.3 §4.7).
    let mut held = Vec::new();
    for port in 1..=8 {
        held.push(write_connect(&proxy, &format!("192.0.2.8:{port}")).await);
    }
    wait_for_asks(&approver, 8).await;

    let ninth = connect_and_read(&proxy, "192.0.2.8:9").await;
    assert!(ninth.contains("blocked-by-allowlist"), "{ninth}");
    assert_eq!(approver.ask_count(), 8);

    release.add_permits(16);
    drop(held);
}

#[tokio::test]
async fn a_session_grant_covers_only_its_own_port() {
    let (_data, service, root) = ledger_fixture();
    let proxy = start_with_ledger(
        &asking_policy(&[], &[]),
        NetworkGrantLedger::new(service, root),
    )
    .unwrap();
    let approver = Arc::new(FakeApprover::with([
        NetworkApproval::Session,
        NetworkApproval::Once,
    ]));
    proxy.install_approver(approver.clone());
    let _first = write_connect(&proxy, "192.0.2.5:443").await;
    wait_for_asks(&approver, 1).await;
    let _second = write_connect(&proxy, "192.0.2.5:443").await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        approver.ask_count(),
        1,
        "the granted target is not asked twice"
    );

    // The SSH relay reaches the same host on another port and asks again
    // (spec 309.3 §4.3/§4.4).
    let _tunnel = write_connect(&proxy, "192.0.2.5:22").await;
    wait_for_asks(&approver, 2).await;
    assert_eq!(approver.asked(), ["192.0.2.5:443", "192.0.2.5:22"]);
}

#[tokio::test]
async fn a_denied_target_is_remembered_by_host_and_port() {
    let proxy = start_without_upstream(&asking_policy(&[], &[])).unwrap();
    let approver = Arc::new(FakeApprover::with([
        NetworkApproval::Denied,
        NetworkApproval::Denied,
    ]));
    proxy.install_approver(approver.clone());

    let first = connect_and_read(&proxy, "192.0.2.7:22").await;
    assert!(first.contains("blocked-by-allowlist"), "{first}");
    let second = connect_and_read(&proxy, "192.0.2.7:22").await;
    assert!(second.contains("blocked-by-allowlist"), "{second}");
    assert_eq!(approver.ask_count(), 1, "the denied target is remembered");

    // Another port of the same host asks on its own (spec 309.3 §4.6).
    let other = connect_and_read(&proxy, "192.0.2.7:443").await;
    assert!(other.contains("blocked-by-allowlist"), "{other}");
    assert_eq!(approver.asked(), ["192.0.2.7:22", "192.0.2.7:443"]);
}

#[tokio::test]
async fn an_approver_guard_clears_only_its_own_approver() {
    let registry =
        SandboxProxyRegistry::new(Arc::new(RecordingAudit::default()), no_grant_permissions());
    let session = SessionId::new();
    let handle = registry
        .ensure(session, session, &NetworkPolicy::default())
        .unwrap();
    assert!(!handle.has_approver());
    let guard = handle.install_approver(Arc::new(FakeApprover::default()));
    assert!(handle.has_approver());
    drop(guard);
    assert!(!handle.has_approver());
}

#[tokio::test]
async fn stopping_a_session_proxy_drops_its_approver() {
    let registry =
        SandboxProxyRegistry::new(Arc::new(RecordingAudit::default()), no_grant_permissions());
    let session = SessionId::new();
    let first = registry
        .ensure(
            session,
            session,
            &NetworkPolicy {
                on_denied: NetworkOnDenied::Ask,
                ..NetworkPolicy::default()
            },
        )
        .unwrap();
    let _guard = first.install_approver(Arc::new(FakeApprover::default()));
    registry.stop(session);
    let second = registry
        .ensure(
            session,
            session,
            &NetworkPolicy {
                on_denied: NetworkOnDenied::Ask,
                ..NetworkPolicy::default()
            },
        )
        .unwrap();
    assert_ne!(first.endpoint(), second.endpoint());
    assert!(!second.has_approver());
}

#[tokio::test]
async fn the_proxy_serves_the_same_policy_over_its_unix_socket() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("proxy.sock");
    let _proxy =
        start_without_upstream_on_socket(&proxy_policy(&["github.com"], &[]), Some(&socket))
            .unwrap();
    let mut client = tokio::net::UnixStream::connect(&socket).await.unwrap();
    client
        .write_all(b"CONNECT outside.example:443 HTTP/1.1\r\nHost: outside.example\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 403"));
}

#[tokio::test]
async fn the_unix_socket_is_removed_when_the_proxy_stops() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("proxy.sock");
    let proxy = start_without_upstream_on_socket(&proxy_policy(&[], &[]), Some(&socket)).unwrap();
    assert!(socket.exists());
    proxy.shutdown();
    assert!(!socket.exists());
}

#[tokio::test]
async fn an_unbindable_socket_path_leaves_the_tcp_proxy_running() {
    let dir = tempfile::tempdir().unwrap();
    let too_long = dir.path().join("x".repeat(120));
    let proxy = start_without_upstream_on_socket(&proxy_policy(&[], &[]), Some(&too_long)).unwrap();
    assert!(proxy.socket_path().is_none());
    assert!(proxy.is_listening());
}

#[tokio::test]
async fn the_registry_exposes_the_session_socket() {
    // A session socket path is <root>/proxy/<ULID>/proxy.sock and macOS caps
    // unix socket paths at 104 bytes, so the fixture needs a short /tmp root.
    let dir = tempfile::Builder::new()
        .prefix("rsia-socket-")
        .rand_bytes(6)
        .tempdir_in("/tmp")
        .unwrap();
    let session = SessionId::new();
    let registry = SandboxProxyRegistry::new(Arc::new(NoopAudit), no_grant_permissions())
        .with_socket_root(dir.path().join("proxy"));
    let handle = registry
        .ensure(session, session, &proxy_policy(&[], &[]))
        .unwrap();
    let socket = handle.bridge_socket().expect("the session socket is bound");
    assert!(socket.exists());
    registry.stop(session);
    assert!(!socket.exists());
}

#[tokio::test]
async fn ask_mode_never_asks_about_metadata_link_local_or_silent_private_literals() {
    let proxy = start_without_upstream(&asking_policy(&[], &[])).unwrap();
    let approver = Arc::new(FakeApprover::default());
    proxy.install_approver(approver.clone());
    for authority in [
        "169.254.169.254:80",
        "169.254.1.1:80",
        "[fe80::1]:80",
        "100.64.0.1:80",
        "[fc00::1]:80",
        "0.0.0.0:80",
    ] {
        let body = connect_and_read(&proxy, authority).await;
        assert!(
            body.contains("blocked-by-private-target"),
            "{authority}: {body}"
        );
    }
    assert_eq!(approver.ask_count(), 0);
}

#[tokio::test]
async fn a_deny_entry_silences_the_private_ask() {
    let proxy = start_without_upstream(&asking_policy(&[], &["127.0.0.1"])).unwrap();
    let approver = Arc::new(FakeApprover::default());
    proxy.install_approver(approver.clone());
    let body = connect_and_read(&proxy, "127.0.0.1:9").await;
    assert!(body.contains("blocked-by-denylist"), "{body}");
    assert_eq!(approver.ask_count(), 0);
}

#[tokio::test]
async fn an_approved_loopback_connection_is_released_and_dialed() {
    let upstream = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = upstream.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut socket, _) = upstream.accept().await.unwrap();
        socket.write_all(b"pong").await.unwrap();
    });
    let proxy = start_without_upstream(&asking_policy(&[], &[])).unwrap();
    let approver = Arc::new(FakeApprover::with([NetworkApproval::Once]));
    proxy.install_approver(approver.clone());
    let body = connect_and_read(&proxy, &format!("127.0.0.1:{port}")).await;
    assert!(body.starts_with("HTTP/1.1 200"), "{body}");
    assert!(body.ends_with("pong"), "{body}");
    assert_eq!(approver.asked(), [format!("127.0.0.1:{port}")]);
}

#[tokio::test]
async fn an_approved_rfc1918_literal_is_released_to_dial() {
    let proxy = start_without_upstream(&asking_policy(&[], &[])).unwrap();
    let approver = Arc::new(FakeApprover::with([NetworkApproval::Once]));
    proxy.install_approver(approver.clone());
    // The dial to a non-local LAN address can wait on the OS route timeout;
    // this test proves the approval path released the connection, while the
    // loopback case above proves the dial itself.
    let client = write_connect(&proxy, "192.168.1.5:9").await;
    wait_for_asks(&approver, 1).await;
    assert_eq!(approver.asked(), ["192.168.1.5:9"]);
    drop(client);
}

#[tokio::test]
async fn localhost_is_asked_once_and_dialed_after_a_session_grant() {
    let (_data, service, root) = ledger_fixture();
    let proxy = start_with_ledger(
        &asking_policy(&[], &[]),
        NetworkGrantLedger::new(service, root),
    )
    .unwrap();
    let approver = Arc::new(FakeApprover::with([NetworkApproval::Session]));
    proxy.install_approver(approver.clone());
    let first = connect_and_read(&proxy, "localhost:9").await;
    let second = connect_and_read(&proxy, "localhost:9").await;
    assert!(!first.contains("403"), "{first}");
    assert!(!second.contains("403"), "{second}");
    assert_eq!(approver.asked(), ["localhost:9"]);
}

#[tokio::test]
async fn a_refused_private_target_keeps_its_reason_on_later_connections() {
    let proxy = start_without_upstream(&asking_policy(&[], &[])).unwrap();
    let approver = Arc::new(FakeApprover::with([NetworkApproval::Denied]));
    proxy.install_approver(approver.clone());
    let first = connect_and_read(&proxy, "127.0.0.1:9").await;
    assert!(first.contains("blocked-by-private-target"), "{first}");
    let second = connect_and_read(&proxy, "127.0.0.1:9").await;
    assert!(second.contains("blocked-by-private-target"), "{second}");
    assert_eq!(approver.ask_count(), 1);
    assert_eq!(
        proxy.denials_since(Timestamp::from_millis(0))[0].reason,
        "blocked-by-private-target"
    );
}

#[tokio::test]
async fn a_once_private_grant_is_not_remembered() {
    let proxy = start_without_upstream(&asking_policy(&[], &[])).unwrap();
    let approver = Arc::new(FakeApprover::with([NetworkApproval::Once]));
    proxy.install_approver(approver.clone());
    let _ = connect_and_read(&proxy, "127.0.0.1:9").await;
    let second = connect_and_read(&proxy, "127.0.0.1:9").await;
    assert!(second.contains("blocked-by-private-target"), "{second}");
    assert_eq!(approver.ask_count(), 2);
}

#[tokio::test]
async fn a_restarted_proxy_keeps_a_private_session_grant() {
    let (_data, service, root) = ledger_fixture();
    let registry = SandboxProxyRegistry::new(Arc::new(NoopAudit), Arc::clone(&service));
    let session = SessionId::new();
    let first = registry
        .ensure(session, root, &asking_policy(&[], &[]))
        .unwrap();
    let grant = Arc::new(FakeApprover::with([NetworkApproval::Session]));
    let _first_guard = first.install_approver(grant.clone());
    let _client =
        write_connect_to(first.endpoint().host, first.endpoint().port, "127.0.0.1:9").await;
    wait_for_asks(&grant, 1).await;
    assert!(service.has_network_session_grant(root, &target("127.0.0.1", 9)));

    // A private target is released by the grant alone, so the restarted proxy
    // must find the ledger entry (spec 342 AC-6).
    registry.stop(session);
    let second = registry
        .ensure(session, root, &asking_policy(&[], &[]))
        .unwrap();
    let fresh = Arc::new(FakeApprover::default());
    let _second_guard = second.install_approver(fresh.clone());
    let _client = write_connect_to(
        second.endpoint().host,
        second.endpoint().port,
        "127.0.0.1:9",
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        fresh.ask_count(),
        0,
        "the ledger entry survives a proxy restart"
    );
}
