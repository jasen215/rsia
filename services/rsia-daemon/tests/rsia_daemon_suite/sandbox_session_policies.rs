#![allow(dead_code, unused_imports)]
//! Two sessions in one process keep the proxy policy each one started with,
//! and every audit line stays attributed to the session that caused it
//! (spec 139.1, AC-2/AC-5).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_core::sandbox::proxy::SessionProxy;
use rsia_core::sandbox::{
    NetworkOnDenied, NetworkPolicy, SandboxAuditEvent, SandboxAuditKind, SandboxAuditSink,
};
use rsia_daemon::PermissionService;
use rsia_daemon::sandbox_proxy::SandboxProxyRegistry;
use rsia_protocol::{SessionId, Timestamp};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How long any single socket operation may take before the test fails.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Recording(Arc<Mutex<Vec<SandboxAuditEvent>>>);

impl SandboxAuditSink for Recording {
    fn record(&self, event: SandboxAuditEvent) {
        self.0.lock().unwrap().push(event);
    }
}

/// Open a tunnel through `proxy` and read everything the other side sends.
async fn tunnel_through(
    proxy: &rsia_daemon::sandbox_proxy::ProxyHandle,
    authority: &str,
) -> String {
    let endpoint = proxy.endpoint();
    let mut client = tokio::time::timeout(
        IO_TIMEOUT,
        tokio::net::TcpStream::connect((endpoint.host, endpoint.port)),
    )
    .await
    .expect("the proxy should accept a connection")
    .expect("the proxy should accept a connection");
    tokio::time::timeout(
        IO_TIMEOUT,
        client.write_all(
            format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
        ),
    )
    .await
    .expect("the proxy should read the CONNECT request")
    .expect("the proxy should read the CONNECT request");

    let mut response = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let read = tokio::time::timeout(IO_TIMEOUT, client.read(&mut chunk))
            .await
            .expect("the proxy should answer before the timeout")
            .expect("the proxy should answer");
        if read == 0 {
            break;
        }
        response.extend_from_slice(&chunk[..read]);
        if response.len() > 8192 {
            break;
        }
    }
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn two_sessions_keep_their_own_proxy_policy() {
    // One upstream both proxies target: only the policies differ.
    let upstream = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let echo_port = upstream.local_addr().unwrap().port();
    let echo = tokio::spawn(async move {
        let (mut socket, _) = upstream.accept().await.unwrap();
        socket.write_all(b"ok").await.unwrap();
    });

    let sink = Recording::default();
    let events = Arc::clone(&sink.0);
    let registry = SandboxProxyRegistry::new(
        Arc::new(sink),
        Arc::new(PermissionService::for_test(
            std::env::temp_dir().join("rsia-test-permissions"),
            std::env::temp_dir().join("rsia-test-projects"),
        )),
    );

    let session_a = SessionId::new();
    let session_b = SessionId::new();
    let policy_a = NetworkPolicy {
        allow: vec!["127.0.0.1".into()],
        on_denied: NetworkOnDenied::Deny,
        ..Default::default()
    };
    let policy_b = NetworkPolicy::default();

    let a = registry.ensure(session_a, session_a, &policy_a).unwrap();
    let b = registry.ensure(session_b, session_b, &policy_b).unwrap();

    let authority = format!("127.0.0.1:{echo_port}");
    let allowed = tunnel_through(&a, &authority).await;
    assert!(
        allowed.starts_with("HTTP/1.1 200"),
        "session A should be allowed: {allowed}"
    );
    assert!(
        allowed.ends_with("ok"),
        "session A should reach the upstream: {allowed}"
    );

    let denied = tunnel_through(&b, &authority).await;
    assert!(
        denied.starts_with("HTTP/1.1 403"),
        "session B should be refused: {denied}"
    );
    assert!(
        denied.contains("blocked-by-private-target"),
        "session B should report the private-target reason: {denied}"
    );

    let since = Timestamp::from_millis(0);
    assert!(
        a.denials_since(since).is_empty(),
        "session A denied nothing: {:?}",
        a.denials_since(since)
    );
    let denials = b.denials_since(since);
    assert_eq!(
        denials.len(),
        1,
        "session B denied exactly once: {denials:?}"
    );
    assert_eq!(denials[0].reason, "blocked-by-private-target");

    let started: Vec<Option<SessionId>> = events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == SandboxAuditKind::NetworkProxyStarted)
        .map(|event| event.session_id)
        .collect();
    assert!(
        started.contains(&Some(session_a)),
        "session A's start is attributed to it: {started:?}"
    );
    assert!(
        started.contains(&Some(session_b)),
        "session B's start is attributed to it: {started:?}"
    );

    echo.await.unwrap();
    registry.stop_all();
}
