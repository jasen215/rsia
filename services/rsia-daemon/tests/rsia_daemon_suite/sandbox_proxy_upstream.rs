#![allow(dead_code, unused_imports)]
//! The session proxy reaches the target through the daemon environment's
//! upstream proxy, and fails closed when it cannot (spec 139.3).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rsia_core::sandbox::proxy::SessionProxy;
use rsia_core::sandbox::{NetworkOnDenied, NetworkPolicy};
use rsia_daemon::sandbox_proxy::{ProxyEnv, ProxyServer};
use rsia_protocol::Timestamp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

struct TestEnv(BTreeMap<String, String>);

impl TestEnv {
    fn new(pairs: &[(&str, &str)]) -> Arc<Self> {
        Arc::new(Self(
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
        ))
    }
}

impl ProxyEnv for TestEnv {
    fn var(&self, name: &str) -> Option<String> {
        self.0.get(name).cloned()
    }
}

fn policy(allow: &[&str]) -> NetworkPolicy {
    NetworkPolicy {
        allow: allow.iter().map(|entry| (*entry).to_owned()).collect(),
        deny: Vec::new(),
        on_denied: NetworkOnDenied::Deny,
        allow_local_bind: false,
    }
}

fn start(policy: &NetworkPolicy, env: Arc<dyn ProxyEnv>) -> ProxyServer {
    ProxyServer::start_with_env(policy, None, env).expect("proxy starts")
}

async fn connect(proxy: &ProxyServer, authority: &str) -> TcpStream {
    let mut client = TcpStream::connect((proxy.endpoint().host, proxy.endpoint().port))
        .await
        .unwrap();
    client
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    client
}

async fn read_head(client: &mut TcpStream) -> String {
    let head = read_header_block(client)
        .await
        .expect("the peer sends a header block");
    String::from_utf8(head).unwrap()
}

async fn read_to_end(client: &mut TcpStream) -> String {
    let mut body = Vec::new();
    client.read_to_end(&mut body).await.unwrap();
    String::from_utf8_lossy(&body).into_owned()
}

/// Read one header block, byte by byte, up to and including the blank line.
async fn read_header_block(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read_exact(&mut byte).await.is_err() {
            return None;
        }
        head.push(byte[0]);
    }
    Some(head)
}

/// A credentialed `HTTPS_PROXY` URL for `address`; the credentials live here only.
fn credentialed_upstream(address: impl std::fmt::Display) -> String {
    format!("http://user:secret@{address}")
}

async fn idle_listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

async fn assert_no_connection(listener: TcpListener) {
    assert!(
        tokio::time::timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "the target was dialed"
    );
}

/// Accept one CONNECT, report its header block, dial the authority, relay.
async fn forwarding_upstream() -> (SocketAddr, oneshot::Receiver<String>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (report, seen) = oneshot::channel();
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let head = read_header_block(&mut client)
            .await
            .expect("the peer sends a header block");
        let text = String::from_utf8_lossy(&head).into_owned();
        let authority = text.split(' ').nth(1).unwrap_or_default().to_owned();
        let _ = report.send(text);
        let Ok(mut server) = TcpStream::connect(authority.as_str()).await else {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            return;
        };
        let _ = client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
    });
    (address, seen)
}

/// Accept connections and count them; never answers.
async fn counting_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            seen.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buffer = [0u8; 64];
                let _ = stream.read(&mut buffer).await;
            });
        }
    });
    (address, count)
}

/// Accept one CONNECT and refuse it with `status`.
async fn refusing_upstream(status: &'static str) -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let _head = read_header_block(&mut client)
            .await
            .expect("the peer sends a header block");
        let _ = client
            .write_all(format!("{status}\r\n\r\n").as_bytes())
            .await;
    });
    address
}

/// A loopback port with nothing listening on it.
async fn closed_port() -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    address
}

/// A target that accepts one connection and writes `payload`.
async fn target_writing(payload: &'static [u8]) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = stream.write_all(payload).await;
        let _ = stream.shutdown().await;
    });
    port
}

#[tokio::test]
async fn an_allowlisted_host_reaches_the_target_through_the_upstream() {
    let target_port = target_writing(b"pong").await;
    let (upstream, seen) = forwarding_upstream().await;
    let env = TestEnv::new(&[("HTTPS_PROXY", &format!("http://{upstream}"))]);
    let proxy = start(&policy(&["127.0.0.1"]), env);

    let mut client = connect(&proxy, &format!("127.0.0.1:{target_port}")).await;
    let head = read_head(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut pong = [0u8; 4];
    client.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");

    let seen = seen.await.unwrap();
    assert!(
        seen.starts_with(&format!("CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n")),
        "{seen}"
    );
    assert!(
        seen.contains(&format!("Host: 127.0.0.1:{target_port}\r\n")),
        "{seen}"
    );
}

#[tokio::test]
async fn a_denied_target_never_reaches_the_upstream() {
    let (upstream, count) = counting_upstream().await;
    let env = TestEnv::new(&[("HTTPS_PROXY", &format!("http://{upstream}"))]);
    let proxy = start(&policy(&[]), env);

    let mut client = connect(&proxy, "192.0.2.1:9").await;
    let body = read_to_end(&mut client).await;
    assert!(body.starts_with("HTTP/1.1 403"), "{body}");
    assert!(body.contains("blocked-by-allowlist"), "{body}");

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(count.load(Ordering::SeqCst), 0, "the upstream was dialed");
}

#[tokio::test]
async fn a_no_proxy_match_dials_the_target_directly() {
    let target_port = target_writing(b"pong").await;
    let (upstream, count) = counting_upstream().await;
    let env = TestEnv::new(&[
        ("HTTPS_PROXY", &format!("http://{upstream}")),
        ("NO_PROXY", "127.0.0.1"),
    ]);
    let proxy = start(&policy(&["127.0.0.1"]), env);

    let mut client = connect(&proxy, &format!("127.0.0.1:{target_port}")).await;
    let _ = read_head(&mut client).await;
    let mut pong = [0u8; 4];
    client.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(count.load(Ordering::SeqCst), 0, "the upstream was dialed");
}

#[tokio::test]
async fn an_unreachable_upstream_is_a_502_and_never_a_direct_dial() {
    let (target, target_port) = idle_listener().await;
    let upstream = closed_port().await;
    let env = TestEnv::new(&[("HTTPS_PROXY", &format!("http://{upstream}"))]);
    let proxy = start(&policy(&["127.0.0.1"]), env);

    let mut client = connect(&proxy, &format!("127.0.0.1:{target_port}")).await;
    let body = read_to_end(&mut client).await;
    assert!(body.starts_with("HTTP/1.1 502"), "{body}");
    assert!(body.ends_with("upstream-unreachable"), "{body}");

    let session: &dyn SessionProxy = &proxy;
    assert!(session.denials_since(Timestamp::from_millis(0)).is_empty());
    assert_no_connection(target).await;
}

#[tokio::test]
async fn a_non_2xx_connect_reply_is_a_502() {
    let (target, target_port) = idle_listener().await;
    let upstream = refusing_upstream("HTTP/1.1 407 Proxy Authentication Required").await;
    let env = TestEnv::new(&[("HTTPS_PROXY", &format!("http://{upstream}"))]);
    let proxy = start(&policy(&["127.0.0.1"]), env);

    let mut client = connect(&proxy, &format!("127.0.0.1:{target_port}")).await;
    let body = read_to_end(&mut client).await;
    assert!(body.starts_with("HTTP/1.1 502"), "{body}");
    assert!(body.ends_with("upstream-unreachable"), "{body}");

    assert_no_connection(target).await;
}

#[tokio::test]
async fn an_unsupported_scheme_is_a_502_without_a_dial() {
    let (target, target_port) = idle_listener().await;
    let env = TestEnv::new(&[("ALL_PROXY", &format!("socks5://127.0.0.1:{target_port}"))]);
    let proxy = start(&policy(&["127.0.0.1"]), env);

    let mut client = connect(&proxy, &format!("127.0.0.1:{target_port}")).await;
    let body = read_to_end(&mut client).await;
    assert!(body.starts_with("HTTP/1.1 502"), "{body}");

    assert_no_connection(target).await;
}

#[tokio::test]
async fn a_plain_http_request_uses_the_http_variable() {
    let (target, target_port) = idle_listener().await;
    tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let _head = read_header_block(&mut stream)
            .await
            .expect("the peer sends a header block");
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await;
    });
    let (upstream, seen) = forwarding_upstream().await;
    let https = closed_port().await;
    let env = TestEnv::new(&[
        ("HTTP_PROXY", &format!("http://{upstream}")),
        ("HTTPS_PROXY", &format!("http://{https}")),
    ]);
    let proxy = start(&policy(&["127.0.0.1"]), env);

    let mut client = TcpStream::connect((proxy.endpoint().host, proxy.endpoint().port))
        .await
        .unwrap();
    client
        .write_all(
            format!("GET http://127.0.0.1:{target_port}/hello HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();

    let head = read_head(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let seen = seen.await.unwrap();
    assert!(
        seen.starts_with(&format!("CONNECT 127.0.0.1:{target_port} HTTP/1.1")),
        "{seen}"
    );
}

#[tokio::test]
async fn the_upstream_receives_basic_authorization_and_the_client_never_sees_it() {
    let target_port = target_writing(b"pong").await;
    let (upstream, seen) = forwarding_upstream().await;
    let env = TestEnv::new(&[("HTTPS_PROXY", &credentialed_upstream(upstream))]);
    let proxy = start(&policy(&["127.0.0.1"]), env);

    let mut client = connect(&proxy, &format!("127.0.0.1:{target_port}")).await;
    let head = read_head(&mut client).await;
    let seen = seen.await.unwrap();
    assert!(
        seen.contains("Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n"),
        "{seen}"
    );
    assert!(!head.contains("secret") && !head.contains("user"), "{head}");
}

#[tokio::test]
async fn the_failure_body_never_carries_the_upstream_or_its_credentials() {
    let (target, target_port) = idle_listener().await;
    let upstream = closed_port().await;
    let env = TestEnv::new(&[("HTTPS_PROXY", &credentialed_upstream(upstream))]);
    let proxy = start(&policy(&["127.0.0.1"]), env);

    let mut client = connect(&proxy, &format!("127.0.0.1:{target_port}")).await;
    let body = read_to_end(&mut client).await;
    assert!(body.starts_with("HTTP/1.1 502"), "{body}");
    assert!(body.ends_with("upstream-unreachable"), "{body}");
    assert!(!body.contains("secret") && !body.contains("user"), "{body}");
    assert!(!body.contains(&upstream.port().to_string()), "{body}");

    assert_no_connection(target).await;
}

#[tokio::test]
async fn bytes_that_follow_the_connect_reply_reach_the_client() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let _ = client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\npong")
            .await;
        let _ = client.shutdown().await;
    });
    let env = TestEnv::new(&[("HTTPS_PROXY", &format!("http://{upstream}"))]);
    let proxy = start(&policy(&["127.0.0.1"]), env);

    let mut client = connect(&proxy, "127.0.0.1:9").await;
    let text = read_to_end(&mut client).await;
    assert_eq!(text, "HTTP/1.1 200 Connection Established\r\n\r\npong");
}

#[tokio::test]
async fn client_leftover_and_upstream_leftover_both_cross_once() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let _head = read_header_block(&mut client)
            .await
            .expect("the peer sends a header block");
        let _ = client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nPING")
            .await;
        loop {
            let mut buffer = [0u8; 64];
            let read = match client.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            if client.write_all(&buffer[..read]).await.is_err() {
                break;
            }
        }
    });
    let env = TestEnv::new(&[("HTTPS_PROXY", &format!("http://{upstream}"))]);
    let proxy = start(&policy(&["127.0.0.1"]), env);

    let mut client = TcpStream::connect((proxy.endpoint().host, proxy.endpoint().port))
        .await
        .unwrap();
    client
        .write_all(b"CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\nPING")
        .await
        .unwrap();
    client.shutdown().await.unwrap();

    let text = read_to_end(&mut client).await;
    assert_eq!(text, "HTTP/1.1 200 Connection Established\r\n\r\nPINGPING");
}

#[tokio::test]
async fn the_proxy_debug_view_names_no_upstream_or_credential() {
    // 192.0.2.1 does not equal the proxy's own 127.0.0.1:<ephemeral> and is never dialed.
    let env = TestEnv::new(&[("HTTPS_PROXY", &credentialed_upstream("192.0.2.1:1"))]);
    let proxy = start(&policy(&["127.0.0.1"]), env);
    let debug = format!("{proxy:?}");
    assert!(!debug.contains("secret"), "{debug}");
    assert!(!debug.contains("user"), "{debug}");
    assert!(!debug.contains("192.0.2.1"), "{debug}");
    assert!(!debug.contains("Basic"), "{debug}");
}
