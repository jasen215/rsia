#![allow(dead_code, unused_imports)]
//! Daemon lifecycle: accept, the connection ceiling, and ordered shutdown.
//!
//! Every test runs the real supervisor in process against a realistic data
//! root, so the assertions are about what a client observes on the socket:
//! a response, a refusal, end of stream, or a surviving attachment.

#![cfg(unix)]

// Public so fixtures a single target does not use are still part of the crate's
// reachable API and do not trip the dead-code lint.
use crate::support;

use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_daemon::{
    ConnectionContext, DaemonRunConfig, Handler, HandlerFuture, RequestMeta, Router, prepare,
    serve, start,
};
use rsia_protocol::{
    ErrorCode, ErrorObject, Notification, Outgoing, Request, RequestId, Response, encode_frame,
};
use serde_json::{Value, json};
use support::{config, config_with, paths, temp_root};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::net::UnixStream;
use tokio::time::timeout;

/// The largest wait any single frame may take before the test fails.
const READ_TIMEOUT: Duration = Duration::from_secs(2);

/// The client end of a daemon socket.
struct Client {
    reader: BufReader<ReadHalf<UnixStream>>,
    writer: WriteHalf<UnixStream>,
}

impl Client {
    /// Connect to the daemon socket at `path`.
    async fn connect(path: &Path) -> Self {
        let stream = UnixStream::connect(path)
            .await
            .expect("connect to the daemon");
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: BufReader::new(reader),
            writer,
        }
    }

    /// Write one encoded frame.
    async fn send(&mut self, frame: &Outgoing) {
        let bytes = encode_frame(frame).expect("encode the frame");
        self.writer
            .write_all(&bytes)
            .await
            .expect("write the frame");
        self.writer.flush().await.expect("flush the frame");
    }

    /// Write one request frame.
    async fn send_request(&mut self, id: &str, method: &str, params: Value) {
        self.send(&Outgoing::Request(Request::new(
            RequestId::String(id.to_owned()),
            method,
            params,
        )))
        .await;
    }

    /// Send a negotiated `daemon.health` request and return its response.
    async fn health(&mut self, id: &str) -> Response {
        self.send_request(id, "daemon.health", json!({"protocol_version": "1.0"}))
            .await;
        self.read_response().await
    }

    /// Read one line within the frame timeout, or `None` at end of stream.
    async fn read_line(&mut self) -> Option<String> {
        let mut line = Vec::new();
        let read = timeout(READ_TIMEOUT, self.reader.read_until(b'\n', &mut line))
            .await
            .expect("the daemon answers within the frame timeout")
            .expect("read the frame");
        (read > 0).then(|| String::from_utf8(line).expect("frames are UTF-8"))
    }

    /// Read one response frame.
    async fn read_response(&mut self) -> Response {
        let line = self.read_line().await.expect("a response frame");
        Response::parse(&line).expect("a valid response")
    }

    /// Read one notification frame.
    async fn read_notification(&mut self) -> Notification {
        let line = self.read_line().await.expect("a notification frame");
        Notification::parse(&line).expect("a valid notification")
    }
}

/// A handler that answers after a delay.
struct SlowHandler {
    delay: Duration,
}

impl Handler for SlowHandler {
    fn handle<'a>(
        &'a self,
        _params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        let delay = self.delay;
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            Ok(json!({"slept_ms": delay.as_millis()}))
        })
    }
}

/// A `session.attach` stand-in: it opens an attachment and schedules one
/// `daemon.warning` on the connection after `delay`.
struct AttachHandler {
    delay: Duration,
}

impl Handler for AttachHandler {
    fn handle<'a>(
        &'a self,
        _params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        let delay = self.delay;
        Box::pin(async move {
            conn.open_attachment().map_err(ErrorObject::from)?;
            let outbound = conn.outbound.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let notice = Notification::new(
                    "daemon.warning",
                    json!({
                        "protocol_version": "1.0",
                        "code": "attachment_open",
                        "message": "the attachment is still open",
                    }),
                );
                let _ = outbound.send(notice);
            });
            Ok(json!({"attachment_id": "attachment-1"}))
        })
    }
}

/// A configuration with the given ceiling, idle timeout, and grace period.
fn config_with_all(
    temp: &tempfile::TempDir,
    max_connections: usize,
    idle: Duration,
    grace: Duration,
) -> DaemonRunConfig {
    config_with(temp, paths(temp).socket, max_connections, idle, grace)
}

#[tokio::test]
async fn health_round_trip_and_ready_line() {
    let temp = temp_root();
    let config = config(&temp, paths(&temp).socket);
    let mut running = start(&config).await.expect("the daemon starts");

    assert_eq!(
        running.ready_line,
        format!(
            "rsia daemon ready pid={} socket={} protocol=1.0",
            std::process::id(),
            running.socket.display()
        )
    );

    let mut client = Client::connect(&running.socket).await;
    let response = client.health("r1").await;
    assert_eq!(response.id, Some(RequestId::String("r1".into())));
    assert_eq!(response.result.unwrap()["protocol_version"], "1.0");

    running.request_shutdown();
    running.wait().await;
}

#[tokio::test]
async fn the_connection_limit_refuses_the_next_connection() {
    let temp = temp_root();
    let config = config_with_all(&temp, 1, Duration::from_secs(30), Duration::from_secs(1));
    let mut running = start(&config).await.expect("the daemon starts");

    let mut first = Client::connect(&running.socket).await;
    assert!(first.health("r1").await.error.is_none());

    let mut second = Client::connect(&running.socket).await;
    let response = second.read_response().await;
    assert_eq!(response.id, None, "a refusal carries no request id");
    assert_eq!(
        response.error.expect("a refusal is an error frame").code,
        ErrorCode::Conflict_.number()
    );
    assert!(
        second.read_line().await.is_none(),
        "the refused connection closes after the one frame"
    );

    running.request_shutdown();
    running.wait().await;
}

#[tokio::test]
async fn a_closed_connection_frees_a_slot() {
    let temp = temp_root();
    let config = config_with_all(&temp, 1, Duration::from_secs(30), Duration::from_secs(1));
    let mut running = start(&config).await.expect("the daemon starts");

    let mut first = Client::connect(&running.socket).await;
    assert!(first.health("r1").await.error.is_none());
    drop(first);

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut accepted = loop {
        let mut candidate = Client::connect(&running.socket).await;
        candidate
            .send_request("r2", "daemon.health", json!({"protocol_version": "1.0"}))
            .await;
        let response = candidate.read_response().await;
        if response.error.is_none() {
            break candidate;
        }
        assert!(
            Instant::now() < deadline,
            "the freed slot is never reused: {response:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(accepted.health("r3").await.error.is_none());

    running.request_shutdown();
    running.wait().await;
}

#[tokio::test]
async fn shutdown_drains_an_in_flight_request() {
    let temp = temp_root();
    let config = config_with_all(&temp, 8, Duration::from_secs(30), Duration::from_secs(1));
    let prepared = prepare(&config).await.expect("prepare succeeds");
    let mut router = Router::from_catalog(Arc::clone(&prepared.shared));
    router.register(
        "daemon.capabilities",
        Arc::new(SlowHandler {
            delay: Duration::from_millis(150),
        }),
    );
    let mut running = serve(prepared, router);

    let mut client = Client::connect(&running.socket).await;
    client
        .send_request(
            "slow",
            "daemon.capabilities",
            json!({"protocol_version": "1.0"}),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    running.request_shutdown();
    let response = client.read_response().await;
    assert_eq!(response.id, Some(RequestId::String("slow".into())));
    assert_eq!(response.result.unwrap()["slept_ms"], 150);

    running.wait().await;
    assert!(
        client.read_line().await.is_none(),
        "the connection closes after the drained response"
    );
}

#[tokio::test]
async fn shutdown_removes_the_bound_socket_and_releases_the_lock() {
    let temp = temp_root();
    let config = config(&temp, paths(&temp).socket);
    let mut running = start(&config).await.expect("the daemon starts");
    let socket = running.socket.clone();
    assert!(socket.exists());

    running.request_shutdown();
    running.wait().await;
    assert!(!socket.exists(), "a clean shutdown removes its socket");
    drop(running);

    let mut second = start(&config)
        .await
        .expect("the lock is released after shutdown");
    second.request_shutdown();
    second.wait().await;
}

#[tokio::test]
async fn shutdown_keeps_a_successor_socket() {
    let temp = temp_root();
    let config = config(&temp, paths(&temp).socket);
    let mut running = start(&config).await.expect("the daemon starts");

    let moved = running.socket.with_extension("moved");
    std::fs::rename(&running.socket, &moved).expect("move the original socket");
    let successor = StdUnixListener::bind(&running.socket).expect("bind a successor at the path");
    let successor_path = running.socket.clone();

    running.request_shutdown();
    running.wait().await;
    assert!(
        successor_path.exists(),
        "a path another process reused is never removed"
    );
    let _connected = UnixStream::connect(&successor_path)
        .await
        .expect("the successor stays connectable");
    drop(successor);
}

#[tokio::test]
async fn shutdown_gives_up_after_the_grace_period() {
    let temp = temp_root();
    let config = config_with_all(&temp, 8, Duration::from_secs(30), Duration::from_millis(50));
    let prepared = prepare(&config).await.expect("prepare succeeds");
    let mut router = Router::from_catalog(Arc::clone(&prepared.shared));
    router.register(
        "daemon.capabilities",
        Arc::new(SlowHandler {
            delay: Duration::from_secs(5),
        }),
    );
    let mut running = serve(prepared, router);

    let mut client = Client::connect(&running.socket).await;
    client
        .send_request(
            "stuck",
            "daemon.capabilities",
            json!({"protocol_version": "1.0"}),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    running.request_shutdown();
    let started = Instant::now();
    running.wait().await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "shutdown must not wait for the stuck request: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn attached_connection_survives_idle_timeout_and_receives_a_notification() {
    let temp = temp_root();
    let idle = Duration::from_millis(200);
    let config = config_with_all(&temp, 8, idle, Duration::from_secs(1));
    let prepared = prepare(&config).await.expect("prepare succeeds");
    let mut router = Router::from_catalog(Arc::clone(&prepared.shared));
    router.register(
        "session.attach",
        Arc::new(AttachHandler { delay: idle * 3 }),
    );
    let mut running = serve(prepared, router);

    let mut client = Client::connect(&running.socket).await;
    client
        .send_request(
            "a1",
            "session.attach",
            json!({
                "protocol_version": "1.0",
                "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
                "from_seq": 0,
            }),
        )
        .await;
    let response = client.read_response().await;
    assert_eq!(response.id, Some(RequestId::String("a1".into())));
    assert!(response.error.is_none(), "{response:?}");

    let notification = client.read_notification().await;
    assert_eq!(notification.method, "daemon.warning");

    let health = client.health("h1").await;
    assert!(
        health.error.is_none(),
        "the attached connection is still served: {health:?}"
    );

    running.request_shutdown();
    running.wait().await;
}
