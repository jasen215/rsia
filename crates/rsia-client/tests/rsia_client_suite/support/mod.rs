#![allow(dead_code, unused_imports)]

pub mod resume;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

use rsia_client::{Client, ClientError, ConnectOptions, Transport};
use rsia_protocol::{
    Capability, DaemonCapabilitiesView, ErrorObject, Incoming, NotificationEnvelope, Outgoing,
    Request, Response, decode_frame, encode_frame,
};
use serde_json::json;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadHalf, WriteHalf,
};

pub trait ServerStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> ServerStream for T {}
pub type ServerIo = Box<dyn ServerStream>;
pub type Reader = BufReader<ReadHalf<ServerIo>>;
pub type Writer = WriteHalf<ServerIo>;

pub enum Endpoint {
    Memory,
    #[cfg(unix)]
    Uds(PathBuf),
}

pub fn memory() -> Endpoint {
    Endpoint::Memory
}

#[cfg(unix)]
pub fn uds(dir: &Path) -> Endpoint {
    Endpoint::Uds(dir.join("rsia.sock"))
}

pub struct Fake {
    pub client: tokio::task::JoinHandle<Result<Client, ClientError>>,
    pub server: tokio::task::JoinHandle<()>,
}

pub fn start<F, Fut>(endpoint: Endpoint, options: ConnectOptions, script: F) -> Fake
where
    F: FnOnce(Reader, Writer) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (transport, accept): (Transport, Pin<Box<dyn Future<Output = ServerIo> + Send>>) =
        match endpoint {
            Endpoint::Memory => {
                let (client, server) = tokio::io::duplex(64 * 1024);
                (
                    Transport::Memory(client),
                    Box::pin(async move { Box::new(server) as ServerIo }),
                )
            }
            #[cfg(unix)]
            Endpoint::Uds(path) => {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                let listener = tokio::net::UnixListener::bind(&path).unwrap();
                let transport = Transport::Unix(path);
                (
                    transport,
                    Box::pin(async move {
                        let (stream, _) = listener.accept().await.unwrap();
                        Box::new(stream) as ServerIo
                    }),
                )
            }
        };
    let server = tokio::spawn(async move {
        let io = accept.await;
        let (read, write) = tokio::io::split(io);
        script(BufReader::new(read), write).await;
    });
    let client = tokio::spawn(async move { Client::connect(transport, options).await });
    Fake { client, server }
}

pub struct Handshake {
    pub server_version: String,
    pub capabilities: Vec<Capability>,
    pub client_reply: Option<ErrorObject>,
}

impl Default for Handshake {
    fn default() -> Self {
        Self {
            server_version: "1.0".to_string(),
            capabilities: vec![Capability::Approval],
            client_reply: None,
        }
    }
}

/// Answers `daemon.capabilities` and `client.capabilities`; returns both requests.
pub async fn serve_handshake(
    reader: &mut Reader,
    writer: &mut Writer,
    handshake: Handshake,
) -> (Request, Request) {
    let daemon = read_request(reader).await.expect("daemon.capabilities");
    assert_eq!(daemon.method, "daemon.capabilities");
    let view = DaemonCapabilitiesView {
        protocol_version: handshake.server_version,
        methods: Vec::new(),
        notifications: Vec::new(),
        capabilities: handshake.capabilities,
    };
    send(
        writer,
        Response::success(daemon.id.clone(), serde_json::to_value(view).unwrap()),
    )
    .await;

    let client = read_request(reader).await.expect("client.capabilities");
    assert_eq!(client.method, "client.capabilities");
    let response = match handshake.client_reply {
        None => Response::success(
            client.id.clone(),
            json!({"accepted": true, "idempotent_replay": false}),
        ),
        Some(error) => Response::error(Some(client.id.clone()), error),
    };
    send(writer, response).await;
    (daemon, client)
}

pub async fn read_request(reader: &mut Reader) -> Option<Request> {
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap() == 0 {
            return None;
        }
        match decode_frame(line.as_bytes()) {
            Ok(Incoming::Request(request)) => return Some(request),
            Ok(Incoming::Notification(_)) => continue,
            Err(error) => panic!("server saw an undecodable frame: {error}"),
        }
    }
}

pub async fn send(writer: &mut Writer, response: Response) {
    let bytes = encode_frame(&Outgoing::Response(response)).unwrap();
    writer.write_all(&bytes).await.unwrap();
    writer.flush().await.unwrap();
}

pub async fn send_frame(writer: &mut Writer, frame: Outgoing) {
    writer
        .write_all(&encode_frame(&frame).unwrap())
        .await
        .unwrap();
    writer.flush().await.unwrap();
}

pub async fn send_notification(writer: &mut Writer, envelope: NotificationEnvelope) {
    send_frame(writer, Outgoing::Notification(envelope.to_notification())).await;
}

pub async fn send_raw(writer: &mut Writer, bytes: &[u8]) {
    writer.write_all(bytes).await.unwrap();
    writer.flush().await.unwrap();
}

/// Passes when the peer sent nothing and closed or stayed silent for `within`.
pub async fn expect_no_bytes(reader: &mut Reader, within: Duration) {
    match tokio::time::timeout(within, reader.fill_buf()).await {
        Err(_) => {}
        Ok(Ok([])) => {}
        Ok(Ok(_)) => panic!("peer sent bytes it should not have"),
        Ok(Err(_)) => {}
    }
}

pub fn session_envelope(
    session: rsia_protocol::SessionId,
    seq: u64,
    event: rsia_protocol::EventId,
) -> NotificationEnvelope {
    NotificationEnvelope::session(
        "turn.started",
        "1.0",
        event,
        session,
        seq,
        rsia_protocol::Timestamp::from_millis(1_793_232_000_000),
        json!({"turn_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1D"}),
    )
}
