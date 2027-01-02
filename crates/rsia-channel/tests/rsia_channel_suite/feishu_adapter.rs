//! Feishu long-connection adapter lifecycle (spec 110 §3.3).
//!
//! The socket and the platform client are scripted seams: the tests observe
//! the order of ingest and acknowledgement, the health transitions, and the
//! retry cadence without touching a network or a real clock.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lark_websocket_protobuf::pbbp2::{Frame, Header};
use rsia_channel::feishu::WsEndpoint;
use rsia_channel::feishu::adapter::{FeishuAdapter, FeishuAdapterConfig, FeishuClient};
use rsia_channel::feishu::frame::{decode, encode};
use rsia_channel::feishu::ws::{FeishuSocket, WsConnection};
use rsia_channel::{
    BotId, ChannelAdapter, ChannelCapabilities, ChannelDomain, ChannelError, ChannelLifecycle,
    ChannelLifecycleKind, ConversationKey, InboundEvent, InboundIngress, IngestOutcome,
    ListenerHealth, OutboundDraft, OutboundPart, PartFormat, PeerId, SendErrorKind, SendFailure,
    SentPart, TargetKind, ThreadId,
};
use rsia_extension::SeamFuture;
use serde_json::{Value, json};
use tokio::sync::Notify;

const ACK_PAYLOAD: &[u8] = br#"{"code":200}"#;
const PING_INTERVAL: Duration = Duration::from_secs(120);
const RECONNECT_INTERVAL: Duration = Duration::from_secs(30);

/// A shared, ordered record of what the adapter did. Both the ingress and the
/// socket append here so a test can assert "ingest before ack".
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<String>>>);

impl Log {
    fn push(&self, entry: impl Into<String>) {
        self.0
            .lock()
            .expect("the log is not poisoned")
            .push(entry.into());
    }

    fn entries(&self) -> Vec<String> {
        self.0.lock().expect("the log is not poisoned").clone()
    }
}

/// One outbound call the adapter made through the platform client.
#[derive(Clone, Debug)]
struct SentCall {
    key: ConversationKey,
    part: OutboundPart,
    reply_to: Option<String>,
}

#[derive(Default)]
struct ClientState {
    bot_info: VecDeque<Result<Option<PeerId>, ChannelError>>,
    endpoints: VecDeque<Result<WsEndpoint, ChannelError>>,
    sends: Vec<SentCall>,
    send_result: Option<Result<SentPart, SendFailure>>,
    updates: Vec<(String, OutboundPart)>,
    update_result: Option<Result<(), SendFailure>>,
    threads: VecDeque<Option<ThreadId>>,
    thread_calls: u32,
    /// When set, `message_thread` never resolves, like a hung platform call.
    hang_threads: bool,
    user_names: VecDeque<Option<String>>,
    /// When set, `user_name` never resolves, like a hung platform call.
    hang_names: bool,
    name_calls: u32,
    chat_names: VecDeque<Option<String>>,
}

struct FakeClient {
    state: Mutex<ClientState>,
    bot_info_calls: AtomicU32,
}

impl FakeClient {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ClientState::default()),
            bot_info_calls: AtomicU32::new(0),
        })
    }

    fn script_bot_info(&self, result: Result<Option<PeerId>, ChannelError>) {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .bot_info
            .push_back(result);
    }

    fn hang_threads(&self) {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .hang_threads = true;
    }

    fn hang_names(&self) {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .hang_names = true;
    }

    fn name_calls(&self) -> u32 {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .name_calls
    }

    fn script_thread(&self, thread: Option<ThreadId>) {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .threads
            .push_back(thread);
    }

    fn script_endpoint(&self, result: Result<WsEndpoint, ChannelError>) {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .endpoints
            .push_back(result);
    }

    fn script_send(&self, result: Result<SentPart, SendFailure>) {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .send_result = Some(result);
    }

    fn script_update(&self, result: Result<(), SendFailure>) {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .update_result = Some(result);
    }

    fn sent(&self) -> Vec<SentCall> {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .sends
            .clone()
    }

    fn updates(&self) -> Vec<(String, OutboundPart)> {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .updates
            .clone()
    }

    fn bot_info_calls(&self) -> u32 {
        self.bot_info_calls.load(Ordering::SeqCst)
    }

    fn thread_calls(&self) -> u32 {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .thread_calls
    }
}

impl FeishuClient for FakeClient {
    fn bot_info(&self) -> SeamFuture<'_, Result<Option<PeerId>, ChannelError>> {
        self.bot_info_calls.fetch_add(1, Ordering::SeqCst);
        let result = self
            .state
            .lock()
            .expect("client state is not poisoned")
            .bot_info
            .pop_front()
            .unwrap_or(Ok(Some(PeerId::new("ou_bot"))));
        Box::pin(async move { result })
    }

    fn message_thread(
        &self,
        _message_id: &str,
    ) -> SeamFuture<'_, Result<Option<ThreadId>, ChannelError>> {
        let (result, hang) = {
            let mut state = self.state.lock().expect("client state is not poisoned");
            state.thread_calls += 1;
            (
                state.threads.pop_front().unwrap_or(None),
                state.hang_threads,
            )
        };
        Box::pin(async move {
            if hang {
                std::future::pending::<()>().await;
            }
            Ok(result)
        })
    }

    fn user_name(&self, _open_id: &PeerId) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        let (result, hang) = {
            let mut state = self.state.lock().expect("client state is not poisoned");
            state.name_calls += 1;
            (
                state.user_names.pop_front().unwrap_or(None),
                state.hang_names,
            )
        };
        Box::pin(async move {
            if hang {
                std::future::pending::<()>().await;
            }
            Ok(result)
        })
    }

    fn chat_name(&self, _chat_id: &PeerId) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        let result = self
            .state
            .lock()
            .expect("client state is not poisoned")
            .chat_names
            .pop_front()
            .unwrap_or(None);
        Box::pin(async move { Ok(result) })
    }

    fn ws_endpoint(&self) -> SeamFuture<'_, Result<WsEndpoint, ChannelError>> {
        let result = self
            .state
            .lock()
            .expect("client state is not poisoned")
            .endpoints
            .pop_front()
            .unwrap_or_else(default_endpoint);
        Box::pin(async move { result })
    }

    fn send<'a>(
        &'a self,
        key: &'a ConversationKey,
        part: &'a OutboundPart,
        reply_to: Option<&'a str>,
    ) -> SeamFuture<'a, Result<SentPart, SendFailure>> {
        let result = {
            let mut state = self.state.lock().expect("client state is not poisoned");
            state.sends.push(SentCall {
                key: key.clone(),
                part: part.clone(),
                reply_to: reply_to.map(str::to_string),
            });
            state.send_result.clone().unwrap_or(Ok(SentPart {
                platform_message_id: Some("om_sent".to_string()),
            }))
        };
        Box::pin(async move { result })
    }

    fn add_reaction<'a>(
        &'a self,
        _key: &'a ConversationKey,
        _platform_message_id: &'a str,
        _emoji: &'a str,
    ) -> SeamFuture<'a, Result<Option<String>, ChannelError>> {
        Box::pin(async move { Ok(Some("reaction_1".to_string())) })
    }

    fn remove_reaction<'a>(
        &'a self,
        _key: &'a ConversationKey,
        _platform_message_id: &'a str,
        _reaction_id: &'a str,
    ) -> SeamFuture<'a, Result<(), ChannelError>> {
        Box::pin(async move { Ok(()) })
    }

    fn update_message<'a>(
        &'a self,
        _key: &'a ConversationKey,
        platform_message_id: &'a str,
        part: &'a OutboundPart,
    ) -> SeamFuture<'a, Result<(), SendFailure>> {
        let result = {
            let mut state = self.state.lock().expect("client state is not poisoned");
            state
                .updates
                .push((platform_message_id.to_string(), part.clone()));
            state.update_result.clone().unwrap_or(Ok(()))
        };
        Box::pin(async move { result })
    }
}

fn default_endpoint() -> Result<WsEndpoint, ChannelError> {
    endpoint_with_service(Some(1))
}

#[derive(Default)]
struct SocketState {
    connect_results: Mutex<VecDeque<Result<(), ChannelError>>>,
    connects: AtomicU32,
    /// When set, `connect` never resolves, like a handshake on a dead network.
    block_connect: AtomicBool,
    /// When set, the next read reports a platform close.
    close_next: AtomicBool,
    /// When set, the next write reports a transport failure.
    fail_next_send: AtomicBool,
    /// How many times the adapter closed a connection.
    closes: AtomicU32,
    /// How many frames the adapter actually popped off the read queue.
    reads: AtomicU32,
    frames: Mutex<VecDeque<Vec<u8>>>,
    /// Wakes a pending read when a frame is pushed after the read started.
    frames_ready: Notify,
    sent: Mutex<Vec<Vec<u8>>>,
    log: Log,
}

#[derive(Clone, Default)]
struct SocketHandle(Arc<SocketState>);

impl SocketHandle {
    fn block_connect(&self) {
        self.0.block_connect.store(true, Ordering::SeqCst);
    }

    fn close_next(&self) {
        self.0.close_next.store(true, Ordering::SeqCst);
    }

    fn fail_next_send(&self) {
        self.0.fail_next_send.store(true, Ordering::SeqCst);
    }

    fn closes(&self) -> u32 {
        self.0.closes.load(Ordering::SeqCst)
    }

    fn reads(&self) -> u32 {
        self.0.reads.load(Ordering::SeqCst)
    }

    fn fail_next_connect(&self, error: ChannelError) {
        self.0
            .connect_results
            .lock()
            .expect("socket state is not poisoned")
            .push_back(Err(error));
    }

    fn push_frame(&self, bytes: Vec<u8>) {
        self.0
            .frames
            .lock()
            .expect("socket state is not poisoned")
            .push_back(bytes);
        self.0.frames_ready.notify_one();
    }

    fn connects(&self) -> u32 {
        self.0.connects.load(Ordering::SeqCst)
    }

    fn sent_frames(&self) -> Vec<Frame> {
        self.0
            .sent
            .lock()
            .expect("socket state is not poisoned")
            .iter()
            .map(|bytes| decode(bytes).expect("the adapter writes valid frames"))
            .collect()
    }
}

struct FakeSocket {
    state: Arc<SocketState>,
}

impl FakeSocket {
    fn new(log: Log) -> (Arc<Self>, SocketHandle) {
        let state = Arc::new(SocketState {
            log,
            ..SocketState::default()
        });
        (
            Arc::new(Self {
                state: Arc::clone(&state),
            }),
            SocketHandle(state),
        )
    }
}

impl FeishuSocket for FakeSocket {
    fn connect<'a>(
        &'a self,
        _url: &'a str,
    ) -> SeamFuture<'a, Result<Box<dyn WsConnection>, ChannelError>> {
        self.state.connects.fetch_add(1, Ordering::SeqCst);
        if self.state.block_connect.load(Ordering::SeqCst) {
            return Box::pin(async {
                std::future::pending::<Result<Box<dyn WsConnection>, ChannelError>>().await
            });
        }
        let scripted = self
            .state
            .connect_results
            .lock()
            .expect("socket state is not poisoned")
            .pop_front();
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            match scripted {
                Some(Err(error)) => Err(error),
                Some(Ok(())) | None => {
                    Ok(Box::new(FakeConnection { state }) as Box<dyn WsConnection>)
                }
            }
        })
    }
}

struct FakeConnection {
    state: Arc<SocketState>,
}

impl WsConnection for FakeConnection {
    fn next(&mut self) -> SeamFuture<'_, Result<Option<Vec<u8>>, ChannelError>> {
        let close = self.state.close_next.swap(false, Ordering::SeqCst);
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            if close {
                return Ok(None);
            }
            loop {
                let frame = state
                    .frames
                    .lock()
                    .expect("socket state is not poisoned")
                    .pop_front();
                if let Some(bytes) = frame {
                    state.reads.fetch_add(1, Ordering::SeqCst);
                    return Ok(Some(bytes));
                }
                // A scripted connection that runs out of frames stays open and
                // silent, like a live socket waiting for the next event.
                state.frames_ready.notified().await;
            }
        })
    }

    fn send(&mut self, bytes: Vec<u8>) -> SeamFuture<'_, Result<(), ChannelError>> {
        if self.state.fail_next_send.swap(false, Ordering::SeqCst) {
            return Box::pin(async { Err(ChannelError::Transport("write failed".to_string())) });
        }
        let entry = sent_label(&bytes);
        self.state.log.push(entry);
        self.state
            .sent
            .lock()
            .expect("socket state is not poisoned")
            .push(bytes);
        Box::pin(async move { Ok(()) })
    }

    fn close(&mut self) -> SeamFuture<'_, ()> {
        self.state.closes.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {})
    }
}

/// The log label of one outbound frame: `ack` for the acknowledgement payload,
/// `pong` for a frame the adapter marked as a pong, `send` otherwise.
fn sent_label(bytes: &[u8]) -> &'static str {
    match decode(bytes) {
        Ok(frame) if frame.payload.as_deref() == Some(ACK_PAYLOAD) => "ack",
        Ok(frame)
            if frame
                .headers
                .iter()
                .any(|header| header.key == "type" && header.value == "pong") =>
        {
            "pong"
        }
        _ => "send",
    }
}

struct FakeIngress {
    log: Log,
    results: Mutex<VecDeque<Result<IngestOutcome, ChannelError>>>,
    events: Mutex<Vec<InboundEvent>>,
    lifecycles: Mutex<Vec<ChannelLifecycle>>,
    lifecycle_results: Mutex<VecDeque<Result<(), ChannelError>>>,
}

impl FakeIngress {
    fn new(log: Log) -> Arc<Self> {
        Arc::new(Self {
            log,
            results: Mutex::new(VecDeque::new()),
            events: Mutex::new(Vec::new()),
            lifecycles: Mutex::new(Vec::new()),
            lifecycle_results: Mutex::new(VecDeque::new()),
        })
    }

    fn script(&self, result: Result<IngestOutcome, ChannelError>) {
        self.results
            .lock()
            .expect("ingress state is not poisoned")
            .push_back(result);
    }

    fn events(&self) -> Vec<InboundEvent> {
        self.events
            .lock()
            .expect("ingress state is not poisoned")
            .clone()
    }

    fn lifecycles(&self) -> Vec<ChannelLifecycle> {
        self.lifecycles
            .lock()
            .expect("ingress state is not poisoned")
            .clone()
    }

    fn script_lifecycle(&self, result: Result<(), ChannelError>) {
        self.lifecycle_results
            .lock()
            .expect("ingress state is not poisoned")
            .push_back(result);
    }
}

impl InboundIngress for FakeIngress {
    fn ingest(&self, event: InboundEvent) -> SeamFuture<'_, Result<IngestOutcome, ChannelError>> {
        self.log.push("ingest");
        self.events
            .lock()
            .expect("ingress state is not poisoned")
            .push(event);
        let result = self
            .results
            .lock()
            .expect("ingress state is not poisoned")
            .pop_front()
            .unwrap_or(Ok(IngestOutcome::Duplicate));
        Box::pin(async move { result })
    }

    fn lifecycle(&self, event: ChannelLifecycle) -> SeamFuture<'_, Result<(), ChannelError>> {
        self.log.push("lifecycle");
        self.lifecycles
            .lock()
            .expect("ingress state is not poisoned")
            .push(event);
        let result = self
            .lifecycle_results
            .lock()
            .expect("ingress state is not poisoned")
            .pop_front()
            .unwrap_or(Ok(()));
        Box::pin(async move { result })
    }
}

fn adapter_config() -> FeishuAdapterConfig {
    FeishuAdapterConfig {
        bot_id: BotId::new("pa"),
        app_id: "cli_test".to_string(),
        domain: ChannelDomain::Feishu,
        ack_emoji: "OK".to_string(),
        approval_buttons: true,
        heartbeat: false,
    }
}

fn heartbeat_config() -> FeishuAdapterConfig {
    FeishuAdapterConfig {
        heartbeat: true,
        ..adapter_config()
    }
}

fn adapter(client: &Arc<FakeClient>, socket: &Arc<FakeSocket>) -> Arc<FeishuAdapter> {
    adapter_with(adapter_config(), client, socket)
}

fn adapter_with(
    config: FeishuAdapterConfig,
    client: &Arc<FakeClient>,
    socket: &Arc<FakeSocket>,
) -> Arc<FeishuAdapter> {
    Arc::new(FeishuAdapter::new(
        config,
        Arc::clone(client) as Arc<dyn FeishuClient>,
        Arc::clone(socket) as Arc<dyn FeishuSocket>,
    ))
}

fn header<'a>(frame: &'a Frame, key: &str) -> Option<&'a str> {
    frame
        .headers
        .iter()
        .find(|header| header.key == key)
        .map(|header| header.value.as_str())
}

fn message_payload(event_id: &str, message_id: &str, text: &str) -> Value {
    json!({
        "header": {"event_id": event_id, "event_type": "im.message.receive_v1"},
        "event": {
            "sender": {"sender_id": {"open_id": "ou_test"}},
            "message": {
                "message_id": message_id,
                "chat_type": "p2p",
                "msg_type": "text",
                "content": json!({"text": text}).to_string(),
            }
        }
    })
}

fn topic_message_payload(event_id: &str, message_id: &str, thread: Option<&str>) -> Value {
    json!({
        "header": {"event_id": event_id, "event_type": "im.message.receive_v1"},
        "event": {
            "sender": {"sender_id": {"open_id": "ou_bob"}, "sender_type": "user"},
            "message": {
                "message_id": message_id,
                "chat_id": "oc_1",
                "chat_type": "topic_group",
                "root_id": "om_root",
                "thread_id": thread,
                "msg_type": "text",
                "content": json!({"text": "@_user_1 hi"}).to_string(),
                "mentions": [
                    {"key": "@_user_1", "id": {"open_id": "ou_bot"}, "name": "Bot"}
                ]
            }
        }
    })
}

fn frame(kind: &str, payload: Option<Value>) -> Vec<u8> {
    frame_raw(kind, payload.map(|value| value.to_string().into_bytes()))
}

/// A frame whose payload is written verbatim, so a test can send bytes no
/// parser accepts.
fn frame_raw(kind: &str, payload: Option<Vec<u8>>) -> Vec<u8> {
    encode(&Frame {
        seq_id: 1,
        log_id: 2,
        service: 1,
        method: 1,
        headers: vec![Header {
            key: "type".to_string(),
            value: kind.to_string(),
        }],
        payload_encoding: None,
        payload_type: None,
        payload,
        log_id_new: None,
    })
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    for _ in 0..2_000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("condition was never satisfied");
}

async fn wait_for_ingest(ingress: &FakeIngress) {
    for _ in 0..2_000 {
        if !ingress.events().is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("the ingress was never called");
}

fn spawn(
    adapter: &Arc<FeishuAdapter>,
    ingress: &Arc<FakeIngress>,
) -> tokio::task::JoinHandle<Result<(), ChannelError>> {
    let adapter = Arc::clone(adapter);
    let ingress = Arc::clone(ingress) as Arc<dyn InboundIngress>;
    tokio::spawn(async move { adapter.start(ingress).await })
}

/// Yields until `predicate` holds. Used under paused time, where a real sleep
/// would itself move the clock.
async fn yield_until(mut predicate: impl FnMut() -> bool) {
    for _ in 0..50_000 {
        if predicate() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("condition was never satisfied");
}

async fn yield_until_health(adapter: &FeishuAdapter, expected: ListenerHealth) {
    let expected = expected.clone();
    yield_until(|| adapter.health() == expected).await;
}

fn peer_key() -> ConversationKey {
    ConversationKey {
        channel_id: ChannelDomain::Feishu.channel_id(),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("ou_test"),
        thread_id: None,
    }
}

fn outbound_part(format: PartFormat) -> OutboundPart {
    OutboundPart {
        part_no: 1,
        text: "{}".to_string(),
        plain_text: "{}".to_string(),
        format,
    }
}

fn edit_part() -> OutboundPart {
    OutboundPart {
        part_no: 1,
        text: "card".into(),
        plain_text: String::new(),
        format: PartFormat::Card,
    }
}

#[tokio::test]
async fn start_acks_only_after_ingest_ok() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    ingress.script(Ok(IngestOutcome::Accepted {
        session_id: rsia_channel::SessionId::new(),
        turn_id: rsia_channel::TurnId::new(),
    }));
    socket_handle.push_frame(frame(
        "event",
        Some(message_payload("evt_1", "om_1", "hello")),
    ));

    let task = spawn(&adapter, &ingress);
    wait_for_ingest(&ingress).await;
    wait_until(|| log.entries().len() > 1).await;

    assert_eq!(log.entries(), vec!["ingest".to_string(), "ack".to_string()]);
    let sent = socket_handle.sent_frames();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].payload.as_deref(), Some(ACK_PAYLOAD));
    assert_eq!(header(&sent[0], "type"), Some("event"));
    assert_eq!(adapter.health(), ListenerHealth::Healthy);

    adapter.stop().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("start returns after stop")
            .expect("the start task does not panic")
            .is_ok()
    );
}

#[tokio::test]
async fn start_does_not_ack_when_ingest_returns_err() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    ingress.script(Err(ChannelError::Transport("database is busy".to_string())));
    socket_handle.push_frame(frame(
        "event",
        Some(message_payload("evt_2", "om_2", "hello")),
    ));

    let task = spawn(&adapter, &ingress);
    wait_for_ingest(&ingress).await;
    // Give the loop a turn to (not) write an acknowledgement.
    tokio::time::sleep(Duration::from_millis(20)).await;

    assert_eq!(log.entries(), vec!["ingest".to_string()]);
    assert!(socket_handle.sent_frames().is_empty());
    assert_ne!(adapter.health(), ListenerHealth::Healthy);

    adapter.stop().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("start returns after stop")
            .expect("the start task does not panic")
            .is_ok()
    );
}

#[tokio::test]
async fn start_answers_a_ping_frame_with_a_pong() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    socket_handle.push_frame(frame("ping", None));

    let task = spawn(&adapter, &ingress);
    wait_until(|| log.entries().contains(&"pong".to_string())).await;

    let sent = socket_handle.sent_frames();
    assert_eq!(sent.len(), 1);
    assert_eq!(header(&sent[0], "type"), Some("pong"));
    assert_eq!(sent[0].payload.as_deref(), None);
    assert!(ingress.events().is_empty());

    adapter.stop().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("start returns after stop")
            .expect("the start task does not panic")
            .is_ok()
    );
}

#[tokio::test]
async fn stop_ends_start() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    wait_until(|| socket_handle.connects() > 0).await;
    adapter.stop().await;

    let result = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("start returns after stop");
    assert_eq!(result.expect("the start task does not panic"), Ok(()));
}

#[tokio::test(start_paused = true)]
async fn auth_failure_reports_auth_and_keeps_retrying() {
    let log = Log::default();
    let client = FakeClient::new();
    client.script_bot_info(Err(ChannelError::Auth));
    client.script_bot_info(Err(ChannelError::Auth));
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    yield_until_health(&adapter, ListenerHealth::Degraded("auth".to_string())).await;

    assert!(
        !task.is_finished(),
        "auth failure must not stop the listener"
    );
    // The adapter retries the credential proof after a minute.
    for _ in 0..3 {
        if client.bot_info_calls() >= 2 {
            break;
        }
        tokio::time::advance(Duration::from_secs(60)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
    assert!(client.bot_info_calls() >= 2, "auth retry never happened");
    assert_eq!(socket_handle.connects(), 0);

    adapter.stop().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("start returns after stop")
            .expect("the start task does not panic")
            .is_ok()
    );
}

#[tokio::test(start_paused = true)]
async fn conflict_retries_after_sixty_seconds() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    socket_handle.fail_next_connect(ChannelError::Conflict);
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    yield_until_health(&adapter, ListenerHealth::Degraded("conflict".to_string())).await;
    assert_eq!(socket_handle.connects(), 1);
    assert_eq!(adapter.reconnect_attempts(), 1);

    // Less than a minute in, the adapter is still waiting.
    tokio::time::advance(Duration::from_secs(59)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(socket_handle.connects(), 1);

    // One more second and the second attempt happens.
    tokio::time::advance(Duration::from_secs(1)).await;
    yield_until(|| socket_handle.connects() == 2).await;
    yield_until_health(&adapter, ListenerHealth::Unknown).await;
    assert_eq!(adapter.reconnect_attempts(), 1);

    adapter.stop().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("start returns after stop")
            .expect("the start task does not panic")
            .is_ok()
    );
}

#[tokio::test(start_paused = true)]
async fn transport_failure_waits_the_endpoint_reconnect_interval() {
    let log = Log::default();
    let client = FakeClient::new();
    client.script_endpoint(Ok(WsEndpoint {
        url: "wss://open.feishu.example/ws".to_string(),
        service_id: Some(1),
        ping_interval: PING_INTERVAL,
        reconnect_interval: RECONNECT_INTERVAL,
    }));
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    socket_handle.fail_next_connect(ChannelError::Transport("dns".to_string()));
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    yield_until_health(&adapter, ListenerHealth::Degraded("transport".to_string())).await;
    assert_eq!(adapter.reconnect_attempts(), 1);

    tokio::time::advance(Duration::from_secs(29)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(socket_handle.connects(), 1);

    tokio::time::advance(Duration::from_secs(1)).await;
    yield_until(|| socket_handle.connects() == 2).await;
    yield_until_health(&adapter, ListenerHealth::Unknown).await;

    adapter.stop().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("start returns after stop")
            .expect("the start task does not panic")
            .is_ok()
    );
}

#[tokio::test]
async fn capabilities_match_the_adapter_config() {
    let client = FakeClient::new();
    let (socket, _handle) = FakeSocket::new(Log::default());
    let adapter = adapter(&client, &socket);

    assert_eq!(
        adapter.capabilities(),
        ChannelCapabilities {
            supports_cards: true,
            supports_ack_reaction: true,
            supports_message_edit: true,
        }
    );
}

#[tokio::test]
async fn capabilities_include_message_edit() {
    let client = FakeClient::new();
    let (socket, _handle) = FakeSocket::new(Log::default());
    let adapter = adapter(&client, &socket);
    assert!(adapter.capabilities().supports_message_edit);
}

#[tokio::test]
async fn update_message_delegates_and_reports_success() {
    let client = FakeClient::new();
    let (socket, _handle) = FakeSocket::new(Log::default());
    let adapter = adapter(&client, &socket);
    let part = edit_part();
    assert!(adapter.update_message(&peer_key(), "om_1", &part).await);
    assert_eq!(client.updates(), vec![("om_1".to_string(), part)]);
}

#[tokio::test]
async fn a_failed_edit_reports_false_and_does_not_change_health() {
    let client = FakeClient::new();
    client.script_update(Err(SendFailure::Retryable {
        kind: SendErrorKind::RateLimited,
        retry_after: None,
    }));
    let (socket, _handle) = FakeSocket::new(Log::default());
    let adapter = adapter(&client, &socket);
    assert!(
        !adapter
            .update_message(&peer_key(), "om_1", &edit_part())
            .await
    );
    assert_eq!(adapter.health(), ListenerHealth::Unknown);
}

#[tokio::test]
async fn render_uses_a_card_for_every_part_and_has_no_cap() {
    let client = FakeClient::new();
    let (socket, _handle) = FakeSocket::new(Log::default());
    let adapter = adapter(&client, &socket);
    let draft = OutboundDraft {
        session_id: rsia_channel::SessionId::new(),
        turn_id: Some(rsia_channel::TurnId::new()),
        text: "paragraph one\n\n".repeat(20_000),
    };

    let parts = adapter.render(&draft).expect("rendering is infallible");
    assert!(!parts.is_empty());
    assert!(parts.iter().all(|part| part.format == PartFormat::Card));
    assert!(parts.len() > 8, "no cap: got {} parts", parts.len());
}

#[tokio::test]
async fn send_passes_the_peer_and_reply_anchor() {
    let client = FakeClient::new();
    let (socket, _handle) = FakeSocket::new(Log::default());
    let adapter = adapter(&client, &socket);
    let key = peer_key();
    let part = outbound_part(PartFormat::Card);
    client.script_send(Ok(SentPart {
        platform_message_id: Some("om_out".to_string()),
    }));

    let sent = adapter
        .send(&key, &part, Some("om_anchor"))
        .await
        .expect("the scripted send succeeds");
    assert_eq!(sent.platform_message_id.as_deref(), Some("om_out"));

    let recorded = client.sent();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].key, key);
    assert_eq!(recorded[0].part, part);
    assert_eq!(recorded[0].reply_to.as_deref(), Some("om_anchor"));
}

#[tokio::test]
async fn send_auth_failure_degrades_the_listener() {
    let client = FakeClient::new();
    let (socket, _handle) = FakeSocket::new(Log::default());
    let adapter = adapter(&client, &socket);
    let key = peer_key();
    let part = outbound_part(PartFormat::Plain);
    client.script_send(Err(SendFailure::Permanent {
        kind: SendErrorKind::Auth,
    }));

    let failure = adapter
        .send(&key, &part, None)
        .await
        .expect_err("the scripted send fails");
    assert_eq!(
        failure,
        SendFailure::Permanent {
            kind: SendErrorKind::Auth
        }
    );
    assert_eq!(
        adapter.health(),
        ListenerHealth::Degraded("auth".to_string())
    );
}

#[tokio::test]
async fn stop_interrupts_in_flight_connect() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    socket_handle.block_connect();
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    wait_until(|| socket_handle.connects() > 0).await;
    adapter.stop().await;

    let result = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("stop interrupts the handshake");
    assert_eq!(result.expect("the start task does not panic"), Ok(()));
}

#[tokio::test]
async fn stop_before_start_ends_immediately() {
    let client = FakeClient::new();
    let (socket, _handle) = FakeSocket::new(Log::default());
    let adapter = adapter(&client, &socket);
    let ingress: Arc<dyn InboundIngress> = FakeIngress::new(Log::default());

    // A pre-set stop must not be cleared by `start`.
    adapter.stop().await;
    let result = tokio::time::timeout(Duration::from_secs(1), adapter.start(ingress))
        .await
        .expect("a pre-set stop is honored");
    assert_eq!(result, Ok(()));
    assert_eq!(client.bot_info_calls(), 0);
}

#[tokio::test]
async fn config_error_returns_from_start() {
    let client = FakeClient::new();
    client.script_bot_info(Err(ChannelError::Config("bad secret ref".to_string())));
    let (socket, _handle) = FakeSocket::new(Log::default());
    let adapter = adapter(&client, &socket);
    let ingress: Arc<dyn InboundIngress> = FakeIngress::new(Log::default());

    let result = adapter.start(ingress).await;
    assert!(matches!(result, Err(ChannelError::Config(_))));
}

#[tokio::test]
async fn stop_during_retry_ends_start() {
    let log = Log::default();
    let client = FakeClient::new();
    client.script_bot_info(Err(ChannelError::Auth));
    let (socket, _handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    wait_until(|| adapter.health() == ListenerHealth::Degraded("auth".to_string())).await;
    adapter.stop().await;

    let result = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("stop interrupts the retry sleep");
    assert_eq!(result.expect("the start task does not panic"), Ok(()));
}

#[tokio::test]
async fn health_labels_are_channel_error_variant_names() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    socket_handle.close_next();
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    wait_until(|| matches!(adapter.health(), ListenerHealth::Degraded(_))).await;

    let ListenerHealth::Degraded(reason) = adapter.health() else {
        panic!("the closed connection must degrade health");
    };
    assert!(
        [
            "config",
            "auth",
            "transport",
            "protocol",
            "conflict",
            "unsupported"
        ]
        .contains(&reason.as_str()),
        "unexpected health reason {reason:?}"
    );
    assert_eq!(reason, "transport");
    assert_ne!(reason, "idle");
    assert_ne!(reason, "closed");

    adapter.stop().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("start returns after stop")
            .expect("the start task does not panic")
            .is_ok()
    );
}

#[tokio::test]
async fn non_message_event_is_acknowledged() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    socket_handle.push_frame(frame(
        "event",
        Some(json!({
            "header": {"event_id": "evt_chat", "event_type": "im.chat.updated_v1"},
        })),
    ));

    let task = spawn(&adapter, &ingress);
    wait_until(|| log.entries().contains(&"ack".to_string())).await;

    assert!(ingress.events().is_empty());
    let sent = socket_handle.sent_frames();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].payload.as_deref(), Some(ACK_PAYLOAD));

    adapter.stop().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("start returns after stop")
            .expect("the start task does not panic")
            .is_ok()
    );
}

#[tokio::test]
async fn malformed_message_event_is_acknowledged() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    // A message event missing `event.sender` cannot be parsed and redelivery
    // cannot change that.
    socket_handle.push_frame(frame(
        "event",
        Some(json!({
            "header": {"event_id": "evt_bad", "event_type": "im.message.receive_v1"},
        })),
    ));

    let task = spawn(&adapter, &ingress);
    wait_until(|| log.entries().contains(&"ack".to_string())).await;

    assert!(ingress.events().is_empty());
    let sent = socket_handle.sent_frames();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].payload.as_deref(), Some(ACK_PAYLOAD));

    adapter.stop().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("start returns after stop")
            .expect("the start task does not panic")
            .is_ok()
    );
}

#[tokio::test]
async fn a_group_event_is_enriched_before_it_reaches_the_ingress() {
    let log = Log::default();
    let client = FakeClient::new();
    client.script_thread(Some(ThreadId::parse("omt_1").unwrap()));
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    socket_handle.push_frame(frame(
        "event",
        Some(json!({
            "header": {"event_id": "evt_group", "event_type": "im.message.receive_v1"},
            "event": {
                "sender": {"sender_id": {"open_id": "ou_bob"}, "sender_type": "user"},
                "message": {
                    "message_id": "om_group",
                    "chat_id": "oc_1",
                    "chat_type": "topic_group",
                    "msg_type": "text",
                    "content": json!({"text": "@_user_1 hi"}).to_string(),
                    "mentions": [
                        {"key": "@_user_1", "id": {"open_id": "ou_bot"}, "name": "Bot"}
                    ]
                }
            }
        })),
    ));

    let task = spawn(&adapter, &ingress);
    wait_for_ingest(&ingress).await;

    let event = ingress.events().remove(0);
    assert_eq!(event.target_kind, Some(TargetKind::Group));
    assert_eq!(event.target_id, PeerId::new("oc_1"));
    assert!(event.mentions_bot);
    assert!(event.bot_identity_known);
    assert_eq!(event.thread_id, Some(ThreadId::parse("omt_1").unwrap()));
    assert_eq!(client.thread_calls(), 1);

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test]
async fn a_plain_group_never_reports_a_thread() {
    let log = Log::default();
    let client = FakeClient::new();
    client.script_thread(None);
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    socket_handle.push_frame(frame(
        "event",
        Some(json!({
            "header": {"event_id": "evt_root", "event_type": "im.message.receive_v1"},
            "event": {
                "sender": {"sender_id": {"open_id": "ou_bob"}, "sender_type": "user"},
                "message": {
                    "message_id": "om_rooted",
                    "chat_id": "oc_1",
                    "chat_type": "group",
                    "root_id": "om_root",
                    "msg_type": "text",
                    "content": json!({"text": "hi"}).to_string()
                }
            }
        })),
    ));

    let task = spawn(&adapter, &ingress);
    wait_for_ingest(&ingress).await;

    let event = ingress.events().remove(0);
    assert_eq!(
        event.thread_id, None,
        "a plain group has no threads, even with a root id"
    );
    assert_eq!(
        event.root_message_id, None,
        "a plain group's root is a reply chain, not a topic anchor"
    );
    assert_eq!(
        client.thread_calls(),
        0,
        "a plain group is never backfilled"
    );

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test]
async fn a_topic_group_without_a_thread_falls_back_to_the_root_message() {
    let log = Log::default();
    let client = FakeClient::new();
    client.script_thread(None);
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    socket_handle.push_frame(frame(
        "event",
        Some(json!({
            "header": {"event_id": "evt_topic_root", "event_type": "im.message.receive_v1"},
            "event": {
                "sender": {"sender_id": {"open_id": "ou_bob"}, "sender_type": "user"},
                "message": {
                    "message_id": "om_topic_rooted",
                    "chat_id": "oc_1",
                    "chat_type": "topic_group",
                    "root_id": "om_root",
                    "msg_type": "text",
                    "content": json!({"text": "hi"}).to_string()
                }
            }
        })),
    ));

    let task = spawn(&adapter, &ingress);
    wait_for_ingest(&ingress).await;

    let event = ingress.events().remove(0);
    assert_eq!(event.thread_id, Some(ThreadId::parse("om_root").unwrap()));
    assert_eq!(client.thread_calls(), 1);

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test(start_paused = true)]
async fn a_hanging_name_lookup_acks_at_the_budget_with_no_name() {
    let log = Log::default();
    let client = FakeClient::new();
    client.hang_names();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    socket_handle.push_frame(frame(
        "event",
        Some(message_payload("evt_budget", "om_budget", "hello")),
    ));

    let task = spawn(&adapter, &ingress);
    yield_until(|| client.name_calls() == 1).await;
    tokio::time::advance(Duration::from_millis(1_100)).await;
    yield_until(|| log.entries().contains(&"ack".to_string())).await;

    let event = ingress.events().remove(0);
    assert_eq!(event.sender_name, None);
    assert_eq!(log.entries(), vec!["ingest".to_string(), "ack".to_string()]);

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test(start_paused = true)]
async fn a_hanging_thread_lookup_falls_back_to_the_root_within_the_budget() {
    let log = Log::default();
    let client = FakeClient::new();
    client.hang_threads();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    socket_handle.push_frame(frame(
        "event",
        Some(topic_message_payload(
            "evt_hang_thread",
            "om_hang_thread",
            None,
        )),
    ));

    let task = spawn(&adapter, &ingress);
    yield_until(|| client.thread_calls() == 1).await;
    tokio::time::advance(Duration::from_millis(1_100)).await;
    yield_until(|| log.entries().contains(&"ack".to_string())).await;

    let event = ingress.events().remove(0);
    assert_eq!(event.thread_id, Some(ThreadId::parse("om_root").unwrap()));

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test(start_paused = true)]
async fn a_slow_name_does_not_discard_a_resolved_thread() {
    let log = Log::default();
    let client = FakeClient::new();
    client.script_thread(Some(ThreadId::parse("omt_1").unwrap()));
    client.hang_names();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    socket_handle.push_frame(frame(
        "event",
        Some(topic_message_payload("evt_slow_name", "om_slow_name", None)),
    ));

    let task = spawn(&adapter, &ingress);
    yield_until(|| client.name_calls() == 1).await;
    tokio::time::advance(Duration::from_millis(1_100)).await;
    yield_until(|| log.entries().contains(&"ack".to_string())).await;

    let event = ingress.events().remove(0);
    assert_eq!(event.thread_id, Some(ThreadId::parse("omt_1").unwrap()));

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test]
async fn a_payload_thread_is_never_looked_up() {
    let log = Log::default();
    let client = FakeClient::new();
    // A call would succeed, so a zero count proves the adapter never asked.
    client.script_thread(Some(ThreadId::parse("omt_scripted").unwrap()));
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    socket_handle.push_frame(frame(
        "event",
        Some(topic_message_payload(
            "evt_hot",
            "om_hot",
            Some("omt_payload"),
        )),
    ));

    let task = spawn(&adapter, &ingress);
    wait_for_ingest(&ingress).await;

    let event = ingress.events().remove(0);
    assert_eq!(
        event.thread_id,
        Some(ThreadId::parse("omt_payload").unwrap())
    );
    assert_eq!(client.thread_calls(), 0);

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test]
async fn lifecycle_events_reach_the_ingress_and_are_acknowledged() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    socket_handle.push_frame(frame(
        "event",
        Some(json!({
            "header": {"event_id": "evt_removed", "event_type": "im.chat.member.bot.deleted_v1"},
            "event": {"chat_id": "oc_1"}
        })),
    ));

    let task = spawn(&adapter, &ingress);
    wait_until(|| log.entries().contains(&"ack".to_string())).await;

    let lifecycles = ingress.lifecycles();
    assert_eq!(lifecycles.len(), 1);
    assert_eq!(lifecycles[0].kind, ChannelLifecycleKind::BotRemoved);
    assert_eq!(lifecycles[0].target_id, PeerId::new("oc_1"));
    assert_eq!(
        socket_handle.sent_frames()[0].payload.as_deref(),
        Some(ACK_PAYLOAD)
    );

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test]
async fn a_failed_lifecycle_is_not_acknowledged() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    ingress.script_lifecycle(Err(ChannelError::Transport("database is busy".to_string())));
    socket_handle.push_frame(frame(
        "event",
        Some(json!({
            "header": {"event_id": "evt_disbanded", "event_type": "im.chat.disbanded_v1"},
            "event": {"chat_id": "oc_1"}
        })),
    ));

    let task = spawn(&adapter, &ingress);
    wait_until(|| log.entries().contains(&"lifecycle".to_string())).await;
    // Give the adapter a moment to write a frame it should not write.
    tokio::time::sleep(Duration::from_millis(20)).await;

    assert!(socket_handle.sent_frames().is_empty());

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test]
async fn a_malformed_lifecycle_event_is_acknowledged() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    // A lifecycle event without a chat id cannot be parsed, and redelivery
    // cannot change that.
    socket_handle.push_frame(frame(
        "event",
        Some(json!({
            "header": {"event_id": "evt_bad_lifecycle", "event_type": "im.chat.disbanded_v1"},
            "event": {}
        })),
    ));

    let task = spawn(&adapter, &ingress);
    wait_until(|| log.entries().contains(&"ack".to_string())).await;

    assert!(ingress.lifecycles().is_empty());
    let sent = socket_handle.sent_frames();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].payload.as_deref(), Some(ACK_PAYLOAD));

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

fn approval_card() -> rsia_channel::ApprovalCard {
    rsia_channel::ApprovalCard {
        title: "Your approval is required (tool call)".into(),
        body: "run_command ls -la".into(),
        text: "Your approval is required (tool call)\nrun_command ls -la\n\
               Reply /approve a1b2 to allow once\n\
               Reply /deny a1b2 to deny\n\
               Reply /always a1b2 to always allow (writes the project rule)\n\
               Valid until 12:30"
            .into(),
        choices: vec![
            rsia_channel::ApprovalChoice {
                label: "Allow once".into(),
                command: "/approve a1b2".into(),
            },
            rsia_channel::ApprovalChoice {
                label: "Always allow".into(),
                command: "/always a1b2".into(),
            },
            rsia_channel::ApprovalChoice {
                label: "Deny".into(),
                command: "/deny a1b2".into(),
            },
        ],
        tone: rsia_channel::ApprovalCardTone::Pending,
    }
}

#[test]
fn approval_buttons_render_a_card_with_the_plain_fallback() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, _handle) = FakeSocket::new(log);
    let adapter = adapter(&client, &socket);
    let card = approval_card();
    let part = adapter.render_approval(&card);
    assert_eq!(part.format, PartFormat::Card);
    assert_eq!(part.plain_text, card.text);
    let value: Value = serde_json::from_str(&part.text).expect("valid card json");
    assert_eq!(value["header"]["template"], "orange");
    assert_eq!(
        value["body"]["elements"][1]["columns"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn disabled_buttons_or_an_oversized_card_render_plain_text() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, _handle) = FakeSocket::new(log);
    let mut config = adapter_config();
    config.approval_buttons = false;
    let adapter = Arc::new(FeishuAdapter::new(
        config,
        Arc::clone(&client) as Arc<dyn FeishuClient>,
        Arc::clone(&socket) as Arc<dyn FeishuSocket>,
    ));
    let card = approval_card();
    let part = adapter.render_approval(&card);
    assert_eq!(part.format, PartFormat::Plain);
    assert_eq!(part.text, card.text);

    let mut enabled = adapter_config();
    enabled.approval_buttons = true;
    let adapter = Arc::new(FeishuAdapter::new(
        enabled,
        Arc::clone(&client) as Arc<dyn FeishuClient>,
        Arc::clone(&socket) as Arc<dyn FeishuSocket>,
    ));
    let oversized = rsia_channel::ApprovalCard {
        body: "x".repeat(rsia_channel::CARD_MAX_BYTES),
        ..approval_card()
    };
    let part = adapter.render_approval(&oversized);
    assert_eq!(part.format, PartFormat::Plain);
    assert_eq!(part.text, oversized.text);
}

#[test]
fn a_pending_card_without_choices_renders_plain_text() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, _handle) = FakeSocket::new(log);
    let adapter = adapter(&client, &socket);
    let card = rsia_channel::ApprovalCard {
        choices: Vec::new(),
        ..approval_card()
    };
    let part = adapter.render_approval(&card);
    assert_eq!(part.format, PartFormat::Plain);
    assert_eq!(part.text, card.text);
}

#[test]
fn a_terminal_card_renders_as_a_card_without_buttons() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, _handle) = FakeSocket::new(log);
    let adapter = adapter(&client, &socket);
    let card = approval_card().resolved(rsia_channel::ApprovalCardTone::Allowed, "Allowed");
    let part = adapter.render_approval(&card);
    assert_eq!(part.format, PartFormat::Card);
    let value: Value = serde_json::from_str(&part.text).expect("valid card json");
    assert_eq!(value["header"]["template"], "green");
    assert_eq!(value["body"]["elements"].as_array().unwrap().len(), 1);
}

#[test]
fn an_oversized_terminal_card_falls_back_to_plain() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, _handle) = FakeSocket::new(log);
    let adapter = adapter(&client, &socket);
    let mut card = approval_card().resolved(rsia_channel::ApprovalCardTone::Allowed, "Allowed");
    card.body = "x".repeat(rsia_channel::CARD_MAX_BYTES);
    let part = adapter.render_approval(&card);
    assert_eq!(part.format, PartFormat::Plain);
    assert_eq!(part.text, card.text);
}

fn card_action_payload(event_id: &str, value: Value) -> Value {
    json!({
        "header": {"event_id": event_id, "event_type": "card.action.trigger"},
        "event": {
            "operator": {"open_id": "ou_owner"},
            "action": {"value": value},
            "context": {"open_message_id": "om_card", "open_chat_id": "oc_dm"}
        }
    })
}

#[tokio::test]
async fn card_action_is_ingested_then_acked() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    ingress.script(Ok(IngestOutcome::Command { session_id: None }));
    handle.push_frame(frame(
        "event",
        Some(card_action_payload(
            "evt_card",
            json!({"c": "/approve a1b2"}),
        )),
    ));

    let task = spawn(&adapter, &ingress);
    wait_for_ingest(&ingress).await;
    wait_until(|| log.entries().len() > 1).await;

    assert_eq!(log.entries(), vec!["ingest".to_string(), "ack".to_string()]);
    let events = ingress.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].external_id, "card:evt_card");
    assert_eq!(events[0].text.as_deref(), Some("/approve a1b2"));
    assert_eq!(events[0].target_kind, Some(TargetKind::Direct));
    assert_eq!(events[0].target_id, PeerId::new("ou_owner"));
    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

fn endpoint_with_service(service_id: Option<i32>) -> Result<WsEndpoint, ChannelError> {
    Ok(WsEndpoint {
        url: "wss://open.feishu.example/ws".to_string(),
        service_id,
        ping_interval: PING_INTERVAL,
        reconnect_interval: RECONNECT_INTERVAL,
    })
}

/// The ping frames the adapter wrote, in order.
fn pings(handle: &SocketHandle) -> Vec<Frame> {
    handle
        .sent_frames()
        .into_iter()
        .filter(|frame| header(frame, "type") == Some("ping"))
        .collect()
}

#[tokio::test]
async fn the_first_frame_after_attach_is_a_ping() {
    let log = Log::default();
    let client = FakeClient::new();
    client.script_endpoint(endpoint_with_service(Some(42)));
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter_with(heartbeat_config(), &client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    wait_until(|| !pings(&socket_handle).is_empty()).await;

    let sent = socket_handle.sent_frames();
    assert_eq!(sent.len(), 1, "the ping is the first frame written");
    assert_eq!(header(&sent[0], "type"), Some("ping"));
    assert_eq!(sent[0].seq_id, 1);
    assert_eq!(sent[0].service, 42);
    assert_eq!(sent[0].method, 0);
    assert_eq!(sent[0].payload, None);

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test]
async fn malformed_card_action_is_acked_without_ingest() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    handle.push_frame(frame(
        "event",
        Some(card_action_payload("evt_bad", json!({"c": "/approve"}))),
    ));

    let task = spawn(&adapter, &ingress);
    wait_until(|| log.entries().contains(&"ack".to_string())).await;

    assert!(ingress.events().is_empty());
    assert_eq!(log.entries(), vec!["ack".to_string()]);

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test]
async fn a_missing_service_id_pings_with_zero() {
    let log = Log::default();
    let client = FakeClient::new();
    client.script_endpoint(endpoint_with_service(None));
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter_with(heartbeat_config(), &client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    wait_until(|| !pings(&socket_handle).is_empty()).await;

    assert_eq!(
        pings(&socket_handle)[0].service,
        0,
        "a missing service id falls back to zero"
    );

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test]
async fn card_action_ingest_failure_is_not_acked() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    ingress.script(Err(ChannelError::Transport("database is busy".to_string())));
    handle.push_frame(frame(
        "event",
        Some(card_action_payload("evt_retry", json!({"c": "/deny a1b2"}))),
    ));

    let task = spawn(&adapter, &ingress);
    wait_for_ingest(&ingress).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    assert_eq!(log.entries(), vec!["ingest".to_string()]);
    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test(start_paused = true)]
async fn a_ping_is_sent_every_heartbeat() {
    let log = Log::default();
    let client = FakeClient::new();
    client.script_endpoint(endpoint_with_service(Some(1)));
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter_with(heartbeat_config(), &client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    yield_until(|| pings(&socket_handle).len() == 1).await;

    tokio::time::advance(Duration::from_secs(120)).await;
    yield_until(|| pings(&socket_handle).len() == 2).await;

    assert_eq!(pings(&socket_handle)[1].seq_id, 2);
    assert_eq!(socket_handle.connects(), 1);

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test(start_paused = true)]
async fn the_ping_cadence_is_clamped_to_the_heartbeat_interval() {
    let log = Log::default();
    let client = FakeClient::new();
    // The platform advertises a ping interval far beyond the heartbeat clamp.
    // Pinging at the raw interval would leave the 450-second deadline to fire
    // first and churn a healthy connection.
    let mut endpoint = endpoint_with_service(Some(1)).expect("the endpoint is valid");
    endpoint.ping_interval = Duration::from_secs(600);
    client.script_endpoint(Ok(endpoint));
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter_with(heartbeat_config(), &client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    yield_until(|| pings(&socket_handle).len() == 1).await;

    // At the clamped upper bound of 300 seconds the second ping must exist.
    tokio::time::advance(Duration::from_secs(300)).await;
    yield_until(|| pings(&socket_handle).len() == 2).await;

    assert_eq!(pings(&socket_handle)[1].seq_id, 2);
    assert_eq!(
        socket_handle.connects(),
        1,
        "the connection is never declared dead"
    );

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test(start_paused = true)]
async fn a_silent_connection_is_declared_dead_at_one_and_a_half_heartbeats() {
    let log = Log::default();
    let client = FakeClient::new();
    client.script_endpoint(endpoint_with_service(Some(1)));
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter_with(heartbeat_config(), &client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    yield_until(|| pings(&socket_handle).len() == 1).await;

    // At 1.4 heartbeats the 1.5x deadline has not fired, even though the
    // second ping has.
    tokio::time::advance(Duration::from_secs(168)).await;
    yield_until(|| pings(&socket_handle).len() == 2).await;
    assert_eq!(socket_handle.connects(), 1);
    assert_ne!(
        adapter.health(),
        ListenerHealth::Degraded("transport".to_string())
    );

    // A tenth of a heartbeat plus a millisecond crosses the 180-second mark.
    tokio::time::advance(Duration::from_millis(12_001)).await;
    yield_until_health(&adapter, ListenerHealth::Degraded("transport".to_string())).await;
    yield_until(|| adapter.reconnect_attempts() == 1).await;
    assert_eq!(adapter.reconnect_attempts(), 1);
    assert_eq!(socket_handle.closes(), 1);

    tokio::time::advance(Duration::from_secs(30)).await;
    yield_until(|| socket_handle.connects() == 2).await;

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test(start_paused = true)]
async fn an_event_keeps_the_connection_alive_without_a_pong() {
    let log = Log::default();
    let client = FakeClient::new();
    client.script_endpoint(endpoint_with_service(Some(1)));
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter_with(heartbeat_config(), &client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    yield_until(|| pings(&socket_handle).len() == 1).await;

    for index in 0..6 {
        socket_handle.push_frame(frame(
            "event",
            Some(message_payload(
                &format!("evt_keep_{index}"),
                &format!("om_keep_{index}"),
                "hello",
            )),
        ));
        yield_until(|| ingress.events().len() > index).await;
        tokio::time::advance(Duration::from_secs(60)).await;
    }

    // 360 virtual seconds without a single pong: the events are enough.
    assert_eq!(socket_handle.connects(), 1);
    assert_ne!(
        adapter.health(),
        ListenerHealth::Degraded("transport".to_string())
    );

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test(start_paused = true)]
async fn heartbeat_off_sends_no_ping_and_keeps_the_old_silence_rule() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter(&client, &socket);
    let ingress = FakeIngress::new(log.clone());
    socket_handle.push_frame(frame("pong", Some(json!({"x": 1}))));

    let task = spawn(&adapter, &ingress);
    yield_until(|| socket_handle.reads() == 1).await;

    // A pong is an unknown frame type with heartbeat off: no ack, no ingest.
    assert!(
        socket_handle.sent_frames().is_empty(),
        "the closed mode never pings"
    );
    assert!(ingress.events().is_empty());
    assert!(ingress.lifecycles().is_empty());

    // The old rule checks silence on each ping tick: 120 < 180 keeps the
    // connection, 240 >= 180 drops it.
    tokio::time::advance(Duration::from_secs(120)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(socket_handle.connects(), 1);
    assert_eq!(adapter.reconnect_attempts(), 0);

    tokio::time::advance(Duration::from_secs(120)).await;
    yield_until(|| adapter.reconnect_attempts() == 1).await;
    assert!(socket_handle.sent_frames().is_empty());

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_first_ping_is_a_transport_failure() {
    let log = Log::default();
    let client = FakeClient::new();
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    socket_handle.fail_next_send();
    let adapter = adapter_with(heartbeat_config(), &client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    yield_until_health(&adapter, ListenerHealth::Degraded("transport".to_string())).await;
    yield_until(|| adapter.reconnect_attempts() == 1).await;
    assert_eq!(adapter.reconnect_attempts(), 1);

    tokio::time::advance(Duration::from_secs(30)).await;
    yield_until(|| socket_handle.connects() == 2).await;

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}

#[tokio::test(start_paused = true)]
async fn an_unknown_pong_payload_only_refreshes_liveness() {
    let log = Log::default();
    let client = FakeClient::new();
    client.script_endpoint(endpoint_with_service(Some(1)));
    let (socket, socket_handle) = FakeSocket::new(log.clone());
    let adapter = adapter_with(heartbeat_config(), &client, &socket);
    let ingress = FakeIngress::new(log);

    let task = spawn(&adapter, &ingress);
    yield_until(|| pings(&socket_handle).len() == 1).await;

    // Push the pong a third of the way into the 180-second deadline. The
    // payload is not JSON at all, so nothing can parse it as an event.
    tokio::time::advance(Duration::from_secs(100)).await;
    let reads_before = socket_handle.reads();
    socket_handle.push_frame(frame_raw("pong", Some(b"not json at all".to_vec())));
    yield_until(|| socket_handle.reads() > reads_before).await;

    assert!(ingress.events().is_empty());
    assert!(ingress.lifecycles().is_empty());
    let sent = socket_handle.sent_frames();
    assert_eq!(sent.len(), 1, "only the ping was written");
    assert_eq!(header(&sent[0], "type"), Some("ping"));

    // 200 virtual seconds have passed since attach, past the original
    // 180-second deadline: only the pong can have kept the connection alive.
    tokio::time::advance(Duration::from_secs(100)).await;
    yield_until(|| pings(&socket_handle).len() == 2).await;
    assert_eq!(socket_handle.connects(), 1);
    assert_ne!(
        adapter.health(),
        ListenerHealth::Degraded("transport".to_string())
    );

    // The refreshed deadline is at 280 seconds; without another pong the
    // connection is declared dead and reconnected after the retry delay.
    tokio::time::advance(Duration::from_secs(100)).await;
    yield_until(|| adapter.reconnect_attempts() == 1).await;
    assert_eq!(adapter.reconnect_attempts(), 1);
    tokio::time::advance(RECONNECT_INTERVAL).await;
    yield_until(|| socket_handle.connects() == 2).await;

    adapter.stop().await;
    let _ = tokio::time::timeout(Duration::from_secs(1), task).await;
}
