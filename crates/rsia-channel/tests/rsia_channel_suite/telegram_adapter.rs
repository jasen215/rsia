//! Telegram polling adapter lifecycle (spec 110.1 task 7).
//!
//! The platform client is a scripted seam: the tests observe poll offsets,
//! ingest and acknowledgement order, health transitions, typing refreshes, and
//! the retry cadence without touching a network or a real clock.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_channel::telegram::TelegramIdentity;
use rsia_channel::telegram::adapter::{TelegramAdapter, TelegramAdapterConfig, TelegramClient};
use rsia_channel::{
    BotId, ChannelAdapter, ChannelError, ChannelLifecycle, ChannelLifecycleKind, ConversationKey,
    InboundEvent, InboundIngress, IngestOutcome, ListenerHealth, OutboundDraft, OutboundPart,
    PartFormat, PeerId, RejectReason, SendErrorKind, SendFailure, SentPart, TargetKind, ThreadId,
};
use rsia_extension::SeamFuture;
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tokio::time::advance;

#[derive(Clone, Debug)]
struct SentCall {
    key: ConversationKey,
    part: OutboundPart,
    reply_to: Option<String>,
}

#[derive(Default)]
struct ClientState {
    identities: VecDeque<Result<TelegramIdentity, ChannelError>>,
    updates: VecDeque<Result<Vec<Value>, ChannelError>>,
    offsets: Vec<i64>,
    actions: Vec<ConversationKey>,
    acks: Vec<String>,
    sends: Vec<SentCall>,
    edits: Vec<(ConversationKey, String, OutboundPart)>,
    send_result: Option<Result<SentPart, SendFailure>>,
    edit_result: Option<Result<(), SendFailure>>,
}

struct FakeClient {
    state: Mutex<ClientState>,
    get_me_calls: AtomicU32,
    get_updates_calls: AtomicU32,
    command_calls: AtomicU32,
}

impl FakeClient {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ClientState::default()),
            get_me_calls: AtomicU32::new(0),
            get_updates_calls: AtomicU32::new(0),
            command_calls: AtomicU32::new(0),
        })
    }

    fn script_identity(&self, result: Result<TelegramIdentity, ChannelError>) {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .identities
            .push_back(result);
    }

    fn script_updates(&self, result: Result<Vec<Value>, ChannelError>) {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .updates
            .push_back(result);
    }

    fn script_send(&self, result: Result<SentPart, SendFailure>) {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .send_result = Some(result);
    }

    fn script_edit(&self, result: Result<(), SendFailure>) {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .edit_result = Some(result);
    }

    fn offsets(&self) -> Vec<i64> {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .offsets
            .clone()
    }

    fn actions(&self) -> Vec<ConversationKey> {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .actions
            .clone()
    }

    fn acks(&self) -> Vec<String> {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .acks
            .clone()
    }

    fn sends(&self) -> Vec<SentCall> {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .sends
            .clone()
    }

    fn edits(&self) -> Vec<(ConversationKey, String, OutboundPart)> {
        self.state
            .lock()
            .expect("client state is not poisoned")
            .edits
            .clone()
    }

    fn get_me_calls(&self) -> u32 {
        self.get_me_calls.load(Ordering::SeqCst)
    }

    fn get_updates_calls(&self) -> u32 {
        self.get_updates_calls.load(Ordering::SeqCst)
    }

    fn command_calls(&self) -> u32 {
        self.command_calls.load(Ordering::SeqCst)
    }
}

impl TelegramClient for FakeClient {
    fn get_me(&self) -> SeamFuture<'_, Result<TelegramIdentity, ChannelError>> {
        self.get_me_calls.fetch_add(1, Ordering::SeqCst);
        let result = self
            .state
            .lock()
            .expect("client state is not poisoned")
            .identities
            .pop_front();
        Box::pin(async move {
            match result {
                Some(result) => result,
                None => {
                    std::future::pending::<()>().await;
                    unreachable!("a pending identity never resolves")
                }
            }
        })
    }

    fn get_updates(
        &self,
        offset: i64,
        _limit: u32,
        _timeout_secs: u32,
    ) -> SeamFuture<'_, Result<Vec<Value>, ChannelError>> {
        self.get_updates_calls.fetch_add(1, Ordering::SeqCst);
        let result = {
            let mut state = self.state.lock().expect("client state is not poisoned");
            state.offsets.push(offset);
            state.updates.pop_front()
        };
        Box::pin(async move {
            match result {
                Some(result) => result,
                None => {
                    std::future::pending::<()>().await;
                    unreachable!("a pending poll never resolves")
                }
            }
        })
    }

    fn set_my_commands(&self) -> SeamFuture<'_, Result<(), ChannelError>> {
        self.command_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn send<'a>(
        &'a self,
        key: &'a ConversationKey,
        part: &'a OutboundPart,
        reply_to: Option<&'a str>,
    ) -> SeamFuture<'a, Result<SentPart, SendFailure>> {
        let key = key.clone();
        let part = part.clone();
        let reply_to = reply_to.map(str::to_string);
        let result = {
            let mut state = self.state.lock().expect("client state is not poisoned");
            state.sends.push(SentCall {
                key: key.clone(),
                part: part.clone(),
                reply_to: reply_to.clone(),
            });
            state.send_result.clone().unwrap_or(Ok(SentPart {
                platform_message_id: Some("1".to_string()),
            }))
        };
        Box::pin(async move { result })
    }

    fn update_message<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_message_id: &'a str,
        part: &'a OutboundPart,
    ) -> SeamFuture<'a, Result<(), SendFailure>> {
        let key = key.clone();
        let platform_message_id = platform_message_id.to_string();
        let part = part.clone();
        let result = {
            let mut state = self.state.lock().expect("client state is not poisoned");
            state.edits.push((key, platform_message_id, part));
            state.edit_result.clone().unwrap_or(Ok(()))
        };
        Box::pin(async move { result })
    }

    fn send_chat_action<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> SeamFuture<'a, Result<(), ChannelError>> {
        let key = key.clone();
        self.state
            .lock()
            .expect("client state is not poisoned")
            .actions
            .push(key);
        Box::pin(async { Ok(()) })
    }

    fn answer_callback_query<'a>(
        &'a self,
        id: &'a str,
    ) -> SeamFuture<'a, Result<(), ChannelError>> {
        let id = id.to_string();
        self.state
            .lock()
            .expect("client state is not poisoned")
            .acks
            .push(id);
        Box::pin(async { Ok(()) })
    }
}

struct FakeIngress {
    events: Mutex<Vec<InboundEvent>>,
    lifecycles: Mutex<Vec<ChannelLifecycle>>,
    results: Mutex<VecDeque<Result<IngestOutcome, ChannelError>>>,
}

impl FakeIngress {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
            lifecycles: Mutex::new(Vec::new()),
            results: Mutex::new(VecDeque::new()),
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
}

impl InboundIngress for FakeIngress {
    fn ingest(&self, event: InboundEvent) -> SeamFuture<'_, Result<IngestOutcome, ChannelError>> {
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
        self.lifecycles
            .lock()
            .expect("ingress state is not poisoned")
            .push(event);
        Box::pin(async { Ok(()) })
    }
}

fn identity() -> TelegramIdentity {
    TelegramIdentity {
        id: 99,
        username: Some("rsia_bot".into()),
    }
}

fn adapter_config() -> TelegramAdapterConfig {
    TelegramAdapterConfig {
        bot_id: BotId::new("pa"),
        approval_buttons: true,
    }
}

fn adapter(client: &Arc<FakeClient>) -> Arc<TelegramAdapter> {
    Arc::new(TelegramAdapter::new(
        adapter_config(),
        Arc::clone(client) as Arc<dyn TelegramClient>,
    ))
}

fn spawn(
    adapter: &Arc<TelegramAdapter>,
    ingress: &Arc<FakeIngress>,
) -> JoinHandle<Result<(), ChannelError>> {
    let adapter = Arc::clone(adapter);
    let ingress = Arc::clone(ingress) as Arc<dyn InboundIngress>;
    tokio::spawn(async move { adapter.start(ingress).await })
}

async fn stop_and_join(adapter: &Arc<TelegramAdapter>, task: JoinHandle<Result<(), ChannelError>>) {
    adapter.stop().await;
    let result = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("start returns after stop")
        .expect("the start task does not panic");
    assert!(result.is_ok(), "{result:?}");
}

async fn yield_until(mut predicate: impl FnMut() -> bool) {
    for _ in 0..50_000 {
        if predicate() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("condition was never satisfied");
}

fn peer_key() -> ConversationKey {
    ConversationKey {
        channel_id: rsia_channel::ChannelId::new("telegram"),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("42"),
        thread_id: None,
    }
}

fn group_key() -> ConversationKey {
    ConversationKey {
        channel_id: rsia_channel::ChannelId::new("telegram"),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("-100"),
        thread_id: Some(ThreadId::new("17")),
    }
}

fn message_update(update_id: i64, message_id: i64) -> Value {
    json!({
        "update_id": update_id,
        "message": {
            "message_id": message_id,
            "chat": { "id": 42, "type": "private" },
            "from": { "id": 42, "first_name": "Ada" },
            "text": "hi",
        },
    })
}

fn callback_update(update_id: i64, id: &str, data: &str) -> Value {
    json!({
        "update_id": update_id,
        "callback_query": {
            "id": id,
            "from": { "id": 42, "first_name": "Ada" },
            "data": data,
            "message": { "message_id": 1001 },
        },
    })
}

fn part() -> OutboundPart {
    OutboundPart {
        part_no: 1,
        text: "hi".to_string(),
        plain_text: "hi".to_string(),
        format: PartFormat::Plain,
    }
}

#[tokio::test]
async fn start_begins_polling_at_offset_zero_and_advances_per_update() {
    let client = FakeClient::new();
    client.script_identity(Ok(identity()));
    client.script_updates(Ok(vec![message_update(7, 1001)]));
    client.script_updates(Ok(vec![message_update(8, 1002)]));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();
    let task = spawn(&adapter, &ingress);

    yield_until(|| client.offsets().len() >= 2 && client.offsets()[1] == 8).await;
    assert_eq!(&client.offsets()[..2], &[0, 8]);
    assert_eq!(ingress.events().len(), 2);

    stop_and_join(&adapter, task).await;
}

#[tokio::test(start_paused = true)]
async fn an_ingest_error_retries_the_same_update_without_advancing() {
    let client = FakeClient::new();
    client.script_identity(Ok(identity()));
    client.script_updates(Ok(vec![message_update(7, 1001)]));
    client.script_updates(Ok(vec![message_update(7, 1001)]));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();
    ingress.script(Err(ChannelError::Transport("database is busy".into())));
    let task = spawn(&adapter, &ingress);

    yield_until(|| ingress.events().len() == 1).await;
    assert_eq!(&client.offsets()[..1], &[0]);
    assert_eq!(
        adapter.health(),
        ListenerHealth::Degraded("transport".to_string())
    );

    advance(Duration::from_secs(2)).await;
    yield_until(|| ingress.events().len() == 2).await;
    assert_eq!(&client.offsets()[..2], &[0, 0]);

    stop_and_join(&adapter, task).await;
}

#[tokio::test]
async fn a_rejected_message_advances_offset() {
    let client = FakeClient::new();
    client.script_identity(Ok(identity()));
    client.script_updates(Ok(vec![message_update(7, 1001)]));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();
    ingress.script(Ok(IngestOutcome::Rejected(RejectReason::UnsupportedMedia)));
    let task = spawn(&adapter, &ingress);

    yield_until(|| client.offsets().contains(&8)).await;

    stop_and_join(&adapter, task).await;
}

#[tokio::test]
async fn a_successful_poll_marks_the_listener_healthy() {
    let client = FakeClient::new();
    client.script_identity(Ok(identity()));
    client.script_updates(Ok(vec![message_update(7, 1001)]));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();
    let task = spawn(&adapter, &ingress);

    yield_until(|| adapter.health() == ListenerHealth::Healthy).await;

    stop_and_join(&adapter, task).await;
}

#[tokio::test(start_paused = true)]
async fn ninety_seconds_without_a_round_trip_is_degraded() {
    let client = FakeClient::new();
    client.script_identity(Ok(identity()));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();
    let task = spawn(&adapter, &ingress);

    yield_until(|| client.get_updates_calls() == 1).await;
    advance(Duration::from_secs(91)).await;
    assert_eq!(
        adapter.health(),
        ListenerHealth::Degraded("transport".to_string())
    );

    stop_and_join(&adapter, task).await;
}

#[tokio::test(start_paused = true)]
async fn conflict_retries_after_thirty_five_seconds() {
    let client = FakeClient::new();
    client.script_identity(Ok(identity()));
    client.script_updates(Err(ChannelError::Conflict));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();
    let task = spawn(&adapter, &ingress);

    yield_until(|| client.get_updates_calls() == 1).await;
    advance(Duration::from_secs(34)).await;
    tokio::task::yield_now().await;
    assert_eq!(client.get_updates_calls(), 1);

    advance(Duration::from_secs(1)).await;
    yield_until(|| client.get_updates_calls() == 2).await;

    stop_and_join(&adapter, task).await;
}

#[tokio::test(start_paused = true)]
async fn auth_is_reported_and_retried_after_sixty_seconds() {
    let client = FakeClient::new();
    client.script_identity(Err(ChannelError::Auth));
    client.script_identity(Ok(identity()));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();
    let task = spawn(&adapter, &ingress);

    yield_until(|| client.get_me_calls() == 1).await;
    assert_eq!(
        adapter.health(),
        ListenerHealth::Degraded("auth".to_string())
    );
    advance(Duration::from_secs(59)).await;
    tokio::task::yield_now().await;
    assert_eq!(client.get_me_calls(), 1);

    advance(Duration::from_secs(1)).await;
    yield_until(|| client.get_me_calls() == 2).await;

    stop_and_join(&adapter, task).await;
}

#[tokio::test]
async fn a_config_error_returns_from_start() {
    let client = FakeClient::new();
    client.script_identity(Err(ChannelError::Config("bad token".into())));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();

    let result = adapter
        .start(Arc::clone(&ingress) as Arc<dyn InboundIngress>)
        .await;
    assert!(matches!(result, Err(ChannelError::Config(_))));
}

#[tokio::test]
async fn lifecycle_events_reach_the_ingress() {
    let client = FakeClient::new();
    client.script_identity(Ok(identity()));
    client.script_updates(Ok(vec![json!({
        "update_id": 7,
        "my_chat_member": {
            "chat": { "id": -100, "type": "group" },
            "new_chat_member": { "status": "left" },
        },
    })]));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();
    let task = spawn(&adapter, &ingress);

    yield_until(|| ingress.lifecycles().len() == 1).await;
    let lifecycle = ingress.lifecycles().remove(0);
    assert_eq!(lifecycle.kind, ChannelLifecycleKind::BotRemoved);
    assert_eq!(lifecycle.target_kind, TargetKind::Group);
    assert_eq!(lifecycle.target_id.as_str(), "-100");

    stop_and_join(&adapter, task).await;
}

#[tokio::test]
async fn an_unacknowledged_callback_is_not_answered() {
    let client = FakeClient::new();
    client.script_identity(Ok(identity()));
    client.script_updates(Ok(vec![callback_update(7, "cb1", "/approve a1b2")]));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();
    ingress.script(Err(ChannelError::Transport("database is busy".into())));
    let task = spawn(&adapter, &ingress);

    yield_until(|| ingress.events().len() == 1).await;
    assert!(client.acks().is_empty());
    assert_eq!(&client.offsets()[..1], &[0]);

    stop_and_join(&adapter, task).await;
}

#[tokio::test]
async fn an_acknowledged_callback_is_answered_after_ingest() {
    let client = FakeClient::new();
    client.script_identity(Ok(identity()));
    client.script_updates(Ok(vec![callback_update(7, "cb1", "/approve a1b2")]));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();
    let task = spawn(&adapter, &ingress);

    yield_until(|| !client.acks().is_empty()).await;
    assert_eq!(client.acks(), vec!["cb1".to_string()]);
    yield_until(|| client.offsets().contains(&8)).await;

    stop_and_join(&adapter, task).await;
}

#[tokio::test]
async fn a_malformed_callback_is_acknowledged_and_not_ingested() {
    let client = FakeClient::new();
    client.script_identity(Ok(identity()));
    client.script_updates(Ok(vec![callback_update(7, "cb1", "/nope")]));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();
    let task = spawn(&adapter, &ingress);

    yield_until(|| !client.acks().is_empty()).await;
    assert_eq!(client.acks(), vec!["cb1".to_string()]);
    assert!(ingress.events().is_empty());
    yield_until(|| client.offsets().contains(&8)).await;

    stop_and_join(&adapter, task).await;
}

#[tokio::test(start_paused = true)]
async fn typing_refreshes_every_four_seconds_and_stops() {
    let client = FakeClient::new();
    let adapter = adapter(&client);
    let key = peer_key();

    adapter.activity_start(&key).await;
    yield_until(|| client.actions().len() == 1).await;
    advance(Duration::from_secs(4)).await;
    yield_until(|| client.actions().len() == 2).await;

    adapter.activity_stop(&key).await;
    advance(Duration::from_secs(20)).await;
    tokio::task::yield_now().await;
    assert_eq!(client.actions().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_second_activity_start_keeps_one_typing_task() {
    let client = FakeClient::new();
    let adapter = adapter(&client);
    let key = peer_key();

    adapter.activity_start(&key).await;
    yield_until(|| client.actions().len() == 1).await;
    adapter.activity_start(&key).await;
    tokio::task::yield_now().await;
    assert_eq!(client.actions().len(), 1);

    advance(Duration::from_secs(4)).await;
    yield_until(|| client.actions().len() == 2).await;
    tokio::task::yield_now().await;
    assert_eq!(client.actions().len(), 2);

    adapter.activity_stop(&key).await;
}

#[tokio::test(start_paused = true)]
async fn stop_aborts_every_typing_task() {
    let client = FakeClient::new();
    let adapter = adapter(&client);

    adapter.activity_start(&peer_key()).await;
    adapter.activity_start(&group_key()).await;
    yield_until(|| client.actions().len() == 2).await;

    adapter.stop().await;
    advance(Duration::from_secs(20)).await;
    tokio::task::yield_now().await;
    assert_eq!(client.actions().len(), 2);
}

#[tokio::test]
async fn send_and_update_delegate_to_the_client() {
    let client = FakeClient::new();
    let adapter = adapter(&client);
    let key = peer_key();

    let sent = adapter
        .send(&key, &part(), Some("9"))
        .await
        .expect("send succeeds");
    assert_eq!(sent.platform_message_id.as_deref(), Some("1"));
    let calls = client.sends();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].key, key);
    assert_eq!(calls[0].part, part());
    assert_eq!(calls[0].reply_to.as_deref(), Some("9"));

    client.script_send(Err(SendFailure::Permanent {
        kind: SendErrorKind::Auth,
    }));
    assert!(adapter.send(&key, &part(), None).await.is_err());
    assert_eq!(
        adapter.health(),
        ListenerHealth::Degraded("auth".to_string())
    );

    client.script_edit(Err(SendFailure::Permanent {
        kind: SendErrorKind::Unknown,
    }));
    assert!(!adapter.update_message(&key, "11", &part()).await);
    assert_eq!(client.edits().len(), 1);

    client.script_edit(Ok(()));
    assert!(adapter.update_message(&key, "11", &part()).await);
}

#[tokio::test(start_paused = true)]
async fn reconnect_attempts_increase_on_each_failed_poll() {
    let client = FakeClient::new();
    client.script_identity(Ok(identity()));
    client.script_updates(Err(ChannelError::Transport("down".into())));
    client.script_updates(Err(ChannelError::Transport("down".into())));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();
    let task = spawn(&adapter, &ingress);

    yield_until(|| adapter.reconnect_attempts() == 1).await;
    advance(Duration::from_secs(5)).await;
    yield_until(|| adapter.reconnect_attempts() == 2).await;
    assert_eq!(adapter.reconnect_attempts(), 2);

    stop_and_join(&adapter, task).await;
}

#[tokio::test(start_paused = true)]
async fn health_labels_use_poll_conflict_for_a_conflict() {
    let client = FakeClient::new();
    client.script_identity(Ok(identity()));
    client.script_updates(Err(ChannelError::Conflict));
    let adapter = adapter(&client);
    let ingress = FakeIngress::new();
    let task = spawn(&adapter, &ingress);

    yield_until(|| adapter.health() == ListenerHealth::Degraded("poll_conflict".to_string())).await;

    stop_and_join(&adapter, task).await;
}

#[tokio::test]
async fn render_produces_telegram_card_parts() {
    let client = FakeClient::new();
    let adapter = adapter(&client);
    let parts = adapter
        .render(&OutboundDraft {
            session_id: rsia_channel::SessionId::new(),
            turn_id: None,
            text: "**hi**".into(),
        })
        .expect("render succeeds");
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].format, PartFormat::Card);
    assert_eq!(parts[0].plain_text, "hi");
    assert_eq!(adapter.id(), rsia_channel::ChannelId::new("telegram"));
    assert_eq!(
        adapter.capabilities(),
        rsia_channel::ChannelCapabilities {
            supports_cards: true,
            supports_ack_reaction: false,
            supports_message_edit: true,
        }
    );
    assert_eq!(adapter.id(), rsia_channel::ChannelId::new("telegram"));
    assert!(
        client.command_calls() <= 1,
        "render never calls the network"
    );
}

#[tokio::test]
async fn an_update_without_an_id_does_not_reset_the_offset() {
    let client = FakeClient::new();
    client.script_identity(Ok(identity()));
    client.script_updates(Ok(vec![
        message_update(8, 1002),
        json!({
            "message": {
                "message_id": 1001,
                "chat": { "id": 42, "type": "private" },
                "from": { "id": 42, "first_name": "Ada" },
                "text": "hi",
            },
        }),
    ]));
    let ingress = FakeIngress::new();
    let adapter = adapter(&client);
    let task = spawn(&adapter, &ingress);

    yield_until(|| client.offsets().len() >= 2).await;
    assert_eq!(client.offsets()[0], 0);
    assert_eq!(
        client.offsets()[1],
        9,
        "a malformed update must not reset the offset"
    );

    stop_and_join(&adapter, task).await;
}

#[tokio::test(start_paused = true)]
async fn activity_start_after_stop_spawns_no_typing_task() {
    let client = FakeClient::new();
    let adapter = adapter(&client);
    let key = peer_key();

    adapter.stop().await;
    adapter.activity_start(&key).await;
    advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;

    assert!(client.actions().is_empty());
}
