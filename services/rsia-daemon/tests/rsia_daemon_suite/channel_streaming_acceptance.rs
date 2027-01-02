#![allow(dead_code, unused_imports)]
//! End-to-end acceptance for the streaming draft over the real adapter.
//!
//! This test wires the production `FeishuAdapter` (real Card 2.0 render,
//! capabilities, `send`/`update_message` delegation), the production
//! `DraftRegistry`, the production `OutboxService`, and SQLite together. Only
//! the external Feishu HTTP endpoint is scripted: the real platform cannot be
//! reached from this test environment, so the `FeishuClient` seam records the
//! wire calls instead. Everything the daemon itself decides is production code.

#![cfg(unix)]

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rsia_channel::feishu::WsEndpoint;
use rsia_channel::feishu::adapter::{FeishuAdapter, FeishuAdapterConfig, FeishuClient};
use rsia_channel::feishu::ws::{FeishuSocket, WsConnection};
use rsia_channel::{
    BotId, BotTarget, ChannelAdapter, ChannelDomain, ChannelError, ChannelId, ConversationKey,
    OutboundPart, PeerId, SendFailure, SentPart, TargetKind, card_parts,
};
use rsia_core::config::BotCredential;
use rsia_core::turn::Clock;
use rsia_daemon::DaemonLog;
use rsia_daemon::channel::draft::DraftRegistry;
use rsia_daemon::channel::outbox::OutboxService;
use rsia_daemon::channel::settings::{AdapterLookup, BotKey, BotSettings};
use rsia_daemon::turn::{DeltaNotice, DraftNotifier, TurnNotifier};
use rsia_extension::SeamFuture;
use rsia_protocol::{
    AgentId, BindingId, ContentBlock, ErrorCode, Event, EventId, MessageId, SessionEvent,
    SessionId, Timestamp, TurnEndReason, TurnId, WorkspaceId,
};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{ChannelConversationRow, ChannelInboundRow, InboundOutcome};

const CHANNEL: &str = "feishu";
const BOT: &str = "pa";
const PEER: &str = "ou_acceptance";
const REPLY_TO: &str = "om_in";
const START: i64 = 1_793_232_000_000;
const PART_INTERVAL_MS: u32 = 500;

fn channel() -> ChannelId {
    ChannelId::new(CHANNEL)
}

fn bot_key() -> BotKey {
    BotKey {
        channel_id: channel(),
        bot_id: BotId::new(BOT),
    }
}

fn peer_key() -> ConversationKey {
    ConversationKey {
        channel_id: channel(),
        bot_id: BotId::new(BOT),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new(PEER),
        thread_id: None,
    }
}

/// One wire send the scripted platform observed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sent {
    part: OutboundPart,
    reply_to: Option<String>,
}

/// One wire edit the scripted platform observed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Edited {
    id: String,
    text: String,
}

#[derive(Default)]
struct ClientState {
    sends: Vec<Sent>,
    edits: Vec<Edited>,
}

/// The external platform seam. It scripts success and records the wire calls;
/// the real adapter above it is production code.
struct RecordingClient {
    state: Mutex<ClientState>,
    update_ok: AtomicBool,
}

impl RecordingClient {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ClientState::default()),
            update_ok: AtomicBool::new(true),
        })
    }

    fn fail_updates(&self) {
        self.update_ok.store(false, Ordering::SeqCst);
    }

    fn sends(&self) -> Vec<Sent> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sends
            .clone()
    }

    fn edits(&self) -> Vec<Edited> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .edits
            .clone()
    }
}

impl FeishuClient for RecordingClient {
    fn bot_info(&self) -> SeamFuture<'_, Result<Option<PeerId>, ChannelError>> {
        Box::pin(async { Ok(None) })
    }

    fn message_thread(
        &self,
        _message_id: &str,
    ) -> SeamFuture<'_, Result<Option<rsia_channel::ThreadId>, ChannelError>> {
        Box::pin(async { Ok(None) })
    }

    fn user_name(&self, _open_id: &PeerId) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        Box::pin(async { Ok(None) })
    }

    fn chat_name(&self, _chat_id: &PeerId) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        Box::pin(async { Ok(None) })
    }

    fn ws_endpoint(&self) -> SeamFuture<'_, Result<WsEndpoint, ChannelError>> {
        Box::pin(async {
            Ok(WsEndpoint {
                url: "wss://example.invalid/ws".to_string(),
                service_id: Some(1),
                ping_interval: Duration::from_secs(120),
                reconnect_interval: Duration::from_secs(30),
            })
        })
    }

    fn send<'a>(
        &'a self,
        _key: &'a ConversationKey,
        part: &'a OutboundPart,
        reply_to: Option<&'a str>,
    ) -> SeamFuture<'a, Result<SentPart, SendFailure>> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sends
            .push(Sent {
                part: part.clone(),
                reply_to: reply_to.map(str::to_owned),
            });
        Box::pin(async {
            Ok(SentPart {
                platform_message_id: Some("om_preview".to_string()),
            })
        })
    }

    fn update_message<'a>(
        &'a self,
        _key: &'a ConversationKey,
        platform_message_id: &'a str,
        part: &'a OutboundPart,
    ) -> SeamFuture<'a, Result<(), SendFailure>> {
        let id = platform_message_id.to_string();
        let text = part.text.clone();
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .edits
            .push(Edited { id, text });
        let ok = self.update_ok.load(Ordering::SeqCst);
        Box::pin(async move {
            if ok {
                Ok(())
            } else {
                Err(SendFailure::Permanent {
                    kind: rsia_channel::SendErrorKind::RateLimited,
                })
            }
        })
    }

    fn add_reaction<'a>(
        &'a self,
        _key: &'a ConversationKey,
        _platform_message_id: &'a str,
        _emoji: &'a str,
    ) -> SeamFuture<'a, Result<Option<String>, ChannelError>> {
        Box::pin(async { Ok(None) })
    }

    fn remove_reaction<'a>(
        &'a self,
        _key: &'a ConversationKey,
        _platform_message_id: &'a str,
        _reaction_id: &'a str,
    ) -> SeamFuture<'a, Result<(), ChannelError>> {
        Box::pin(async { Ok(()) })
    }
}

/// The adapter never starts in this test; the socket is unreachable by design.
struct NoopSocket;

impl FeishuSocket for NoopSocket {
    fn connect<'a>(
        &'a self,
        _url: &'a str,
    ) -> SeamFuture<'a, Result<Box<dyn WsConnection>, ChannelError>> {
        Box::pin(async { Err(ChannelError::Transport("not used".to_string())) })
    }
}

struct OneBot {
    adapter: Arc<dyn ChannelAdapter>,
    settings: Arc<BotSettings>,
}

impl AdapterLookup for OneBot {
    fn adapter(&self, key: &BotKey) -> Option<Arc<dyn ChannelAdapter>> {
        (key == &bot_key()).then(|| Arc::clone(&self.adapter))
    }

    fn settings(&self, key: &BotKey) -> Option<Arc<BotSettings>> {
        (key == &bot_key()).then(|| Arc::clone(&self.settings))
    }

    fn keys(&self) -> Vec<BotKey> {
        vec![bot_key()]
    }
}

struct TestClock(AtomicI64);

impl TestClock {
    fn new(millis: i64) -> Self {
        Self(AtomicI64::new(millis))
    }

    fn advance(&self, millis: i64) {
        self.0.fetch_add(millis, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.0.load(Ordering::SeqCst))
    }
}

fn settings() -> BotSettings {
    BotSettings {
        key: bot_key(),
        enabled: true,
        target: BotTarget {
            channel_id: channel(),
            bot_id: BotId::new(BOT),
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            preset_id: None,
            app_identity: "feishu:cli_acceptance".to_string(),
        },
        credential: BotCredential::Feishu {
            app_id: "cli_acceptance".to_string(),
            domain: ChannelDomain::Feishu,
            app_secret_ref: format!("keychain:channel-feishu-{BOT}"),
            ack_emoji: "OneSecond".to_string(),
        },
        part_interval_ms: PART_INTERVAL_MS,
        streaming: true,
        heartbeat: true,
        approval_timeout_secs: 300,
        approval_buttons: true,
    }
}

fn seed_conversation(index: &SqliteIndex, session: SessionId) {
    index
        .channel_upsert_conversation(&ChannelConversationRow {
            channel_id: channel(),
            bot_id: BotId::new(BOT),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new(PEER),
            thread_id: None,
            binding_id: BindingId::new(),
            session_id: session,
            last_turn_id: None,
            updated_at: Timestamp::from_millis(START),
        })
        .expect("conversation row");
}

fn seed_inbound(index: &SqliteIndex, session: SessionId) {
    index
        .channel_inbound_insert(&ChannelInboundRow {
            channel_id: channel(),
            bot_id: BotId::new(BOT),
            external_id: "event-acceptance".to_string(),
            sender_id: PeerId::new(PEER),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new(PEER),
            thread_id: None,
            platform_message_id: REPLY_TO.to_string(),
            session_id: Some(session),
            received_at: Timestamp::from_millis(START),
            outcome: InboundOutcome::Accepted,
        })
        .expect("inbound row");
}

fn seed_assistant(index: &SqliteIndex, session: SessionId, text: &str) -> MessageId {
    let id = MessageId::new();
    let content = serde_json::to_string(&vec![ContentBlock::Text {
        text: text.to_string(),
    }])
    .expect("content json");
    index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO session_messages \
             (message_id, session_id, seq, role, content_json, tool_call_id, is_error, created_at) \
             VALUES (?1, ?2, 1, 'assistant', ?3, NULL, 0, ?4)",
            rusqlite::params![id.to_string(), session.to_string(), content, START],
        )
        .expect("assistant row");
    });
    id
}

fn turn_end(session: SessionId, turn_id: TurnId, output: MessageId) -> Event {
    turn_end_with(session, turn_id, output, TurnEndReason::Completed)
}

fn turn_end_with(
    session: SessionId,
    turn_id: TurnId,
    output: MessageId,
    reason: TurnEndReason,
) -> Event {
    Event::new(
        EventId::new(),
        session,
        1,
        SessionEvent::TurnEnd {
            turn_id,
            reason,
            output_message_id: Some(output),
            finish_reason: None,
            usage: None,
            error_code: (reason != TurnEndReason::Completed).then_some(ErrorCode::InternalError),
            abort_cause: None,
        },
        None,
        None,
        Timestamp::from_millis(START),
    )
    .expect("a valid turn end event")
}

/// The stored status and platform id of every outbox row, in part order.
fn rows(index: &SqliteIndex) -> Vec<(String, u32, Option<String>)> {
    index.with_connection(|conn| {
        let mut statement = conn
            .prepare(
                "SELECT status, part_no, platform_message_id FROM channel_outbox \
                     ORDER BY turn_id, part_no, rowid",
            )
            .expect("outbox select");
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    u32::try_from(row.get::<_, i64>(1)?).expect("non-negative part_no"),
                    row.get(2)?,
                ))
            })
            .expect("outbox rows");
        rows.map(Result::unwrap).collect::<Vec<_>>()
    })
}

struct Fixture {
    _root: tempfile::TempDir,
    index: Arc<SqliteIndex>,
    clock: Arc<TestClock>,
    client: Arc<RecordingClient>,
    registry: Arc<DraftRegistry>,
    outbox: Arc<OutboxService>,
    session: SessionId,
    turn: TurnId,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::Builder::new()
            .prefix("rsia-streaming-acceptance-")
            .tempdir_in("/tmp")
            .expect("temporary data root");
        let logs = root.path().join("logs");
        std::fs::create_dir_all(&logs).expect("logs dir");
        let index = Arc::new(SqliteIndex::open_in_memory().expect("index"));
        let clock = Arc::new(TestClock::new(START));
        let log = Arc::new(DaemonLog::open(&logs).expect("daemon log"));
        let client = RecordingClient::new();
        let adapter: Arc<dyn ChannelAdapter> = Arc::new(FeishuAdapter::new(
            FeishuAdapterConfig {
                bot_id: BotId::new(BOT),
                app_id: "cli_acceptance".to_string(),
                domain: ChannelDomain::Feishu,
                ack_emoji: "OneSecond".to_string(),
                approval_buttons: true,
                // The fixture drives the platform directly; keeping the
                // heartbeat off leaves the socket script ping-free. The
                // `BotSettings` above says true to mirror the shippable config.
                heartbeat: false,
            },
            Arc::clone(&client) as Arc<dyn FeishuClient>,
            Arc::new(NoopSocket),
        ));
        let lookup: Arc<dyn AdapterLookup> = Arc::new(OneBot {
            adapter,
            settings: Arc::new(settings()),
        });
        let registry = Arc::new(DraftRegistry::new(Arc::clone(&lookup), Arc::clone(&log)));
        let outbox = Arc::new(OutboxService::new(
            Arc::clone(&index),
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&log),
            lookup,
            Arc::clone(&registry),
        ));
        let session = SessionId::new();
        seed_conversation(&index, session);
        seed_inbound(&index, session);
        Self {
            _root: root,
            index,
            clock,
            client,
            registry,
            outbox,
            session,
            turn: TurnId::new(),
        }
    }

    fn attach(&self) -> Arc<DraftNotifier> {
        self.registry
            .attach(
                self.session,
                self.turn,
                peer_key(),
                REPLY_TO.to_string(),
                true,
            )
            .expect("the real Feishu adapter supports edits")
    }

    fn delta(&self, offset: u64, text: &str) -> DeltaNotice {
        DeltaNotice {
            session_id: self.session,
            turn_id: self.turn,
            message_id: MessageId::new(),
            revision: 0,
            offset,
            text: text.to_string(),
            created_at: Timestamp::from_millis(START),
        }
    }

    /// Wait until the driver has established its preview (or fail).
    async fn await_preview(&self) {
        for _ in 0..400 {
            if !self.client.sends().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the preview was not sent");
    }

    fn body(&self) -> String {
        format!("{}\n\n{}", "a".repeat(20_000), "b".repeat(20_000))
    }
}

/// AC-4/AC-5 through the real adapter: one preview is sent, the final first
/// part edits it, and the outbox sends only the parts after the first.
#[tokio::test]
async fn a_streamed_turn_finalizes_its_first_card_and_sends_the_rest() {
    let h = Fixture::new();
    let text = h.body();
    let expected = card_parts(&text);
    assert_eq!(expected.len(), 2, "the body needs two cards");

    let notifier = h.attach();
    notifier.delta(&h.delta(0, &text));
    h.await_preview().await;

    let output = seed_assistant(&h.index, h.session, &text);
    h.outbox
        .enqueue_turn_finished(&turn_end(h.session, h.turn, output))
        .await
        .expect("the turn enqueues");

    let sends = h.client.sends();
    assert_eq!(sends.len(), 1, "exactly one preview send");
    assert_eq!(sends[0].reply_to.as_deref(), Some(REPLY_TO));
    assert_eq!(
        sends[0].part.text, expected[0].text,
        "the preview is the production Card 2.0 first part"
    );

    let edits = h.client.edits();
    assert_eq!(edits.len(), 1, "one final edit of the preview");
    assert_eq!(edits[0].id, "om_preview");
    assert_eq!(
        edits[0].text, expected[0].text,
        "the finalize writes the same first card the outbox would have sent"
    );

    assert_eq!(
        rows(&h.index),
        vec![
            ("delivered".to_string(), 1, Some("om_preview".to_string())),
            ("pending".to_string(), 2, None),
        ]
    );

    // Part 2 keeps the 110.3 interval, then the real adapter sends it.
    let _ = h.outbox.drain_bot(&bot_key(), 0).await;
    assert_eq!(h.client.sends().len(), 1, "part 2 is not due yet");
    h.clock.advance(i64::from(PART_INTERVAL_MS));
    let _ = h.outbox.drain_bot(&bot_key(), 0).await;

    let sends = h.client.sends();
    assert_eq!(sends.len(), 2, "only part 2 is sent by the outbox");
    assert_eq!(sends[1].part.part_no, 2);
    assert_eq!(sends[1].part.text, expected[1].text);
    assert_eq!(sends[1].reply_to.as_deref(), Some(REPLY_TO));
}

/// AC-6 through the real adapter: a rejected finalize leaves every part
/// pending, and the outbox resends the first card as a new message.
#[tokio::test]
async fn a_rejected_finalize_resends_every_part() {
    let h = Fixture::new();
    let text = h.body();
    let expected = card_parts(&text);
    h.client.fail_updates();

    let notifier = h.attach();
    notifier.delta(&h.delta(0, &text));
    h.await_preview().await;

    let output = seed_assistant(&h.index, h.session, &text);
    h.outbox
        .enqueue_turn_finished(&turn_end(h.session, h.turn, output))
        .await
        .expect("the turn enqueues");

    assert!(
        rows(&h.index)
            .iter()
            .all(|(status, _, _)| status == "pending"),
        "a failed finalize marks nothing delivered"
    );

    let _ = h.outbox.drain_bot(&bot_key(), 0).await;
    h.clock.advance(i64::from(PART_INTERVAL_MS));
    let _ = h.outbox.drain_bot(&bot_key(), 0).await;

    let sends = h.client.sends();
    let parts: Vec<u32> = sends.iter().map(|sent| sent.part.part_no).collect();
    assert_eq!(
        parts,
        vec![1, 1, 2],
        "the preview, then the resent first card and the second card"
    );
    assert_eq!(sends[1].part.text, expected[0].text);
    assert_eq!(sends[2].part.text, expected[1].text);
}

/// A streaming turn that finishes before its first delta: there is no preview
/// to settle, so the outbox delivers every part as a new message.
#[tokio::test]
async fn a_turn_with_no_deltas_sends_every_part_without_a_preview() {
    let h = Fixture::new();
    let text = h.body();
    let expected = card_parts(&text);
    let _notifier = h.attach();

    let output = seed_assistant(&h.index, h.session, &text);
    h.outbox
        .enqueue_turn_finished(&turn_end(h.session, h.turn, output))
        .await
        .expect("the turn enqueues");

    assert!(h.client.sends().is_empty(), "no preview was created");
    assert!(h.client.edits().is_empty(), "there is no card to edit");
    assert!(
        rows(&h.index)
            .iter()
            .all(|(status, _, _)| status == "pending")
    );

    let _ = h.outbox.drain_bot(&bot_key(), 0).await;
    h.clock.advance(i64::from(PART_INTERVAL_MS));
    let _ = h.outbox.drain_bot(&bot_key(), 0).await;

    let sends = h.client.sends();
    assert_eq!(sends.len(), 2, "both parts are delivered");
    assert_eq!(sends[0].part.text, expected[0].text);
    assert_eq!(sends[1].part.text, expected[1].text);
}

/// A non-completed turn never settles a preview: the outbox sends the fixed
/// error notice and leaves the preview untouched.
#[tokio::test]
async fn a_failed_turn_sends_the_fixed_notice_and_never_edits() {
    let h = Fixture::new();
    let text = h.body();
    let notifier = h.attach();
    notifier.delta(&h.delta(0, &text));
    h.await_preview().await;

    let output = seed_assistant(&h.index, h.session, &text);
    h.outbox
        .enqueue_turn_finished(&turn_end_with(
            h.session,
            h.turn,
            output,
            TurnEndReason::Failed,
        ))
        .await
        .expect("the turn enqueues");

    assert_eq!(h.client.edits().len(), 0, "a failed turn is not finalized");
    let _ = h.outbox.drain_bot(&bot_key(), 0).await;
    let sends = h.client.sends();
    assert_eq!(sends.len(), 2, "the preview and the fixed notice");
    assert!(
        sends[1].part.text.contains("did not finish"),
        "{}",
        sends[1].part.text
    );
}
