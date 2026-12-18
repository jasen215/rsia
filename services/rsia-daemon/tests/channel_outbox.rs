#![allow(dead_code, unused_imports)]
//! Outbox enqueue, worker retries, recovery, and retention (spec 110 §4.2).
//!
//! Every test drives the real `OutboxService` over an in-memory index with a
//! scripted adapter, an injectable clock, and a real daemon log, so enqueue
//! bodies, the retry schedule, and the audit lines are observed exactly as
//! production writes them.

#![cfg(unix)]

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rsia_channel::{
    BotId, BotTarget, ChannelAdapter, ChannelCapabilities, ChannelDomain, ChannelError, ChannelId,
    InboundIngress, ListenerHealth, OutboundDraft, OutboundPart, PartFormat, PeerId, SendErrorKind,
    SendFailure, SentPart,
};
use rsia_core::config::BotCredential;
use rsia_core::turn::Clock;
use rsia_daemon::DaemonLog;
use rsia_daemon::channel::draft::DraftRegistry;
use rsia_daemon::channel::outbox::{OutboxService, PART_FAILED_NOTICE};
use rsia_daemon::channel::reactions::ReactionService;
use rsia_daemon::channel::settings::{AdapterLookup, BotKey, BotSettings};
use rsia_daemon::turn::{DeltaNotice, DraftNotifier, TurnNotifier};
use rsia_extension::SeamFuture;
use rsia_protocol::{
    AgentId, BindingId, ContentBlock, ConversationKey, ErrorCode, Event, EventId, MessageId,
    PartId, SessionEvent, SessionId, TargetKind, Timestamp, TurnEndReason, TurnId, WorkspaceId,
};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{
    ChannelConversationRow, ChannelInboundRow, ChannelOutboxRow, InboundOutcome, OutboundFormat,
    OutboundLane, OutboundStatus,
};
use tempfile::TempDir;

const CHANNEL: &str = "feishu";
const START: i64 = 1_793_232_000_000;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

fn channel() -> ChannelId {
    ChannelId::new(CHANNEL)
}

fn bot_key(bot: &str) -> BotKey {
    BotKey {
        channel_id: channel(),
        bot_id: BotId::new(bot),
    }
}

fn peer_key(bot: &str, peer: &str) -> ConversationKey {
    ConversationKey {
        channel_id: channel(),
        bot_id: BotId::new(bot),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new(peer),
        thread_id: None,
    }
}

/// A clock the test advances explicitly, so every parked retry is exact.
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

/// One send the fake adapter observed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sent {
    part_no: u32,
    format: PartFormat,
    text: String,
    reply_to: Option<String>,
}

/// An adapter whose results are scripted, recording every send.
struct FakeAdapter {
    id: ChannelId,
    script: Mutex<VecDeque<Result<SentPart, SendFailure>>>,
    receipt_id: Mutex<Option<String>>,
    held_send_text: Mutex<Option<String>>,
    removes: Mutex<Vec<String>>,
    sends: Mutex<Vec<Sent>>,
    updates: Mutex<Vec<(String, String)>>,
    update_result: AtomicBool,
    /// One-shot: the next send belongs to the streaming draft, so it reports
    /// the preview id and is not recorded as a durable send.
    draft_sends: AtomicU32,
    in_flight: AtomicU32,
    max_in_flight: AtomicU32,
    next_id: AtomicU64,
    real_render: AtomicBool,
    /// Render an approval as a card with the card's own plain text as fallback.
    approval_card: AtomicBool,
}

impl FakeAdapter {
    fn new() -> Self {
        Self {
            id: channel(),
            script: Mutex::new(VecDeque::new()),
            receipt_id: Mutex::new(None),
            held_send_text: Mutex::new(None),
            removes: Mutex::new(Vec::new()),
            sends: Mutex::new(Vec::new()),
            updates: Mutex::new(Vec::new()),
            update_result: AtomicBool::new(true),
            draft_sends: AtomicU32::new(0),
            in_flight: AtomicU32::new(0),
            max_in_flight: AtomicU32::new(0),
            next_id: AtomicU64::new(0),
            real_render: AtomicBool::new(false),
            approval_card: AtomicBool::new(false),
        }
    }

    /// Render through the production card renderer instead of the fake split.
    fn use_real_render(&self) {
        self.real_render.store(true, Ordering::SeqCst);
    }

    /// Render an approval card instead of the default plain part.
    fn use_approval_card(&self) {
        self.approval_card.store(true, Ordering::SeqCst);
    }

    /// The next send is the streaming driver's preview.
    fn expect_draft_send(&self) {
        self.draft_sends.store(1, Ordering::SeqCst);
    }

    fn script_update(&self, ok: bool) {
        self.update_result.store(ok, Ordering::SeqCst);
    }

    fn updates(&self) -> Vec<(String, String)> {
        self.updates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn push(&self, result: Result<SentPart, SendFailure>) {
        self.script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(result);
    }

    fn sends(&self) -> Vec<Sent> {
        self.sends
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn max_in_flight(&self) -> u32 {
        self.max_in_flight.load(Ordering::SeqCst)
    }
}

impl ChannelAdapter for FakeAdapter {
    fn id(&self) -> ChannelId {
        self.id.clone()
    }

    fn capabilities(&self) -> ChannelCapabilities {
        ChannelCapabilities {
            supports_cards: true,
            supports_ack_reaction: true,
            supports_message_edit: true,
        }
    }

    fn start(&self, _ingress: Arc<dyn InboundIngress>) -> SeamFuture<'_, Result<(), ChannelError>> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&self) -> SeamFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Split the redacted draft on blank lines, one card part each.
    ///
    /// `plain_text` is deliberately not the source chunk: the outbox test suite
    /// reads the stored fallback, so a second split would show up here.
    fn render(&self, draft: &OutboundDraft) -> Result<Vec<OutboundPart>, ChannelError> {
        if self.real_render.load(Ordering::SeqCst) {
            return Ok(rsia_channel::card_parts(&draft.text));
        }
        let chunks: Vec<&str> = draft.text.split("\n\n").collect();
        Ok(chunks
            .into_iter()
            .enumerate()
            .map(|(index, chunk)| OutboundPart {
                part_no: u32::try_from(index + 1).expect("test part index fits u32"),
                text: chunk.to_string(),
                plain_text: format!("plain-{}", index + 1),
                format: PartFormat::Card,
            })
            .collect())
    }

    fn render_approval(&self, card: &rsia_channel::ApprovalCard) -> OutboundPart {
        OutboundPart {
            part_no: 1,
            text: if self.approval_card.load(Ordering::SeqCst) {
                card.body.clone()
            } else {
                card.text.clone()
            },
            plain_text: card.text.clone(),
            format: if self.approval_card.load(Ordering::SeqCst) {
                PartFormat::Card
            } else {
                PartFormat::Plain
            },
        }
    }

    fn send(
        &self,
        _key: &ConversationKey,
        part: &OutboundPart,
        reply_to: Option<&str>,
    ) -> SeamFuture<'_, Result<SentPart, SendFailure>> {
        let part_no = part.part_no;
        let format = part.format;
        let text = part.text.clone();
        let held_text = text.clone();
        let reply_to = reply_to.map(str::to_owned);
        Box::pin(async move {
            if self.draft_sends.swap(0, Ordering::SeqCst) > 0 {
                return Ok(SentPart {
                    platform_message_id: Some("om_preview".to_string()),
                });
            }
            let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(current, Ordering::SeqCst);
            self.sends
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Sent {
                    part_no,
                    format,
                    text,
                    reply_to,
                });
            let scripted = self
                .script
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front();
            // Let a second drain task interleave when the service runs two.
            tokio::task::yield_now().await;
            if self.held_send_text.lock().unwrap().as_deref() == Some(held_text.as_str()) {
                std::future::pending::<()>().await;
            }
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            match scripted {
                Some(result) => result,
                None => {
                    let n = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok(SentPart {
                        platform_message_id: Some(format!("om_{n}")),
                    })
                }
            }
        })
    }

    fn update_message(
        &self,
        _key: &ConversationKey,
        platform_message_id: &str,
        part: &OutboundPart,
    ) -> SeamFuture<'_, bool> {
        let id = platform_message_id.to_string();
        let text = part.text.clone();
        Box::pin(async move {
            let ok = self.update_result.load(Ordering::SeqCst);
            if ok {
                self.updates
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((id, text));
            }
            ok
        })
    }

    fn add_reaction(
        &self,
        _key: &ConversationKey,
        _platform_message_id: &str,
        _emoji: &str,
    ) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        let id = self
            .receipt_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Box::pin(async { Ok(id) })
    }

    fn remove_reaction(
        &self,
        _key: &ConversationKey,
        _platform_message_id: &str,
        reaction_id: &str,
    ) -> SeamFuture<'_, Result<(), ChannelError>> {
        self.removes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(reaction_id.to_string());
        Box::pin(async { Ok(()) })
    }

    fn health(&self) -> ListenerHealth {
        ListenerHealth::Healthy
    }
}

/// The adapter lookup the service reads: one adapter and one settings value per
/// configured bot.
#[derive(Default)]
struct TestLookup {
    adapters: Mutex<HashMap<BotKey, Arc<FakeAdapter>>>,
    settings: Mutex<HashMap<BotKey, Arc<BotSettings>>>,
}

impl TestLookup {
    fn insert(&self, adapter: Arc<FakeAdapter>, settings: Arc<BotSettings>) {
        let key = settings.key.clone();
        self.adapters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone(), adapter);
        self.settings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, settings);
    }
}

impl AdapterLookup for TestLookup {
    fn adapter(&self, key: &BotKey) -> Option<Arc<dyn ChannelAdapter>> {
        self.adapters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .map(|adapter| Arc::clone(adapter) as Arc<dyn ChannelAdapter>)
    }

    fn settings(&self, key: &BotKey) -> Option<Arc<BotSettings>> {
        self.settings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned()
    }

    fn keys(&self) -> Vec<BotKey> {
        let mut keys: Vec<BotKey> = self
            .adapters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    }
}

fn settings(bot: &str, part_interval_ms: u32) -> BotSettings {
    BotSettings {
        key: bot_key(bot),
        enabled: true,
        target: BotTarget {
            channel_id: channel(),
            bot_id: BotId::new(bot),
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            preset_id: None,
            app_identity: "feishu:app".to_string(),
        },
        credential: BotCredential::Feishu {
            app_id: "app".to_string(),
            domain: ChannelDomain::Feishu,
            app_secret_ref: format!(
                "keychain:{}",
                rsia_core::config::channel_account("feishu", bot)
            ),
            ack_emoji: "OneSecond".to_string(),
        },
        part_interval_ms,
        streaming: false,
        heartbeat: true,
        approval_timeout_secs: 300,
        approval_buttons: true,
    }
}

struct Harness {
    _root: TempDir,
    index: Arc<SqliteIndex>,
    clock: Arc<TestClock>,
    log: Arc<DaemonLog>,
    adapter: Arc<FakeAdapter>,
    lookup: Arc<TestLookup>,
    registry: Arc<DraftRegistry>,
    /// Held so the draft driver outlives the call that attached it.
    _preview: Mutex<Option<Arc<DraftNotifier>>>,
    service: Arc<OutboxService>,
    session: SessionId,
    bot: String,
    peer: String,
}

impl Harness {
    fn new(bot: &str, peer: &str) -> Self {
        Self::with_interval(bot, peer, 500)
    }

    fn with_interval(bot: &str, peer: &str, part_interval_ms: u32) -> Self {
        let root = tempfile::Builder::new()
            .prefix("rsia-outbox-")
            .tempdir_in("/tmp")
            .expect("temporary data root");
        let logs = root.path().join("logs");
        std::fs::create_dir_all(&logs).expect("logs dir");
        let index = Arc::new(SqliteIndex::open_in_memory().expect("index"));
        let clock = Arc::new(TestClock::new(START));
        let log = Arc::new(DaemonLog::open(&logs).expect("daemon log"));
        let adapter = Arc::new(FakeAdapter::new());
        let lookup = Arc::new(TestLookup::default());
        lookup.insert(
            Arc::clone(&adapter),
            Arc::new(settings(bot, part_interval_ms)),
        );
        let registry = Arc::new(DraftRegistry::new(
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
            Arc::clone(&log),
        ));
        let service = Arc::new(OutboxService::new(
            Arc::clone(&index),
            clock.clone(),
            Arc::clone(&log),
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
            Arc::clone(&registry),
        ));
        let session = SessionId::new();
        seed_conversation(&index, bot, peer, session);
        Self {
            _root: root,
            index,
            clock,
            log,
            adapter,
            lookup,
            registry,
            _preview: Mutex::new(None),
            service,
            session,
            bot: bot.to_string(),
            peer: peer.to_string(),
        }
    }

    /// Attach a streaming draft to one turn of this harness's peer, with one
    /// accepted delta so the driver has a preview to send.
    fn attach_preview(&self, turn_id: TurnId) -> Option<Arc<DraftNotifier>> {
        let notifier = self.registry.attach(
            self.session,
            turn_id,
            peer_key(&self.bot, &self.peer),
            "om_in".to_string(),
            true,
        )?;
        notifier.delta(&DeltaNotice {
            session_id: self.session,
            turn_id,
            message_id: MessageId::new(),
            revision: 0,
            offset: 0,
            text: "preview".to_string(),
            created_at: Timestamp::from_millis(START),
        });
        self.adapter.expect_draft_send();
        *self._preview.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&notifier));
        Some(notifier)
    }

    fn log_text(&self) -> String {
        self.log.flush();
        std::fs::read_to_string(self.log.path()).unwrap_or_default()
    }
}

fn seed_conversation(index: &SqliteIndex, bot: &str, peer: &str, session: SessionId) {
    index
        .channel_upsert_conversation(&ChannelConversationRow {
            channel_id: channel(),
            bot_id: BotId::new(bot),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new(peer),
            thread_id: None,
            binding_id: BindingId::new(),
            session_id: session,
            last_turn_id: None,
            updated_at: Timestamp::from_millis(START),
        })
        .expect("conversation row");
}

fn seed_inbound(index: &SqliteIndex, bot: &str, peer: &str, session: SessionId) {
    index
        .channel_inbound_insert(&ChannelInboundRow {
            channel_id: channel(),
            bot_id: BotId::new(bot),
            external_id: format!("event-{peer}"),
            sender_id: PeerId::new(peer),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new(peer),
            thread_id: None,
            platform_message_id: "om_in".to_string(),
            session_id: Some(session),
            received_at: Timestamp::from_millis(START),
            outcome: InboundOutcome::Accepted,
        })
        .expect("inbound row");
}

/// Insert the assistant message the turn's `output_message_id` names.
fn seed_assistant(index: &SqliteIndex, session: SessionId, text: &str, seq: i32) -> MessageId {
    let id = MessageId::new();
    let content = serde_json::to_string(&vec![ContentBlock::Text {
        text: text.to_string(),
    }])
    .expect("content json");
    index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO session_messages \
             (message_id, session_id, seq, role, content_json, tool_call_id, is_error, created_at) \
             VALUES (?1, ?2, ?5, 'assistant', ?3, NULL, 0, ?4)",
            rusqlite::params![id.to_string(), session.to_string(), content, START, seq],
        )
        .expect("assistant row");
    });
    id
}

fn turn_end(
    session: SessionId,
    turn_id: TurnId,
    reason: TurnEndReason,
    output: Option<MessageId>,
    error_code: Option<ErrorCode>,
) -> Event {
    Event::new(
        EventId::new(),
        session,
        1,
        SessionEvent::TurnEnd {
            turn_id,
            reason,
            output_message_id: output,
            finish_reason: None,
            usage: None,
            error_code,
            abort_cause: None,
        },
        None,
        None,
        Timestamp::from_millis(START),
    )
    .expect("a valid turn end event")
}

/// The decoded shape of one `channel_outbox` row, read back as stored.
#[derive(Debug, Clone)]
struct StoredRow {
    part_id: String,
    bot_id: String,
    target_id: String,
    turn_id: Option<String>,
    part_no: u32,
    body: String,
    plain_body: Option<String>,
    format: String,
    status: String,
    lane: String,
    attempts: u32,
    next_attempt_at: Option<i64>,
    reply_to: Option<String>,
    platform_message_id: Option<String>,
}

fn rows(index: &SqliteIndex) -> Vec<StoredRow> {
    index.with_connection(|conn| {
        let mut statement = conn
            .prepare(
                "SELECT part_id, bot_id, target_id, turn_id, part_no, body, plain_body, format, \
                 status, lane, attempts, next_attempt_at, reply_to, platform_message_id \
                 FROM channel_outbox \
                 ORDER BY created_at, turn_id, part_no, rowid",
            )
            .expect("outbox select");
        let rows = statement
            .query_map([], |row| {
                Ok(StoredRow {
                    part_id: row.get(0)?,
                    bot_id: row.get(1)?,
                    target_id: row.get(2)?,
                    turn_id: row.get(3)?,
                    part_no: u32::try_from(row.get::<_, i64>(4)?).expect("non-negative part_no"),
                    body: row.get(5)?,
                    plain_body: row.get(6)?,
                    format: row.get(7)?,
                    status: row.get(8)?,
                    lane: row.get(9)?,
                    attempts: u32::try_from(row.get::<_, i64>(10)?).expect("non-negative attempts"),
                    next_attempt_at: row.get(11)?,
                    reply_to: row.get(12)?,
                    platform_message_id: row.get(13)?,
                })
            })
            .expect("outbox rows");
        rows.map(Result::unwrap).collect()
    })
}

/// Insert one hand-built outbox row, for scheduling and retention cases.
fn insert_row(
    index: &SqliteIndex,
    part_no: u32,
    body: &str,
    lane: OutboundLane,
    status: OutboundStatus,
    updated_at: i64,
) {
    index
        .channel_outbox_insert_all(&[ChannelOutboxRow {
            part_id: PartId::new(),
            channel_id: channel(),
            bot_id: BotId::new("pa"),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new("ou_a"),
            thread_id: None,
            turn_id: None,
            part_no,
            body: body.to_string(),
            plain_body: None,
            format: OutboundFormat::Plain,
            status,
            lane,
            attempts: 0,
            next_attempt_at: None,
            platform_message_id: None,
            reply_to: None,
            created_at: Timestamp::from_millis(updated_at),
            updated_at: Timestamp::from_millis(updated_at),
        }])
        .expect("outbox row");
}

fn retryable() -> SendFailure {
    SendFailure::Retryable {
        kind: SendErrorKind::Transient,
        retry_after: None,
    }
}

/// An approval prompt whose plain text is `text`, with one fixed choice.
fn approval_card(text: impl Into<String>) -> rsia_channel::ApprovalCard {
    rsia_channel::ApprovalCard {
        title: "Approval needed".to_string(),
        body: "run a command".to_string(),
        text: text.into(),
        choices: vec![rsia_channel::ApprovalChoice {
            label: "Allow once".to_string(),
            command: "/approve a1b2".to_string(),
        }],
        tone: rsia_channel::ApprovalCardTone::Pending,
    }
}

#[derive(Clone, Copy, Debug)]
enum TerminalScenario {
    Delivered,
    Failed,
    Abandoned,
}

impl TerminalScenario {
    fn status(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Failed => "failed",
            Self::Abandoned => "abandoned",
        }
    }
}

#[tokio::test]
async fn outbox_withdrawal_follows_all_terminal_storage_writes() {
    for scenario in [
        TerminalScenario::Delivered,
        TerminalScenario::Failed,
        TerminalScenario::Abandoned,
    ] {
        let mut harness = Harness::new("pa", "ou_a");
        let reactions = attach_receipts(&mut harness);
        let turn = TurnId::new();
        seed_pending(&harness, turn, 1, "reply");
        let key = peer_key("pa", "ou_a");
        reactions.add(&key, "om_in", turn, "OneSecond").await;
        reactions.finish_turn(&key, turn);
        tokio::task::yield_now().await;
        assert!(harness.adapter.removes.lock().unwrap().is_empty());
        match scenario {
            TerminalScenario::Delivered => {}
            TerminalScenario::Failed => harness.adapter.push(Err(SendFailure::Permanent {
                kind: SendErrorKind::RateLimited,
            })),
            TerminalScenario::Abandoned => {
                for _ in 0..5 {
                    harness.adapter.push(Err(retryable()));
                }
            }
        }
        drive_due(&harness).await;
        tokio::task::yield_now().await;
        assert_eq!(*harness.adapter.removes.lock().unwrap(), ["re_1"]);
        assert_eq!(rows(&harness.index)[0].status, scenario.status());
        assert_eq!(
            harness.index.channel_reactions_for_turn(turn).unwrap()[0].removed_at,
            Some(harness.clock.now())
        );
    }
}

#[tokio::test]
async fn outbox_keeps_receipt_across_plain_anchor_and_retry_rewrites() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum RewriteScenario {
        Plain,
        Anchor,
        OneSecond,
        ThirtySeconds,
        OneHundredTwentySeconds,
        Yield,
    }
    impl RewriteScenario {
        fn attempts(self) -> u32 {
            match self {
                Self::ThirtySeconds => 1,
                Self::OneHundredTwentySeconds => 2,
                _ => 0,
            }
        }
        fn is_rewrite(self) -> bool {
            matches!(self, Self::Plain | Self::Anchor)
        }
        fn failure(self) -> SendFailure {
            match self {
                Self::Plain => SendFailure::Permanent {
                    kind: SendErrorKind::BadFormat,
                },
                Self::Anchor => SendFailure::Permanent {
                    kind: SendErrorKind::NotFound,
                },
                Self::Yield => SendFailure::Retryable {
                    kind: SendErrorKind::RateLimited,
                    retry_after: Some(Duration::from_secs(120)),
                },
                Self::OneSecond | Self::ThirtySeconds | Self::OneHundredTwentySeconds => {
                    retryable()
                }
            }
        }
        fn delay(self) -> Option<i64> {
            match self {
                Self::OneSecond => Some(1_000),
                Self::ThirtySeconds => Some(30_000),
                Self::OneHundredTwentySeconds => Some(120_000),
                _ => None,
            }
        }
    }
    impl std::fmt::Display for RewriteScenario {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{self:?}")
        }
    }
    for scenario in [
        RewriteScenario::Plain,
        RewriteScenario::Anchor,
        RewriteScenario::OneSecond,
        RewriteScenario::ThirtySeconds,
        RewriteScenario::OneHundredTwentySeconds,
        RewriteScenario::Yield,
    ] {
        let mut harness = Harness::new("pa", "ou_a");
        let reactions = attach_receipts(&mut harness);
        let turn = TurnId::new();
        let mut row = turn_row(turn, 1, "reply");
        row.attempts = scenario.attempts();
        if scenario == RewriteScenario::Plain {
            row.format = OutboundFormat::Card;
            row.plain_body = Some("plain reply".into());
        }
        if scenario == RewriteScenario::Anchor {
            row.reply_to = Some("om_old".into());
        }
        let part = row.part_id;
        let format = row.format;
        harness.index.channel_outbox_insert_all(&[row]).unwrap();
        let key = peer_key("pa", "ou_a");
        reactions.add(&key, "om_in", turn, "OneSecond").await;
        reactions.finish_turn(&key, turn);
        harness.adapter.push(Err(scenario.failure()));
        if scenario.is_rewrite() {
            assert!(first_rewrite_pending(&harness).await);
        } else {
            harness.service.drain_bot(&bot_key("pa"), 0).await;
        }
        assert!(
            harness.adapter.removes.lock().unwrap().is_empty(),
            "{scenario}"
        );
        let stored = &rows(&harness.index)[0];
        assert_ne!(
            stored.status,
            "delivered",
            "{scenario}: format={format:?}, sends={:?}, log={}",
            harness.adapter.sends.lock().unwrap(),
            harness.log_text()
        );
        if scenario == RewriteScenario::Plain {
            assert_eq!(stored.format, "plain");
        }
        if scenario == RewriteScenario::Anchor {
            assert_eq!(stored.reply_to, None);
        }
        if let Some(expected) = scenario.delay() {
            assert_eq!(
                stored.next_attempt_at,
                Some(START + expected),
                "scenario={scenario}, sends={:?}, log={}",
                harness.adapter.sends.lock().unwrap(),
                harness.log_text()
            );
            continue;
        }
        harness.adapter.held_send_text.lock().unwrap().take();
        harness
            .index
            .channel_outbox_retry(part, harness.clock.now(), harness.clock.now())
            .unwrap();
        harness.service.drain_bot(&bot_key("pa"), 0).await;
        await_removals(&harness, 1).await;
        assert_eq!(rows(&harness.index)[0].status, "delivered");
    }
}

#[tokio::test]
async fn outbox_notice_stays_unfinished_until_delivery_or_abandonment() {
    for success in [true, false] {
        let mut harness = Harness::new("pa", "ou_a");
        let reactions = attach_receipts(&mut harness);
        let turn = TurnId::new();
        let row = turn_row(turn, 1, "reply");
        let part = row.part_id;
        harness.index.channel_outbox_insert_all(&[row]).unwrap();
        let key = peer_key("pa", "ou_a");
        reactions.add(&key, "om_in", turn, "OneSecond").await;
        reactions.finish_turn(&key, turn);
        for _ in 0..4 {
            harness.adapter.push(Err(retryable()));
        }
        drive_due(&harness).await;
        assert!(harness.adapter.removes.lock().unwrap().is_empty());
        assert_eq!(rows(&harness.index)[0].body, PART_FAILED_NOTICE);
        if !success {
            harness.adapter.push(Err(retryable()));
        }
        harness.adapter.held_send_text.lock().unwrap().take();
        harness
            .index
            .channel_outbox_retry(part, harness.clock.now(), harness.clock.now())
            .unwrap();
        harness.service.drain_bot(&bot_key("pa"), 0).await;
        await_removals(&harness, 1).await;
        assert_eq!(
            rows(&harness.index)[0].status,
            if success { "delivered" } else { "abandoned" }
        );
    }
}

#[tokio::test]
async fn outbox_storage_failure_never_notifies_receipt() {
    for status in ["delivered", "failed", "abandoned"] {
        let mut harness = Harness::new("pa", "ou_a");
        let reactions = attach_receipts(&mut harness);
        let turn = TurnId::new();
        let mut row = turn_row(turn, 1, "reply");
        if status == "abandoned" {
            row.attempts = 4;
            row.body = PART_FAILED_NOTICE.into();
        }
        harness.index.channel_outbox_insert_all(&[row]).unwrap();
        let key = peer_key("pa", "ou_a");
        reactions.add(&key, "om_in", turn, "OneSecond").await;
        reactions.finish_turn(&key, turn);
        harness.index.with_connection(|conn| conn.execute_batch(&format!(
            "CREATE TRIGGER reject_terminal BEFORE UPDATE ON channel_outbox WHEN NEW.status = '{status}' BEGIN SELECT RAISE(ABORT, 'test reject'); END;"
        )).unwrap());
        if status == "failed" {
            harness.adapter.push(Err(SendFailure::Permanent {
                kind: SendErrorKind::RateLimited,
            }));
        }
        if status == "abandoned" {
            harness.adapter.push(Err(retryable()));
        }
        assert_eq!(harness.service.drain_bot(&bot_key("pa"), 0).await, None);
        tokio::task::yield_now().await;
        assert!(
            harness.adapter.removes.lock().unwrap().is_empty(),
            "scenario={status} rows={:?} log={}",
            rows(&harness.index)
                .iter()
                .map(|row| (&row.turn_id, &row.status))
                .collect::<Vec<_>>(),
            harness.log_text()
        );
        harness
            .index
            .with_connection(|conn| conn.execute_batch("DROP TRIGGER reject_terminal").unwrap());
        let part = PartId::parse(&rows(&harness.index)[0].part_id).unwrap();
        harness.adapter.script.lock().unwrap().clear();
        harness
            .index
            .channel_outbox_retry(part, harness.clock.now(), harness.clock.now())
            .unwrap();
        harness.service.drain_bot(&bot_key("pa"), 0).await;
        await_removals(&harness, 1).await;
    }
}

#[tokio::test]
async fn outbox_null_turn_and_missing_adapter_never_withdraw_receipt() {
    let mut harness = Harness::new("pa", "ou_a");
    let reactions = attach_receipts(&mut harness);
    let turn = TurnId::new();
    seed_pending(&harness, turn, 1, "reply");
    reactions
        .add(&peer_key("pa", "ou_a"), "om_in", turn, "OneSecond")
        .await;
    let mut no_turn = turn_row(TurnId::new(), 2, "not a turn");
    no_turn.turn_id = None;
    no_turn.created_at = Timestamp::from_millis(START - 1);
    no_turn.updated_at = no_turn.created_at;
    harness.index.channel_outbox_insert_all(&[no_turn]).unwrap();
    *harness.adapter.held_send_text.lock().unwrap() = Some("reply".into());
    let inspect = async {
        loop {
            if rows(&harness.index)
                .iter()
                .any(|row| row.turn_id.is_none() && row.status == "delivered")
            {
                return;
            }
            tokio::task::yield_now().await;
        }
    };
    let key = bot_key("pa");
    tokio::select! { biased; _ = harness.service.drain_bot(&key, 0) => panic!("target reply unexpectedly finished"), _ = inspect => {} }
    assert!(
        harness.adapter.removes.lock().unwrap().is_empty(),
        "NULL row must not withdraw a receipt while its target reply is unfinished"
    );
    harness.adapter.held_send_text.lock().unwrap().take();
    harness.service.recover().unwrap();
    harness.service.drain_bot(&bot_key("pa"), 0).await;
    await_removals(&harness, 1).await;
    assert_eq!(
        harness.adapter.removes.lock().unwrap().len(),
        1,
        "rows={:?}, receipt={:?}, log={}",
        rows(&harness.index)
            .iter()
            .map(|row| (&row.turn_id, &row.status))
            .collect::<Vec<_>>(),
        harness.index.channel_reactions_for_turn(turn),
        harness.log_text()
    );
    let mut missing = turn_row(TurnId::new(), 3, "waiting for adapter");
    missing.next_attempt_at = Some(Timestamp::from_millis(START + 60_000));
    harness.index.channel_outbox_insert_all(&[missing]).unwrap();
    harness
        .lookup
        .adapters
        .lock()
        .unwrap()
        .remove(&bot_key("pa"));
    harness.service.drain_bot(&bot_key("pa"), 0).await;
    assert_eq!(rows(&harness.index).last().unwrap().status, "pending");
    assert!(
        harness.adapter.removes.lock().unwrap().len() == 1,
        "rows={:?} log={}",
        rows(&harness.index)
            .iter()
            .map(|row| (&row.turn_id, &row.status))
            .collect::<Vec<_>>(),
        harness.log_text()
    );
}

#[tokio::test]
async fn outbox_withdrawal_only_runs_after_last_part() {
    let mut harness = Harness::with_interval("pa", "ou_a", 500);
    let reactions = attach_receipts(&mut harness);
    let turn = TurnId::new();
    seed_pending(&harness, turn, 1, "first");
    let mut second = turn_row(turn, 2, "second");
    second.next_attempt_at = Some(Timestamp::from_millis(START + 500));
    let part = second.part_id;
    harness.index.channel_outbox_insert_all(&[second]).unwrap();
    let key = peer_key("pa", "ou_a");
    reactions.add(&key, "om_in", turn, "OneSecond").await;
    reactions.finish_turn(&key, turn);
    assert_eq!(
        harness.service.drain_bot(&bot_key("pa"), 0).await,
        Some(Duration::from_millis(500))
    );
    assert!(harness.adapter.removes.lock().unwrap().is_empty());
    assert_eq!(rows(&harness.index)[0].status, "delivered");
    harness
        .index
        .channel_outbox_retry(part, harness.clock.now(), harness.clock.now())
        .unwrap();
    harness.service.drain_bot(&bot_key("pa"), 0).await;
    reactions.finish_turn(&key, turn);
    tokio::task::yield_now().await;
    assert_eq!(harness.adapter.removes.lock().unwrap().len(), 1);
}

async fn await_removals(harness: &Harness, expected: usize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if harness.adapter.removes.lock().unwrap().len() == expected {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!(
        "expected {expected} removals, log={}, receipts={:?}",
        harness.log_text(),
        harness
            .index
            .channel_reactions_stale(Timestamp::from_millis(i64::MAX))
    );
}

async fn first_rewrite_pending(harness: &Harness) -> bool {
    *harness.adapter.held_send_text.lock().unwrap() = Some("plain reply".into());
    let inspect = async {
        loop {
            if harness.adapter.sends.lock().unwrap().len() == 2 {
                return true;
            }
            tokio::task::yield_now().await;
        }
    };
    let key = bot_key("pa");
    tokio::select! {
        biased;
        _ = harness.service.drain_bot(&key, 0) => false,
        pending = inspect => pending,
    }
}

async fn drive_due(harness: &Harness) {
    for _ in 0..6 {
        if rows(&harness.index)
            .iter()
            .all(|row| row.status != "pending")
        {
            return;
        }
        harness.index.with_connection(|conn| {
            conn.execute(
                "UPDATE channel_outbox SET next_attempt_at = ?1 WHERE status = 'pending'",
                [harness.clock.now().as_millis()],
            )
            .unwrap()
        });
        let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;
    }
}

fn attach_receipts(harness: &mut Harness) -> Arc<ReactionService> {
    let lookup = Arc::clone(&harness.lookup) as Arc<dyn AdapterLookup>;
    let reactions = Arc::new(ReactionService::new(
        Arc::clone(&harness.index),
        harness.clock.clone(),
        Arc::clone(&harness.log),
        Arc::clone(&lookup),
    ));
    *harness.adapter.receipt_id.lock().unwrap() = Some("re_1".into());
    harness.service = Arc::new(
        OutboxService::new(
            Arc::clone(&harness.index),
            harness.clock.clone(),
            Arc::clone(&harness.log),
            Arc::clone(&lookup),
            Arc::clone(&harness.registry),
        )
        .with_reactions(Arc::clone(&reactions)),
    );
    reactions
}

fn turn_row(turn: TurnId, part_no: u32, body: &str) -> ChannelOutboxRow {
    ChannelOutboxRow {
        part_id: PartId::new(),
        channel_id: channel(),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("ou_a"),
        thread_id: None,
        turn_id: Some(turn),
        part_no,
        body: body.into(),
        plain_body: None,
        format: OutboundFormat::Plain,
        status: OutboundStatus::Pending,
        lane: OutboundLane::Interactive,
        attempts: 0,
        next_attempt_at: None,
        platform_message_id: None,
        reply_to: None,
        created_at: Timestamp::from_millis(START),
        updated_at: Timestamp::from_millis(START),
    }
}

fn seed_pending(harness: &Harness, turn: TurnId, part_no: u32, body: &str) {
    harness
        .index
        .channel_outbox_insert_all(&[turn_row(turn, part_no, body)])
        .unwrap();
}

#[test]
fn enqueue_approval_writes_one_card_row_with_the_plain_fallback() {
    let harness = Harness::new("pa", "ou_a");
    harness.adapter.use_approval_card();
    let card = approval_card("full prompt");
    let enqueued = harness
        .service
        .enqueue_approval(&peer_key("pa", "ou_a"), &card, Some("om_in".into()))
        .expect("the approval enqueues");
    let stored = rows(&harness.index);
    assert_eq!(enqueued.part_id.to_string(), stored[0].part_id);
    assert!(enqueued.card.is_some());
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].turn_id, None);
    assert_eq!(stored[0].part_no, 1);
    assert_eq!(stored[0].format, "card");
    assert_eq!(stored[0].plain_body.as_deref(), Some("full prompt"));
    assert_eq!(stored[0].reply_to.as_deref(), Some("om_in"));
}

#[test]
fn enqueue_approval_without_a_card_adapter_writes_plain_text() {
    let harness = Harness::new("pa", "ou_a");
    let card = approval_card("full prompt");
    let enqueued = harness
        .service
        .enqueue_approval(&peer_key("pa", "ou_a"), &card, None)
        .expect("the approval enqueues");
    let stored = rows(&harness.index);
    assert!(enqueued.card.is_none());
    assert_eq!(stored[0].format, "plain");
    assert_eq!(stored[0].body, "full prompt");
    assert_eq!(stored[0].plain_body, None);
}

#[test]
fn enqueue_approval_redacts_the_card_and_the_fallback() {
    let harness = Harness::new("pa", "ou_a");
    harness.adapter.use_approval_card();
    let secret = "sk-abcdefghijklmnop1234";
    let card = rsia_channel::ApprovalCard {
        title: format!("approval for {secret}"),
        body: format!("write {secret}"),
        text: format!("approval for {secret}\nwrite {secret}\nReply /approve a1b2"),
        choices: vec![rsia_channel::ApprovalChoice {
            label: "Allow once".into(),
            command: "/approve a1b2".into(),
        }],
        tone: rsia_channel::ApprovalCardTone::Pending,
    };
    harness
        .service
        .enqueue_approval(&peer_key("pa", "ou_a"), &card, None)
        .expect("the approval enqueues");
    let stored = rows(&harness.index);
    assert!(!stored[0].body.contains(secret), "{}", stored[0].body);
    let plain = stored[0].plain_body.as_deref().expect("card fallback");
    assert!(!plain.contains(secret));
    assert!(plain.contains("/approve a1b2"));
    let log = harness.log_text();
    assert!(!log.contains(secret));
    assert!(log.contains("rsia.redact.v2"));
}

#[tokio::test]
async fn turn_finished_enqueues_every_part_in_one_transaction() {
    let harness = Harness::new("pa", "ou_a");
    seed_inbound(&harness.index, "pa", "ou_a", harness.session);
    let output = seed_assistant(&harness.index, harness.session, "alpha\n\nbeta\n\ngamma", 1);
    let turn_id = TurnId::new();

    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            turn_id,
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");

    let rows = rows(&harness.index);
    assert_eq!(rows.len(), 3, "every rendered part is a row");
    assert_eq!(
        rows.iter().map(|row| row.part_no).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    let turn_text = turn_id.to_string();
    for row in &rows {
        assert_eq!(row.status, "pending");
        assert_eq!(row.lane, "interactive");
        assert_eq!(row.turn_id.as_deref(), Some(turn_text.as_str()));
        assert_eq!(row.reply_to.as_deref(), Some("om_in"));
        assert_eq!(row.target_id, "ou_a");
        assert_eq!(row.bot_id, "pa");
    }
    assert_eq!(rows[0].body, "alpha");
    assert_eq!(rows[2].body, "gamma");
}

#[tokio::test]
async fn empty_success_sends_the_fixed_text() {
    let harness = Harness::new("pa", "ou_a");
    let output = seed_assistant(&harness.index, harness.session, "", 1);

    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");

    assert_eq!(rows(&harness.index)[0].body, "(completed, no output)");
}

#[tokio::test]
async fn failure_sends_a_readable_error_code_without_internals() {
    let harness = Harness::new("pa", "ou_a");
    let output = seed_assistant(
        &harness.index,
        harness.session,
        "/Users/secret/path tool_args={\"cmd\":\"rm\"} provider payload",
        1,
    );

    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Failed,
            Some(output),
            Some(ErrorCode::ToolFailed),
        ))
        .await
        .expect("the turn enqueues");

    let body = rows(&harness.index)[0].body.clone();
    assert_eq!(
        body,
        "This turn did not finish: tool_failed. Send /status for the current state."
    );
    assert!(!body.contains("/Users/secret/path"));
    assert!(!body.contains("tool_args"));
    assert!(!body.contains("provider payload"));
}

#[tokio::test]
async fn a_single_part_turn_finalizes_the_preview_and_sends_nothing() {
    let h = Harness::new("pa", "peer");
    let turn_id = TurnId::new();
    let output = seed_assistant(&h.index, h.session, "only part", 1);
    h.attach_preview(turn_id).expect("the preview attaches");
    h.service
        .enqueue_turn_finished(&turn_end(
            h.session,
            turn_id,
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");
    let rows = rows(&h.index);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "delivered");
    assert_eq!(rows[0].platform_message_id.as_deref(), Some("om_preview"));
    assert_eq!(h.adapter.updates().len(), 1);
    assert!(h.service.drain_bot(&bot_key("pa"), 0).await.is_none());
    assert!(h.adapter.sends().is_empty());
}

#[tokio::test]
async fn a_three_part_turn_finalizes_the_first_and_queues_two() {
    let h = Harness::new("pa", "peer");
    let turn_id = TurnId::new();
    let output = seed_assistant(&h.index, h.session, "a\n\nb\n\nc", 1);
    h.attach_preview(turn_id).expect("the preview attaches");
    h.service
        .enqueue_turn_finished(&turn_end(
            h.session,
            turn_id,
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("enqueues");
    let rows = rows(&h.index);
    assert_eq!(
        rows.iter()
            .map(|row| row.status.as_str())
            .collect::<Vec<_>>(),
        vec!["delivered", "pending", "pending"]
    );
    // Later parts keep the 110.3 stagger: part 2 is one interval out and
    // part 3 two intervals out.
    h.service.drain_bot(&bot_key("pa"), 0).await;
    assert!(h.adapter.sends().is_empty(), "part 2 is not due yet");
    h.clock.advance(500);
    h.service.drain_bot(&bot_key("pa"), 0).await;
    assert_eq!(
        h.adapter
            .sends()
            .iter()
            .map(|sent| sent.part_no)
            .collect::<Vec<_>>(),
        vec![2]
    );
    h.clock.advance(500);
    h.service.drain_bot(&bot_key("pa"), 0).await;
    let sent: Vec<u32> = h.adapter.sends().iter().map(|sent| sent.part_no).collect();
    assert_eq!(sent, vec![2, 3]);
}

#[tokio::test]
async fn a_failed_finalize_queues_every_part() {
    let h = Harness::new("pa", "peer");
    let turn_id = TurnId::new();
    let output = seed_assistant(&h.index, h.session, "a\n\nb\n\nc", 1);
    h.attach_preview(turn_id).expect("the preview attaches");
    h.adapter.script_update(false);
    h.service
        .enqueue_turn_finished(&turn_end(
            h.session,
            turn_id,
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("enqueues");
    assert!(rows(&h.index).iter().all(|row| row.status == "pending"));
    h.service.drain_bot(&bot_key("pa"), 0).await;
    h.clock.advance(500);
    h.service.drain_bot(&bot_key("pa"), 0).await;
    h.clock.advance(500);
    h.service.drain_bot(&bot_key("pa"), 0).await;
    assert_eq!(
        h.adapter
            .sends()
            .iter()
            .map(|sent| sent.part_no)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
}

#[tokio::test]
async fn a_non_completed_turn_does_not_finalize() {
    let h = Harness::new("pa", "peer");
    let turn_id = TurnId::new();
    let output = seed_assistant(&h.index, h.session, "a\n\nb", 1);
    h.attach_preview(turn_id).expect("the preview attaches");
    h.service
        .enqueue_turn_finished(&turn_end(
            h.session,
            turn_id,
            TurnEndReason::Failed,
            Some(output),
            Some(ErrorCode::InternalError),
        ))
        .await
        .expect("enqueues");
    assert!(h.adapter.updates().is_empty());
    assert!(rows(&h.index).iter().all(|row| row.status == "pending"));
}

#[tokio::test]
async fn an_empty_completed_turn_does_not_finalize() {
    let h = Harness::new("pa", "peer");
    let turn_id = TurnId::new();
    h.attach_preview(turn_id).expect("the preview attaches");
    h.service
        .enqueue_turn_finished(&turn_end(
            h.session,
            turn_id,
            TurnEndReason::Completed,
            None,
            None,
        ))
        .await
        .expect("enqueues");
    assert!(h.adapter.updates().is_empty());
    assert_eq!(rows(&h.index).len(), 1, "the fixed no-output notice");
    assert_eq!(rows(&h.index)[0].status, "pending");
}

#[tokio::test]
async fn a_turn_without_a_preview_is_unchanged() {
    let h = Harness::new("pa", "peer");
    let turn_id = TurnId::new();
    let output = seed_assistant(&h.index, h.session, "a\n\nb", 1);
    h.service
        .enqueue_turn_finished(&turn_end(
            h.session,
            turn_id,
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("enqueues");
    assert!(rows(&h.index).iter().all(|row| row.status == "pending"));
}

#[tokio::test]
async fn card_rejection_falls_back_to_plain_once() {
    let harness = Harness::new("pa", "ou_a");
    harness.adapter.push(Err(SendFailure::Permanent {
        kind: SendErrorKind::BadFormat,
    }));
    harness.adapter.push(Err(SendFailure::Permanent {
        kind: SendErrorKind::BadFormat,
    }));
    let output = seed_assistant(&harness.index, harness.session, "hello", 1);
    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");

    let enqueued = rows(&harness.index)[0].clone();
    assert_eq!(enqueued.format, "card");
    assert_eq!(enqueued.plain_body.as_deref(), Some("plain-1"));

    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;

    let sends = harness.adapter.sends();
    assert_eq!(sends.len(), 2, "one card attempt, one plain attempt");
    assert_eq!(sends[0].format, PartFormat::Card);
    assert_eq!(sends[0].text, "hello");
    assert_eq!(sends[1].format, PartFormat::Plain);
    assert_eq!(sends[1].text, "plain-1");

    let row = &rows(&harness.index)[0];
    assert_eq!(row.status, "failed", "a second bad format is terminal");
    assert_eq!(row.format, "plain");
    assert_eq!(row.plain_body, None, "the fallback is consumed once");

    // Drain again: the failed row is not retried.
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;
    assert_eq!(harness.adapter.sends().len(), 2);
}

#[tokio::test]
async fn not_found_clears_the_reply_anchor_and_resends_once() {
    let harness = Harness::new("pa", "ou_a");
    harness.adapter.push(Err(SendFailure::Permanent {
        kind: SendErrorKind::NotFound,
    }));
    harness.adapter.push(Err(SendFailure::Permanent {
        kind: SendErrorKind::NotFound,
    }));
    harness
        .service
        .enqueue_text(
            &peer_key("pa", "ou_a"),
            "hello".to_string(),
            Some("om_parent".to_string()),
        )
        .expect("the reply enqueues");

    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;

    let sends = harness.adapter.sends();
    assert_eq!(sends.len(), 2, "the part is resent once without an anchor");
    assert_eq!(sends[0].reply_to.as_deref(), Some("om_parent"));
    assert_eq!(sends[1].reply_to, None);
    let row = &rows(&harness.index)[0];
    assert_eq!(row.status, "failed", "a second NotFound is terminal");
    assert_eq!(row.reply_to, None);
}

#[tokio::test]
async fn retry_schedule_is_1s_30s_120s_then_notice_then_abandoned() {
    let harness = Harness::new("pa", "ou_a");
    for _ in 0..5 {
        harness.adapter.push(Err(retryable()));
    }
    harness
        .service
        .enqueue_text(&peer_key("pa", "ou_a"), "hello".to_string(), None)
        .expect("the reply enqueues");

    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;
    let now = harness.clock.now().as_millis();
    let row = rows(&harness.index)[0].clone();
    assert_eq!(row.status, "pending");
    assert_eq!(row.attempts, 1);
    assert_eq!(row.next_attempt_at, Some(now + 1_000));

    harness.clock.advance(1_000);
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;
    let now = harness.clock.now().as_millis();
    let row = rows(&harness.index)[0].clone();
    assert_eq!(row.status, "pending");
    assert_eq!(row.attempts, 2);
    assert_eq!(row.next_attempt_at, Some(now + 30_000));

    harness.clock.advance(30_000);
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;
    let now = harness.clock.now().as_millis();
    let row = rows(&harness.index)[0].clone();
    assert_eq!(row.status, "pending");
    assert_eq!(row.attempts, 3);
    assert_eq!(row.next_attempt_at, Some(now + 120_000));

    harness.clock.advance(120_000);
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;
    let row = rows(&harness.index)[0].clone();
    assert_eq!(
        row.status, "abandoned",
        "the notice is sent once and its failure is terminal"
    );
    assert_eq!(row.attempts, 5);
    assert_eq!(row.body, PART_FAILED_NOTICE);
    assert_eq!(harness.adapter.sends().len(), 5);
    assert_eq!(
        harness.adapter.sends()[4].text,
        PART_FAILED_NOTICE,
        "the last attempt carried the notice"
    );
    assert!(harness.log_text().contains("channel.outbox_notice"));
}

#[tokio::test]
async fn retry_after_over_60s_yields_to_another_session() {
    let harness = Harness::new("pa", "ou_a");
    harness.adapter.push(Err(SendFailure::Retryable {
        kind: SendErrorKind::RateLimited,
        retry_after: Some(Duration::from_secs(61)),
    }));
    harness
        .service
        .enqueue_text(&peer_key("pa", "ou_a"), "first".to_string(), None)
        .expect("row A enqueues");
    harness
        .service
        .enqueue_text(&peer_key("pa", "ou_b"), "second".to_string(), None)
        .expect("row B enqueues");

    let started = Instant::now();
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the worker served the other peer instead of sleeping"
    );

    let rows = rows(&harness.index);
    let first = rows
        .iter()
        .find(|row| row.target_id == "ou_a")
        .expect("row A");
    let second = rows
        .iter()
        .find(|row| row.target_id == "ou_b")
        .expect("row B");
    assert_eq!(first.status, "pending");
    assert_eq!(
        first.next_attempt_at,
        Some(harness.clock.now().as_millis() + 61_000)
    );
    assert_eq!(second.status, "delivered");
    assert_eq!(harness.adapter.sends().len(), 2);
    assert_eq!(harness.adapter.sends()[1].text, "second");
}

#[tokio::test]
async fn interactive_preempts_background_and_background_gets_one_slot() {
    let harness = Harness::new("pa", "ou_a");
    for index in 0..10 {
        insert_row(
            &harness.index,
            1,
            &format!("bg-{index}"),
            OutboundLane::Background,
            OutboundStatus::Pending,
            START,
        );
    }
    // The interactive row is created last, so only lane priority can explain
    // its being sent first.
    harness
        .service
        .enqueue_text(&peer_key("pa", "ou_a"), "interactive".to_string(), None)
        .expect("the reply enqueues");

    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;

    let sends = harness.adapter.sends();
    assert_eq!(
        sends.len(),
        11,
        "the reserved slot served every background row"
    );
    assert_eq!(
        sends[0].text, "interactive",
        "interactive wins the first slot"
    );
    assert!(
        harness.adapter.max_in_flight() <= 1,
        "background never exceeds its one reserved slot"
    );
    assert!(
        rows(&harness.index)
            .iter()
            .all(|row| row.status == "delivered"),
        "every row reached the platform"
    );
}

#[tokio::test]
async fn a_full_background_slot_claims_only_interactive_rows() {
    let harness = Harness::new("pa", "ou_a");
    insert_row(
        &harness.index,
        1,
        "background",
        OutboundLane::Background,
        OutboundStatus::Pending,
        START,
    );
    harness
        .service
        .enqueue_text(&peer_key("pa", "ou_a"), "interactive".to_string(), None)
        .expect("the reply enqueues");

    // The caller already has one background send running, so the reserved
    // slot is full: only the interactive row may be claimed.
    let _ = harness.service.drain_bot(&bot_key("pa"), 1).await;

    let sends = harness.adapter.sends();
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0].text, "interactive");
    let background = rows(&harness.index)
        .into_iter()
        .find(|row| row.lane == "background")
        .expect("the background row");
    assert_eq!(background.status, "pending");
    assert_eq!(background.attempts, 0, "the row was never claimed");

    // With the slot free, the background row is claimed and delivered.
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;
    assert_eq!(harness.adapter.sends().len(), 2);
    assert_eq!(harness.adapter.sends()[1].text, "background");
    assert!(
        rows(&harness.index)
            .iter()
            .all(|row| row.status == "delivered")
    );
}

#[tokio::test]
async fn one_bot_backlog_does_not_block_another_bot() {
    let harness = Harness::new("pa", "ou_a");
    let work = Arc::new(FakeAdapter::new());
    harness
        .lookup
        .insert(Arc::clone(&work), Arc::new(settings("work", 4)));
    for index in 0..20 {
        harness
            .service
            .enqueue_text(&peer_key("work", "ou_work"), format!("work-{index}"), None)
            .expect("work backlog enqueues");
    }
    harness
        .service
        .enqueue_text(&peer_key("pa", "ou_a"), "pa reply".to_string(), None)
        .expect("the pa reply enqueues");

    let started = Instant::now();
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the pa reply was not blocked by the work backlog"
    );

    assert_eq!(harness.adapter.sends().len(), 1);
    assert_eq!(work.sends().len(), 0, "work is served by its own worker");
    assert_eq!(
        harness
            .index
            .channel_outbox_pending_count(&channel(), &BotId::new("work"))
            .expect("pending count"),
        20
    );
}

#[tokio::test]
async fn attempting_on_restart_is_replayed_with_duplicate_prefix() {
    let harness = Harness::new("pa", "ou_a");
    let output = seed_assistant(&harness.index, harness.session, "one\n\ntwo", 1);
    let turn_id = TurnId::new();
    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            turn_id,
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");

    // Simulate the crash: part 1 was delivered, part 2 was mid-send.
    harness.index.with_connection(|conn| {
        conn.execute(
            "UPDATE channel_outbox SET status = 'delivered' WHERE part_no = 1",
            [],
        )
        .expect("part 1 delivered");
        conn.execute(
            "UPDATE channel_outbox SET status = 'attempting' WHERE part_no = 2",
            [],
        )
        .expect("part 2 in flight");
    });

    assert_eq!(harness.service.recover().expect("recovery runs"), 1);

    let recovered = rows(&harness.index);
    assert_eq!(
        recovered.iter().map(|row| row.part_no).collect::<Vec<_>>(),
        vec![0, 1, 2],
        "the recovery prefix sits before the replayed part"
    );
    assert_eq!(
        recovered[0].body,
        rsia_storage::channel::ATTEMPTING_RECOVERY_PREFIX
    );

    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;

    let sends = harness.adapter.sends();
    assert_eq!(sends.len(), 2, "the delivered part is never resent");
    assert_eq!(
        sends[0].text,
        rsia_storage::channel::ATTEMPTING_RECOVERY_PREFIX
    );
    assert_eq!(sends[1].text, "two");
}

#[tokio::test]
async fn redaction_removes_the_secret_from_the_outbox_and_logs_only_rule_ids() {
    let harness = Harness::new("pa", "ou_a");
    let secret = "sk-abcdefghijklmnop1234";
    let output = seed_assistant(
        &harness.index,
        harness.session,
        &format!("the key is {secret} in this reply"),
        1,
    );

    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");

    let row = &rows(&harness.index)[0];
    assert!(
        !row.body.contains(secret),
        "the body is redacted: {}",
        row.body
    );
    assert!(row.body.contains("[[redacted:"), "a sentinel replaced it");
    if let Some(plain) = &row.plain_body {
        assert!(!plain.contains(secret), "the fallback is redacted too");
    }

    let log = harness.log_text();
    assert!(
        log.contains("rsia.redact.v2"),
        "the ruleset is named: {log}"
    );
    assert!(log.contains("hits=1"), "the hit count is logged: {log}");
    assert!(log.contains("prefix.openai"), "the rule id is logged");
    assert!(!log.contains(secret), "the secret never reaches the log");
}

#[test]
fn retention_prunes_delivered_and_terminal_rows() {
    let harness = Harness::new("pa", "ou_a");
    insert_row(
        &harness.index,
        1,
        "old delivered",
        OutboundLane::Interactive,
        OutboundStatus::Delivered,
        START - 8 * DAY_MS,
    );
    insert_row(
        &harness.index,
        1,
        "fresh delivered",
        OutboundLane::Interactive,
        OutboundStatus::Delivered,
        START,
    );
    insert_row(
        &harness.index,
        1,
        "old pending",
        OutboundLane::Interactive,
        OutboundStatus::Pending,
        START - 8 * DAY_MS,
    );

    assert_eq!(harness.service.prune().expect("prune runs"), 1);

    let remaining: Vec<String> = rows(&harness.index)
        .into_iter()
        .map(|row| row.body)
        .collect();
    assert_eq!(remaining.len(), 2);
    assert!(remaining.contains(&"fresh delivered".to_string()));
    assert!(remaining.contains(&"old pending".to_string()));
}

#[tokio::test]
async fn enqueue_text_is_sent_without_a_turn_end() {
    let harness = Harness::new("pa", "ou_a");

    // The production worker shape: park on the service's own waker (plus the
    // safety tick) and drain. The test never signals the worker itself.
    let outbox = Arc::clone(&harness.service);
    let key = bot_key("pa");
    let worker = tokio::spawn(async move {
        let wake = outbox.waker();
        loop {
            tokio::select! {
                () = wake.notified() => {}
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            let _ = outbox.drain_bot(&key, 0).await;
        }
    });

    harness
        .service
        .enqueue_text(&peer_key("pa", "ou_a"), "pair me".to_string(), None)
        .expect("the reply enqueues");

    let deadline = Instant::now() + Duration::from_secs(2);
    while harness.adapter.sends().is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    worker.abort();

    let sends = harness.adapter.sends();
    assert_eq!(sends.len(), 1, "the worker sent the row with no turn end");
    assert_eq!(sends[0].text, "pair me");
    assert_eq!(rows(&harness.index)[0].status, "delivered");
}

#[tokio::test]
async fn multi_part_enqueue_spaces_the_parts_and_logs_one_count_line() {
    let harness = Harness::with_interval("pa", "ou_a", 500);
    let output = seed_assistant(&harness.index, harness.session, "one\n\ntwo\n\nthree", 1);
    let turn_id = TurnId::new();
    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            turn_id,
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");

    let rows = rows(&harness.index);
    assert_eq!(rows[0].next_attempt_at, None);
    assert_eq!(rows[1].next_attempt_at, Some(START + 500));
    assert_eq!(rows[2].next_attempt_at, Some(START + 1_000));

    let log = harness.log_text();
    assert!(log.contains("channel.outbound_enqueued"), "{log}");
    assert!(log.contains("parts=3"), "{log}");
    assert!(log.contains(&format!("turn={turn_id}")), "{log}");
    assert!(!log.contains("three"), "the body never reaches the log");
}

#[tokio::test]
async fn single_part_enqueue_writes_no_count_line() {
    let harness = Harness::new("pa", "ou_a");
    let output = seed_assistant(&harness.index, harness.session, "hello", 1);
    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");
    assert!(!harness.log_text().contains("channel.outbound_enqueued"));
}

#[tokio::test]
async fn plain_fallback_uses_the_part_plain_text() {
    // The fake adapter's render gives every part a distinct `plain_text`
    // (`plain-1`, `plain-2`, ...). A second split would produce the source
    // text instead, so this pins the plumbing.
    let harness = Harness::new("pa", "ou_a");
    let output = seed_assistant(&harness.index, harness.session, "one\n\ntwo\n\nthree", 1);
    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");
    let plain: Vec<Option<String>> = rows(&harness.index)
        .into_iter()
        .map(|row| row.plain_body)
        .collect();
    assert_eq!(
        plain,
        vec![
            Some("plain-1".to_string()),
            Some("plain-2".to_string()),
            Some("plain-3".to_string()),
        ]
    );
}

#[tokio::test]
async fn exhausted_ladder_leaves_a_notice_and_later_parts_continue() {
    let harness = Harness::with_interval("pa", "ou_a", 1);
    harness.adapter.push(Ok(SentPart {
        platform_message_id: Some("om_part1".to_string()),
    }));
    for _ in 0..5 {
        harness.adapter.push(Err(retryable()));
    }
    let output = seed_assistant(&harness.index, harness.session, "one\n\ntwo\n\nthree", 1);
    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");

    // Part 1 is sent; part 2 fails three times, then the notice fails once.
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;
    harness.clock.advance(1);
    harness.service.drain_bot(&bot_key("pa"), 0).await; // attempt 1, +1 s
    harness.clock.advance(1_000);
    harness.service.drain_bot(&bot_key("pa"), 0).await; // attempt 2, +30 s
    harness.clock.advance(30_000);
    harness.service.drain_bot(&bot_key("pa"), 0).await; // attempt 3, +120 s
    harness.clock.advance(120_000);
    // The last drain sends the notice, abandons it, then sends part 3.
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;

    let texts: Vec<String> = harness
        .adapter
        .sends()
        .into_iter()
        .map(|sent| sent.text)
        .collect();
    assert_eq!(
        texts,
        vec![
            "one",
            "two",
            "two",
            "two",
            "two",
            "⚠️ This part was not delivered",
            "three"
        ]
    );
    let stored = rows(&harness.index);
    assert_eq!(stored[1].status, "abandoned");
    assert_eq!(stored[1].body, PART_FAILED_NOTICE);
    assert_eq!(stored[2].status, "delivered", "later parts still arrive");
}

#[tokio::test]
async fn a_new_turn_does_not_retime_the_old_turn() {
    let harness = Harness::with_interval("pa", "ou_a", 500);
    let first = seed_assistant(
        &harness.index,
        harness.session,
        "a1\n\na2\n\na3\n\na4\n\na5",
        1,
    );
    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Completed,
            Some(first),
            None,
        ))
        .await
        .expect("the old turn enqueues");
    let before: Vec<Option<i64>> = rows(&harness.index)
        .iter()
        .map(|row| row.next_attempt_at)
        .collect();

    harness.clock.advance(200);
    let second = seed_assistant(&harness.index, harness.session, "b1", 2);
    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Completed,
            Some(second),
            None,
        ))
        .await
        .expect("the new turn enqueues");

    let after: Vec<Option<i64>> = rows(&harness.index)
        .iter()
        .take(5)
        .map(|row| row.next_attempt_at)
        .collect();
    assert_eq!(after, before, "old rows keep their own rhythm");
    assert_eq!(
        rows(&harness.index)[5].next_attempt_at,
        None,
        "the new turn starts now"
    );

    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;
    let sends = harness.adapter.sends();
    assert_eq!(
        sends.len(),
        2,
        "old part 1 and the new turn's part 1 interleave"
    );
    assert_eq!(sends[0].text, "a1");
    assert_eq!(sends[1].text, "b1");
}

#[tokio::test]
async fn drain_reports_the_wait_until_the_next_part_is_due() {
    let harness = Harness::with_interval("pa", "ou_a", 500);
    let output = seed_assistant(&harness.index, harness.session, "one\n\ntwo\n\nthree", 1);
    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");

    let wait = harness.service.drain_bot(&bot_key("pa"), 0).await;
    assert_eq!(wait, Some(Duration::from_millis(500)));
    assert_eq!(harness.adapter.sends().len(), 1, "only part 1 is due");

    harness.clock.advance(500);
    let wait = harness.service.drain_bot(&bot_key("pa"), 0).await;
    assert_eq!(wait, Some(Duration::from_millis(500)));
    assert_eq!(harness.adapter.sends().len(), 2);

    harness.clock.advance(500);
    let wait = harness.service.drain_bot(&bot_key("pa"), 0).await;
    assert_eq!(wait, None, "no pending part remains");
    assert_eq!(harness.adapter.sends().len(), 3);
}

#[tokio::test]
async fn a_parked_part_sets_the_wait_and_blocks_the_next_part() {
    let harness = Harness::with_interval("pa", "ou_a", 1);
    harness.adapter.push(Ok(SentPart {
        platform_message_id: Some("om_part1".to_string()),
    }));
    harness.adapter.push(Err(retryable()));
    let output = seed_assistant(&harness.index, harness.session, "one\n\ntwo\n\nthree", 1);
    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");

    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await; // part 1
    harness.clock.advance(1);
    let wait = harness.service.drain_bot(&bot_key("pa"), 0).await; // part 2 fails
    assert_eq!(
        wait,
        Some(Duration::from_millis(1)),
        "part 3 is the next future-dated row"
    );
    harness.clock.advance(1);
    let wait = harness.service.drain_bot(&bot_key("pa"), 0).await;
    assert_eq!(
        wait,
        Some(Duration::from_millis(999)),
        "part 3 is due but blocked, so the parked part sets the wait"
    );
    assert_eq!(harness.adapter.sends().len(), 2, "part 3 did not overtake");
}

#[tokio::test]
async fn a_rejected_card_falls_back_on_that_part_only() {
    let harness = Harness::with_interval("pa", "ou_a", 1);
    harness.adapter.push(Err(SendFailure::Permanent {
        kind: SendErrorKind::BadFormat,
    }));
    let output = seed_assistant(&harness.index, harness.session, "one\n\ntwo", 1);
    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");

    // Part 1's card is rejected, its plain text succeeds, then part 2 is due.
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;
    harness.clock.advance(1);
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await;

    let sent: Vec<(PartFormat, String)> = harness
        .adapter
        .sends()
        .into_iter()
        .map(|send| (send.format, send.text))
        .collect();
    assert_eq!(
        sent,
        vec![
            (PartFormat::Card, "one".to_string()),
            (PartFormat::Plain, "plain-1".to_string()),
            (PartFormat::Card, "two".to_string()),
        ],
        "only the rejected part falls back, and it reuses its own plain text"
    );

    let stored = rows(&harness.index);
    assert_eq!(stored[0].format, "plain");
    assert_eq!(stored[0].status, "delivered");
    assert_eq!(stored[0].plain_body, None, "the fallback is consumed once");
    assert_eq!(stored[1].format, "card");
    assert_eq!(
        stored[1].status, "delivered",
        "the later part is unaffected"
    );
}

#[tokio::test]
async fn a_rejected_middle_card_leaves_the_neighbors_alone() {
    let harness = Harness::with_interval("pa", "ou_a", 1);
    // Part 1 succeeds, part 2's card is rejected, part 3 succeeds.
    harness.adapter.push(Ok(SentPart {
        platform_message_id: Some("om_1".to_string()),
    }));
    harness.adapter.push(Err(SendFailure::Permanent {
        kind: SendErrorKind::BadFormat,
    }));
    let output = seed_assistant(&harness.index, harness.session, "one\n\ntwo\n\nthree", 1);
    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");

    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await; // part 1
    harness.clock.advance(1);
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await; // part 2 + fallback
    harness.clock.advance(1);
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await; // part 3

    let sent: Vec<(PartFormat, String)> = harness
        .adapter
        .sends()
        .into_iter()
        .map(|send| (send.format, send.text))
        .collect();
    assert_eq!(
        sent,
        vec![
            (PartFormat::Card, "one".to_string()),
            (PartFormat::Card, "two".to_string()),
            (PartFormat::Plain, "plain-2".to_string()),
            (PartFormat::Card, "three".to_string()),
        ],
        "only the middle part falls back"
    );

    let stored = rows(&harness.index);
    assert_eq!(stored.len(), 3);
    assert_eq!(stored[0].format, "card");
    assert_eq!(stored[0].status, "delivered");
    assert_eq!(stored[1].format, "plain");
    assert_eq!(stored[1].status, "delivered");
    assert_eq!(stored[2].format, "card");
    assert_eq!(stored[2].status, "delivered");
}

#[tokio::test]
async fn the_real_renderer_fallback_matches_the_rendered_chunk() {
    let harness = Harness::with_interval("pa", "ou_a", 1);
    harness.adapter.use_real_render();
    harness.adapter.push(Err(SendFailure::Permanent {
        kind: SendErrorKind::BadFormat,
    }));
    let text = format!("{}\n\n{}", "a".repeat(20_000), "b".repeat(20_000));
    let output = seed_assistant(&harness.index, harness.session, &text, 1);
    harness
        .service
        .enqueue_turn_finished(&turn_end(
            harness.session,
            TurnId::new(),
            TurnEndReason::Completed,
            Some(output),
            None,
        ))
        .await
        .expect("the turn enqueues");

    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await; // part 1 card + fallback
    harness.clock.advance(1);
    let _ = harness.service.drain_bot(&bot_key("pa"), 0).await; // part 2

    let sends = harness.adapter.sends();
    assert_eq!(sends.len(), 3);
    let first: serde_json::Value =
        serde_json::from_str(&sends[0].text).expect("the first part is a card");
    let first_content = first["body"]["elements"][0]["content"]
        .as_str()
        .expect("one markdown element");
    assert_eq!(first_content, "a".repeat(20_000));
    assert_eq!(sends[1].format, PartFormat::Plain);
    assert_eq!(
        sends[1].text,
        rsia_channel::strip_markdown(first_content),
        "the fallback is the rendered chunk minus Markdown"
    );
    let second: serde_json::Value =
        serde_json::from_str(&sends[2].text).expect("the second part is a card");
    let second_content = second["body"]["elements"][0]["content"]
        .as_str()
        .expect("one markdown element");
    assert_eq!(second_content, "b".repeat(20_000));
    assert_eq!(format!("{first_content}\n\n{second_content}"), text);
}
