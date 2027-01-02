#![allow(dead_code, unused_imports)]
//! The streaming draft driver (spec 110.5 §3.1 and §4).
//!
//! Every test drives the real `DraftRegistry` over a scripted adapter on a
//! paused clock, so the first send, the throttled edits, and the finish reply
//! are observed exactly as the driver performs them.

#![cfg(unix)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rsia_channel::{
    BotId, BotTarget, ChannelAdapter, ChannelCapabilities, ChannelDomain, ChannelError, ChannelId,
    ConversationKey, InboundIngress, ListenerHealth, OutboundDraft, OutboundPart, PartFormat,
    PeerId, SendErrorKind, SendFailure, SentPart, TargetKind,
};
use rsia_core::config::BotCredential;
use rsia_daemon::DaemonLog;
use rsia_daemon::channel::draft::DraftRegistry;
use rsia_daemon::channel::settings::{AdapterLookup, BotKey, BotSettings};
use rsia_daemon::turn::{DeltaNotice, DraftNotifier, TurnNotifier};
use rsia_extension::SeamFuture;
use rsia_protocol::{AgentId, MessageId, SessionId, Timestamp, TurnId, WorkspaceId};
use tempfile::TempDir;
use tokio::time::Instant;

const CHANNEL: &str = "feishu";
const BOT: &str = "bot-a";
const PEER: &str = "peer-a";
const REPLY_TO: &str = "om_in";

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

/// One send the fake adapter observed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sent {
    part: OutboundPart,
    reply_to: Option<String>,
}

/// One in-place edit the fake adapter observed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Edit {
    at: Instant,
    id: String,
    text: String,
}

/// How the fake answers the next `send`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SendPlan {
    MessageId(Option<String>),
    Fail,
}

/// An edit-capable adapter that records sends and edits and scripts its
/// outcomes.
struct FakeAdapter {
    id: ChannelId,
    can_edit: AtomicBool,
    real_render: AtomicBool,
    send_plan: Mutex<SendPlan>,
    update_ok: AtomicBool,
    calls: Mutex<Vec<&'static str>>,
    sends: Mutex<Vec<Sent>>,
    edits: Mutex<Vec<Edit>>,
}

impl FakeAdapter {
    fn new() -> Self {
        Self {
            id: channel(),
            can_edit: AtomicBool::new(true),
            real_render: AtomicBool::new(false),
            send_plan: Mutex::new(SendPlan::MessageId(Some("om_1".to_string()))),
            update_ok: AtomicBool::new(true),
            calls: Mutex::new(Vec::new()),
            sends: Mutex::new(Vec::new()),
            edits: Mutex::new(Vec::new()),
        }
    }

    fn set_can_edit(&self, can_edit: bool) {
        self.can_edit.store(can_edit, Ordering::SeqCst);
    }

    /// Render through the production Card 2.0 renderer instead of the fake
    /// blank-line split.
    fn use_real_render(&self) {
        self.real_render.store(true, Ordering::SeqCst);
    }

    /// Script the next send: `Some(id)` succeeds with that platform id, `None`
    /// fails permanently.
    fn script_send(&self, id: Option<&str>) {
        let plan = match id {
            Some(id) => SendPlan::MessageId(Some(id.to_string())),
            None => SendPlan::Fail,
        };
        *self
            .send_plan
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = plan;
    }

    /// Script the platform message id of the next successful send.
    fn script_send_message_id(&self, id: Option<&str>) {
        *self
            .send_plan
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = SendPlan::MessageId(id.map(str::to_owned));
    }

    fn script_update(&self, ok: bool) {
        self.update_ok.store(ok, Ordering::SeqCst);
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn sends(&self) -> Vec<Sent> {
        self.sends
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn edits(&self) -> Vec<Edit> {
        self.edits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn record_call(&self, call: &'static str) {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(call);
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
            supports_message_edit: self.can_edit.load(Ordering::SeqCst),
        }
    }

    fn start(&self, _ingress: Arc<dyn InboundIngress>) -> SeamFuture<'_, Result<(), ChannelError>> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&self) -> SeamFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Split the redacted draft on blank lines, one card part each.
    fn render(&self, draft: &OutboundDraft) -> Result<Vec<OutboundPart>, ChannelError> {
        self.record_call("render");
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
                plain_text: chunk.to_string(),
                format: PartFormat::Card,
            })
            .collect())
    }

    fn send(
        &self,
        _key: &ConversationKey,
        part: &OutboundPart,
        reply_to: Option<&str>,
    ) -> SeamFuture<'_, Result<SentPart, SendFailure>> {
        self.record_call("send");
        self.sends
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Sent {
                part: part.clone(),
                reply_to: reply_to.map(str::to_owned),
            });
        let plan = self
            .send_plan
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Box::pin(async move {
            match plan {
                SendPlan::MessageId(platform_message_id) => Ok(SentPart {
                    platform_message_id,
                }),
                SendPlan::Fail => Err(SendFailure::Permanent {
                    kind: SendErrorKind::BadFormat,
                }),
            }
        })
    }

    fn update_message(
        &self,
        _key: &ConversationKey,
        platform_message_id: &str,
        part: &OutboundPart,
    ) -> SeamFuture<'_, bool> {
        self.record_call("update");
        self.edits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Edit {
                at: Instant::now(),
                id: platform_message_id.to_string(),
                text: part.text.clone(),
            });
        let ok = self.update_ok.load(Ordering::SeqCst);
        Box::pin(async move { ok })
    }

    fn add_reaction(
        &self,
        _key: &ConversationKey,
        _platform_message_id: &str,
        _emoji: &str,
    ) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        Box::pin(async { Ok(None) })
    }

    fn remove_reaction(
        &self,
        _key: &ConversationKey,
        _platform_message_id: &str,
        _reaction_id: &str,
    ) -> SeamFuture<'_, Result<(), ChannelError>> {
        Box::pin(async { Ok(()) })
    }

    fn health(&self) -> ListenerHealth {
        ListenerHealth::Healthy
    }
}

/// The adapter lookup the registry reads: one adapter and one settings value
/// for the configured bot.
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
            app_identity: "feishu:app".to_string(),
        },
        credential: BotCredential::Feishu {
            app_id: "app".to_string(),
            domain: ChannelDomain::Feishu,
            app_secret_ref: format!("keychain:channel-feishu-{BOT}"),
            ack_emoji: "OneSecond".to_string(),
        },
        part_interval_ms: 500,
        streaming: true,
        heartbeat: true,
        approval_timeout_secs: 300,
        approval_buttons: true,
    }
}

/// The registry, its scripted adapter, and the identifiers one turn uses.
struct DraftHarness {
    _root: TempDir,
    #[allow(dead_code)]
    log: Arc<DaemonLog>,
    adapter: Arc<FakeAdapter>,
    registry: DraftRegistry,
    session: SessionId,
    turn: TurnId,
}

impl DraftHarness {
    fn new() -> Self {
        let root = tempfile::Builder::new()
            .prefix("rsia-draft-")
            .tempdir_in("/tmp")
            .expect("temporary data root");
        let logs = root.path().join("logs");
        std::fs::create_dir_all(&logs).expect("logs dir");
        let log = Arc::new(DaemonLog::open(&logs).expect("daemon log"));
        let adapter = Arc::new(FakeAdapter::new());
        let lookup = Arc::new(TestLookup::default());
        lookup.insert(Arc::clone(&adapter), Arc::new(settings()));
        let registry = DraftRegistry::new(lookup, Arc::clone(&log));
        Self {
            _root: root,
            log,
            adapter,
            registry,
            session: SessionId::new(),
            turn: TurnId::new(),
        }
    }

    fn attach(&self, streaming: bool) -> Option<Arc<DraftNotifier>> {
        self.registry.attach(
            self.session,
            self.turn,
            peer_key(),
            REPLY_TO.to_string(),
            streaming,
        )
    }

    fn delta(&self, offset: u64, text: &str) -> DeltaNotice {
        self.delta_from(MessageId::new(), offset, text)
    }

    fn delta_from(&self, message_id: MessageId, offset: u64, text: &str) -> DeltaNotice {
        DeltaNotice {
            session_id: self.session,
            turn_id: self.turn,
            message_id,
            revision: 0,
            offset,
            text: text.to_string(),
            created_at: Timestamp::from_millis(1),
        }
    }

    fn part(&self) -> OutboundPart {
        OutboundPart {
            part_no: 1,
            text: "{\"schema\":\"2.0\"}".to_string(),
            plain_text: "final".to_string(),
            format: PartFormat::Card,
        }
    }

    /// Let the driver reach its next wait.
    async fn settle(&self) {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    async fn advance(&self, millis: u64) {
        tokio::time::advance(Duration::from_millis(millis)).await;
        self.settle().await;
    }
}

/// A tool round ends one assistant message and starts another; the preview must
/// follow the latest message instead of freezing on the pre-tool text.
#[tokio::test(start_paused = true)]
async fn a_new_message_resets_the_preview_to_the_latest_answer() {
    let h = DraftHarness::new();
    let notifier = h.attach(true).unwrap();
    notifier.delta(&h.delta_from(MessageId::new(), 0, "pre-tool"));
    h.settle().await;
    assert_eq!(h.adapter.sends().len(), 1);

    notifier.delta(&h.delta_from(MessageId::new(), 0, "final answer"));
    h.advance(600).await;
    let edits = h.adapter.edits();
    assert_eq!(edits.len(), 1);
    assert_eq!(edits[0].text, "final answer");
}

#[tokio::test(start_paused = true)]
async fn the_first_nonempty_delta_sends_one_preview_and_later_edits_patch_it() {
    let h = DraftHarness::new();
    let notifier = h.attach(true).expect("the adapter supports edits");
    let message = MessageId::new();
    notifier.delta(&h.delta_from(message, 0, "a\n\nb"));
    h.settle().await;
    assert_eq!(h.adapter.sends().len(), 1);
    assert_eq!(h.adapter.sends()[0].reply_to.as_deref(), Some(REPLY_TO));
    assert!(h.adapter.edits().is_empty());

    notifier.delta(&h.delta_from(message, 4, "c"));
    h.advance(600).await;
    assert_eq!(h.adapter.edits().len(), 1);
    assert_eq!(h.adapter.edits()[0].id, "om_1");
}

#[tokio::test(start_paused = true)]
async fn adjacent_edits_are_at_least_one_interval_apart() {
    let h = DraftHarness::new();
    let notifier = h.attach(true).unwrap();
    let message = MessageId::new();
    notifier.delta(&h.delta_from(message, 0, "one"));
    h.settle().await;
    notifier.delta(&h.delta_from(message, 3, "\n\ntwo"));
    h.advance(600).await;
    notifier.delta(&h.delta_from(message, 8, "\n\nthree"));
    h.advance(600).await;
    let edits = h.adapter.edits();
    assert!(edits.len() >= 2);
    assert!(edits[1].at.duration_since(edits[0].at) >= Duration::from_millis(600));
}

#[tokio::test(start_paused = true)]
async fn a_gap_stops_edits_and_finish_returns_none() {
    let h = DraftHarness::new();
    let notifier = h.attach(true).unwrap();
    let message = MessageId::new();
    notifier.delta(&h.delta_from(message, 0, "ok"));
    h.settle().await;
    notifier.delta(&h.delta_from(message, 9, "gap"));
    h.advance(600).await;
    assert_eq!(h.adapter.edits().len(), 0);
    assert_eq!(h.registry.finish(h.turn, &h.part()).await, None);
}

#[tokio::test(start_paused = true)]
async fn each_edit_is_redacted() {
    let h = DraftHarness::new();
    let notifier = h.attach(true).unwrap();
    let message = MessageId::new();
    notifier.delta(&h.delta_from(message, 0, "key sk-abc123secretwxyz9\n\nmore"));
    h.settle().await;
    notifier.delta(&h.delta_from(message, 30, "\n\nthird"));
    h.advance(600).await;
    for edit in h.adapter.edits() {
        assert!(!edit.text.contains("sk-abc123secretwxyz9"), "{}", edit.text);
    }
    assert!(h.adapter.edits()[0].text.contains("[[redacted:"));
}

#[tokio::test(start_paused = true)]
async fn only_the_first_rendered_part_is_used() {
    let h = DraftHarness::new();
    let notifier = h.attach(true).unwrap();
    notifier.delta(&h.delta(0, "a\n\nb\n\nc"));
    h.settle().await;
    assert_eq!(h.adapter.sends().len(), 1);
    assert_eq!(h.adapter.sends()[0].part.part_no, 1);
    assert_eq!(h.adapter.sends()[0].part.text, "a");
}

#[tokio::test(start_paused = true)]
async fn a_failed_first_send_leaves_no_preview() {
    let h = DraftHarness::new();
    h.adapter.script_send(None);
    let notifier = h.attach(true).unwrap();
    notifier.delta(&h.delta(0, "text"));
    h.settle().await;
    assert_eq!(h.registry.finish(h.turn, &h.part()).await, None);
    assert!(h.adapter.edits().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_send_without_a_message_id_creates_no_preview() {
    let h = DraftHarness::new();
    h.adapter.script_send_message_id(None);
    let notifier = h.attach(true).unwrap();
    notifier.delta(&h.delta(0, "text"));
    h.settle().await;
    assert_eq!(h.registry.finish(h.turn, &h.part()).await, None);
    assert!(h.adapter.edits().is_empty());
}

#[tokio::test(start_paused = true)]
async fn finish_without_a_preview_returns_none() {
    let h = DraftHarness::new();
    let _ = h.attach(true).unwrap();
    assert_eq!(h.registry.finish(h.turn, &h.part()).await, None);
    assert!(h.adapter.sends().is_empty());
    assert!(h.adapter.edits().is_empty());
}

#[tokio::test(start_paused = true)]
async fn finish_failure_returns_none() {
    let h = DraftHarness::new();
    let notifier = h.attach(true).unwrap();
    notifier.delta(&h.delta(0, "text"));
    h.settle().await;
    h.adapter.script_update(false);
    assert_eq!(h.registry.finish(h.turn, &h.part()).await, None);
}

#[tokio::test(start_paused = true)]
async fn a_delta_after_finish_does_not_edit() {
    let h = DraftHarness::new();
    let notifier = h.attach(true).unwrap();
    notifier.delta(&h.delta(0, "text"));
    h.settle().await;
    assert_eq!(
        h.registry.finish(h.turn, &h.part()).await.as_deref(),
        Some("om_1")
    );
    let before = h.adapter.edits().len();
    notifier.delta(&h.delta(4, "more"));
    h.advance(600).await;
    assert_eq!(h.adapter.edits().len(), before);
}

#[tokio::test(start_paused = true)]
async fn finish_survives_the_notifier_being_dropped() {
    let h = DraftHarness::new();
    let notifier = h.attach(true).unwrap();
    notifier.delta(&h.delta(0, "text"));
    h.settle().await;
    assert_eq!(h.adapter.sends().len(), 1);

    // The turn task can end before its final card settles: dropping the only
    // notifier the caller held must not stop the driver. Let the driver reach
    // its next wait for a snapshot, where a closed channel would end it.
    drop(notifier);
    h.advance(600).await;

    assert_eq!(
        h.registry.finish(h.turn, &h.part()).await.as_deref(),
        Some("om_1")
    );
    let edits = h.adapter.edits();
    assert_eq!(edits.len(), 1);
    assert_eq!(edits[0].id, "om_1");
}

#[tokio::test(start_paused = true)]
async fn streaming_false_attaches_nothing() {
    let h = DraftHarness::new();
    assert!(h.attach(false).is_none());
    assert!(h.adapter.calls().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_adapter_without_edit_support_attaches_nothing() {
    let h = DraftHarness::new();
    h.adapter.set_can_edit(false);
    assert!(h.attach(true).is_none());
}

#[tokio::test(start_paused = true)]
async fn abandon_stops_the_task() {
    let h = DraftHarness::new();
    let notifier = h.attach(true).unwrap();
    notifier.delta(&h.delta(0, "text"));
    h.settle().await;
    h.registry.abandon(h.turn);
    h.advance(600).await;
    assert_eq!(h.registry.finish(h.turn, &h.part()).await, None);
}

#[tokio::test(start_paused = true)]
async fn clear_stops_every_driver() {
    let h = DraftHarness::new();
    let notifier = h.attach(true).unwrap();
    notifier.delta(&h.delta(0, "text"));
    h.settle().await;
    h.registry.clear();
    h.advance(600).await;
    assert_eq!(h.registry.finish(h.turn, &h.part()).await, None);
}

/// AC-2's truncation half: a body larger than one card must still send exactly
/// the renderer's first part, and every later edit must stay on that part.
#[tokio::test(start_paused = true)]
async fn a_long_body_edits_only_the_renderers_first_card() {
    let h = DraftHarness::new();
    h.adapter.use_real_render();
    let notifier = h.attach(true).unwrap();
    let message = MessageId::new();
    let body = format!("{}\n\n{}", "a".repeat(20_000), "b".repeat(20_000));
    notifier.delta(&h.delta_from(message, 0, &body));
    h.settle().await;

    let sent = h.adapter.sends();
    assert_eq!(sent.len(), 1, "one preview only");
    assert_eq!(sent[0].part.part_no, 1);
    assert_eq!(
        sent[0].part.text,
        rsia_channel::card_parts(&body)[0].text,
        "the preview is the renderer's first part"
    );
    assert!(
        sent[0].part.text.len() <= rsia_channel::CARD_MAX_BYTES,
        "the preview stays inside one card"
    );

    let tail = "\n\nc";
    notifier.delta(&h.delta_from(message, body.len() as u64, tail));
    h.advance(600).await;
    let accumulated = format!("{body}{tail}");
    let edits = h.adapter.edits();
    assert_eq!(edits.len(), 1, "the second tick edits the same preview");
    assert_eq!(
        edits[0].text,
        rsia_channel::card_parts(&accumulated)[0].text,
        "the edit is the renderer's first part of the accumulated body"
    );
    assert!(
        edits[0].text.len() <= rsia_channel::CARD_MAX_BYTES,
        "every edit stays inside one card"
    );
}

/// AC-3's count half: a burst of deltas inside one interval coalesces into at
/// most one edit, and no interval without a delta edits again.
#[tokio::test(start_paused = true)]
async fn a_burst_of_deltas_coalesces_into_one_edit_per_interval() {
    let h = DraftHarness::new();
    let notifier = h.attach(true).unwrap();
    let message = MessageId::new();
    notifier.delta(&h.delta_from(message, 0, "start"));
    h.settle().await;
    assert_eq!(h.adapter.sends().len(), 1);

    let mut offset = "start".len() as u64;
    for index in 0..50 {
        let chunk = format!(" {index}");
        notifier.delta(&h.delta_from(message, offset, &chunk));
        offset += chunk.len() as u64;
    }
    h.advance(600).await;
    assert_eq!(
        h.adapter.edits().len(),
        1,
        "fifty deltas inside one interval become one edit"
    );

    h.advance(600).await;
    assert_eq!(
        h.adapter.edits().len(),
        1,
        "an interval with no new delta does not edit"
    );
}
