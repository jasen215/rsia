#![allow(dead_code, unused_imports)]
//! The acknowledgement-reaction lifecycle (spec 110 §4.1 and §4.2 rule 7).
//!
//! Every test drives the real `ReactionService` over an in-memory index with a
//! recording adapter, an injectable clock, and a real daemon log, so the row
//! written, the platform calls made, and the audit lines are observed exactly
//! as production writes them.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rsia_channel::{
    BotId, ChannelAdapter, ChannelCapabilities, ChannelError, ChannelId, InboundIngress,
    ListenerHealth, OutboundDraft, OutboundPart, PeerId, SendFailure, SentPart,
};
use rsia_core::turn::Clock;
use rsia_daemon::DaemonLog;
use rsia_daemon::channel::reactions::{REACTION_SWEEP_AFTER_MS, ReactionService};
use rsia_daemon::channel::settings::{AdapterLookup, BotKey};
use rsia_extension::SeamFuture;
use rsia_protocol::{ConversationKey, TargetKind, Timestamp, TurnId};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{
    ChannelOutboxRow, ChannelReactionRow, OutboundFormat, OutboundLane, OutboundStatus,
};
use tempfile::TempDir;

const CHANNEL: &str = "feishu";
const START: i64 = 1_793_232_000_000;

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

/// A clock the test advances explicitly, so the sweep window is exact.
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

/// One reaction call the fake adapter observed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AddCall {
    key: ConversationKey,
    platform_message_id: String,
    emoji: String,
}

/// One removal the fake adapter observed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RemoveCall {
    key: ConversationKey,
    platform_message_id: String,
    reaction_id: String,
}

/// An adapter that records every reaction call and can fail add and remove
/// independently.
struct FakeAdapter {
    id: ChannelId,
    supports_ack_reaction: bool,
    activity: Mutex<Vec<&'static str>>,
    add_fails: Mutex<bool>,
    add_returns_none: Mutex<bool>,
    remove_fails: Mutex<bool>,
    adds: Mutex<Vec<AddCall>>,
    removes: Mutex<Vec<RemoveCall>>,
    next_reaction: AtomicU32,
}

impl FakeAdapter {
    fn new(supports_ack_reaction: bool) -> Self {
        Self {
            id: channel(),
            supports_ack_reaction,
            activity: Mutex::new(Vec::new()),
            add_fails: Mutex::new(false),
            add_returns_none: Mutex::new(false),
            remove_fails: Mutex::new(false),
            adds: Mutex::new(Vec::new()),
            removes: Mutex::new(Vec::new()),
            next_reaction: AtomicU32::new(0),
        }
    }

    fn fail_adds(&self) {
        *self
            .add_fails
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
    }

    /// Place the receipt but report no platform id, as a platform that
    /// accepts the add without returning one would.
    fn add_without_id(&self) {
        *self
            .add_returns_none
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
    }

    fn fail_removes(&self) {
        *self
            .remove_fails
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
    }

    fn adds(&self) -> Vec<AddCall> {
        self.adds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn removes(&self) -> Vec<RemoveCall> {
        self.removes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The activity calls recorded, in order.
    fn activity(&self) -> Vec<&'static str> {
        self.activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl ChannelAdapter for FakeAdapter {
    fn id(&self) -> ChannelId {
        self.id.clone()
    }

    fn capabilities(&self) -> ChannelCapabilities {
        ChannelCapabilities {
            supports_cards: true,
            supports_ack_reaction: self.supports_ack_reaction,
            supports_message_edit: false,
        }
    }

    fn activity_start(&self, _key: &ConversationKey) -> SeamFuture<'_, ()> {
        Box::pin(async {
            self.activity
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push("start");
            tokio::task::yield_now().await;
        })
    }

    fn activity_stop(&self, _key: &ConversationKey) -> SeamFuture<'_, ()> {
        Box::pin(async {
            self.activity
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push("stop");
        })
    }

    fn start(&self, _ingress: Arc<dyn InboundIngress>) -> SeamFuture<'_, Result<(), ChannelError>> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&self) -> SeamFuture<'_, ()> {
        Box::pin(async {})
    }

    fn render(&self, draft: &OutboundDraft) -> Result<Vec<OutboundPart>, ChannelError> {
        Ok(vec![OutboundPart {
            part_no: 1,
            text: draft.text.clone(),
            plain_text: draft.text.clone(),
            format: rsia_channel::PartFormat::Plain,
        }])
    }

    fn send(
        &self,
        _key: &ConversationKey,
        _part: &OutboundPart,
        _reply_to: Option<&str>,
    ) -> SeamFuture<'_, Result<SentPart, SendFailure>> {
        Box::pin(async {
            Ok(SentPart {
                platform_message_id: None,
            })
        })
    }

    fn add_reaction(
        &self,
        key: &ConversationKey,
        platform_message_id: &str,
        emoji: &str,
    ) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        let key = key.clone();
        let platform_message_id = platform_message_id.to_string();
        let emoji = emoji.to_string();
        Box::pin(async move {
            let n = self.next_reaction.fetch_add(1, Ordering::SeqCst) + 1;
            self.adds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(AddCall {
                    key,
                    platform_message_id,
                    emoji,
                });
            // Let a finishing turn interleave, so the add/finish race is
            // exercised deterministically.
            tokio::task::yield_now().await;
            if *self
                .add_fails
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
            {
                return Err(ChannelError::Protocol("emoji rejected".to_string()));
            }
            if *self
                .add_returns_none
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
            {
                return Ok(None);
            }
            Ok(Some(format!("re_{n}")))
        })
    }

    fn remove_reaction(
        &self,
        key: &ConversationKey,
        platform_message_id: &str,
        reaction_id: &str,
    ) -> SeamFuture<'_, Result<(), ChannelError>> {
        let key = key.clone();
        let platform_message_id = platform_message_id.to_string();
        let reaction_id = reaction_id.to_string();
        Box::pin(async move {
            self.removes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(RemoveCall {
                    key,
                    platform_message_id,
                    reaction_id,
                });
            if *self
                .remove_fails
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
            {
                return Err(ChannelError::Transport("delete failed".to_string()));
            }
            Ok(())
        })
    }

    fn health(&self) -> ListenerHealth {
        ListenerHealth::Healthy
    }
}

/// The adapter lookup the service reads: at most one adapter per bot.
#[derive(Default)]
struct TestLookup {
    adapters: Mutex<BTreeMap<BotKey, Arc<FakeAdapter>>>,
}

impl TestLookup {
    fn insert(&self, adapter: Arc<FakeAdapter>, key: BotKey) {
        self.adapters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, adapter);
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

    fn settings(&self, _key: &BotKey) -> Option<Arc<rsia_daemon::channel::settings::BotSettings>> {
        None
    }

    fn keys(&self) -> Vec<BotKey> {
        self.adapters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }
}

struct Harness {
    _root: TempDir,
    index: Arc<SqliteIndex>,
    clock: Arc<TestClock>,
    log: Arc<DaemonLog>,
    adapter: Arc<FakeAdapter>,
    _lookup: Arc<TestLookup>,
    service: Arc<ReactionService>,
}

impl Harness {
    fn new() -> Self {
        Self::with_ack_reaction(true)
    }

    fn with_ack_reaction(supports_ack_reaction: bool) -> Self {
        let root = tempfile::Builder::new()
            .prefix("rsia-reactions-")
            .tempdir_in("/tmp")
            .expect("temporary data root");
        let logs = root.path().join("logs");
        std::fs::create_dir_all(&logs).expect("logs dir");
        let index = Arc::new(SqliteIndex::open_in_memory().expect("index"));
        let clock = Arc::new(TestClock::new(START));
        let log = Arc::new(DaemonLog::open(&logs).expect("daemon log"));
        let adapter = Arc::new(FakeAdapter::new(supports_ack_reaction));
        let lookup = Arc::new(TestLookup::default());
        lookup.insert(Arc::clone(&adapter), bot_key("pa"));
        let service = Arc::new(ReactionService::new(
            Arc::clone(&index),
            clock.clone(),
            Arc::clone(&log),
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
        ));
        Self {
            _root: root,
            index,
            clock,
            log,
            adapter,
            _lookup: lookup,
            service,
        }
    }

    /// The reactions stored for one turn, in repository order.
    fn rows(&self, turn_id: TurnId) -> Vec<ChannelReactionRow> {
        self.index
            .channel_reactions_for_turn(turn_id)
            .expect("reaction rows")
    }

    fn log_text(&self) -> String {
        self.log.flush();
        std::fs::read_to_string(self.log.path()).unwrap_or_default()
    }
}

fn row(
    turn_id: TurnId,
    platform_message_id: &str,
    reaction_id: Option<&str>,
    created_at: i64,
) -> ChannelReactionRow {
    ChannelReactionRow {
        channel_id: channel(),
        bot_id: BotId::new("pa"),
        platform_message_id: platform_message_id.to_string(),
        reaction_id: reaction_id.map(str::to_string),
        emoji: "OneSecond".to_string(),
        turn_id: Some(turn_id),
        created_at: Timestamp::from_millis(created_at),
        removed_at: None,
    }
}

#[tokio::test]
async fn accepted_turn_adds_the_configured_emoji_and_records_the_id() {
    let harness = Harness::new();
    let key = peer_key("pa", "ou_user");
    let turn = TurnId::new();

    harness.service.add(&key, "om_in", turn, "OneSecond").await;

    assert_eq!(
        harness.adapter.adds(),
        vec![AddCall {
            key: key.clone(),
            platform_message_id: "om_in".to_string(),
            emoji: "OneSecond".to_string(),
        }]
    );
    let rows = harness.rows(turn);
    assert_eq!(rows.len(), 1);
    let stored = &rows[0];
    assert_eq!(stored.channel_id, channel());
    assert_eq!(stored.bot_id, BotId::new("pa"));
    assert_eq!(stored.platform_message_id, "om_in");
    assert_eq!(stored.reaction_id.as_deref(), Some("re_1"));
    assert_eq!(stored.emoji, "OneSecond");
    assert_eq!(stored.turn_id, Some(turn));
    assert_eq!(stored.created_at, harness.clock.now());
    assert_eq!(stored.removed_at, None);
}

#[tokio::test]
async fn add_failure_leaves_null_reaction_id_and_turn_continues() {
    let harness = Harness::new();
    harness.adapter.fail_adds();
    let key = peer_key("pa", "ou_user");
    let turn = TurnId::new();

    harness.service.add(&key, "om_in", turn, "OneSecond").await;

    let rows = harness.rows(turn);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].reaction_id, None);
    assert_eq!(rows[0].removed_at, None);
    let log = harness.log_text();
    assert!(
        log.contains("channel.reaction_add_failed"),
        "missing add-failure line: {log}"
    );
    assert!(log.contains("bot=pa"), "missing bot field: {log}");
    assert!(
        log.contains(&format!("turn={turn}")),
        "missing turn field: {log}"
    );

    // A null `reaction_id` means there is nothing to withdraw, so the turn end
    // must not call the platform.
    harness.service.remove_turn(&key, turn).await;
    assert!(harness.adapter.removes().is_empty());
    assert_eq!(harness.rows(turn)[0].removed_at, None);
}

#[tokio::test]
async fn an_add_without_a_reaction_id_is_logged_and_stored_null() {
    let harness = Harness::new();
    harness.adapter.add_without_id();
    let key = peer_key("pa", "ou_user");
    let turn = TurnId::new();

    harness.service.add(&key, "om_in", turn, "OneSecond").await;

    let rows = harness.rows(turn);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].reaction_id, None);
    let log = harness.log_text();
    assert!(
        log.contains("channel.reaction_add_failed"),
        "missing add-failure line: {log}"
    );
    assert!(
        log.contains("error=no_reaction_id"),
        "missing no-id marker: {log}"
    );
}

#[tokio::test]
async fn turn_finished_removes_the_reaction_and_sets_removed_at() {
    let harness = Harness::new();
    let key = peer_key("pa", "ou_user");
    let turn = TurnId::new();
    harness.service.add(&key, "om_in", turn, "OneSecond").await;

    harness.service.remove_turn(&key, turn).await;

    assert_eq!(
        harness.adapter.removes(),
        vec![RemoveCall {
            key: key.clone(),
            platform_message_id: "om_in".to_string(),
            reaction_id: "re_1".to_string(),
        }]
    );
    let rows = harness.rows(turn);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].removed_at, Some(harness.clock.now()));
}

#[tokio::test]
async fn startup_sweep_retries_stale_reactions() {
    let harness = Harness::new();
    let turn = TurnId::new();
    let stale_at = START - 11 * 60 * 1000;
    harness
        .index
        .channel_reaction_insert(&row(turn, "om_stale", Some("re_stale"), stale_at))
        .expect("stale row");
    // A fresh reaction is not old enough to retry.
    let fresh = TurnId::new();
    harness
        .index
        .channel_reaction_insert(&row(fresh, "om_fresh", Some("re_fresh"), START - 60 * 1000))
        .expect("fresh row");

    harness.service.sweep().await;

    let removes = harness.adapter.removes();
    assert_eq!(removes.len(), 1);
    assert_eq!(removes[0].platform_message_id, "om_stale");
    assert_eq!(removes[0].reaction_id, "re_stale");
    let rows = harness.rows(turn);
    assert_eq!(rows[0].removed_at, Some(harness.clock.now()));
    assert_eq!(harness.rows(fresh)[0].removed_at, None);
}

#[tokio::test]
async fn a_failed_removal_is_left_for_the_sweep() {
    let harness = Harness::new();
    let key = peer_key("pa", "ou_user");
    let turn = TurnId::new();
    harness.service.add(&key, "om_in", turn, "OneSecond").await;
    harness.adapter.fail_removes();

    harness.service.remove_turn(&key, turn).await;

    assert_eq!(harness.rows(turn)[0].removed_at, None);
    let log = harness.log_text();
    assert!(
        log.contains("channel.reaction_remove_failed"),
        "missing remove-failure line: {log}"
    );

    // The row is now older than the window and the next sweep retries it.
    harness.clock.advance(11 * 60 * 1000);
    *harness
        .adapter
        .remove_fails
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = false;
    harness.service.sweep().await;
    assert_eq!(harness.rows(turn)[0].removed_at, Some(harness.clock.now()));
}

/// A row stored by an earlier process (the service did not add it here) is
/// withdrawn on turn end. The adapter's not-found-as-success mapping is pinned
/// by the Feishu API unit test, not here.
#[tokio::test]
async fn remove_turn_withdraws_a_row_stored_before_this_process_started() {
    let harness = Harness::new();
    let key = peer_key("pa", "ou_user");
    let turn = TurnId::new();
    harness
        .index
        .channel_reaction_insert(&row(turn, "om_in", Some("re_gone"), START))
        .expect("row");

    harness.service.remove_turn(&key, turn).await;

    assert_eq!(harness.adapter.removes().len(), 1);
    assert_eq!(harness.rows(turn)[0].removed_at, Some(harness.clock.now()));
}

#[tokio::test]
async fn a_finished_turn_that_arrives_before_the_reaction_is_added_is_not_left_hanging() {
    let harness = Harness::new();
    let key = peer_key("pa", "ou_user");
    let turn = TurnId::new();

    harness.service.mark_turn_finished(turn);
    harness.service.add(&key, "om_in", turn, "OneSecond").await;

    assert!(harness.rows(turn).is_empty());
    assert!(harness.adapter.adds().is_empty());
}

#[tokio::test]
async fn a_reaction_add_that_races_a_finished_turn_is_removed_without_a_row() {
    let harness = Harness::new();
    let key = peer_key("pa", "ou_user");
    let turn = TurnId::new();
    // The turn ends while `add` is awaiting the platform.
    let add = harness.service.add(&key, "om_in", turn, "OneSecond");
    let finish = async {
        harness.service.mark_turn_finished(turn);
    };
    let ((), ()) = tokio::join!(add, finish);

    assert!(harness.rows(turn).is_empty());
    // The fake yields inside `add_reaction`, so the finish lands while the add
    // is in flight: the receipt is placed and then withdrawn.
    assert_eq!(harness.adapter.adds().len(), 1);
    assert_eq!(
        harness.adapter.removes(),
        vec![RemoveCall {
            key,
            platform_message_id: "om_in".to_string(),
            reaction_id: "re_1".to_string(),
        }]
    );
}

#[tokio::test]
async fn a_refused_withdrawal_of_a_racing_reaction_is_left_for_the_sweep() {
    let harness = Harness::new();
    let key = peer_key("pa", "ou_user");
    let turn = TurnId::new();
    harness.adapter.fail_removes();
    let add = harness.service.add(&key, "om_in", turn, "OneSecond");
    let finish = async {
        harness.service.mark_turn_finished(turn);
    };
    let ((), ()) = tokio::join!(add, finish);

    // The receipt is on the platform and could not be withdrawn, so a row must
    // remain for the sweep to retry.
    let rows = harness.rows(turn);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].reaction_id.as_deref(), Some("re_1"));
    assert_eq!(rows[0].removed_at, None);
}

#[tokio::test]
async fn sweep_skips_a_bot_with_no_adapter_and_keeps_its_row() {
    let root = tempfile::Builder::new()
        .prefix("rsia-reactions-")
        .tempdir_in("/tmp")
        .expect("temporary data root");
    let logs = root.path().join("logs");
    std::fs::create_dir_all(&logs).expect("logs dir");
    let index = Arc::new(SqliteIndex::open_in_memory().expect("index"));
    let clock = Arc::new(TestClock::new(START));
    let log = Arc::new(DaemonLog::open(&logs).expect("daemon log"));
    let lookup = Arc::new(TestLookup::default());
    let service = ReactionService::new(
        Arc::clone(&index),
        clock,
        log,
        Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
    );
    let turn = TurnId::new();
    index
        .channel_reaction_insert(&row(
            turn,
            "om_in",
            Some("re_orphan"),
            START - 11 * 60 * 1000,
        ))
        .expect("orphan row");

    service.sweep().await;

    let rows = index.channel_reactions_for_turn(turn).expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].removed_at, None);
}

#[tokio::test]
async fn the_sweep_ignores_a_null_reaction_id_older_than_the_window() {
    let harness = Harness::new();
    let turn = TurnId::new();
    harness
        .index
        .channel_reaction_insert(&row(turn, "om_in", None, START - 11 * 60 * 1000))
        .expect("null-id row");

    let cutoff = Timestamp::from_millis(START - REACTION_SWEEP_AFTER_MS);
    assert!(
        harness
            .index
            .channel_reactions_stale(cutoff)
            .expect("stale rows")
            .is_empty(),
        "a null reaction id has nothing to withdraw and is never stale"
    );

    harness.service.sweep().await;

    assert!(harness.adapter.removes().is_empty());
    let rows = harness.rows(turn);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].reaction_id, None);
    assert_eq!(rows[0].removed_at, None);
}

/// The harness with the adapter's acknowledgement capability chosen by the
/// test, plus the conversation key it serves.
fn harness(supports_ack_reaction: bool) -> (Harness, ConversationKey) {
    (
        Harness::with_ack_reaction(supports_ack_reaction),
        peer_key("pa", "ou_user"),
    )
}

#[tokio::test]
async fn a_typing_platform_starts_and_stops_activity_instead_of_a_reaction() {
    let (harness, key) = harness(false);
    let turn = TurnId::new();

    harness.service.add(&key, "m1", turn, "OneSecond").await;

    assert_eq!(harness.adapter.activity(), ["start"]);
    assert!(
        harness.rows(turn).is_empty(),
        "a typing receipt writes no reaction row"
    );
    assert!(harness.adapter.adds().is_empty());

    harness.service.remove_turn(&key, turn).await;

    assert_eq!(harness.adapter.activity(), ["start", "stop"]);
    assert!(harness.adapter.removes().is_empty());
}

#[tokio::test]
async fn a_finished_turn_gets_no_typing_activity() {
    let (harness, key) = harness(false);
    let turn = TurnId::new();
    harness.service.mark_turn_finished(turn);

    harness.service.add(&key, "m1", turn, "OneSecond").await;

    assert!(harness.adapter.activity().is_empty());
    assert!(harness.rows(turn).is_empty());
}

#[tokio::test]
async fn a_typing_add_that_races_a_finished_turn_stops_the_activity() {
    let (harness, key) = harness(false);
    let turn = TurnId::new();

    let add = harness.service.add(&key, "m1", turn, "OneSecond");
    let finish = async {
        harness.service.mark_turn_finished(turn);
    };
    let ((), ()) = tokio::join!(add, finish);

    assert_eq!(harness.adapter.activity(), ["start", "stop"]);
    assert!(harness.rows(turn).is_empty());
}

#[tokio::test]
async fn a_queued_turn_keeps_the_indicator_after_the_running_turn_ends() {
    let (harness, key) = harness(false);
    let first = TurnId::new();
    let second = TurnId::new();

    harness.service.add(&key, "m1", first, "OneSecond").await;
    harness.service.add(&key, "m2", second, "OneSecond").await;
    harness.service.remove_turn(&key, first).await;

    assert!(
        !harness.adapter.activity().contains(&"stop"),
        "the queued turn still needs the indicator: {:?}",
        harness.adapter.activity()
    );

    harness.service.remove_turn(&key, second).await;

    let activity = harness.adapter.activity();
    assert_eq!(activity.last(), Some(&"stop"));
    assert_eq!(
        activity.iter().filter(|call| **call == "stop").count(),
        1,
        "one indicator is stopped once"
    );
}

#[tokio::test]
async fn a_reaction_platform_is_unchanged() {
    let (harness, key) = harness(true);
    let turn = TurnId::new();

    harness.service.add(&key, "m1", turn, "OneSecond").await;

    assert_eq!(harness.adapter.activity(), Vec::<&str>::new());
    assert_eq!(harness.rows(turn).len(), 1);
    assert_eq!(harness.adapter.adds().len(), 1);
}

fn outbox_row(
    turn: TurnId,
    part_no: u32,
    status: rsia_storage::channel::OutboundStatus,
) -> ChannelOutboxRow {
    ChannelOutboxRow {
        part_id: rsia_protocol::PartId::new(),
        channel_id: channel(),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("ou_user"),
        thread_id: None,
        turn_id: Some(turn),
        part_no,
        body: "reply".into(),
        plain_body: None,
        format: OutboundFormat::Plain,
        status,
        lane: OutboundLane::Interactive,
        attempts: 0,
        next_attempt_at: None,
        platform_message_id: None,
        reply_to: None,
        created_at: Timestamp::from_millis(START),
        updated_at: Timestamp::from_millis(START),
    }
}

async fn settle_tasks() {
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn finish_turn_waits_for_every_outbox_part() {
    let key = peer_key("pa", "ou_user");
    for status in [
        OutboundStatus::Delivered,
        OutboundStatus::Failed,
        OutboundStatus::Abandoned,
    ] {
        let harness = Harness::new();
        let turn = TurnId::new();
        let first = outbox_row(turn, 1, OutboundStatus::Pending);
        let last = outbox_row(turn, 2, OutboundStatus::Pending);
        let first_id = first.part_id;
        let last_id = last.part_id;
        harness
            .index
            .channel_outbox_insert_all(&[first, last])
            .unwrap();
        harness.service.add(&key, "om_in", turn, "OneSecond").await;
        harness.service.finish_turn(&key, turn);
        settle_tasks().await;
        assert!(harness.adapter.removes().is_empty());
        assert_eq!(harness.rows(turn)[0].removed_at, None);
        harness
            .index
            .channel_outbox_delivered(first_id, "om_first", harness.clock.now())
            .unwrap();
        harness.service.finish_turn(&key, turn);
        settle_tasks().await;
        assert!(harness.adapter.removes().is_empty());
        match status {
            OutboundStatus::Delivered => {
                harness
                    .index
                    .channel_outbox_delivered(last_id, "om_last", harness.clock.now())
            }
            OutboundStatus::Failed => harness
                .index
                .channel_outbox_failed(last_id, harness.clock.now()),
            OutboundStatus::Abandoned => harness
                .index
                .channel_outbox_abandon(last_id, harness.clock.now()),
            _ => unreachable!("terminal table"),
        }
        .unwrap();
        harness.service.finish_turn(&key, turn);
        harness.service.finish_turn(&key, turn);
        settle_tasks().await;
        assert_eq!(harness.adapter.removes().len(), 1);
        assert_eq!(harness.rows(turn)[0].removed_at, Some(harness.clock.now()));
    }
}

#[tokio::test]
async fn finish_turn_allows_zero_rows_and_draft_delivered_row() {
    for has_row in [false, true] {
        let harness = Harness::new();
        let key = peer_key("pa", "ou_user");
        let turn = TurnId::new();
        if has_row {
            harness
                .index
                .channel_outbox_insert_all(&[outbox_row(turn, 1, OutboundStatus::Delivered)])
                .unwrap();
        }
        harness.service.add(&key, "om_in", turn, "OneSecond").await;
        harness.service.finish_turn(&key, turn);
        settle_tasks().await;
        assert_eq!(harness.adapter.removes().len(), 1);
        assert!(harness.rows(turn)[0].removed_at.is_some());
    }
}

#[tokio::test]
async fn unfinished_outbox_does_not_finish_in_flight_add() {
    let harness = Harness::new();
    let key = peer_key("pa", "ou_user");
    let turn = TurnId::new();
    let row = outbox_row(turn, 1, OutboundStatus::Pending);
    let part = row.part_id;
    harness.index.channel_outbox_insert_all(&[row]).unwrap();
    let add = harness.service.add(&key, "om_in", turn, "OneSecond");
    let finish = async {
        harness.service.finish_turn(&key, turn);
    };
    tokio::join!(add, finish);
    assert_eq!(harness.rows(turn).len(), 1);
    assert_eq!(harness.rows(turn)[0].removed_at, None);
    assert!(harness.adapter.removes().is_empty());
    harness
        .index
        .channel_outbox_delivered(part, "om_done", harness.clock.now())
        .unwrap();
    harness.service.finish_turn(&key, turn);
    settle_tasks().await;
    assert_eq!(harness.adapter.removes().len(), 1);
}

#[tokio::test]
async fn finished_mark_is_consumed_once() {
    let harness = Harness::new();
    assert!(harness.service.mark_turn_finished(TurnId::new()));
    let turn = TurnId::new();
    let key = peer_key("pa", "ou_user");
    assert!(harness.service.mark_turn_finished(turn));
    assert!(!harness.service.mark_turn_finished(turn));
    harness.service.add(&key, "om_in", turn, "OneSecond").await;
    harness.service.finish_turn(&key, turn);
    harness.service.finish_turn(&key, turn);
    settle_tasks().await;
    assert!(harness.adapter.adds().is_empty());
    assert!(harness.adapter.removes().is_empty());
}

#[tokio::test]
async fn sweep_preserves_old_reactions_with_unfinished_outbox() {
    let harness = Harness::new();
    let key = peer_key("pa", "ou_user");
    let turn = TurnId::new();
    harness.service.add(&key, "om_in", turn, "OneSecond").await;
    let mut outbox = outbox_row(turn, 1, OutboundStatus::Pending);
    let part = outbox.part_id;
    harness
        .index
        .channel_outbox_insert_all(&[outbox.clone()])
        .unwrap();
    harness.clock.advance(11 * 60 * 1000);
    harness.service.sweep().await;
    assert!(harness.adapter.removes().is_empty());
    harness
        .index
        .channel_outbox_delivered(part, "om_first", harness.clock.now())
        .unwrap();
    outbox.part_id = rsia_protocol::PartId::new();
    outbox.part_no = 2;
    outbox.status = OutboundStatus::Attempting;
    let attempting = outbox.part_id;
    harness.index.channel_outbox_insert_all(&[outbox]).unwrap();
    harness.service.sweep().await;
    assert!(harness.adapter.removes().is_empty());
    harness
        .index
        .channel_outbox_delivered(attempting, "om_last", harness.clock.now())
        .unwrap();
    harness.service.sweep().await;
    assert_eq!(harness.adapter.removes().len(), 1);
}

#[tokio::test]
async fn receipt_check_failure_is_logged_and_skips_withdrawal() {
    let harness = Harness::new();
    let key = peer_key("pa", "ou_user");
    let turn = TurnId::new();
    harness
        .service
        .add(&key, "om_private_peer", turn, "OneSecond")
        .await;
    harness
        .index
        .channel_outbox_insert_all(&[outbox_row(turn, 1, OutboundStatus::Delivered)])
        .unwrap();
    let rename = |sql: &str| {
        harness
            .index
            .with_connection(|conn| conn.execute_batch(sql).unwrap())
    };
    rename("ALTER TABLE channel_outbox RENAME TO channel_outbox_unavailable");
    harness.service.finish_turn(&key, turn);
    settle_tasks().await;
    harness.clock.advance(11 * 60 * 1000);
    harness.service.sweep().await;
    assert!(harness.adapter.removes().is_empty());
    let log = harness.log_text();
    assert!(log.contains("channel.reaction_outbox_check_failed"));
    assert!(log.contains("channel=feishu bot=pa"));
    assert!(log.contains(&format!("turn={turn}")));
    assert!(!log.contains("ou_private_peer"));
    rename("ALTER TABLE channel_outbox_unavailable RENAME TO channel_outbox");
    harness.service.sweep().await;
    assert_eq!(harness.adapter.removes().len(), 1);
}

#[tokio::test]
async fn failed_first_withdrawal_is_recovered_by_sweep() {
    let harness = Harness::new();
    let key = peer_key("pa", "ou_user");
    let turn = TurnId::new();
    harness.service.add(&key, "om_in", turn, "OneSecond").await;
    harness.adapter.fail_removes();
    harness.service.finish_turn(&key, turn);
    settle_tasks().await;
    assert_eq!(harness.rows(turn)[0].removed_at, None);
    assert!(
        harness
            .log_text()
            .contains("channel.reaction_remove_failed")
    );
    harness.clock.advance(11 * 60 * 1000);
    *harness
        .adapter
        .remove_fails
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = false;
    harness.service.sweep().await;
    assert_eq!(harness.adapter.removes().len(), 2);
    assert!(harness.rows(turn)[0].removed_at.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn add_and_finish_serialized_without_orphans() {
    for _ in 0..64 {
        let harness = Harness::new();
        let key = peer_key("pa", "ou_user");
        let turn = TurnId::new();
        harness
            .index
            .channel_outbox_insert_all(&[outbox_row(turn, 1, OutboundStatus::Delivered)])
            .unwrap();
        let add = harness.service.add(&key, "om_in", turn, "OneSecond");
        let finish = async {
            harness.service.finish_turn(&key, turn);
        };
        tokio::join!(add, finish);
        settle_tasks().await;
        assert_eq!(harness.adapter.removes().len(), 1);
        assert!(
            harness
                .rows(turn)
                .iter()
                .all(|row| row.removed_at.is_some())
        );
    }
}
