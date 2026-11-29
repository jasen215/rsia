//! The inbound queue and its per-binding dispatchers (spec 110 §4.1 rule 17).
//!
//! A conversation holds at most one running turn and room for eight more. Turns
//! are queued by conversation but dispatched by binding: every topic of a group
//! shares one [`BindingKey`], and the binding runs at most [`BINDING_IN_FLIGHT`]
//! turns at once. A dispatcher repeatedly grants a slot to the conversation
//! whose last grant is oldest, so a freed slot goes to the conversation that has
//! waited longest rather than to the globally earliest message.
//!
//! The dispatcher owns the sequence: take an item, start its pre-minted turn,
//! record the turn on the conversation, then wait for the event loop's
//! `TurnEnd` before taking the next item. The acknowledgement receipt is added
//! at acceptance, not here. The queue mutex is never held across an `await`, so
//! a slow provider cannot serialise other conversations.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_channel::ConversationKey;
use rsia_core::turn::Clock;
use rsia_extension::BacklogEntry;
use rsia_protocol::{
    BotId, ChannelId, DomainError, ErrorCode, PeerId, SessionId, SessionMessage, TargetKind,
    Timestamp, TurnId,
};
use rsia_storage::SqliteIndex;
use tokio::sync::Notify;

use crate::channel::backlog;
use crate::channel::draft::DraftRegistry;
use crate::channel::outbox::OutboxService;
use crate::channel::reactions::ReactionService;
use crate::channel::settings::{AdapterLookup, BotKey};
use crate::log::DaemonLog;
use crate::sync::lock;
use crate::turn::{ChannelTurnInput, TurnNotifier, TurnStartHandler};

/// How many turns one conversation may have waiting behind its running turn.
pub const PENDING_CAPACITY: usize = 8;

/// The total number of turns one conversation holds: the pending items plus the
/// one running.
pub const PEER_CAPACITY: usize = PENDING_CAPACITY + 1;

/// How many turns one binding may run at once, across all its conversations.
pub const BINDING_IN_FLIGHT: usize = 2;

/// How long a queued turn waits before the conversation is told it is queued.
pub const QUEUED_NOTICE_AFTER: Duration = Duration::from_secs(60);

/// The queued-notice wait and per-conversation throttle, in milliseconds.
const QUEUED_NOTICE_AFTER_MS: i64 = QUEUED_NOTICE_AFTER.as_millis() as i64;

/// The fixed notice enqueued for a turn that has waited [`QUEUED_NOTICE_AFTER`].
pub const QUEUED_NOTICE: &str = "Queued";

/// How many times a start that answers `Conflict_` is retried.
const CONFLICT_RETRIES: u32 = 5;

/// How long the dispatcher waits between those retries.
const CONFLICT_BACKOFF: Duration = Duration::from_millis(20);

/// How long the notice task waits after a failed enqueue.
///
/// The notice's deadline is already in the past, so without this pause a
/// persistent outbox failure would retry at [`wait_until`]'s one-millisecond
/// floor forever.
const QUEUED_NOTICE_FAILURE_BACKOFF: Duration = Duration::from_secs(1);

/// One accepted inbound message waiting for its conversation's turn slot.
#[derive(Debug, Clone)]
pub struct QueuedTurn {
    /// The conversation the message belongs to.
    pub key: ConversationKey,
    /// The session the turn runs in.
    pub session_id: SessionId,
    /// The turn id the ingress already minted.
    pub turn_id: TurnId,
    /// The user message to append.
    pub message: SessionMessage,
    /// The platform event id, kept for logging.
    pub external_id: String,
    /// The platform message id the receipt attaches to.
    pub platform_message_id: String,
    /// The backlog frozen before the turn starts, empty when nothing was
    /// missed.
    pub backlog: Vec<BacklogEntry>,
    /// The peer whose message started the turn.
    pub sender_id: Option<PeerId>,
    /// When the item entered the queue.
    pub enqueued_at: Timestamp,
    /// Whether the queued notice has already been enqueued for this turn.
    pub queued_notice_sent: bool,
}

/// The conversation key without its thread: every topic of one group shares
/// one binding and therefore one pair of dispatcher slots.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BindingKey {
    /// The platform the binding belongs to.
    pub channel_id: ChannelId,
    /// The bot that serves the binding.
    pub bot_id: BotId,
    /// Direct or group.
    pub target_kind: TargetKind,
    /// The peer or group id.
    pub target_id: PeerId,
}

impl From<&ConversationKey> for BindingKey {
    fn from(key: &ConversationKey) -> Self {
        Self {
            channel_id: key.channel_id.clone(),
            bot_id: key.bot_id.clone(),
            target_kind: key.target_kind,
            target_id: key.target_id.clone(),
        }
    }
}

/// The conversation has no room for another turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueFull;

/// One conversation's queue state.
#[derive(Debug)]
struct PeerQueue {
    pending: VecDeque<QueuedTurn>,
    running: Option<TurnId>,
    /// The platform message id of the running turn's trigger, kept so its reply
    /// can anchor on it after the queued item itself is dropped.
    running_anchor: Option<String>,
    /// The last time a dispatcher granted this conversation a slot. It is
    /// `None` until the first grant, and `None` sorts first, so a conversation
    /// that has never run wins the next free slot.
    last_granted_at: Option<Timestamp>,
    /// The last time this conversation was told a turn is queued. At most one
    /// notice per [`QUEUED_NOTICE_AFTER`] window.
    last_queued_notice_at: Option<Timestamp>,
    /// Whether the conversation's notice task is running.
    notice_armed: bool,
    /// The turn the event loop reported finished and the dispatcher has not
    /// absorbed yet.
    finished: Option<TurnId>,
    /// Wakes the dispatcher when `finished` is recorded. `notify_one` keeps a
    /// permit, so a finish that lands before the wait is not lost.
    wake: Arc<Notify>,
}

impl PeerQueue {
    fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            running: None,
            running_anchor: None,
            last_granted_at: None,
            last_queued_notice_at: None,
            notice_armed: false,
            finished: None,
            wake: Arc::new(Notify::new()),
        }
    }

    /// Whether this queue owns `turn_id`, as running, waiting, or just
    /// finished.
    ///
    /// A finish that arrives after `/new` is matched by turn id rather than by
    /// the current conversation pointer.
    fn owns(&self, turn_id: TurnId) -> bool {
        self.running == Some(turn_id)
            || self.finished == Some(turn_id)
            || self.pending.iter().any(|item| item.turn_id == turn_id)
    }
}

/// One binding's dispatcher state.
#[derive(Debug, Default)]
struct BindingState {
    /// How many dispatcher tasks are alive. At most [`BINDING_IN_FLIGHT`].
    dispatchers: usize,
    /// The highest grant timestamp handed out on this binding. Grants are
    /// strictly increasing so two conversations granted in the same clock
    /// millisecond still order fairly.
    last_grant_at: Option<Timestamp>,
}

/// The two maps behind one mutex. They are always updated together, which
/// keeps "is there a candidate" and "may a dispatcher spawn" consistent.
#[derive(Debug, Default)]
struct QueueState {
    peers: BTreeMap<ConversationKey, PeerQueue>,
    bindings: BTreeMap<BindingKey, BindingState>,
}

impl QueueState {
    /// The next grant timestamp for `binding`, strictly after the previous one.
    fn grant(&mut self, binding: &BindingKey, now: Timestamp) -> Timestamp {
        let slot = self.bindings.entry(binding.clone()).or_default();
        let granted = match slot.last_grant_at {
            Some(previous) => previous
                .checked_add_millis(1)
                .map_or(now, |strictly_after| strictly_after.max(now)),
            None => now,
        };
        slot.last_grant_at = Some(granted);
        granted
    }

    /// Whether `binding` has a conversation that can take a slot now.
    fn candidate(&self, binding: &BindingKey) -> bool {
        self.peers.iter().any(|(key, queue)| {
            BindingKey::from(key) == *binding
                && queue.running.is_none()
                && !queue.pending.is_empty()
        })
    }
}

/// The queue of every conversation the channel serves.
pub struct SessionQueues {
    start: Arc<TurnStartHandler>,
    reactions: Arc<ReactionService>,
    outbox: Arc<OutboxService>,
    index: Arc<SqliteIndex>,
    clock: Arc<dyn Clock>,
    log: Arc<DaemonLog>,
    adapters: Arc<dyn AdapterLookup>,
    /// The live streaming drafts the drain attaches before a turn starts.
    drafts: Arc<DraftRegistry>,
    state: Mutex<QueueState>,
}

impl SessionQueues {
    /// Build the queues over the turn starter, receipt service, outbox, and the
    /// stores the dispatcher updates.
    #[allow(clippy::too_many_arguments)] // The stores and clock are distinct collaborators.
    pub fn new(
        start: Arc<TurnStartHandler>,
        reactions: Arc<ReactionService>,
        outbox: Arc<OutboxService>,
        index: Arc<SqliteIndex>,
        clock: Arc<dyn Clock>,
        log: Arc<DaemonLog>,
        adapters: Arc<dyn AdapterLookup>,
        drafts: Arc<DraftRegistry>,
    ) -> Self {
        Self {
            start,
            reactions,
            outbox,
            index,
            clock,
            log,
            adapters,
            drafts,
            state: Mutex::new(QueueState::default()),
        }
    }

    /// Record one accepted turn and make sure its binding is dispatching.
    ///
    /// # Errors
    ///
    /// Returns [`QueueFull`] without recording anything when the conversation
    /// already holds [`PENDING_CAPACITY`] waiting turns.
    pub fn enqueue(self: &Arc<Self>, item: QueuedTurn) -> Result<(), QueueFull> {
        let key = item.key.clone();
        let binding = BindingKey::from(&key);
        let (spawn, notice) = {
            let mut state = lock(&self.state);
            let queue = state
                .peers
                .entry(key.clone())
                .or_insert_with(PeerQueue::new);
            if queue.pending.len() >= PENDING_CAPACITY {
                return Err(QueueFull);
            }
            // The earliest pending item's deadline can only move earlier when a
            // new item arrives, so an armed task re-reads the queue rather than
            // needing a second one.
            let notice = !queue.notice_armed;
            queue.notice_armed = true;
            queue.pending.push_back(item);
            state.bindings.entry(binding.clone()).or_default();
            (self.claim_slot(&mut state, &binding), notice)
        };
        if spawn {
            self.spawn_dispatcher(binding);
        }
        if notice {
            self.spawn_notice_task(key);
        }
        Ok(())
    }

    /// Report one turn finished, waking the conversation's dispatcher.
    ///
    /// Called by the channel event loop on `TurnEnd`. The key is preferred, but
    /// `/new` can move the conversation pointer while a turn still runs, so the
    /// queue that actually owns the turn id is found when the key does not.
    /// A turn no queue owns is ignored.
    pub fn finished(&self, key: &ConversationKey, turn_id: TurnId) {
        let mut state = lock(&self.state);
        let owner = if state
            .peers
            .get(key)
            .is_some_and(|queue| queue.owns(turn_id))
        {
            Some(key.clone())
        } else {
            state
                .peers
                .iter()
                .find(|(_, queue)| queue.owns(turn_id))
                .map(|(key, _)| key.clone())
        };
        if let Some(owner) = owner
            && let Some(queue) = state.peers.get_mut(&owner)
        {
            queue.finished = Some(turn_id);
            queue.wake.notify_one();
        }
    }

    /// Report one turn finished when the caller cannot name its conversation.
    ///
    /// Both the live pointer and the append-only scope row can be gone (a
    /// binding hard delete mid-turn, for example). The queue still owns the
    /// turn id, so its slot is released here rather than parking the
    /// conversation forever.
    pub fn finished_by_turn(&self, turn_id: TurnId) {
        let mut state = lock(&self.state);
        if let Some((_, queue)) = state
            .peers
            .iter_mut()
            .find(|(_, queue)| queue.owns(turn_id))
        {
            queue.finished = Some(turn_id);
            queue.wake.notify_one();
        }
    }

    /// The platform message id that triggered `turn_id`, while a queue still
    /// owns the turn.
    ///
    /// The reply to a finished turn anchors on this rather than on the
    /// Session's newest inbound row, which a second queued message or a
    /// `/status` can already have replaced.
    #[must_use]
    pub fn turn_reply_anchor(&self, turn_id: TurnId) -> Option<String> {
        let state = lock(&self.state);
        state.peers.values().find_map(|queue| {
            if queue.running == Some(turn_id) {
                return queue.running_anchor.clone();
            }
            queue
                .pending
                .iter()
                .find(|item| item.turn_id == turn_id)
                .map(|item| item.platform_message_id.clone())
        })
    }

    /// How many turns wait behind the running one for `key`.
    #[must_use]
    pub fn pending(&self, key: &ConversationKey) -> usize {
        lock(&self.state)
            .peers
            .get(key)
            .map_or(0, |queue| queue.pending.len())
    }

    /// The turn `key` is running, if a dispatcher has taken one.
    #[must_use]
    pub fn running(&self, key: &ConversationKey) -> Option<TurnId> {
        lock(&self.state)
            .peers
            .get(key)
            .and_then(|queue| queue.running)
    }

    /// The total number of turns one conversation can hold.
    #[must_use]
    pub fn capacity(&self) -> usize {
        PEER_CAPACITY
    }

    /// Reserve a dispatcher slot for `binding` when one is free and a
    /// conversation can use it. The caller spawns the task when this returns
    /// `true`.
    fn claim_slot(&self, state: &mut QueueState, binding: &BindingKey) -> bool {
        if !state.candidate(binding) {
            return false;
        }
        let slot = state.bindings.entry(binding.clone()).or_default();
        if slot.dispatchers >= BINDING_IN_FLIGHT {
            return false;
        }
        slot.dispatchers += 1;
        true
    }

    /// Spawn one dispatcher for `binding`.
    fn spawn_dispatcher(self: &Arc<Self>, binding: BindingKey) {
        let queues = Arc::clone(self);
        tokio::spawn(async move { queues.dispatch(binding).await });
    }

    /// Spawn the conversation's single notice task.
    ///
    /// The task sleeps until the earliest pending turn has waited long enough
    /// and the per-conversation throttle allows a notice, sends at most one,
    /// then re-arms for the next waiting turn or exits when none is left.
    fn spawn_notice_task(self: &Arc<Self>, key: ConversationKey) {
        let queues = Arc::clone(self);
        tokio::spawn(async move { queues.notice_loop(key).await });
    }

    /// Tell `key`'s conversation about one waiting turn per throttle window.
    async fn notice_loop(self: Arc<Self>, key: ConversationKey) {
        loop {
            let wake_at = {
                // The check and the disarm share one lock with `enqueue`, so a
                // message that arrives as the task gives up is either seen here
                // or sees `notice_armed == false` and spawns a fresh task.
                let mut state = lock(&self.state);
                let Some(queue) = state.peers.get_mut(&key) else {
                    return;
                };
                match next_notice_deadline(queue) {
                    Some(wake_at) => wake_at,
                    None => {
                        queue.notice_armed = false;
                        return;
                    }
                }
            };
            tokio::time::sleep(wait_until(self.clock.now(), wake_at)).await;
            if !self.send_queued_notice(&key) {
                tokio::time::sleep(QUEUED_NOTICE_FAILURE_BACKOFF).await;
            }
        }
    }

    /// Send one notice if the throttle allows it, marking only on success.
    ///
    /// Returns `false` only when the enqueue itself failed; a throttled or
    /// unnecessary notice returns `true`.
    fn send_queued_notice(&self, key: &ConversationKey) -> bool {
        let now = self.clock.now();
        let candidate = {
            let state = lock(&self.state);
            let Some(queue) = state.peers.get(key) else {
                return true;
            };
            let throttled = queue
                .last_queued_notice_at
                .and_then(|last| last.checked_add_millis(QUEUED_NOTICE_AFTER_MS))
                .is_some_and(|ready| now < ready);
            if throttled {
                return true;
            }
            // A pending item is by definition not running; the dispatcher
            // removes it from `pending` before starting the turn.
            queue
                .pending
                .iter()
                .find(|item| !item.queued_notice_sent)
                .map(|item| (item.turn_id, item.platform_message_id.clone()))
        };
        let Some((turn_id, reply_to)) = candidate else {
            return true;
        };
        if let Err(error) = self
            .outbox
            .enqueue_text(key, QUEUED_NOTICE.to_string(), Some(reply_to))
        {
            self.log.warn(&format!(
                "channel.queued_notice_failed key={} error={error}",
                self.bot_label(key)
            ));
            return false;
        }
        // Only a delivered notice marks the turn and opens the throttle, so a
        // failed enqueue is retried after the loop's backoff.
        let mut state = lock(&self.state);
        if let Some(queue) = state.peers.get_mut(key) {
            queue.last_queued_notice_at = Some(self.clock.now());
            if let Some(item) = queue
                .pending
                .iter_mut()
                .find(|item| item.turn_id == turn_id)
            {
                item.queued_notice_sent = true;
            }
        }
        true
    }

    /// Serve one binding until no conversation can take a slot.
    async fn dispatch(self: Arc<Self>, binding: BindingKey) {
        loop {
            let picked = {
                let mut state = lock(&self.state);
                let candidate = state
                    .peers
                    .iter()
                    .filter(|(key, queue)| {
                        BindingKey::from(*key) == binding
                            && queue.running.is_none()
                            && !queue.pending.is_empty()
                    })
                    .min_by_key(|(key, queue)| (queue.last_granted_at, *key))
                    .map(|(key, _)| key.clone());
                let Some(key) = candidate else {
                    // No work is ready: give the slot back. The same lock
                    // guards `candidate`, so an enqueue that lands after this
                    // sees the reduced count and spawns a new dispatcher.
                    if let Some(slot) = state.bindings.get_mut(&binding) {
                        slot.dispatchers = slot.dispatchers.saturating_sub(1);
                    }
                    return;
                };
                let grant = state.grant(&binding, self.clock.now());
                // The lock was held since `candidate` chose this key, so the
                // conversation exists and still has a pending item; the arms
                // only keep the code panic-free if that invariant changes.
                let Some(queue) = state.peers.get_mut(&key) else {
                    continue;
                };
                let Some(item) = queue.pending.pop_front() else {
                    continue;
                };
                queue.running = Some(item.turn_id);
                queue.running_anchor = Some(item.platform_message_id.clone());
                queue.finished = None;
                queue.last_granted_at = Some(grant);
                (key, item)
            };
            let (key, item) = picked;

            self.clear_backlog(&key);
            self.run(&key, &item).await;
            self.wait(&key, item.turn_id).await;

            let mut state = lock(&self.state);
            if let Some(queue) = state.peers.get_mut(&key) {
                if queue.running == Some(item.turn_id) {
                    queue.running = None;
                    queue.running_anchor = None;
                }
                queue.finished = None;
            }
        }
    }

    /// Start one queued turn.
    ///
    /// A start that fails for any reason other than a retryable conflict is
    /// logged and reported finished, so the dispatcher moves on instead of
    /// parking the conversation forever. That path also withdraws the receipt
    /// acceptance already placed.
    async fn run(&self, key: &ConversationKey, item: &QueuedTurn) {
        // The draft is attached before the start so the first delta of a turn
        // that starts immediately is not lost. It stays attached across a
        // retryable conflict: it has no snapshot until the turn really starts.
        let streaming = self
            .adapters
            .settings(&BotKey::from(key))
            .is_some_and(|settings| settings.streaming);
        let notifier = self
            .drafts
            .attach(
                item.session_id,
                item.turn_id,
                key.clone(),
                item.platform_message_id.clone(),
                streaming,
            )
            .map(|notifier| notifier as Arc<dyn TurnNotifier>);

        let mut conflicts = 0;
        loop {
            let input = ChannelTurnInput {
                session_id: item.session_id,
                turn_id: item.turn_id,
                key: key.clone(),
                message: item.message.clone(),
                backlog: item.backlog.clone(),
                sender_id: item.sender_id.clone(),
                notifier: notifier.clone(),
            };
            let result = self.start.start_channel_turn(input).await;
            match result {
                Ok(_) => break,
                Err(error) if is_conflict(&error) && conflicts < CONFLICT_RETRIES => {
                    conflicts += 1;
                    tokio::time::sleep(CONFLICT_BACKOFF).await;
                }
                Err(error) => {
                    self.log.warn(&format!(
                        "channel.turn_start_failed key={} session={} turn={} error={}",
                        self.bot_label(key),
                        item.session_id,
                        item.turn_id,
                        error.code.as_str()
                    ));
                    self.drafts.abandon(item.turn_id);
                    // A receipt spawned at acceptance may still be in flight;
                    // the finish is recorded before the removal is spawned, so
                    // that add withdraws itself.
                    self.reactions.finish_turn(key, item.turn_id);
                    self.finished(key, item.turn_id);
                    return;
                }
            }
        }

        self.record_turn(key, item);
    }

    /// Point the conversation at the turn it is now running.
    fn record_turn(&self, key: &ConversationKey, item: &QueuedTurn) {
        let conversation = self.index.channel_conversation(key);
        let Ok(Some(mut row)) = conversation else {
            return;
        };
        // `/new` points the conversation at a new Session. A turn still queued
        // for the old one must not stamp its id on the new row.
        if row.session_id != item.session_id {
            return;
        }
        row.last_turn_id = Some(item.turn_id);
        row.updated_at = self.clock.now();
        if let Err(error) = self.index.channel_upsert_conversation(&row) {
            self.log.warn(&format!(
                "channel.conversation_touch_failed key={} session={} error={error}",
                self.bot_label(key),
                item.session_id
            ));
        }
    }

    /// Delete the conversation's pending rows now that a turn is dequeued.
    ///
    /// The rows are already frozen onto the queued item, so the turn does not
    /// need them. A failure is logged and inert: the TTL still expires them.
    fn clear_backlog(&self, key: &ConversationKey) {
        if let Err(error) = backlog::discard(&self.index, key) {
            self.log.warn(&format!(
                "channel.backlog_delete_failed key={} error={error}",
                self.bot_label(key)
            ));
        }
    }

    /// Wait until the event loop reports `turn_id` finished for `key`.
    async fn wait(&self, key: &ConversationKey, turn_id: TurnId) {
        loop {
            let notify = {
                let state = lock(&self.state);
                let Some(queue) = state.peers.get(key) else {
                    return;
                };
                if queue.finished == Some(turn_id) {
                    return;
                }
                Arc::clone(&queue.wake)
            };
            notify.notified().await;
        }
    }

    /// A log-safe label: `channel/bot`, never the peer id.
    fn bot_label(&self, key: &ConversationKey) -> String {
        format!("{}/{}", key.channel_id, key.bot_id)
    }
}

/// Whether a start failure is the single-open-turn conflict worth retrying.
fn is_conflict(error: &DomainError) -> bool {
    error.code == ErrorCode::Conflict_
}

/// When the conversation next has something to say about its queue.
///
/// A waiting turn becomes eligible after its own 60 s wait; the per-conversation
/// throttle then pushes that to the end of the notice window. Only a turn that
/// is still pending and not yet noticed is a candidate, so one removed or
/// started by a dispatcher drops out immediately.
fn next_notice_deadline(queue: &PeerQueue) -> Option<Timestamp> {
    let throttle_ready = queue
        .last_queued_notice_at
        .and_then(|last| last.checked_add_millis(QUEUED_NOTICE_AFTER_MS));
    queue
        .pending
        .iter()
        .filter(|item| !item.queued_notice_sent)
        .filter_map(|item| {
            let due = item
                .enqueued_at
                .checked_add_millis(QUEUED_NOTICE_AFTER_MS)?;
            Some(match throttle_ready {
                Some(ready) => due.max(ready),
                None => due,
            })
        })
        .min()
}

/// How long to sleep before `wake_at`, at least one millisecond so a deadline
/// that has just passed cannot spin the notice loop.
fn wait_until(now: Timestamp, wake_at: Timestamp) -> Duration {
    let millis = wake_at.as_millis().saturating_sub(now.as_millis()).max(1);
    Duration::from_millis(u64::try_from(millis).unwrap_or(u64::MAX))
}
