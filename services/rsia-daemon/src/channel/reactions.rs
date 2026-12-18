//! The acknowledgement-receipt lifecycle (spec 110 §4.1 and §4.2 rule 7).
//!
//! A platform shows acceptance in one of two ways, chosen by its
//! [`ChannelCapabilities`](rsia_channel::ChannelCapabilities):
//!
//! - a **reaction** platform (Feishu) has no "typing" indicator, so an
//!   accepted message gets one emoji receipt while its turn and reply delivery
//!   run. All outbox parts must settle before the receipt is withdrawn. The lifecycle is durable: every
//!   add writes a `channel_reactions` row even when the platform refuses the
//!   emoji, so the sweep can tell "wanted and failed" (`reaction_id = None`)
//!   from "placed and not yet withdrawn";
//! - a **typing** platform (Telegram, `supports_ack_reaction = false`) shows a
//!   typing indicator instead. An accepted message starts the indicator and a
//!   finished turn stops it. No row is written and no reaction is placed, so
//!   there is nothing for the sweep to retry.
//!
//! Invariants this module keeps:
//!
//! - a refused add never fails the turn; it only logs and leaves `reaction_id`
//!   null, and such a row is never retried;
//! - a removal that the platform refuses leaves the row for the startup sweep;
//! - a turn that finishes before, or while, its receipt is added is never left
//!   hanging, whether the receipt is a reaction or a typing indicator.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rsia_channel::ConversationKey;
use rsia_core::turn::Clock;
use rsia_protocol::{PeerId, TargetKind, Timestamp, TurnId};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::ChannelReactionRow;

use crate::channel::settings::{AdapterLookup, BotKey};
use crate::log::DaemonLog;
use crate::sync::lock;

/// How long a receipt must be old before the startup sweep retries it.
pub const REACTION_SWEEP_AFTER_MS: i64 = 10 * 60 * 1000;

/// The peer id carried on a sweep removal.
///
/// A reaction is addressed by `(bot, platform_message_id, reaction_id)`; the
/// adapter never reads the peer for a removal, but the key still needs a
/// non-empty peer to reach the bot's adapter.
const SWEEP_PEER: &str = "reaction-sweep";

/// The acknowledgement receipts of every bot: add, withdraw, and sweep.
pub struct ReactionService {
    index: Arc<SqliteIndex>,
    clock: Arc<dyn Clock>,
    log: Arc<DaemonLog>,
    adapters: Arc<dyn AdapterLookup>,
    /// Recently settled turns ready to withdraw a receipt, so an add racing
    /// delivery completion cannot leave an orphan behind.
    /// The lock is held through the local insert in `add`, never across I/O.
    /// Lock order is always `finished` -> index; `finish_turn` releases the
    /// index lock before acquiring this one.
    finished: Mutex<BTreeMap<TurnId, Timestamp>>,
    /// The latest accepted turn of each conversation that started a typing
    /// indicator. A conversation has one indicator, so only that turn may
    /// withdraw it: an earlier turn finishing must not blank a later one.
    typing_owner: Mutex<BTreeMap<ConversationKey, TurnId>>,
}

impl ReactionService {
    /// Build the service over the process index, clock, log, and bot lookup.
    pub fn new(
        index: Arc<SqliteIndex>,
        clock: Arc<dyn Clock>,
        log: Arc<DaemonLog>,
        adapters: Arc<dyn AdapterLookup>,
    ) -> Self {
        Self {
            index,
            clock,
            log,
            adapters,
            finished: Mutex::new(BTreeMap::new()),
            typing_owner: Mutex::new(BTreeMap::new()),
        }
    }

    /// Add the acknowledgement receipt for an accepted message.
    ///
    /// A refused add is logged and stored with a null `reaction_id`; the turn is
    /// never failed. A turn already recorded as finished, or one that finishes
    /// while the platform call is in flight, gets no row unless the receipt
    /// reached the platform and its immediate withdrawal was refused, in which
    /// case the row stays for the sweep.
    ///
    /// When the adapter reports no reaction support, the receipt is its typing
    /// indicator instead: start the activity, stop it if the turn finished
    /// meanwhile, and write no row.
    pub async fn add(
        &self,
        key: &ConversationKey,
        platform_message_id: &str,
        turn_id: TurnId,
        emoji: &str,
    ) {
        if self.turn_finished(turn_id) {
            return;
        }
        let bot = BotKey::from(key);
        let adapter = self.adapters.adapter(&bot);
        if let Some(adapter) = adapter.as_ref()
            && !adapter.capabilities().supports_ack_reaction
        {
            // The platform has no emoji receipt: show its typing indicator
            // instead of placing a reaction.
            if self.turn_finished(turn_id) {
                return;
            }
            adapter.activity_start(key).await;
            if self.turn_finished(turn_id) {
                // The turn ended while the start was in flight; withdraw the
                // indicator only when no later turn has claimed it.
                let orphan = lock(&self.typing_owner).get(key).is_none();
                if orphan {
                    adapter.activity_stop(key).await;
                }
                return;
            }
            lock(&self.typing_owner).insert(key.clone(), turn_id);
            return;
        }
        if emoji.is_empty() {
            // A reaction platform with no configured emoji has no receipt to
            // place; writing a row for an empty reaction would only feed the
            // sweep a call that can never succeed.
            return;
        }
        let reaction_id = match adapter {
            Some(adapter) => match adapter.add_reaction(key, platform_message_id, emoji).await {
                Ok(Some(reaction_id)) => Some(reaction_id),
                Ok(None) => {
                    self.log.warn(&format!(
                        "channel.reaction_add_failed channel={} bot={} turn={} \
                         error=no_reaction_id",
                        key.channel_id, key.bot_id, turn_id
                    ));
                    None
                }
                Err(error) => {
                    self.log.warn(&format!(
                        "channel.reaction_add_failed channel={} bot={} turn={} error={error}",
                        key.channel_id, key.bot_id, turn_id
                    ));
                    None
                }
            },
            None => {
                self.log.warn(&format!(
                    "channel.reaction_add_failed channel={} bot={} turn={} error=no_adapter",
                    key.channel_id, key.bot_id, turn_id
                ));
                None
            }
        };

        let placed = ChannelReactionRow {
            channel_id: key.channel_id.clone(),
            bot_id: key.bot_id.clone(),
            platform_message_id: platform_message_id.to_string(),
            reaction_id,
            emoji: emoji.to_string(),
            turn_id: Some(turn_id),
            created_at: self.clock.now(),
            removed_at: None,
        };
        let remove_now = {
            let finished = lock(&self.finished);
            if finished.contains_key(&turn_id) {
                true
            } else {
                self.store(&placed);
                false
            }
        };
        if remove_now && placed.reaction_id.is_some() && !self.remove_row(key, &placed).await {
            self.store(&placed);
        }
    }

    /// Withdraw every receipt of one finished turn.
    ///
    /// A refused removal is logged and left for [`sweep`](Self::sweep). Rows
    /// whose add never succeeded have nothing to withdraw and are skipped.
    pub async fn remove_turn(&self, key: &ConversationKey, turn_id: TurnId) {
        if let Some(adapter) = self.adapters.adapter(&BotKey::from(key))
            && !adapter.capabilities().supports_ack_reaction
        {
            // A typing platform has no rows of its own; stopping the activity
            // is the whole withdrawal, and only the latest accepted turn may
            // stop it.
            let owned = {
                let mut owner = lock(&self.typing_owner);
                if owner.get(key) == Some(&turn_id) {
                    owner.remove(key);
                    true
                } else {
                    false
                }
            };
            if owned {
                adapter.activity_stop(key).await;
            }
        }
        let rows = match self.index.channel_reactions_for_turn(turn_id) {
            Ok(rows) => rows,
            Err(error) => {
                self.log.error(&format!(
                    "channel.reaction_load_failed channel={} bot={} turn={} error={error}",
                    key.channel_id, key.bot_id, turn_id
                ));
                return;
            }
        };
        for row in &rows {
            self.remove_row(key, row).await;
        }
    }

    /// Record that a turn has no unfinished outbox parts, returning true only
    /// for the first caller. A late add must withdraw its platform receipt.
    ///
    /// The map is bounded: entries older than the sweep window are discarded,
    /// so it only ever holds turns that could still race their own add.
    pub fn mark_turn_finished(&self, turn_id: TurnId) -> bool {
        let now = self.clock.now();
        let mut finished = lock(&self.finished);
        let first = finished.insert(turn_id, now).is_none();
        let now_ms = now.as_millis();
        finished.retain(|_, at| now_ms.saturating_sub(at.as_millis()) < REACTION_SWEEP_AFTER_MS);
        first
    }

    /// Withdraw receipts off the caller's path once all outbox parts have
    /// reached a terminal state (or no reply was enqueued).
    pub fn finish_turn(self: &Arc<Self>, key: &ConversationKey, turn_id: TurnId) {
        if self.has_unfinished_outbox(&key.channel_id, &key.bot_id, turn_id) {
            return;
        }
        if !self.mark_turn_finished(turn_id) {
            return;
        }
        let removal = Arc::clone(self);
        let key = key.clone();
        tokio::spawn(async move {
            removal.remove_turn(&key, turn_id).await;
        });
    }

    /// Treat unfinished rows, including read failures, as a withdrawal gate.
    fn has_unfinished_outbox(
        &self,
        channel_id: &rsia_protocol::ChannelId,
        bot_id: &rsia_protocol::BotId,
        turn_id: TurnId,
    ) -> bool {
        match self.index.channel_outbox_turn_has_unfinished(turn_id) {
            Ok(unfinished) => unfinished,
            Err(error) => {
                self.log.warn(&format!(
                    "channel.reaction_outbox_check_failed channel={channel_id} bot={bot_id} turn={turn_id} error={error}"
                ));
                true
            }
        }
    }

    /// Retry every withdrawal that is older than the sweep window.
    ///
    /// A bot whose adapter is not running is skipped and its row stays put for
    /// the next sweep.
    pub async fn sweep(&self) {
        let now = self.clock.now();
        let Some(cutoff) = now.checked_add_millis(-REACTION_SWEEP_AFTER_MS) else {
            return;
        };
        let rows = match self.index.channel_reactions_stale(cutoff) {
            Ok(rows) => rows,
            Err(error) => {
                self.log
                    .error(&format!("channel.reaction_sweep_failed error={error}"));
                return;
            }
        };
        for row in &rows {
            if let Some(turn_id) = row.turn_id
                && self.has_unfinished_outbox(&row.channel_id, &row.bot_id, turn_id)
            {
                continue;
            }
            let key = ConversationKey {
                channel_id: row.channel_id.clone(),
                bot_id: row.bot_id.clone(),
                target_kind: TargetKind::Direct,
                target_id: PeerId::new(SWEEP_PEER),
                thread_id: None,
            };
            self.remove_row(&key, row).await;
        }
    }

    /// Whether `turn_id` finished recently enough that an add must be dropped.
    fn turn_finished(&self, turn_id: TurnId) -> bool {
        lock(&self.finished).contains_key(&turn_id)
    }

    /// Withdraw one stored receipt and mark the row removed on success.
    ///
    /// Returns `false` when the adapter refused the withdrawal or is not
    /// running, so the caller knows the receipt is still on the platform.
    async fn remove_row(&self, key: &ConversationKey, row: &ChannelReactionRow) -> bool {
        if row.removed_at.is_some() {
            return true;
        }
        let Some(reaction_id) = row.reaction_id.as_deref() else {
            return true;
        };
        let bot = BotKey {
            channel_id: row.channel_id.clone(),
            bot_id: row.bot_id.clone(),
        };
        let Some(adapter) = self.adapters.adapter(&bot) else {
            return false;
        };
        match adapter
            .remove_reaction(key, &row.platform_message_id, reaction_id)
            .await
        {
            Ok(()) => {
                if let Err(error) = self.index.channel_reaction_removed(
                    &row.channel_id,
                    &row.bot_id,
                    &row.platform_message_id,
                    self.clock.now(),
                ) {
                    self.log.error(&format!(
                        "channel.reaction_remove_store_failed channel={} bot={} error={error}",
                        row.channel_id, row.bot_id
                    ));
                }
                true
            }
            Err(error) => {
                let turn = row
                    .turn_id
                    .map_or_else(|| "-".to_string(), |turn_id| turn_id.to_string());
                self.log.warn(&format!(
                    "channel.reaction_remove_failed channel={} bot={} turn={turn} error={error}",
                    row.channel_id, row.bot_id
                ));
                false
            }
        }
    }

    /// Store one receipt row, logging a storage failure.
    fn store(&self, row: &ChannelReactionRow) {
        if let Err(error) = self.index.channel_reaction_insert(row) {
            self.log.error(&format!(
                "channel.reaction_store_failed channel={} bot={} turn={} error={error}",
                row.channel_id,
                row.bot_id,
                row.turn_id
                    .map_or_else(|| "-".to_string(), |turn_id| turn_id.to_string())
            ));
        }
    }
}
