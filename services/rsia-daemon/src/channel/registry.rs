//! The adapter registry (spec 110 §3.4).
//!
//! Every configured bot owns one slot. The slot is the only place the process
//! decides whether a bot may serve traffic: an adapter is handed out only while
//! its phase is `Starting` or `Listening`, and a removed bot keeps its last
//! settings so `channel.status` can still describe it.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rsia_channel::ChannelAdapter;
use rsia_protocol::{ChannelHealth, ChannelPhase};
use tokio::task::JoinHandle;

use crate::channel::settings::{AdapterLookup, BotKey, BotSettings};
use crate::sync::lock;

/// One configured bot's runtime slot.
pub struct BotSlot {
    /// The settings the slot was configured with. Kept after removal.
    pub settings: Arc<BotSettings>,
    /// The running adapter, when one was created.
    pub adapter: Option<Arc<dyn ChannelAdapter>>,
    /// The lifecycle phase.
    pub phase: ChannelPhase,
    /// The observed listener health.
    pub health: ChannelHealth,
    /// The degradation label, when the listener degraded.
    pub degraded_reason: Option<String>,
    /// Whether a stop was requested and the supervisor must report `Stopped`.
    pub stop_requested: bool,
    /// Whether the bot is still present in the published configuration.
    pub configured: bool,
    /// Listener reconnects since start.
    pub reconnect_attempts: u32,
    /// The supervisor task, awaited on shutdown.
    pub task: Option<JoinHandle<()>>,
}

/// The status view of one slot.
#[derive(Debug, Clone)]
pub struct BotSlotSnapshot {
    pub key: BotKey,
    pub settings: Arc<BotSettings>,
    pub phase: ChannelPhase,
    pub health: ChannelHealth,
    pub degraded_reason: Option<String>,
    pub configured: bool,
    pub reconnect_attempts: u32,
}

/// Every configured bot's runtime slot.
#[derive(Default)]
pub struct AdapterRegistry {
    slots: Mutex<BTreeMap<BotKey, BotSlot>>,
}

impl AdapterRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or update one bot's settings, keeping any adapter and phase.
    pub fn upsert(&self, settings: Arc<BotSettings>, configured: bool) {
        let mut slots = lock(&self.slots);
        match slots.get_mut(&settings.key) {
            Some(slot) => {
                slot.settings = settings;
                slot.configured = configured;
            }
            None => {
                slots.insert(
                    settings.key.clone(),
                    BotSlot {
                        settings,
                        adapter: None,
                        phase: ChannelPhase::Stopped,
                        health: ChannelHealth::Unknown,
                        degraded_reason: None,
                        stop_requested: false,
                        configured,
                        reconnect_attempts: 0,
                        task: None,
                    },
                );
            }
        }
    }

    /// Mark one bot absent from the published configuration, keeping its slot.
    pub fn mark_removed(&self, key: &BotKey) {
        if let Some(slot) = lock(&self.slots).get_mut(key) {
            slot.configured = false;
        }
    }

    /// Record the adapter a launch built.
    pub fn set_adapter(&self, key: &BotKey, adapter: Option<Arc<dyn ChannelAdapter>>) {
        if let Some(slot) = lock(&self.slots).get_mut(key) {
            slot.adapter = adapter;
        }
    }

    /// The adapter handle for stopping, regardless of phase.
    #[must_use]
    pub fn adapter_handle(&self, key: &BotKey) -> Option<Arc<dyn ChannelAdapter>> {
        lock(&self.slots)
            .get(key)
            .and_then(|slot| slot.adapter.as_ref().map(Arc::clone))
    }

    /// Set one bot's lifecycle phase.
    pub fn set_phase(&self, key: &BotKey, phase: ChannelPhase) {
        if let Some(slot) = lock(&self.slots).get_mut(key) {
            slot.phase = phase;
        }
    }

    /// Set one bot's health and degradation label.
    pub fn set_health(&self, key: &BotKey, health: ChannelHealth, reason: Option<String>) {
        if let Some(slot) = lock(&self.slots).get_mut(key) {
            slot.health = health;
            slot.degraded_reason = reason;
        }
    }

    /// Record whether a stop was requested.
    pub fn set_stop_requested(&self, key: &BotKey, requested: bool) {
        if let Some(slot) = lock(&self.slots).get_mut(key) {
            slot.stop_requested = requested;
        }
    }

    /// Whether a stop was requested for the current listener.
    #[must_use]
    pub fn stop_requested(&self, key: &BotKey) -> bool {
        lock(&self.slots)
            .get(key)
            .is_some_and(|slot| slot.stop_requested)
    }

    /// Record the supervisor task.
    pub fn set_task(&self, key: &BotKey, task: JoinHandle<()>) {
        if let Some(slot) = lock(&self.slots).get_mut(key) {
            slot.task = Some(task);
        }
    }

    /// Take the supervisor task, so shutdown awaits it exactly once.
    #[must_use]
    pub fn take_task(&self, key: &BotKey) -> Option<JoinHandle<()>> {
        lock(&self.slots)
            .get_mut(key)
            .and_then(|slot| slot.task.take())
    }

    /// Record the adapter's reconnect count.
    pub fn set_reconnect_attempts(&self, key: &BotKey, attempts: u32) {
        if let Some(slot) = lock(&self.slots).get_mut(key) {
            slot.reconnect_attempts = attempts;
        }
    }

    /// One bot's current phase.
    #[must_use]
    pub fn phase(&self, key: &BotKey) -> Option<ChannelPhase> {
        lock(&self.slots).get(key).map(|slot| slot.phase)
    }

    /// Every slot, in stable order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<BotSlotSnapshot> {
        lock(&self.slots)
            .values()
            .map(|slot| BotSlotSnapshot {
                key: BotKey {
                    channel_id: slot.settings.key.channel_id.clone(),
                    bot_id: slot.settings.key.bot_id.clone(),
                },
                settings: Arc::clone(&slot.settings),
                phase: slot.phase,
                health: slot.health,
                degraded_reason: slot.degraded_reason.clone(),
                configured: slot.configured,
                reconnect_attempts: slot.reconnect_attempts,
            })
            .collect()
    }
}

impl AdapterLookup for AdapterRegistry {
    fn adapter(&self, key: &BotKey) -> Option<Arc<dyn ChannelAdapter>> {
        let slots = lock(&self.slots);
        let slot = slots.get(key)?;
        matches!(slot.phase, ChannelPhase::Starting | ChannelPhase::Listening)
            .then(|| slot.adapter.as_ref().map(Arc::clone))
            .flatten()
    }

    fn settings(&self, key: &BotKey) -> Option<Arc<BotSettings>> {
        lock(&self.slots)
            .get(key)
            .map(|slot| Arc::clone(&slot.settings))
    }

    fn keys(&self) -> Vec<BotKey> {
        lock(&self.slots)
            .iter()
            .filter(|(_, slot)| slot.configured)
            .map(|(key, _)| key.clone())
            .collect()
    }
}
