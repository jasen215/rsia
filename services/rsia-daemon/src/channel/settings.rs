//! Bot settings and the adapter lookup (spec 110 §3.4).
//!
//! One configured bot resolves to one [`BotSettings`]. [`BotSettings`] carries
//! the durable [`BotTarget`] and the platform [`BotCredential`] side by side:
//! the target is the deployment identity that survives restarts, while the
//! credential only holds a secret reference that the adapter factory resolves
//! when it builds the platform client.

use std::sync::Arc;

use rsia_channel::{BotTarget, ChannelAdapter, ChannelError};
use rsia_core::StorageError;
use rsia_core::config::channel::{BotCredential, ResolvedBot};
use rsia_protocol::{BotId, ChannelId, ConversationKey, PeerId, TargetKind};

/// The conversation key of one Direct (DM) conversation.
///
/// Only Direct call sites use this: a group or topic key is built from its own
/// stored `channel_conversations` row, because the thread and the target kind
/// are part of the identity. A DM has no thread, so its key is the peer id.
#[must_use]
pub fn direct_key(channel_id: &ChannelId, bot_id: &BotId, peer_id: &PeerId) -> ConversationKey {
    ConversationKey {
        channel_id: channel_id.clone(),
        bot_id: bot_id.clone(),
        target_kind: TargetKind::Direct,
        target_id: peer_id.clone(),
        thread_id: None,
    }
}

/// The two coordinates that name one configured bot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BotKey {
    pub channel_id: ChannelId,
    pub bot_id: BotId,
}

impl From<&ConversationKey> for BotKey {
    fn from(conversation: &ConversationKey) -> Self {
        Self {
            channel_id: conversation.channel_id.clone(),
            bot_id: conversation.bot_id.clone(),
        }
    }
}

/// The one channel failure a storage read or write produces.
pub(crate) fn storage_error(error: StorageError) -> ChannelError {
    ChannelError::Transport(error.to_string())
}

/// The settings of one configured bot, resolved from the deployment document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotSettings {
    pub key: BotKey,
    /// The master switch AND the bot switch.
    pub enabled: bool,
    /// The deployment identity the adapter sends as.
    pub target: BotTarget,
    /// The platform credential.
    ///
    /// Kept beside the target rather than inside it: the target is durable
    /// identity, and the credential is resolved by the adapter factory.
    pub credential: BotCredential,
    /// The delay between consecutive parts of one turn.
    pub part_interval_ms: u32,
    /// Whether a long answer previews in one card while it streams.
    pub streaming: bool,
    /// Whether the adapter sends the long-connection heartbeat ping.
    pub heartbeat: bool,
    /// How long a channel approval waits before the system denies it.
    pub approval_timeout_secs: u64,
    /// Whether approval prompts render as clickable cards.
    pub approval_buttons: bool,
}

impl BotSettings {
    /// Map one resolved bot onto the settings the adapters read.
    #[must_use]
    pub fn from_resolved(bot: &ResolvedBot) -> Self {
        Self {
            key: BotKey {
                channel_id: bot.channel_id.clone(),
                bot_id: bot.bot_id.clone(),
            },
            enabled: bot.enabled,
            target: BotTarget {
                channel_id: bot.channel_id.clone(),
                bot_id: bot.bot_id.clone(),
                agent_id: bot.agent_id.clone(),
                workspace_id: bot.workspace_id.clone(),
                preset_id: bot.preset_id,
                app_identity: bot.app_identity.clone(),
            },
            credential: bot.credential.clone(),
            part_interval_ms: bot.part_interval_ms,
            streaming: bot.streaming,
            heartbeat: bot.heartbeat,
            approval_timeout_secs: bot.approval_timeout_secs,
            approval_buttons: bot.approval_buttons,
        }
    }

    /// The acknowledgement reaction this platform supports.
    #[must_use]
    pub fn ack_emoji(&self) -> Option<&str> {
        self.credential.ack_emoji()
    }
}

/// The adapter and settings for every configured bot.
///
/// The channel ingress resolves one bot per inbound event, so this is the only
/// seam between the process's configured bots and the adapters serving them.
pub trait AdapterLookup: Send + Sync {
    /// The running adapter for `key`, if one is started.
    fn adapter(&self, key: &BotKey) -> Option<Arc<dyn ChannelAdapter>>;
    /// The resolved settings for `key`, if the bot is configured.
    fn settings(&self, key: &BotKey) -> Option<Arc<BotSettings>>;
    /// Every configured bot, in a stable order.
    fn keys(&self) -> Vec<BotKey>;
}

/// The log-safe display of one peer: the first 8 lowercase hex characters of
/// SHA-256 over the raw platform id.
#[must_use]
pub fn peer_hash(peer: &PeerId) -> String {
    rsia_channel::feishu::event::peer_hash(peer)
}

/// The log-safe display of one conversation target: the hash prefix of the
/// target id, never the raw id.
#[must_use]
pub fn target_hash(conversation: &ConversationKey) -> String {
    peer_hash(&conversation.target_id)
}

/// Format one bot lifecycle line: `<event> channel=<id> bot=<id> <detail>`.
///
/// Bot lifecycle lines never carry a secret, a message body, or a raw peer id;
/// this helper makes the two coordinates impossible to forget.
#[must_use]
pub fn channel_log(event: &str, key: &BotKey, detail: &str) -> String {
    let line = format!("{event} channel={} bot={}", key.channel_id, key.bot_id);
    if detail.is_empty() {
        line
    } else {
        format!("{line} {detail}")
    }
}
