//! Channel vocabulary shared by every adapter (spec 110 §3.2).
//!
//! The identifiers live in `rsia-protocol` so storage, channel, and client
//! crates share one definition; this module re-exports them and defines the
//! adapter-facing value types on top.

use std::time::Duration;

use rsia_protocol::{
    AgentId, BotId, ChannelId, PeerId, PresetId, SessionId, Timestamp, TurnId, WorkspaceId,
};

/// The conversation vocabulary this crate shares with the protocol crate
/// (spec 110.2 group chat), re-exported at the crate root.
pub use rsia_protocol::{
    ConversationKey, GroupToolProfile, MemberRole, MemberState, MemoryInjection, PairingId,
    TargetKind, ThreadId,
};

/// One bot's deployment target, derived from configuration.
///
/// This is not a database row: bindings record who may talk to a bot, while
/// the agent and workspace behind that bot live in configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotTarget {
    pub channel_id: ChannelId,
    pub bot_id: BotId,
    pub agent_id: AgentId,
    pub workspace_id: WorkspaceId,
    pub preset_id: Option<PresetId>,
    /// `<domain>:<app_id>`, for example `feishu:cli_a1b2c3`.
    pub app_identity: String,
}

/// What one adapter can do. Pure: no I/O, no clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelCapabilities {
    /// The platform has a formatted message form: a card container (Feishu) or
    /// an HTML body (Telegram). [`PartFormat::Card`] names that form.
    pub supports_cards: bool,
    /// The platform has a revocable reaction usable as an acknowledgement.
    pub supports_ack_reaction: bool,
    /// The platform allows in-place edit of one sent card message.
    pub supports_message_edit: bool,
}

/// One inbound platform event, already normalized by the adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundEvent {
    pub channel_id: ChannelId,
    pub bot_id: BotId,
    /// The deduplication key the adapter used; the platform event id.
    pub external_id: String,
    /// The platform message id, used as the reply anchor.
    pub platform_message_id: String,
    /// The platform sender, a user or another bot.
    pub sender_id: PeerId,
    /// A display name for the sender, when the adapter resolved one.
    ///
    /// It never enters the model context unless the daemon chooses to add it
    /// to the model input as a label.
    pub sender_name: Option<String>,
    /// `None` when the platform chat type is not one the adapter understands;
    /// the daemon rejects such an event rather than guessing.
    pub target_kind: Option<TargetKind>,
    /// The sender open id for `Direct`, the chat id for `Group`.
    pub target_id: PeerId,
    /// The chat name for a group, when the adapter resolved one.
    pub target_label: Option<String>,
    /// The topic inside a group, when the platform has one.
    pub thread_id: Option<ThreadId>,
    /// The message this one replies to, when the platform reports it.
    pub parent_message_id: Option<String>,
    /// The root of this message's thread, when the platform reports it.
    pub root_message_id: Option<String>,
    /// Whether the event mentions this bot by name or rich-text tag.
    pub mentions_bot: bool,
    /// Whether the adapter knows its own open id this listen cycle.
    pub bot_identity_known: bool,
    /// Whether the platform classifies the sender as an app or bot.
    pub sender_is_bot: bool,
    /// `None` for non-text messages; the adapter makes no other judgement.
    pub text: Option<String>,
    pub received_at: Timestamp,
}

/// What happened to one bot's membership in a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelLifecycleKind {
    /// The bot was removed from the chat.
    BotRemoved,
    /// The chat itself was disbanded.
    ChatDisbanded,
}

/// One platform lifecycle event that affects a conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelLifecycle {
    pub channel_id: ChannelId,
    pub bot_id: BotId,
    pub target_kind: TargetKind,
    pub target_id: PeerId,
    pub thread_id: Option<ThreadId>,
    pub kind: ChannelLifecycleKind,
}

/// The conclusion of one inbound event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestOutcome {
    /// The event started or joined a turn.
    Accepted {
        session_id: SessionId,
        turn_id: TurnId,
    },
    /// The event was a control command; `session_id` is absent when the
    /// command does not address a session.
    Command { session_id: Option<SessionId> },
    /// The event was already seen.
    Duplicate,
    /// The event was refused.
    Rejected(RejectReason),
}

/// Why an inbound event was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// A direct message from a peer that is not bound.
    Unpaired,
    /// The event is not a direct message.
    NotDirect,
    /// The binding is frozen.
    Frozen,
    /// The event has no text.
    EmptyText,
    /// The event exceeds the accepted size.
    TooLarge,
    /// The event carries media the channel does not support yet.
    UnsupportedMedia,
    /// The per-session queue is full.
    QueueFull,
    /// The event was produced by the bot itself.
    SelfLoop,
    /// A group message did not address the bot.
    NotAddressed,
    /// The bot is no longer a member of the group.
    NotMember,
    /// The adapter cannot tell whether the event addresses its bot.
    IdentityUnknown,
}

/// A sanitized outbound message before rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundDraft {
    pub session_id: SessionId,
    pub turn_id: Option<TurnId>,
    /// Redacted text, not yet rendered.
    pub text: String,
}

/// The semantic colour of an approval card header (spec 110.10 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalCardTone {
    /// Waiting for a decision: orange when the card has buttons, grey when it
    /// has none.
    #[default]
    Pending,
    /// Allowed: green.
    Allowed,
    /// Denied: red.
    Denied,
    /// Closed without an answer, or handled elsewhere: grey.
    Expired,
}

/// One approval prompt's two forms.
///
/// The daemon builds the three text segments with the 45.3 renderers; the
/// adapter only lays them out as a card or as plain text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalCard {
    /// The card title, also the first line of the plain text.
    pub title: String,
    /// The card body: action and target, plus validity. It carries no
    /// instruction line.
    pub body: String,
    /// The full plain text: title, action and target, the three instruction
    /// lines, and validity. Used when the card is rejected, the platform has
    /// no buttons, or the configuration disables them.
    pub text: String,
    /// The buttons; empty means text only.
    pub choices: Vec<ApprovalChoice>,
    /// The header colour and whether this card is still pending.
    pub tone: ApprovalCardTone,
}

/// One button on an approval card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalChoice {
    /// A fixed English label, at most 12 characters.
    pub label: String,
    /// The command text submitted verbatim on click, for example
    /// `/approve a1b2`.
    pub command: String,
}

/// The rendering form of one outbound part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartFormat {
    /// Interactive card JSON.
    Card,
    /// Plain text: an active choice for receipts and group notices, and the
    /// fallback when the platform rejects a card.
    Plain,
}

/// One rendered outbound part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundPart {
    /// 1-based position within the turn; 0 is reserved for the recovery prefix.
    pub part_no: u32,
    /// Rendered content: card JSON for [`PartFormat::Card`], plain text for
    /// [`PartFormat::Plain`].
    pub text: String,
    /// The same chunk with Markdown syntax removed, so a card rejection never
    /// needs a second split.
    pub plain_text: String,
    pub format: PartFormat,
}

impl ApprovalCard {
    /// The terminal form of this prompt.
    ///
    /// Clears the buttons, replaces the title with a fixed result line, and
    /// appends `result` to the already redacted body. `Pending` is normalized
    /// to `Expired`, because a terminal card is never orange.
    #[must_use]
    pub fn resolved(&self, tone: ApprovalCardTone, result: &str) -> ApprovalCard {
        let tone = match tone {
            ApprovalCardTone::Pending => ApprovalCardTone::Expired,
            decided => decided,
        };
        let title = match tone {
            ApprovalCardTone::Allowed => "Approval allowed",
            ApprovalCardTone::Denied => "Approval denied",
            ApprovalCardTone::Expired | ApprovalCardTone::Pending => "Approval closed",
        };
        let body = format!("{}\n\n{result}", self.body);
        ApprovalCard {
            title: title.to_string(),
            text: format!("{title}\n{body}"),
            body,
            choices: Vec::new(),
            tone,
        }
    }

    /// The plain-text form of this prompt, as one part.
    #[must_use]
    pub fn plain_part(&self) -> OutboundPart {
        OutboundPart {
            part_no: 1,
            text: self.text.clone(),
            plain_text: self.text.clone(),
            format: PartFormat::Plain,
        }
    }
}

/// The platform's acknowledgement of a sent part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentPart {
    pub platform_message_id: Option<String>,
}

/// A failed send, classified by whether retrying can help.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendFailure {
    Retryable {
        kind: SendErrorKind,
        retry_after: Option<Duration>,
    },
    Permanent {
        kind: SendErrorKind,
    },
}

/// The platform-level reason a send failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendErrorKind {
    TooLong,
    BadFormat,
    Forbidden,
    NotFound,
    RateLimited,
    Transient,
    Unknown,
    Auth,
}

/// What the adapter knows about its own listener without touching the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerHealth {
    Unknown,
    Healthy,
    Degraded(String),
}

/// The stable class of one credential-store failure.
///
/// [`ChannelError::Secret`] carries this rather than a bare string, so the set
/// of classes stays closed and [`ChannelError::label`] and
/// `channel.status.degraded_reason` share one vocabulary. The spellings are the
/// status vocabulary: a missing entry reads `missing` here, while the log
/// vocabulary names it `not_found`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretFailure {
    /// The store holds no entry for the reference.
    Missing,
    /// The entry or the store key cannot be read.
    Corrupt,
    /// The store directory or a file in it is not private enough.
    Insecure,
    /// The OS refused access to the backend.
    Denied,
    /// The backend is busy or unavailable.
    Unavailable,
    /// Any other backend failure.
    Backend,
}

impl SecretFailure {
    /// The stable spelling used by `degraded_reason` and the log label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Corrupt => "corrupt",
            Self::Insecure => "insecure",
            Self::Denied => "denied",
            Self::Unavailable => "unavailable",
            Self::Backend => "backend",
        }
    }
}

/// A channel-layer failure.
///
/// [`ChannelError::Config`] keeps the offending detail in its field for logs,
/// but `Display` never renders it: secrets must not leak through error text.
/// [`ChannelError::Secret`] likewise carries only a stable class, never a
/// backend message or a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChannelError {
    /// The configuration is invalid, including an unresolvable secret reference.
    #[error("config error")]
    Config(String),
    /// A credential entry the adapter needs is missing or unusable.
    ///
    /// The payload is the stable class, never a value or a backend message. It
    /// becomes `channel.status.degraded_reason` unchanged.
    #[error("secret error")]
    Secret(SecretFailure),
    /// The platform rejected the token.
    #[error("authentication failed")]
    Auth,
    /// A connection, timeout, or DNS failure.
    #[error("transport error")]
    Transport(String),
    /// The platform returned an unrecognized payload.
    #[error("protocol error")]
    Protocol(String),
    /// Another process took over the same application's long connection.
    #[error("channel conflict")]
    Conflict,
    /// The adapter does not have the requested capability.
    #[error("unsupported operation")]
    Unsupported,
}

impl ChannelError {
    /// The log-safe label of this variant.
    ///
    /// A degraded reason and the log line beside it use this label, never the
    /// error's message: a message may carry a resolvable detail a log must not.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Config(_) => "config",
            Self::Secret(class) => class.as_str(),
            Self::Auth => "auth",
            Self::Conflict => "conflict",
            Self::Transport(_) => "transport",
            Self::Protocol(_) => "protocol",
            Self::Unsupported => "unsupported",
        }
    }
}

/// The producer name of one conversation's inbound messages.
pub fn channel_producer(key: &ConversationKey) -> String {
    format!("channel:{}/{}", key.channel_id, key.bot_id)
}

#[cfg(test)]
mod tests {
    use super::{ApprovalCard, ApprovalCardTone, ApprovalChoice};

    fn card() -> ApprovalCard {
        ApprovalCard {
            title: "t".to_string(),
            body: "b".to_string(),
            text: "t\nb".to_string(),
            choices: vec![ApprovalChoice {
                label: "Allow once".to_string(),
                command: "/approve a1b2".to_string(),
            }],
            tone: ApprovalCardTone::Pending,
        }
    }

    #[test]
    fn allowed_resolution_clears_the_buttons_and_appends_the_result() {
        let resolved = card().resolved(ApprovalCardTone::Allowed, "Allowed");
        assert_eq!(resolved.tone, ApprovalCardTone::Allowed);
        assert_eq!(resolved.title, "Approval allowed");
        assert_eq!(resolved.body, "b\n\nAllowed");
        assert_eq!(resolved.text, "Approval allowed\nb\n\nAllowed");
        assert!(resolved.choices.is_empty());
    }

    #[test]
    fn pending_resolution_normalizes_to_expired() {
        let resolved = card().resolved(ApprovalCardTone::Pending, "Already handled elsewhere");
        assert_eq!(resolved.tone, ApprovalCardTone::Expired);
        assert_eq!(resolved.title, "Approval closed");
        assert!(!resolved.text.contains("/approve"));
    }

    #[test]
    fn denied_and_expired_have_fixed_titles() {
        assert_eq!(
            card().resolved(ApprovalCardTone::Denied, "Denied").title,
            "Approval denied"
        );
        assert_eq!(
            card().resolved(ApprovalCardTone::Expired, "void").title,
            "Approval closed"
        );
    }
}
