//! The channel repository: the seven channel tables of migration 0008.
//!
//! Spec 110 keeps every channel decision in the daemon and every row in the
//! daemon's SQLite index. This module is the only place that knows the column
//! layout, the stable enum spellings, and the retention rules. All identifiers
//! are stored as `TEXT` and every timestamp as Unix milliseconds.

use rusqlite::types::Value;
use rusqlite::{
    Connection, OptionalExtension, Transaction, TransactionBehavior, params, params_from_iter,
};

use rsia_core::StorageError;
use rsia_protocol::{
    AgentId, BindingId, BindingStatus, BotId, ChannelHealth, ChannelId, ChannelPhase,
    ConversationKey, DomainError, GroupToolProfile, MemberRole, MemberState, MemoryInjection,
    PairingId, PartId, PeerId, SessionId, TargetKind, ThreadId, Timestamp, TurnId, WorkspaceId,
};

use crate::SqliteIndex;
use crate::index::db_error;

/// The retention window for terminal outbox rows: seven days.
const OUTBOX_RETENTION_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// The retention window for inbound dedup rows: twenty-four hours.
const INBOUND_RETENTION_MS: i64 = 24 * 60 * 60 * 1000;

/// The fixed prefix inserted before a part that may have been sent twice.
pub const ATTEMPTING_RECOVERY_PREFIX: &str =
    "♻️ This message may be a duplicate: the daemon restarted while sending it.";

/// The outcome recorded on one `channel_inbound` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InboundOutcome {
    /// Stored, not yet decided.
    Pending,
    /// Accepted and turned into a queued turn.
    Accepted,
    /// Recognized as a control command.
    Command,
    /// The peer is not bound.
    Unpaired,
    /// The message was not a direct message.
    NotDirect,
    /// The binding is frozen or deleted.
    Frozen,
    /// The message had no text.
    EmptyText,
    /// The message exceeded the size limit.
    TooLarge,
    /// The message carried unsupported media only.
    UnsupportedMedia,
    /// The peer already has the maximum queued turns.
    QueueFull,
    /// The event was produced by a bot and is discarded.
    SelfLoop,
    /// A group message did not address the bot.
    NotAddressed,
    /// The speaker is not an active member of the group.
    NotMember,
    /// The adapter could not establish the bot's own identity.
    IdentityUnknown,
}

impl InboundOutcome {
    /// The stable lowercase spelling stored in SQLite.
    pub const fn as_str(self) -> &'static str {
        match self {
            InboundOutcome::Pending => "pending",
            InboundOutcome::Accepted => "accepted",
            InboundOutcome::Command => "command",
            InboundOutcome::Unpaired => "unpaired",
            InboundOutcome::NotDirect => "not_direct",
            InboundOutcome::Frozen => "frozen",
            InboundOutcome::EmptyText => "empty_text",
            InboundOutcome::TooLarge => "too_large",
            InboundOutcome::UnsupportedMedia => "unsupported_media",
            InboundOutcome::QueueFull => "queue_full",
            InboundOutcome::SelfLoop => "self_loop",
            InboundOutcome::NotAddressed => "not_addressed",
            InboundOutcome::NotMember => "not_member",
            InboundOutcome::IdentityUnknown => "identity_unknown",
        }
    }

    /// Decode a stored spelling. An unknown value is a corrupt row.
    pub fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "pending" => Ok(InboundOutcome::Pending),
            "accepted" => Ok(InboundOutcome::Accepted),
            "command" => Ok(InboundOutcome::Command),
            "unpaired" => Ok(InboundOutcome::Unpaired),
            "not_direct" => Ok(InboundOutcome::NotDirect),
            "frozen" => Ok(InboundOutcome::Frozen),
            "empty_text" => Ok(InboundOutcome::EmptyText),
            "too_large" => Ok(InboundOutcome::TooLarge),
            "unsupported_media" => Ok(InboundOutcome::UnsupportedMedia),
            "queue_full" => Ok(InboundOutcome::QueueFull),
            "self_loop" => Ok(InboundOutcome::SelfLoop),
            "not_addressed" => Ok(InboundOutcome::NotAddressed),
            "not_member" => Ok(InboundOutcome::NotMember),
            "identity_unknown" => Ok(InboundOutcome::IdentityUnknown),
            other => Err(unknown_enum("channel_inbound.outcome", other)),
        }
    }
}

/// The send state of one outbox part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutboundStatus {
    /// Never started sending.
    Pending,
    /// Currently awaiting the platform.
    Attempting,
    /// The platform acknowledged the part.
    Delivered,
    /// A permanent failure.
    Failed,
    /// The retry budget or the retention window ran out.
    Abandoned,
}

impl OutboundStatus {
    /// The stable lowercase spelling stored in SQLite.
    pub const fn as_str(self) -> &'static str {
        match self {
            OutboundStatus::Pending => "pending",
            OutboundStatus::Attempting => "attempting",
            OutboundStatus::Delivered => "delivered",
            OutboundStatus::Failed => "failed",
            OutboundStatus::Abandoned => "abandoned",
        }
    }

    /// Decode a stored spelling. An unknown value is a corrupt row.
    pub fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "pending" => Ok(OutboundStatus::Pending),
            "attempting" => Ok(OutboundStatus::Attempting),
            "delivered" => Ok(OutboundStatus::Delivered),
            "failed" => Ok(OutboundStatus::Failed),
            "abandoned" => Ok(OutboundStatus::Abandoned),
            other => Err(unknown_enum("channel_outbox.status", other)),
        }
    }
}

/// The scheduling lane of an outbox part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutboundLane {
    /// A reply the user is waiting for.
    Interactive,
    /// A proactive or housekeeping message.
    Background,
}

impl OutboundLane {
    /// The stable lowercase spelling stored in SQLite.
    pub const fn as_str(self) -> &'static str {
        match self {
            OutboundLane::Interactive => "interactive",
            OutboundLane::Background => "background",
        }
    }

    /// Decode a stored spelling. An unknown value is a corrupt row.
    pub fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "interactive" => Ok(OutboundLane::Interactive),
            "background" => Ok(OutboundLane::Background),
            other => Err(unknown_enum("channel_outbox.lane", other)),
        }
    }
}

/// The rendering format of an outbox part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutboundFormat {
    /// A platform card.
    Card,
    /// Plain text.
    Plain,
}

impl OutboundFormat {
    /// The stable lowercase spelling stored in SQLite.
    pub const fn as_str(self) -> &'static str {
        match self {
            OutboundFormat::Card => "card",
            OutboundFormat::Plain => "plain",
        }
    }

    /// Decode a stored spelling. An unknown value is a corrupt row.
    pub fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "card" => Ok(OutboundFormat::Card),
            "plain" => Ok(OutboundFormat::Plain),
            other => Err(unknown_enum("channel_outbox.format", other)),
        }
    }
}

/// The stored delivery facts of one outbox part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxPartFacts {
    /// The rendering format currently stored for the part.
    pub format: OutboundFormat,
    /// The platform message id, once the part has been delivered.
    pub platform_message_id: Option<String>,
}

/// One `channel_bindings` row: a target admitted to one bot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelBindingRow {
    /// The binding identifier.
    pub binding_id: BindingId,
    /// The channel this binding belongs to.
    pub channel_id: ChannelId,
    /// The bot this binding belongs to.
    pub bot_id: BotId,
    /// Whether the binding addresses one peer or one group.
    pub target_kind: TargetKind,
    /// The admitted peer id (direct) or chat id (group).
    pub target_id: PeerId,
    /// The operator-facing label, when one was set.
    pub label: Option<String>,
    /// Normal, frozen, or deleted.
    pub status: BindingStatus,
    /// Whether group turns may recall the bot's memory.
    pub memory_injection: MemoryInjection,
    /// The tool posture of group turns.
    pub tool_profile: GroupToolProfile,
    /// The shared directory, relative to the workspace primary root.
    pub shared_root: Option<String>,
    /// When the target was admitted.
    pub paired_at: Timestamp,
    /// When the row last changed.
    pub updated_at: Timestamp,
}

/// One `channel_pairing` row: an issued, not yet approved join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelPairingRow {
    /// The ULID that identifies this pending join.
    pub pending_id: PairingId,
    /// The channel this join was issued for.
    pub channel_id: ChannelId,
    /// The bot that issued the join.
    pub bot_id: BotId,
    /// Whether the requester asked to join as a peer or as a group.
    pub target_kind: TargetKind,
    /// The target the requester wants to join as.
    pub target_id: PeerId,
    /// The SHA-256 of the normalized code; `None` for a group join.
    pub code_hash: Option<String>,
    /// The peer that requested the join.
    pub requester_id: PeerId,
    /// The requester's display name, when the adapter supplied one.
    pub requester_label: Option<String>,
    /// The operator-facing label for the resulting binding.
    pub label: Option<String>,
    /// When the join was requested.
    pub created_at: Timestamp,
    /// When the join stops being valid.
    pub expires_at: Timestamp,
}

/// One `channel_conversations` row: the Session a conversation currently uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelConversationRow {
    /// The channel the conversation belongs to.
    pub channel_id: ChannelId,
    /// The bot the conversation belongs to.
    pub bot_id: BotId,
    /// Whether the conversation addresses one peer or one group.
    pub target_kind: TargetKind,
    /// The peer id (direct) or chat id (group).
    pub target_id: PeerId,
    /// The topic inside the target, when the platform has one.
    pub thread_id: Option<ThreadId>,
    /// The binding that admitted the conversation.
    pub binding_id: BindingId,
    /// The Session mapped to the conversation.
    pub session_id: SessionId,
    /// The last turn delivered to this conversation.
    pub last_turn_id: Option<TurnId>,
    /// When the mapping last changed.
    pub updated_at: Timestamp,
}

impl From<&ChannelConversationRow> for ConversationKey {
    fn from(row: &ChannelConversationRow) -> Self {
        Self {
            channel_id: row.channel_id.clone(),
            bot_id: row.bot_id.clone(),
            target_kind: row.target_kind,
            target_id: row.target_id.clone(),
            thread_id: row.thread_id.clone(),
        }
    }
}

/// One `channel_inbound` row: the dedup and audit record of one event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelInboundRow {
    /// The channel the event arrived on.
    pub channel_id: ChannelId,
    /// The bot that received the event.
    pub bot_id: BotId,
    /// The platform event id, the dedup key.
    pub external_id: String,
    /// The member who sent the message.
    pub sender_id: PeerId,
    /// Whether the event addressed one peer or one group.
    pub target_kind: TargetKind,
    /// The peer id (direct) or chat id (group) the event went to.
    pub target_id: PeerId,
    /// The topic inside the target, when the platform has one.
    pub thread_id: Option<ThreadId>,
    /// The platform message id, used as the reply anchor.
    pub platform_message_id: String,
    /// The Session that handled the message, when one was created.
    pub session_id: Option<SessionId>,
    /// When the event was received.
    pub received_at: Timestamp,
    /// The decision recorded for the event.
    pub outcome: InboundOutcome,
}

/// One `channel_outbox` row: one rendered part of one outbound message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelOutboxRow {
    /// The part identifier.
    pub part_id: PartId,
    /// The channel to send on.
    pub channel_id: ChannelId,
    /// The bot to send with.
    pub bot_id: BotId,
    /// Whether the part addresses one peer or one group.
    pub target_kind: TargetKind,
    /// The peer id (direct) or chat id (group) to send to.
    pub target_id: PeerId,
    /// The topic inside the target, when the platform has one.
    pub thread_id: Option<ThreadId>,
    /// The turn that produced this part, when it came from a turn.
    pub turn_id: Option<TurnId>,
    /// The 1-based part order within the turn; 0 is a recovery prefix.
    pub part_no: u32,
    /// The redacted body.
    pub body: String,
    /// The plain-text fallback when the body is a card.
    pub plain_body: Option<String>,
    /// The rendering format.
    pub format: OutboundFormat,
    /// The send state.
    pub status: OutboundStatus,
    /// The scheduling lane.
    pub lane: OutboundLane,
    /// How many sends have been attempted.
    pub attempts: u32,
    /// The earliest time this part may be sent again.
    pub next_attempt_at: Option<Timestamp>,
    /// The platform message id once delivered.
    pub platform_message_id: Option<String>,
    /// The platform message id this part replies to.
    pub reply_to: Option<String>,
    /// When the part was enqueued.
    pub created_at: Timestamp,
    /// When the row last changed.
    pub updated_at: Timestamp,
}

/// One `channel_state` row: per-bot listener state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelStateRow {
    /// The channel the bot belongs to.
    pub channel_id: ChannelId,
    /// The bot this state describes.
    pub bot_id: BotId,
    /// The platform event cursor.
    pub cursor: Option<String>,
    /// The observed listener health.
    pub health: ChannelHealth,
    /// The listener lifecycle phase.
    pub phase: Option<ChannelPhase>,
    /// The reason the listener is degraded.
    pub degraded_reason: Option<String>,
    /// When the last inbound event was accepted.
    pub last_inbound_at: Option<Timestamp>,
    /// When the last outbound part was delivered.
    pub last_outbound_at: Option<Timestamp>,
    /// Listener reconnects since start.
    pub reconnect_attempts: u32,
    /// The `domain:app_id` identity the stored data belongs to.
    pub app_identity: Option<String>,
    /// The configured agent, kept when the bot is removed from config.
    pub agent_id: Option<AgentId>,
    /// The configured workspace, kept when the bot is removed from config.
    pub workspace_id: Option<WorkspaceId>,
}

/// One `channel_reactions` row: an emoji receipt on a user message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelReactionRow {
    /// The channel the receipt was added on.
    pub channel_id: ChannelId,
    /// The bot that added the receipt.
    pub bot_id: BotId,
    /// The user message the receipt hangs on.
    pub platform_message_id: String,
    /// The platform reaction id, when adding succeeded.
    pub reaction_id: Option<String>,
    /// The emoji name.
    pub emoji: String,
    /// The turn the receipt tracks.
    pub turn_id: Option<TurnId>,
    /// When the receipt was added.
    pub created_at: Timestamp,
    /// When the receipt was removed, or `None` while it is still present.
    pub removed_at: Option<Timestamp>,
}

/// One `channel_session_scopes` row: a Session's frozen group posture.
///
/// The table is insert-only: `/new` writes a new row and the old Session keeps
/// its own frozen facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelSessionScopeRow {
    /// The Session this scope was frozen for.
    pub session_id: SessionId,
    /// The binding the Session was created under.
    pub binding_id: BindingId,
    /// The conversation key at freeze time, kept for audit.
    pub key: ConversationKey,
    /// The tool posture frozen for the Session.
    pub tool_profile: GroupToolProfile,
    /// The shared directory frozen at Session creation.
    pub shared_root: Option<String>,
    /// When the scope was frozen.
    pub frozen_at: Timestamp,
}

/// One `channel_members` row: a member of one binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelMemberRow {
    /// The binding this member belongs to.
    pub binding_id: BindingId,
    /// The member's platform id.
    pub peer_id: PeerId,
    /// Owner or member.
    pub role: MemberRole,
    /// Active or candidate.
    pub state: MemberState,
    /// The member's display label, when one is known.
    pub display: Option<String>,
    /// When the member was first recorded.
    pub added_at: Timestamp,
}

impl ChannelMemberRow {
    /// Whether this row is the binding's current Owner: the Owner role, still
    /// active.
    #[must_use]
    pub fn is_active_owner(&self) -> bool {
        self.role == MemberRole::Owner && self.state == MemberState::Active
    }
}

/// One `channel_pending_messages` row: an unaddressed group message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelPendingMessageRow {
    /// The binding the message arrived under.
    pub binding_id: BindingId,
    /// The topic the message arrived in, when the platform has one.
    pub thread_id: Option<ThreadId>,
    /// The platform message id.
    pub platform_message_id: String,
    /// The member who sent the message.
    pub sender_id: PeerId,
    /// The sanitized sender label.
    pub sender_label: String,
    /// The message text.
    pub body: String,
    /// When the message was received.
    pub received_at: Timestamp,
}

fn unknown_enum(field: &'static str, value: &str) -> StorageError {
    StorageError::Database {
        detail: format!("unknown {field} value {value:?}"),
    }
}

fn id_error(field: &'static str, error: DomainError) -> StorageError {
    StorageError::Database {
        detail: format!("invalid {field}: {error}"),
    }
}

fn status_str(status: BindingStatus) -> &'static str {
    match status {
        BindingStatus::Normal => "normal",
        BindingStatus::Frozen => "frozen",
        BindingStatus::Deleted => "deleted",
    }
}

fn parse_status(value: &str) -> Result<BindingStatus, StorageError> {
    match value {
        "normal" => Ok(BindingStatus::Normal),
        "frozen" => Ok(BindingStatus::Frozen),
        "deleted" => Ok(BindingStatus::Deleted),
        other => Err(unknown_enum("channel_bindings.status", other)),
    }
}

fn health_str(health: ChannelHealth) -> &'static str {
    match health {
        ChannelHealth::Unknown => "unknown",
        ChannelHealth::Healthy => "healthy",
        ChannelHealth::Degraded => "degraded",
    }
}

fn parse_health(value: &str) -> Result<ChannelHealth, StorageError> {
    match value {
        "unknown" => Ok(ChannelHealth::Unknown),
        "healthy" => Ok(ChannelHealth::Healthy),
        "degraded" => Ok(ChannelHealth::Degraded),
        other => Err(unknown_enum("channel_state.health", other)),
    }
}

fn phase_str(phase: ChannelPhase) -> &'static str {
    match phase {
        ChannelPhase::Starting => "starting",
        ChannelPhase::Listening => "listening",
        ChannelPhase::RestartPending => "restart_pending",
        ChannelPhase::Degraded => "degraded",
        ChannelPhase::Stopped => "stopped",
    }
}

fn parse_phase(value: &str) -> Result<ChannelPhase, StorageError> {
    match value {
        "starting" => Ok(ChannelPhase::Starting),
        "listening" => Ok(ChannelPhase::Listening),
        "restart_pending" => Ok(ChannelPhase::RestartPending),
        "degraded" => Ok(ChannelPhase::Degraded),
        "stopped" => Ok(ChannelPhase::Stopped),
        other => Err(unknown_enum("channel_state.phase", other)),
    }
}

fn parse_target_kind(field: &'static str, value: &str) -> Result<TargetKind, StorageError> {
    TargetKind::parse(value).ok_or_else(|| unknown_enum(field, value))
}

fn parse_memory(field: &'static str, value: &str) -> Result<MemoryInjection, StorageError> {
    MemoryInjection::parse(value).ok_or_else(|| unknown_enum(field, value))
}

fn parse_profile(field: &'static str, value: &str) -> Result<GroupToolProfile, StorageError> {
    GroupToolProfile::parse(value).ok_or_else(|| unknown_enum(field, value))
}

fn parse_role(field: &'static str, value: &str) -> Result<MemberRole, StorageError> {
    MemberRole::parse(value).ok_or_else(|| unknown_enum(field, value))
}

fn parse_member_state(field: &'static str, value: &str) -> Result<MemberState, StorageError> {
    MemberState::parse(value).ok_or_else(|| unknown_enum(field, value))
}

/// Decode the stored thread column. The only empty value is the direct
/// conversation's absent thread; no other module may interpret this column.
fn thread_of(text: &str) -> Option<ThreadId> {
    if text.is_empty() {
        None
    } else {
        Some(ThreadId(text.to_string()))
    }
}

/// Encode a thread for the not-null thread column. `None` is the empty string.
fn thread_str(thread: Option<&ThreadId>) -> &str {
    thread.map_or("", ThreadId::as_str)
}

fn to_millis(timestamp: Timestamp) -> i64 {
    timestamp.as_millis()
}

fn opt_millis(timestamp: Option<Timestamp>) -> Option<i64> {
    timestamp.map(Timestamp::as_millis)
}

fn from_millis(millis: i64) -> Timestamp {
    Timestamp::from_millis(millis)
}

fn opt_from_millis(millis: Option<i64>) -> Option<Timestamp> {
    millis.map(Timestamp::from_millis)
}

fn count_to_u64(value: i64) -> Result<u64, StorageError> {
    u64::try_from(value).map_err(|_| StorageError::Database {
        detail: format!("negative row count {value}"),
    })
}

fn int_to_u32(value: i64) -> Result<u32, StorageError> {
    u32::try_from(value).map_err(|_| StorageError::Database {
        detail: format!("out of range channel integer {value}"),
    })
}

type RawBinding = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    String,
    String,
    Option<String>,
    i64,
    i64,
);

const BINDING_COLUMNS: &str = "binding_id, channel_id, bot_id, target_kind, target_id, label, \
     status, memory_injection, tool_profile, shared_root, paired_at, updated_at";

fn decode_binding(raw: RawBinding) -> Result<ChannelBindingRow, StorageError> {
    let (
        binding_id,
        channel_id,
        bot_id,
        target_kind,
        target_id,
        label,
        status,
        memory_injection,
        tool_profile,
        shared_root,
        paired_at,
        updated_at,
    ) = raw;
    Ok(ChannelBindingRow {
        binding_id: BindingId::parse(&binding_id)
            .map_err(|error| id_error("channel_bindings.binding_id", error))?,
        channel_id: ChannelId::parse(&channel_id)
            .map_err(|error| id_error("channel_bindings.channel_id", error))?,
        bot_id: BotId::parse(&bot_id)
            .map_err(|error| id_error("channel_bindings.bot_id", error))?,
        target_kind: parse_target_kind("channel_bindings.target_kind", &target_kind)?,
        target_id: PeerId::parse(&target_id)
            .map_err(|error| id_error("channel_bindings.target_id", error))?,
        label,
        status: parse_status(&status)?,
        memory_injection: parse_memory("channel_bindings.memory_injection", &memory_injection)?,
        tool_profile: parse_profile("channel_bindings.tool_profile", &tool_profile)?,
        shared_root,
        paired_at: from_millis(paired_at),
        updated_at: from_millis(updated_at),
    })
}

type RawPairing = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    i64,
    i64,
);

const PAIRING_COLUMNS: &str = "pending_id, channel_id, bot_id, target_kind, target_id, code_hash, \
     requester_id, requester_label, label, created_at, expires_at";

fn decode_pairing(raw: RawPairing) -> Result<ChannelPairingRow, StorageError> {
    let (
        pending_id,
        channel_id,
        bot_id,
        target_kind,
        target_id,
        code_hash,
        requester_id,
        requester_label,
        label,
        created_at,
        expires_at,
    ) = raw;
    Ok(ChannelPairingRow {
        pending_id: PairingId::parse(&pending_id)
            .map_err(|error| id_error("channel_pairing.pending_id", error))?,
        channel_id: ChannelId::parse(&channel_id)
            .map_err(|error| id_error("channel_pairing.channel_id", error))?,
        bot_id: BotId::parse(&bot_id).map_err(|error| id_error("channel_pairing.bot_id", error))?,
        target_kind: parse_target_kind("channel_pairing.target_kind", &target_kind)?,
        target_id: PeerId::parse(&target_id)
            .map_err(|error| id_error("channel_pairing.target_id", error))?,
        code_hash,
        requester_id: PeerId::parse(&requester_id)
            .map_err(|error| id_error("channel_pairing.requester_id", error))?,
        requester_label,
        label,
        created_at: from_millis(created_at),
        expires_at: from_millis(expires_at),
    })
}

type RawConversation = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
);

const CONVERSATION_COLUMNS: &str = "channel_id, bot_id, target_kind, target_id, thread_id, \
     binding_id, session_id, last_turn_id, updated_at";

fn decode_conversation(raw: RawConversation) -> Result<ChannelConversationRow, StorageError> {
    let (
        channel_id,
        bot_id,
        target_kind,
        target_id,
        thread_id,
        binding_id,
        session_id,
        last_turn_id,
        updated_at,
    ) = raw;
    Ok(ChannelConversationRow {
        channel_id: ChannelId::parse(&channel_id)
            .map_err(|error| id_error("channel_conversations.channel_id", error))?,
        bot_id: BotId::parse(&bot_id)
            .map_err(|error| id_error("channel_conversations.bot_id", error))?,
        target_kind: parse_target_kind("channel_conversations.target_kind", &target_kind)?,
        target_id: PeerId::parse(&target_id)
            .map_err(|error| id_error("channel_conversations.target_id", error))?,
        thread_id: thread_of(&thread_id),
        binding_id: BindingId::parse(&binding_id)
            .map_err(|error| id_error("channel_conversations.binding_id", error))?,
        session_id: SessionId::parse(&session_id)
            .map_err(|error| id_error("channel_conversations.session_id", error))?,
        last_turn_id: last_turn_id
            .map(|text| {
                TurnId::parse(&text)
                    .map_err(|error| id_error("channel_conversations.last_turn_id", error))
            })
            .transpose()?,
        updated_at: from_millis(updated_at),
    })
}

type RawInbound = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
    String,
);

const INBOUND_COLUMNS: &str = "channel_id, bot_id, external_id, sender_id, target_kind, \
     target_id, thread_id, platform_message_id, session_id, received_at, outcome";

fn decode_inbound(raw: RawInbound) -> Result<ChannelInboundRow, StorageError> {
    let (
        channel_id,
        bot_id,
        external_id,
        sender_id,
        target_kind,
        target_id,
        thread_id,
        platform_message_id,
        session_id,
        received_at,
        outcome,
    ) = raw;
    Ok(ChannelInboundRow {
        channel_id: ChannelId::parse(&channel_id)
            .map_err(|error| id_error("channel_inbound.channel_id", error))?,
        bot_id: BotId::parse(&bot_id).map_err(|error| id_error("channel_inbound.bot_id", error))?,
        external_id,
        sender_id: PeerId::parse(&sender_id)
            .map_err(|error| id_error("channel_inbound.sender_id", error))?,
        target_kind: parse_target_kind("channel_inbound.target_kind", &target_kind)?,
        target_id: PeerId::parse(&target_id)
            .map_err(|error| id_error("channel_inbound.target_id", error))?,
        thread_id: thread_of(&thread_id),
        platform_message_id,
        session_id: session_id
            .map(|text| {
                SessionId::parse(&text)
                    .map_err(|error| id_error("channel_inbound.session_id", error))
            })
            .transpose()?,
        received_at: from_millis(received_at),
        outcome: InboundOutcome::parse(&outcome)?,
    })
}

const OUTBOX_COLUMNS: &str = "part_id, channel_id, bot_id, target_kind, target_id, thread_id, \
     turn_id, part_no, body, plain_body, format, status, lane, attempts, next_attempt_at, \
     platform_message_id, reply_to, created_at, updated_at";

type RawOutbox = (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
    String,
    Option<String>,
    String,
    String,
    String,
    i64,
    Option<i64>,
    Option<String>,
    Option<String>,
    i64,
    i64,
);

fn decode_outbox(raw: RawOutbox) -> Result<ChannelOutboxRow, StorageError> {
    let (
        part_id,
        channel_id,
        bot_id,
        target_kind,
        target_id,
        thread_id,
        turn_id,
        part_no,
        body,
        plain_body,
        format,
        status,
        lane,
        attempts,
        next_attempt_at,
        platform_message_id,
        reply_to,
        created_at,
        updated_at,
    ) = raw;
    Ok(ChannelOutboxRow {
        part_id: PartId::parse(&part_id)
            .map_err(|error| id_error("channel_outbox.part_id", error))?,
        channel_id: ChannelId::parse(&channel_id)
            .map_err(|error| id_error("channel_outbox.channel_id", error))?,
        bot_id: BotId::parse(&bot_id).map_err(|error| id_error("channel_outbox.bot_id", error))?,
        target_kind: parse_target_kind("channel_outbox.target_kind", &target_kind)?,
        target_id: PeerId::parse(&target_id)
            .map_err(|error| id_error("channel_outbox.target_id", error))?,
        thread_id: thread_of(&thread_id),
        turn_id: turn_id
            .map(|text| {
                TurnId::parse(&text).map_err(|error| id_error("channel_outbox.turn_id", error))
            })
            .transpose()?,
        part_no: int_to_u32(part_no)?,
        body,
        plain_body,
        format: OutboundFormat::parse(&format)?,
        status: OutboundStatus::parse(&status)?,
        lane: OutboundLane::parse(&lane)?,
        attempts: int_to_u32(attempts)?,
        next_attempt_at: opt_from_millis(next_attempt_at),
        platform_message_id,
        reply_to,
        created_at: from_millis(created_at),
        updated_at: from_millis(updated_at),
    })
}

type RawScope = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
);

const SCOPE_COLUMNS: &str = "b.channel_id, b.bot_id, s.session_id, s.binding_id, \
     s.target_kind, s.target_id, s.thread_id, s.tool_profile, s.shared_root, s.frozen_at";

const SCOPE_FROM: &str = "channel_session_scopes s \
     JOIN channel_bindings b ON b.binding_id = s.binding_id";

fn decode_scope(raw: RawScope) -> Result<ChannelSessionScopeRow, StorageError> {
    let (
        channel_id,
        bot_id,
        session_id,
        binding_id,
        target_kind,
        target_id,
        thread_id,
        tool_profile,
        shared_root,
        frozen_at,
    ) = raw;
    Ok(ChannelSessionScopeRow {
        session_id: SessionId::parse(&session_id)
            .map_err(|error| id_error("channel_session_scopes.session_id", error))?,
        binding_id: BindingId::parse(&binding_id)
            .map_err(|error| id_error("channel_session_scopes.binding_id", error))?,
        key: ConversationKey {
            channel_id: ChannelId::parse(&channel_id)
                .map_err(|error| id_error("channel_session_scopes.channel_id", error))?,
            bot_id: BotId::parse(&bot_id)
                .map_err(|error| id_error("channel_session_scopes.bot_id", error))?,
            target_kind: parse_target_kind("channel_session_scopes.target_kind", &target_kind)?,
            target_id: PeerId::parse(&target_id)
                .map_err(|error| id_error("channel_session_scopes.target_id", error))?,
            thread_id: thread_of(&thread_id),
        },
        tool_profile: parse_profile("channel_session_scopes.tool_profile", &tool_profile)?,
        shared_root,
        frozen_at: from_millis(frozen_at),
    })
}

type RawMember = (String, String, String, String, Option<String>, i64);

const MEMBER_COLUMNS: &str = "binding_id, peer_id, role, state, display, added_at";

fn decode_member(raw: RawMember) -> Result<ChannelMemberRow, StorageError> {
    let (binding_id, peer_id, role, state, display, added_at) = raw;
    Ok(ChannelMemberRow {
        binding_id: BindingId::parse(&binding_id)
            .map_err(|error| id_error("channel_members.binding_id", error))?,
        peer_id: PeerId::parse(&peer_id)
            .map_err(|error| id_error("channel_members.peer_id", error))?,
        role: parse_role("channel_members.role", &role)?,
        state: parse_member_state("channel_members.state", &state)?,
        display,
        added_at: from_millis(added_at),
    })
}

const PENDING_COLUMNS: &str = "binding_id, thread_id, platform_message_id, sender_id, \
     sender_label, body, received_at";

type RawPendingWithBody = (String, String, String, String, String, String, i64);

fn decode_pending(raw: RawPendingWithBody) -> Result<ChannelPendingMessageRow, StorageError> {
    let (binding_id, thread_id, platform_message_id, sender_id, sender_label, body, received_at) =
        raw;
    Ok(ChannelPendingMessageRow {
        binding_id: BindingId::parse(&binding_id)
            .map_err(|error| id_error("channel_pending_messages.binding_id", error))?,
        thread_id: thread_of(&thread_id),
        platform_message_id,
        sender_id: PeerId::parse(&sender_id)
            .map_err(|error| id_error("channel_pending_messages.sender_id", error))?,
        sender_label,
        body,
        received_at: from_millis(received_at),
    })
}

type RawState = (
    String,
    String,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    i64,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn decode_state(raw: RawState) -> Result<ChannelStateRow, StorageError> {
    let (
        channel_id,
        bot_id,
        cursor,
        health,
        phase,
        degraded_reason,
        last_inbound_at,
        last_outbound_at,
        reconnect_attempts,
        app_identity,
        agent_id,
        workspace_id,
    ) = raw;
    Ok(ChannelStateRow {
        channel_id: ChannelId::parse(&channel_id)
            .map_err(|error| id_error("channel_state.channel_id", error))?,
        bot_id: BotId::parse(&bot_id).map_err(|error| id_error("channel_state.bot_id", error))?,
        cursor,
        health: parse_health(&health)?,
        phase: phase.map(|text| parse_phase(&text)).transpose()?,
        degraded_reason,
        last_inbound_at: opt_from_millis(last_inbound_at),
        last_outbound_at: opt_from_millis(last_outbound_at),
        reconnect_attempts: int_to_u32(reconnect_attempts)?,
        app_identity,
        agent_id: agent_id
            .map(|text| {
                AgentId::parse(&text).map_err(|error| id_error("channel_state.agent_id", error))
            })
            .transpose()?,
        workspace_id: workspace_id
            .map(|text| {
                WorkspaceId::parse(&text)
                    .map_err(|error| id_error("channel_state.workspace_id", error))
            })
            .transpose()?,
    })
}

const STATE_COLUMNS: &str = "channel_id, bot_id, cursor, health, phase, degraded_reason, \
     last_inbound_at, last_outbound_at, reconnect_attempts, app_identity, agent_id, workspace_id";

type RawReaction = (
    String,
    String,
    String,
    Option<String>,
    String,
    Option<String>,
    i64,
    Option<i64>,
);

/// `(channel_id, bot_id, target_kind, target_id, thread_id, turn_id,
/// earliest_created_at, reply_to)` of one in-flight turn.
type RecoveryGroup = (
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    Option<String>,
);

fn decode_reaction(raw: RawReaction) -> Result<ChannelReactionRow, StorageError> {
    let (
        channel_id,
        bot_id,
        platform_message_id,
        reaction_id,
        emoji,
        turn_id,
        created_at,
        removed_at,
    ) = raw;
    Ok(ChannelReactionRow {
        channel_id: ChannelId::parse(&channel_id)
            .map_err(|error| id_error("channel_reactions.channel_id", error))?,
        bot_id: BotId::parse(&bot_id)
            .map_err(|error| id_error("channel_reactions.bot_id", error))?,
        platform_message_id,
        reaction_id,
        emoji,
        turn_id: turn_id
            .map(|text| {
                TurnId::parse(&text).map_err(|error| id_error("channel_reactions.turn_id", error))
            })
            .transpose()?,
        created_at: from_millis(created_at),
        removed_at: opt_from_millis(removed_at),
    })
}

fn raw_binding(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawBinding> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
    ))
}

fn raw_pairing(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawPairing> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
    ))
}

fn raw_conversation(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawConversation> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
    ))
}

fn raw_inbound(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawInbound> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
    ))
}

fn raw_scope(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawScope> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
    ))
}

fn raw_member(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawMember> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn raw_pending(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawPendingWithBody> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
    ))
}

fn raw_outbox(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawOutbox> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
        row.get(15)?,
        row.get(16)?,
        row.get(17)?,
        row.get(18)?,
    ))
}

fn insert_binding(conn: &Connection, row: &ChannelBindingRow) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO channel_bindings \
         (binding_id, channel_id, bot_id, target_kind, target_id, label, status, \
          memory_injection, tool_profile, shared_root, paired_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            row.binding_id.to_string(),
            row.channel_id.as_str(),
            row.bot_id.as_str(),
            row.target_kind.as_str(),
            row.target_id.as_str(),
            row.label,
            status_str(row.status),
            row.memory_injection.as_str(),
            row.tool_profile.as_str(),
            row.shared_root,
            to_millis(row.paired_at),
            to_millis(row.updated_at),
        ],
    )
    .map_err(db_error)?;
    Ok(())
}

fn insert_outbox(conn: &Connection, row: &ChannelOutboxRow) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO channel_outbox \
         (part_id, channel_id, bot_id, target_kind, target_id, thread_id, turn_id, part_no, \
          body, plain_body, format, status, lane, attempts, next_attempt_at, \
          platform_message_id, reply_to, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
                 ?18, ?19)",
        params![
            row.part_id.to_string(),
            row.channel_id.as_str(),
            row.bot_id.as_str(),
            row.target_kind.as_str(),
            row.target_id.as_str(),
            thread_str(row.thread_id.as_ref()),
            row.turn_id.map(|id| id.to_string()),
            i64::from(row.part_no),
            row.body,
            row.plain_body,
            row.format.as_str(),
            row.status.as_str(),
            row.lane.as_str(),
            i64::from(row.attempts),
            opt_millis(row.next_attempt_at),
            row.platform_message_id,
            row.reply_to,
            to_millis(row.created_at),
            to_millis(row.updated_at),
        ],
    )
    .map_err(db_error)?;
    Ok(())
}

impl SqliteIndex {
    /// The binding for one target, or `None` when it is not admitted.
    pub fn channel_binding(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
        target_kind: TargetKind,
        target_id: &PeerId,
    ) -> Result<Option<ChannelBindingRow>, StorageError> {
        let conn = self.lock();
        let raw: Option<RawBinding> = conn
            .query_row(
                &format!(
                    "SELECT {BINDING_COLUMNS} FROM channel_bindings \
                     WHERE channel_id = ?1 AND bot_id = ?2 AND target_kind = ?3 AND target_id = ?4"
                ),
                params![
                    channel_id.as_str(),
                    bot_id.as_str(),
                    target_kind.as_str(),
                    target_id.as_str()
                ],
                raw_binding,
            )
            .optional()
            .map_err(db_error)?;
        raw.map(decode_binding).transpose()
    }

    /// The binding with `binding_id`, or `None`.
    pub fn channel_binding_by_id(
        &self,
        binding_id: BindingId,
    ) -> Result<Option<ChannelBindingRow>, StorageError> {
        let conn = self.lock();
        let raw: Option<RawBinding> = conn
            .query_row(
                &format!("SELECT {BINDING_COLUMNS} FROM channel_bindings WHERE binding_id = ?1"),
                params![binding_id.to_string()],
                raw_binding,
            )
            .optional()
            .map_err(db_error)?;
        raw.map(decode_binding).transpose()
    }

    /// Insert one binding. A second row for the same target is a database
    /// error.
    pub fn channel_insert_binding(&self, row: &ChannelBindingRow) -> Result<(), StorageError> {
        let conn = self.lock();
        insert_binding(&conn, row)
    }

    /// One page of bindings, optionally filtered by channel and bot.
    ///
    /// Rows are ordered by `binding_id`, and `after` is an exclusive cursor. A
    /// non-positive `limit` returns no rows.
    pub fn channel_list_bindings(
        &self,
        channel_id: Option<&ChannelId>,
        bot_id: Option<&BotId>,
        after: Option<BindingId>,
        limit: u32,
    ) -> Result<Vec<ChannelBindingRow>, StorageError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut sql = format!("SELECT {BINDING_COLUMNS} FROM channel_bindings WHERE 1 = 1");
        let mut values: Vec<Value> = Vec::new();
        if let Some(channel_id) = channel_id {
            values.push(Value::Text(channel_id.to_string()));
            sql.push_str(&format!(" AND channel_id = ?{}", values.len()));
        }
        if let Some(bot_id) = bot_id {
            values.push(Value::Text(bot_id.to_string()));
            sql.push_str(&format!(" AND bot_id = ?{}", values.len()));
        }
        if let Some(after) = after {
            values.push(Value::Text(after.to_string()));
            sql.push_str(&format!(" AND binding_id > ?{}", values.len()));
        }
        values.push(Value::Integer(i64::from(limit)));
        sql.push_str(&format!(" ORDER BY binding_id LIMIT ?{}", values.len()));

        let conn = self.lock();
        let mut statement = conn.prepare(&sql).map_err(db_error)?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), raw_binding)
            .map_err(db_error)?;
        let mut bindings = Vec::new();
        for row in rows {
            bindings.push(decode_binding(row.map_err(db_error)?)?);
        }
        Ok(bindings)
    }

    /// Every binding of one bot, ordered by kind and target.
    pub fn channel_bindings_for_bot(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
    ) -> Result<Vec<ChannelBindingRow>, StorageError> {
        self.channel_bindings_matching(
            &format!(
                "SELECT {BINDING_COLUMNS} FROM channel_bindings \
                 WHERE channel_id = ?1 AND bot_id = ?2 ORDER BY target_kind, target_id"
            ),
            params![channel_id.as_str(), bot_id.as_str()],
        )
    }

    /// Every direct binding of one bot, ordered by target.
    pub fn channel_direct_bindings(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
    ) -> Result<Vec<ChannelBindingRow>, StorageError> {
        self.channel_bindings_matching(
            &format!(
                "SELECT {BINDING_COLUMNS} FROM channel_bindings \
                 WHERE channel_id = ?1 AND bot_id = ?2 AND target_kind = 'direct' \
                 ORDER BY target_id"
            ),
            params![channel_id.as_str(), bot_id.as_str()],
        )
    }

    fn channel_bindings_matching(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Result<Vec<ChannelBindingRow>, StorageError> {
        let conn = self.lock();
        let mut statement = conn.prepare(sql).map_err(db_error)?;
        let rows = statement.query_map(params, raw_binding).map_err(db_error)?;
        let mut bindings = Vec::new();
        for row in rows {
            bindings.push(decode_binding(row.map_err(db_error)?)?);
        }
        Ok(bindings)
    }

    /// Change one binding's status.
    pub fn channel_set_binding_status(
        &self,
        binding_id: BindingId,
        status: BindingStatus,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE channel_bindings SET status = ?2, updated_at = ?3 WHERE binding_id = ?1",
            params![binding_id.to_string(), status_str(status), to_millis(now)],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Change one binding's memory-injection switch.
    pub fn channel_set_binding_memory(
        &self,
        binding_id: BindingId,
        injection: MemoryInjection,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE channel_bindings SET memory_injection = ?2, updated_at = ?3 \
             WHERE binding_id = ?1",
            params![binding_id.to_string(), injection.as_str(), to_millis(now)],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Change one binding's tool posture and shared directory.
    pub fn channel_set_binding_tools(
        &self,
        binding_id: BindingId,
        profile: GroupToolProfile,
        shared_root: Option<&str>,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE channel_bindings SET tool_profile = ?2, shared_root = ?3, updated_at = ?4 \
             WHERE binding_id = ?1",
            params![
                binding_id.to_string(),
                profile.as_str(),
                shared_root,
                to_millis(now)
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Insert one pending join.
    pub fn channel_insert_pairing(&self, row: &ChannelPairingRow) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO channel_pairing \
             (pending_id, channel_id, bot_id, target_kind, target_id, code_hash, requester_id, \
              requester_label, label, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                row.pending_id.to_string(),
                row.channel_id.as_str(),
                row.bot_id.as_str(),
                row.target_kind.as_str(),
                row.target_id.as_str(),
                row.code_hash,
                row.requester_id.as_str(),
                row.requester_label,
                row.label,
                to_millis(row.created_at),
                to_millis(row.expires_at),
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Every pairing, oldest first, optionally filtered.
    pub fn channel_pairings(
        &self,
        channel_id: Option<&ChannelId>,
        bot_id: Option<&BotId>,
    ) -> Result<Vec<ChannelPairingRow>, StorageError> {
        let mut sql = format!("SELECT {PAIRING_COLUMNS} FROM channel_pairing WHERE 1 = 1");
        let mut values: Vec<Value> = Vec::new();
        if let Some(channel_id) = channel_id {
            values.push(Value::Text(channel_id.to_string()));
            sql.push_str(&format!(" AND channel_id = ?{}", values.len()));
        }
        if let Some(bot_id) = bot_id {
            values.push(Value::Text(bot_id.to_string()));
            sql.push_str(&format!(" AND bot_id = ?{}", values.len()));
        }
        sql.push_str(" ORDER BY created_at, pending_id");

        let conn = self.lock();
        let mut statement = conn.prepare(&sql).map_err(db_error)?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), raw_pairing)
            .map_err(db_error)?;
        let mut pairings = Vec::new();
        for row in rows {
            pairings.push(decode_pairing(row.map_err(db_error)?)?);
        }
        Ok(pairings)
    }

    /// The pairing with this hash for one bot, or `None`.
    pub fn channel_pairing_by_hash(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
        code_hash: &str,
    ) -> Result<Option<ChannelPairingRow>, StorageError> {
        let conn = self.lock();
        let raw: Option<RawPairing> = conn
            .query_row(
                &format!(
                    "SELECT {PAIRING_COLUMNS} FROM channel_pairing \
                     WHERE channel_id = ?1 AND bot_id = ?2 AND code_hash = ?3"
                ),
                params![channel_id.as_str(), bot_id.as_str(), code_hash],
                raw_pairing,
            )
            .optional()
            .map_err(db_error)?;
        raw.map(decode_pairing).transpose()
    }

    /// One pairing by its pending id, or `None`.
    pub fn channel_pairing_by_id(
        &self,
        pending_id: PairingId,
    ) -> Result<Option<ChannelPairingRow>, StorageError> {
        let conn = self.lock();
        let raw: Option<RawPairing> = conn
            .query_row(
                &format!("SELECT {PAIRING_COLUMNS} FROM channel_pairing WHERE pending_id = ?1"),
                params![pending_id.to_string()],
                raw_pairing,
            )
            .optional()
            .map_err(db_error)?;
        raw.map(decode_pairing).transpose()
    }

    /// Delete one pending join by id, returning whether a row existed.
    pub fn channel_delete_pairing_by_id(
        &self,
        pending_id: PairingId,
    ) -> Result<bool, StorageError> {
        let conn = self.lock();
        let deleted = conn
            .execute(
                "DELETE FROM channel_pairing WHERE pending_id = ?1",
                params![pending_id.to_string()],
            )
            .map_err(db_error)?;
        Ok(deleted > 0)
    }

    /// Refresh the lifetime of one pending join.
    pub fn channel_refresh_pairing(
        &self,
        pending_id: PairingId,
        created_at: Timestamp,
        expires_at: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE channel_pairing SET created_at = ?2, expires_at = ?3 WHERE pending_id = ?1",
            params![
                pending_id.to_string(),
                to_millis(created_at),
                to_millis(expires_at)
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Refresh the code-less group pending for `row`'s target, or insert it
    /// when none exists, in one transaction.
    ///
    /// The match key is `(channel_id, bot_id, target_kind, target_id)` with
    /// `code_hash IS NULL`, so a Direct row that happens to share the target id
    /// is never touched. A refresh updates the lifetime and the requester and
    /// label facts as well, so the row always names the latest mention. The
    /// whole check-then-write runs under the writer lock inside a transaction:
    /// two concurrent mentions of one group produce exactly one row.
    ///
    /// # Errors
    ///
    /// Returns a storage error when the statement or the commit fails, or when
    /// the stored id cannot be parsed.
    pub fn channel_upsert_group_pairing(
        &self,
        row: &ChannelPairingRow,
    ) -> Result<PairingId, StorageError> {
        let conn = self.lock();
        let tx = conn.unchecked_transaction().map_err(db_error)?;
        let updated = tx
            .execute(
                "UPDATE channel_pairing \
                 SET created_at = ?5, expires_at = ?6, requester_id = ?7, \
                     requester_label = ?8, label = ?9 \
                 WHERE channel_id = ?1 AND bot_id = ?2 AND target_kind = ?3 \
                   AND target_id = ?4 AND code_hash IS NULL",
                params![
                    row.channel_id.as_str(),
                    row.bot_id.as_str(),
                    row.target_kind.as_str(),
                    row.target_id.as_str(),
                    to_millis(row.created_at),
                    to_millis(row.expires_at),
                    row.requester_id.as_str(),
                    row.requester_label,
                    row.label,
                ],
            )
            .map_err(db_error)?;
        let pending_id = if updated > 0 {
            tx.query_row(
                "SELECT pending_id FROM channel_pairing \
                 WHERE channel_id = ?1 AND bot_id = ?2 AND target_kind = ?3 \
                   AND target_id = ?4 AND code_hash IS NULL",
                params![
                    row.channel_id.as_str(),
                    row.bot_id.as_str(),
                    row.target_kind.as_str(),
                    row.target_id.as_str(),
                ],
                |value| value.get::<_, String>(0),
            )
            .map_err(db_error)?
        } else {
            tx.execute(
                "INSERT INTO channel_pairing \
                 (pending_id, channel_id, bot_id, target_kind, target_id, code_hash, \
                  requester_id, requester_label, label, created_at, expires_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9, ?10)",
                params![
                    row.pending_id.to_string(),
                    row.channel_id.as_str(),
                    row.bot_id.as_str(),
                    row.target_kind.as_str(),
                    row.target_id.as_str(),
                    row.requester_id.as_str(),
                    row.requester_label,
                    row.label,
                    to_millis(row.created_at),
                    to_millis(row.expires_at),
                ],
            )
            .map_err(db_error)?;
            row.pending_id.to_string()
        };
        tx.commit().map_err(db_error)?;
        PairingId::parse(&pending_id).map_err(|error| id_error("channel_pairing.pending_id", error))
    }

    /// Keep only the newest `keep` pending codes of one bot.
    ///
    /// Group pendings carry no code and are pruned by their own cap, so this
    /// statement never touches them.
    pub fn channel_prune_pairings(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
        keep: u32,
    ) -> Result<u64, StorageError> {
        let conn = self.lock();
        let deleted = conn
            .execute(
                "DELETE FROM channel_pairing \
                 WHERE channel_id = ?1 AND bot_id = ?2 AND code_hash IS NOT NULL \
                   AND pending_id NOT IN (\
                     SELECT pending_id FROM channel_pairing \
                     WHERE channel_id = ?1 AND bot_id = ?2 AND code_hash IS NOT NULL \
                     ORDER BY created_at DESC, pending_id DESC LIMIT ?3)",
                params![channel_id.as_str(), bot_id.as_str(), i64::from(keep)],
            )
            .map_err(db_error)?;
        count_to_u64(deleted as i64)
    }

    /// The conversation addressed by `key`, or `None`.
    pub fn channel_conversation(
        &self,
        key: &ConversationKey,
    ) -> Result<Option<ChannelConversationRow>, StorageError> {
        let conn = self.lock();
        let raw: Option<RawConversation> = conn
            .query_row(
                &format!(
                    "SELECT {CONVERSATION_COLUMNS} FROM channel_conversations \
                     WHERE channel_id = ?1 AND bot_id = ?2 AND target_kind = ?3 \
                       AND target_id = ?4 AND thread_id = ?5"
                ),
                params![
                    key.channel_id.as_str(),
                    key.bot_id.as_str(),
                    key.target_kind.as_str(),
                    key.target_id.as_str(),
                    thread_str(key.thread_id.as_ref())
                ],
                raw_conversation,
            )
            .optional()
            .map_err(db_error)?;
        raw.map(decode_conversation).transpose()
    }

    /// The conversation mapped to one Session, or `None`.
    pub fn channel_conversation_by_session(
        &self,
        session_id: SessionId,
    ) -> Result<Option<ChannelConversationRow>, StorageError> {
        let conn = self.lock();
        let raw: Option<RawConversation> = conn
            .query_row(
                &format!(
                    "SELECT {CONVERSATION_COLUMNS} FROM channel_conversations \
                     WHERE session_id = ?1 ORDER BY updated_at DESC LIMIT 1"
                ),
                params![session_id.to_string()],
                raw_conversation,
            )
            .optional()
            .map_err(db_error)?;
        raw.map(decode_conversation).transpose()
    }

    /// Every conversation row one channel has with one target, any bot,
    /// newest first.
    pub fn channel_conversations_for_target(
        &self,
        channel_id: &ChannelId,
        target_id: &PeerId,
    ) -> Result<Vec<ChannelConversationRow>, StorageError> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(&format!(
                "SELECT {CONVERSATION_COLUMNS} FROM channel_conversations \
                 WHERE channel_id = ?1 AND target_id = ?2 \
                 ORDER BY updated_at DESC, bot_id"
            ))
            .map_err(db_error)?;
        let rows = statement
            .query_map(
                params![channel_id.as_str(), target_id.as_str()],
                raw_conversation,
            )
            .map_err(db_error)?;
        let mut conversations = Vec::new();
        for row in rows {
            conversations.push(decode_conversation(row.map_err(db_error)?)?);
        }
        Ok(conversations)
    }

    /// Insert or replace the Session mapping of one conversation.
    ///
    /// The conflict key is all five conversation columns: `thread_id` is part
    /// of the identity, so two topics never share a row.
    pub fn channel_upsert_conversation(
        &self,
        row: &ChannelConversationRow,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO channel_conversations \
             (channel_id, bot_id, target_kind, target_id, thread_id, binding_id, session_id, \
              last_turn_id, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT(channel_id, bot_id, target_kind, target_id, thread_id) DO UPDATE SET \
                 binding_id = excluded.binding_id, \
                 session_id = excluded.session_id, \
                 last_turn_id = excluded.last_turn_id, \
                 updated_at = excluded.updated_at",
            params![
                row.channel_id.as_str(),
                row.bot_id.as_str(),
                row.target_kind.as_str(),
                row.target_id.as_str(),
                thread_str(row.thread_id.as_ref()),
                row.binding_id.to_string(),
                row.session_id.to_string(),
                row.last_turn_id.map(|id| id.to_string()),
                to_millis(row.updated_at),
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Every conversation of one bot, ordered by target and thread.
    pub fn channel_conversations_for_bot(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
    ) -> Result<Vec<ChannelConversationRow>, StorageError> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(&format!(
                "SELECT {CONVERSATION_COLUMNS} FROM channel_conversations \
                 WHERE channel_id = ?1 AND bot_id = ?2 \
                 ORDER BY target_kind, target_id, thread_id"
            ))
            .map_err(db_error)?;
        let rows = statement
            .query_map(
                params![channel_id.as_str(), bot_id.as_str()],
                raw_conversation,
            )
            .map_err(db_error)?;
        let mut conversations = Vec::new();
        for row in rows {
            conversations.push(decode_conversation(row.map_err(db_error)?)?);
        }
        Ok(conversations)
    }

    /// The newest inbound row handled by `session`, or `None`.
    pub fn channel_last_inbound(
        &self,
        session: SessionId,
    ) -> Result<Option<ChannelInboundRow>, StorageError> {
        let conn = self.lock();
        let raw: Option<RawInbound> = conn
            .query_row(
                &format!(
                    "SELECT {INBOUND_COLUMNS} FROM channel_inbound \
                     WHERE session_id = ?1 ORDER BY received_at DESC, rowid DESC LIMIT 1"
                ),
                params![session.to_string()],
                raw_inbound,
            )
            .optional()
            .map_err(db_error)?;
        raw.map(decode_inbound).transpose()
    }

    /// Insert one inbound row. Returns `false` when the dedup key already
    /// exists, without touching the stored row.
    pub fn channel_inbound_insert(&self, row: &ChannelInboundRow) -> Result<bool, StorageError> {
        let conn = self.lock();
        let inserted = conn
            .execute(
                "INSERT INTO channel_inbound \
                 (channel_id, bot_id, external_id, sender_id, target_kind, target_id, thread_id, \
                  platform_message_id, session_id, received_at, outcome) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                 ON CONFLICT(channel_id, bot_id, external_id) DO NOTHING",
                params![
                    row.channel_id.as_str(),
                    row.bot_id.as_str(),
                    row.external_id,
                    row.sender_id.as_str(),
                    row.target_kind.as_str(),
                    row.target_id.as_str(),
                    thread_str(row.thread_id.as_ref()),
                    row.platform_message_id,
                    row.session_id.map(|id| id.to_string()),
                    to_millis(row.received_at),
                    row.outcome.as_str(),
                ],
            )
            .map_err(db_error)?;
        Ok(inserted > 0)
    }

    /// Record the decision taken for one inbound event.
    pub fn channel_inbound_set_outcome(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
        external_id: &str,
        outcome: InboundOutcome,
        session_id: Option<SessionId>,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE channel_inbound SET outcome = ?4, session_id = ?5 \
             WHERE channel_id = ?1 AND bot_id = ?2 AND external_id = ?3",
            params![
                channel_id.as_str(),
                bot_id.as_str(),
                external_id,
                outcome.as_str(),
                session_id.map(|id| id.to_string()),
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Delete inbound rows received more than 24 hours before `now`, then cap
    /// one channel at `max_rows` by deleting the oldest received rows. Returns
    /// the deleted count.
    pub fn channel_inbound_prune(
        &self,
        channel_id: &ChannelId,
        now: Timestamp,
        max_rows: u32,
    ) -> Result<u64, StorageError> {
        let cutoff = now.as_millis() - INBOUND_RETENTION_MS;
        let conn = self.lock();
        let tx = conn.unchecked_transaction().map_err(db_error)?;
        let expired = tx
            .execute(
                "DELETE FROM channel_inbound WHERE channel_id = ?1 AND received_at < ?2",
                params![channel_id.as_str(), cutoff],
            )
            .map_err(db_error)?;
        let over_cap = tx
            .execute(
                "DELETE FROM channel_inbound \
                 WHERE channel_id = ?1 AND rowid NOT IN (\
                     SELECT rowid FROM channel_inbound WHERE channel_id = ?1 \
                     ORDER BY received_at DESC, rowid DESC LIMIT ?2)",
                params![channel_id.as_str(), i64::from(max_rows)],
            )
            .map_err(db_error)?;
        tx.commit().map_err(db_error)?;
        count_to_u64((expired + over_cap) as i64)
    }

    /// Insert every outbox part in one transaction.
    pub fn channel_outbox_insert_all(&self, rows: &[ChannelOutboxRow]) -> Result<(), StorageError> {
        let conn = self.lock();
        let tx = conn.unchecked_transaction().map_err(db_error)?;
        for row in rows {
            insert_outbox(&tx, row)?;
        }
        tx.commit().map_err(db_error)
    }

    /// Claim one due outbox row for `(channel, bot)`.
    ///
    /// An interactive row always wins. A background row is only eligible when
    /// `background_in_flight < backgrounds_allowed`. Within one turn only the
    /// earliest non-terminal part is eligible: a later part waits while an
    /// earlier part of the same `(peer, turn)` is still pending or in flight,
    /// which serializes the turn without relying on `ORDER BY` or throttling.
    /// Parts with no turn id never block each other. The claim runs under
    /// `BEGIN IMMEDIATE`, sets `status = 'attempting'`, increments `attempts`,
    /// and returns the claimed row.
    pub fn channel_outbox_claim(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
        now: Timestamp,
        background_in_flight: u32,
        backgrounds_allowed: u32,
    ) -> Result<Option<ChannelOutboxRow>, StorageError> {
        let conn = self.lock();
        // The RAII guard rolls back on every early return; `commit` is the only
        // path that makes the claim durable.
        let tx =
            Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).map_err(db_error)?;
        let select = format!(
            "SELECT {OUTBOX_COLUMNS} FROM channel_outbox AS o \
             WHERE o.channel_id = ?1 AND o.bot_id = ?2 AND o.status = 'pending' \
               AND (o.next_attempt_at IS NULL OR o.next_attempt_at <= ?3) \
               AND o.lane = ?4 \
               AND NOT EXISTS (\
                   SELECT 1 FROM channel_outbox AS p \
                    WHERE p.channel_id = o.channel_id AND p.bot_id = o.bot_id \
                      AND p.target_kind = o.target_kind \
                      AND p.target_id = o.target_id AND p.thread_id IS o.thread_id \
                      AND p.turn_id = o.turn_id \
                      AND p.part_no < o.part_no \
                      AND p.status IN ('pending', 'attempting')) \
             ORDER BY o.created_at, o.turn_id, o.part_no, o.rowid LIMIT 1"
        );
        let claim = |lane: &str| -> Result<Option<ChannelOutboxRow>, StorageError> {
            let raw: Option<RawOutbox> = tx
                .query_row(
                    &select,
                    params![channel_id.as_str(), bot_id.as_str(), to_millis(now), lane],
                    raw_outbox,
                )
                .optional()
                .map_err(db_error)?;
            let Some(raw) = raw else {
                return Ok(None);
            };
            let mut row = decode_outbox(raw)?;
            tx.execute(
                "UPDATE channel_outbox SET status = 'attempting', \
                 attempts = attempts + 1, updated_at = ?2 WHERE part_id = ?1",
                params![row.part_id.to_string(), to_millis(now)],
            )
            .map_err(db_error)?;
            row.status = OutboundStatus::Attempting;
            row.attempts = row.attempts.saturating_add(1);
            row.updated_at = now;
            Ok(Some(row))
        };

        let claimed = match claim(OutboundLane::Interactive.as_str())? {
            Some(row) => Some(row),
            None if background_in_flight < backgrounds_allowed => {
                claim(OutboundLane::Background.as_str())?
            }
            None => None,
        };
        tx.commit().map_err(db_error)?;
        Ok(claimed)
    }

    /// Whether a turn still has a pending or attempting outbox part.
    ///
    /// Recovery prefixes carry the same turn id and therefore also keep the
    /// acknowledgement receipt alive. This query never changes stored rows.
    pub fn channel_outbox_turn_has_unfinished(
        &self,
        turn_id: TurnId,
    ) -> Result<bool, StorageError> {
        self.lock()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM channel_outbox \
                  WHERE turn_id = ?1 AND status IN (?2, ?3))",
                params![
                    turn_id.to_string(),
                    OutboundStatus::Pending.as_str(),
                    OutboundStatus::Attempting.as_str(),
                ],
                |row| row.get(0),
            )
            .map_err(db_error)
    }

    /// The earliest future time a pending part of this bot may be claimed.
    ///
    /// `None` means no pending part is scheduled ahead. A row that is past due
    /// but blocked by the ordering predicate is not reported: its blocker
    /// decides when it can move, and the caller's tick covers that case.
    pub fn channel_outbox_next_due(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
        now: Timestamp,
    ) -> Result<Option<Timestamp>, StorageError> {
        let conn = self.lock();
        let due: Option<i64> = conn
            .query_row(
                "SELECT MIN(next_attempt_at) FROM channel_outbox \
                 WHERE channel_id = ?1 AND bot_id = ?2 AND status = 'pending' \
                   AND next_attempt_at IS NOT NULL AND next_attempt_at > ?3",
                params![channel_id.as_str(), bot_id.as_str(), to_millis(now)],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        Ok(due.map(Timestamp::from_millis))
    }

    /// Mark one part delivered with its platform message id.
    pub fn channel_outbox_delivered(
        &self,
        part_id: PartId,
        platform_message_id: &str,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE channel_outbox \
             SET status = 'delivered', platform_message_id = ?2, updated_at = ?3 \
             WHERE part_id = ?1",
            params![part_id.to_string(), platform_message_id, to_millis(now)],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Mark one part permanently failed.
    pub fn channel_outbox_failed(
        &self,
        part_id: PartId,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        self.set_outbox_status(part_id, OutboundStatus::Failed, now)
    }

    /// Return one part to `pending` with a new earliest attempt time.
    pub fn channel_outbox_retry(
        &self,
        part_id: PartId,
        next_attempt_at: Timestamp,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE channel_outbox SET status = 'pending', next_attempt_at = ?2, \
             updated_at = ?3 WHERE part_id = ?1",
            params![
                part_id.to_string(),
                to_millis(next_attempt_at),
                to_millis(now)
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Abandon one part after the retry budget or retention window.
    pub fn channel_outbox_abandon(
        &self,
        part_id: PartId,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        self.set_outbox_status(part_id, OutboundStatus::Abandoned, now)
    }

    /// Replace one part's body with `body`, make it plain, and requeue it now.
    ///
    /// The attempt counter is kept: the caller uses it to detect a second
    /// failure of the replacement body and abandon the part.
    pub fn channel_outbox_replace_body(
        &self,
        part_id: PartId,
        body: &str,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE channel_outbox SET body = ?2, plain_body = NULL, format = 'plain', \
             status = 'pending', next_attempt_at = NULL, updated_at = ?3 WHERE part_id = ?1",
            params![part_id.to_string(), body, to_millis(now)],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Clear the reply anchor of one part and return it to `pending`.
    ///
    /// The outbox uses this when the platform reports the reply target is
    /// gone: the part is resent once as a new message, and a second
    /// `NotFound` has no anchor left to clear, so it becomes terminal.
    pub fn channel_outbox_clear_reply(
        &self,
        part_id: PartId,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE channel_outbox SET status = 'pending', reply_to = NULL, \
             next_attempt_at = NULL, updated_at = ?2 WHERE part_id = ?1",
            params![part_id.to_string(), to_millis(now)],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Replace a card part with its plain-text fallback and requeue it.
    ///
    /// The retry budget restarts because this is the first plain attempt, and
    /// `plain_body` is cleared so a second bad-format reply cannot loop.
    pub fn channel_outbox_plain_fallback(
        &self,
        part_id: PartId,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE channel_outbox SET format = 'plain', status = 'pending', attempts = 0, \
             next_attempt_at = NULL, body = COALESCE(plain_body, body), plain_body = NULL, \
             updated_at = ?2 WHERE part_id = ?1",
            params![part_id.to_string(), to_millis(now)],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// The number of parts of one bot that have not reached a terminal state.
    pub fn channel_outbox_pending_count(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
    ) -> Result<u64, StorageError> {
        let conn = self.lock();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM channel_outbox \
                 WHERE channel_id = ?1 AND bot_id = ?2 \
                   AND status IN ('pending', 'attempting')",
                params![channel_id.as_str(), bot_id.as_str()],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        count_to_u64(count)
    }

    /// Recover every `attempting` row after a restart.
    ///
    /// For each turn that had an in-flight part, one `part_no = 0` prefix row is
    /// inserted (once) before its parts are sent again. Returns how many rows
    /// were flipped back to `pending`.
    pub fn channel_outbox_recover_attempting(&self, now: Timestamp) -> Result<u64, StorageError> {
        let conn = self.lock();
        let tx = conn.unchecked_transaction().map_err(db_error)?;
        let groups: Vec<RecoveryGroup> = {
            let mut statement = tx
                .prepare(
                    "SELECT o.channel_id, o.bot_id, o.target_kind, o.target_id, o.thread_id, \
                            o.turn_id, \
                         (SELECT MIN(p.created_at) FROM channel_outbox p \
                          WHERE p.channel_id = o.channel_id AND p.bot_id = o.bot_id \
                            AND p.target_kind = o.target_kind \
                            AND p.target_id = o.target_id AND p.thread_id = o.thread_id \
                            AND p.turn_id = o.turn_id AND p.status = 'attempting'), \
                         o.reply_to \
                     FROM channel_outbox o \
                     WHERE o.status = 'attempting' AND o.turn_id IS NOT NULL \
                       AND o.rowid = (SELECT MIN(p.rowid) FROM channel_outbox p \
                                      WHERE p.channel_id = o.channel_id \
                                        AND p.bot_id = o.bot_id \
                                        AND p.target_kind = o.target_kind \
                                        AND p.target_id = o.target_id \
                                        AND p.thread_id = o.thread_id \
                                        AND p.turn_id = o.turn_id \
                                        AND p.status = 'attempting') \
                     ORDER BY o.channel_id, o.bot_id, o.target_kind, o.target_id, \
                              o.thread_id, o.turn_id",
                )
                .map_err(db_error)?;
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                })
                .map_err(db_error)?;
            let mut groups = Vec::new();
            for row in rows {
                groups.push(row.map_err(db_error)?);
            }
            groups
        };

        for (
            channel_id,
            bot_id,
            target_kind,
            target_id,
            thread_id,
            turn_text,
            earliest_created_at,
            reply_to,
        ) in groups
        {
            let exists: bool = tx
                .query_row(
                    "SELECT 1 FROM channel_outbox \
                     WHERE channel_id = ?1 AND bot_id = ?2 AND target_kind = ?3 \
                       AND target_id = ?4 AND thread_id = ?5 AND turn_id = ?6 AND part_no = 0",
                    params![
                        channel_id,
                        bot_id,
                        target_kind,
                        target_id,
                        thread_id,
                        turn_text
                    ],
                    |_| Ok(()),
                )
                .optional()
                .map_err(db_error)?
                .is_some();
            if exists {
                continue;
            }
            let row = ChannelOutboxRow {
                part_id: PartId::new(),
                channel_id: ChannelId::parse(&channel_id)
                    .map_err(|error| id_error("channel_outbox.channel_id", error))?,
                bot_id: BotId::parse(&bot_id)
                    .map_err(|error| id_error("channel_outbox.bot_id", error))?,
                target_kind: parse_target_kind("channel_outbox.target_kind", &target_kind)?,
                target_id: PeerId::parse(&target_id)
                    .map_err(|error| id_error("channel_outbox.target_id", error))?,
                thread_id: thread_of(&thread_id),
                turn_id: Some(
                    TurnId::parse(&turn_text)
                        .map_err(|error| id_error("channel_outbox.turn_id", error))?,
                ),
                part_no: 0,
                body: ATTEMPTING_RECOVERY_PREFIX.to_string(),
                plain_body: None,
                format: OutboundFormat::Plain,
                status: OutboundStatus::Pending,
                lane: OutboundLane::Interactive,
                attempts: 0,
                next_attempt_at: None,
                platform_message_id: None,
                reply_to,
                created_at: from_millis(earliest_created_at),
                updated_at: now,
            };
            insert_outbox(&tx, &row)?;
        }

        // A replayed part is due as soon as its recovery prefix is delivered:
        // its pre-crash schedule is stale, and the prefix already spaces the
        // resend.
        let flipped = tx
            .execute(
                "UPDATE channel_outbox SET status = 'pending', next_attempt_at = NULL, \
                 updated_at = ?1 WHERE status = 'attempting'",
                params![to_millis(now)],
            )
            .map_err(db_error)?;
        tx.commit().map_err(db_error)?;
        count_to_u64(flipped as i64)
    }

    /// Delete terminal outbox rows last updated more than seven days before
    /// `now`, then cap the table at `max_rows` by deleting the oldest terminal
    /// rows first.
    pub fn channel_outbox_prune(&self, now: Timestamp, max_rows: u32) -> Result<u64, StorageError> {
        let cutoff = now.as_millis() - OUTBOX_RETENTION_MS;
        let conn = self.lock();
        let tx = conn.unchecked_transaction().map_err(db_error)?;
        let expired = tx
            .execute(
                "DELETE FROM channel_outbox \
                 WHERE status IN ('delivered', 'failed', 'abandoned') AND updated_at < ?1",
                params![cutoff],
            )
            .map_err(db_error)?;
        let total: i64 = tx
            .query_row("SELECT COUNT(*) FROM channel_outbox", [], |row| row.get(0))
            .map_err(db_error)?;
        let excess = total - i64::from(max_rows);
        let over_cap = if excess > 0 {
            tx.execute(
                "DELETE FROM channel_outbox WHERE part_id IN (\
                     SELECT part_id FROM channel_outbox \
                     WHERE status IN ('delivered', 'failed', 'abandoned') \
                     ORDER BY created_at, rowid LIMIT ?1)",
                params![excess],
            )
            .map_err(db_error)?
        } else {
            0
        };
        tx.commit().map_err(db_error)?;
        count_to_u64((expired + over_cap) as i64)
    }

    fn set_outbox_status(
        &self,
        part_id: PartId,
        status: OutboundStatus,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE channel_outbox SET status = ?2, updated_at = ?3 WHERE part_id = ?1",
            params![part_id.to_string(), status.as_str(), to_millis(now)],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// The listener state of one bot, or `None`.
    pub fn channel_state(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
    ) -> Result<Option<ChannelStateRow>, StorageError> {
        let conn = self.lock();
        let raw: Option<RawState> = conn
            .query_row(
                &format!(
                    "SELECT {STATE_COLUMNS} FROM channel_state \
                     WHERE channel_id = ?1 AND bot_id = ?2"
                ),
                params![channel_id.as_str(), bot_id.as_str()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                        row.get(9)?,
                        row.get(10)?,
                        row.get(11)?,
                    ))
                },
            )
            .optional()
            .map_err(db_error)?;
        raw.map(decode_state).transpose()
    }

    /// Every stored bot state, ordered by channel and bot.
    pub fn channel_list_states(&self) -> Result<Vec<ChannelStateRow>, StorageError> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(&format!(
                "SELECT {STATE_COLUMNS} FROM channel_state ORDER BY channel_id, bot_id"
            ))
            .map_err(db_error)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                    row.get(11)?,
                ))
            })
            .map_err(db_error)?;
        let mut states = Vec::new();
        for row in rows {
            states.push(decode_state(row.map_err(db_error)?)?);
        }
        Ok(states)
    }

    /// Insert or replace one bot's listener state.
    pub fn channel_upsert_state(&self, row: &ChannelStateRow) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO channel_state \
             (channel_id, bot_id, cursor, health, phase, degraded_reason, last_inbound_at, \
              last_outbound_at, reconnect_attempts, app_identity, agent_id, workspace_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
             ON CONFLICT(channel_id, bot_id) DO UPDATE SET \
                 cursor = excluded.cursor, \
                 health = excluded.health, \
                 phase = excluded.phase, \
                 degraded_reason = excluded.degraded_reason, \
                 last_inbound_at = excluded.last_inbound_at, \
                 last_outbound_at = excluded.last_outbound_at, \
                 reconnect_attempts = excluded.reconnect_attempts, \
                 app_identity = excluded.app_identity, \
                 agent_id = excluded.agent_id, \
                 workspace_id = excluded.workspace_id",
            params![
                row.channel_id.as_str(),
                row.bot_id.as_str(),
                row.cursor,
                health_str(row.health),
                row.phase.map(phase_str),
                row.degraded_reason,
                opt_millis(row.last_inbound_at),
                opt_millis(row.last_outbound_at),
                i64::from(row.reconnect_attempts),
                row.app_identity,
                row.agent_id.as_ref().map(std::string::ToString::to_string),
                row.workspace_id
                    .as_ref()
                    .map(std::string::ToString::to_string),
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Record that an inbound event reached this bot.
    pub fn channel_touch_inbound(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO channel_state (channel_id, bot_id, health, last_inbound_at) \
             VALUES (?1, ?2, 'unknown', ?3) \
             ON CONFLICT(channel_id, bot_id) DO UPDATE SET last_inbound_at = excluded.last_inbound_at",
            params![channel_id.as_str(), bot_id.as_str(), to_millis(now)],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Record that an outbound part was delivered by this bot.
    pub fn channel_touch_outbound(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO channel_state (channel_id, bot_id, health, last_outbound_at) \
             VALUES (?1, ?2, 'unknown', ?3) \
             ON CONFLICT(channel_id, bot_id) DO UPDATE SET \
                 last_outbound_at = excluded.last_outbound_at",
            params![channel_id.as_str(), bot_id.as_str(), to_millis(now)],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Insert or replace one reaction receipt.
    pub fn channel_reaction_insert(&self, row: &ChannelReactionRow) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO channel_reactions \
             (channel_id, bot_id, platform_message_id, reaction_id, emoji, turn_id, created_at, \
              removed_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT(channel_id, bot_id, platform_message_id) DO UPDATE SET \
                 reaction_id = excluded.reaction_id, \
                 emoji = excluded.emoji, \
                 turn_id = excluded.turn_id, \
                 created_at = excluded.created_at, \
                 removed_at = excluded.removed_at",
            params![
                row.channel_id.as_str(),
                row.bot_id.as_str(),
                row.platform_message_id,
                row.reaction_id,
                row.emoji,
                row.turn_id.map(|id| id.to_string()),
                to_millis(row.created_at),
                opt_millis(row.removed_at),
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Every receipt recorded for one turn.
    pub fn channel_reactions_for_turn(
        &self,
        turn_id: TurnId,
    ) -> Result<Vec<ChannelReactionRow>, StorageError> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT channel_id, bot_id, platform_message_id, reaction_id, emoji, turn_id, \
                 created_at, removed_at FROM channel_reactions WHERE turn_id = ?1 \
                 ORDER BY created_at, platform_message_id",
            )
            .map_err(db_error)?;
        let rows = statement
            .query_map(params![turn_id.to_string()], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            })
            .map_err(db_error)?;
        let mut reactions = Vec::new();
        for row in rows {
            reactions.push(decode_reaction(row.map_err(db_error)?)?);
        }
        Ok(reactions)
    }

    /// Every still-present receipt with a platform id that is older than
    /// `before`, for the sweep.
    ///
    /// A row whose add never returned a `reaction_id` has nothing to withdraw
    /// and is therefore never stale.
    pub fn channel_reactions_stale(
        &self,
        before: Timestamp,
    ) -> Result<Vec<ChannelReactionRow>, StorageError> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(
                "SELECT channel_id, bot_id, platform_message_id, reaction_id, emoji, turn_id, \
                 created_at, removed_at FROM channel_reactions \
                 WHERE removed_at IS NULL AND reaction_id IS NOT NULL AND created_at < ?1 \
                 ORDER BY created_at, platform_message_id",
            )
            .map_err(db_error)?;
        let rows = statement
            .query_map(params![to_millis(before)], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                ))
            })
            .map_err(db_error)?;
        let mut reactions = Vec::new();
        for row in rows {
            reactions.push(decode_reaction(row.map_err(db_error)?)?);
        }
        Ok(reactions)
    }

    /// Mark one reaction receipt as removed.
    pub fn channel_reaction_removed(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
        platform_message_id: &str,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE channel_reactions SET removed_at = ?4 \
             WHERE channel_id = ?1 AND bot_id = ?2 AND platform_message_id = ?3",
            params![
                channel_id.as_str(),
                bot_id.as_str(),
                platform_message_id,
                to_millis(now)
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Whether one bot already has an outbox part carrying this platform
    /// message id.
    pub fn channel_outbox_has_message(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
        platform_message_id: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.lock();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM channel_outbox \
                 WHERE channel_id = ?1 AND bot_id = ?2 AND platform_message_id = ?3 LIMIT 1",
                params![channel_id.as_str(), bot_id.as_str(), platform_message_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_error)?;
        Ok(found.is_some())
    }

    /// Read the stored format and delivery id of one outbox part.
    ///
    /// Read-only: the row is never updated, and `None` means the part is gone.
    pub fn channel_outbox_part(
        &self,
        part_id: PartId,
    ) -> Result<Option<OutboxPartFacts>, StorageError> {
        let conn = self.lock();
        let raw: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT format, platform_message_id FROM channel_outbox WHERE part_id = ?1",
                params![part_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(db_error)?;
        raw.map(|(format, platform_message_id)| {
            Ok(OutboxPartFacts {
                format: OutboundFormat::parse(&format)?,
                platform_message_id,
            })
        })
        .transpose()
    }

    /// Insert one frozen scope row. The table is insert-only: a second row for
    /// the same Session is a constraint error and the first row is untouched.
    pub fn channel_insert_session_scope(
        &self,
        row: &ChannelSessionScopeRow,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO channel_session_scopes \
             (session_id, binding_id, target_kind, target_id, thread_id, tool_profile, \
              shared_root, frozen_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                row.session_id.to_string(),
                row.binding_id.to_string(),
                row.key.target_kind.as_str(),
                row.key.target_id.as_str(),
                thread_str(row.key.thread_id.as_ref()),
                row.tool_profile.as_str(),
                row.shared_root,
                to_millis(row.frozen_at),
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// The frozen scope of one Session, or `None`.
    pub fn channel_session_scope(
        &self,
        session_id: SessionId,
    ) -> Result<Option<ChannelSessionScopeRow>, StorageError> {
        let conn = self.lock();
        let raw: Option<RawScope> = conn
            .query_row(
                &format!("SELECT {SCOPE_COLUMNS} FROM {SCOPE_FROM} WHERE s.session_id = ?1"),
                params![session_id.to_string()],
                raw_scope,
            )
            .optional()
            .map_err(db_error)?;
        raw.map(decode_scope).transpose()
    }

    /// Every frozen scope of one binding, oldest first.
    pub fn channel_session_scopes_for_binding(
        &self,
        binding_id: BindingId,
    ) -> Result<Vec<ChannelSessionScopeRow>, StorageError> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(&format!(
                "SELECT {SCOPE_COLUMNS} FROM {SCOPE_FROM} \
                 WHERE s.binding_id = ?1 ORDER BY s.frozen_at, s.session_id"
            ))
            .map_err(db_error)?;
        let rows = statement
            .query_map(params![binding_id.to_string()], raw_scope)
            .map_err(db_error)?;
        let mut scopes = Vec::new();
        for row in rows {
            scopes.push(decode_scope(row.map_err(db_error)?)?);
        }
        Ok(scopes)
    }

    /// Every member of one binding, owner first then by peer id.
    ///
    /// A candidate whose `added_at` is older than `candidate_expire_before` is
    /// omitted: candidates expire, active members never do.
    pub fn channel_members(
        &self,
        binding_id: BindingId,
        candidate_expire_before: Timestamp,
    ) -> Result<Vec<ChannelMemberRow>, StorageError> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(&format!(
                "SELECT {MEMBER_COLUMNS} FROM channel_members WHERE binding_id = ?1 \
                 AND (state <> 'candidate' OR added_at >= ?2) \
                 ORDER BY role = 'owner' DESC, peer_id"
            ))
            .map_err(db_error)?;
        let rows = statement
            .query_map(
                params![binding_id.to_string(), to_millis(candidate_expire_before)],
                raw_member,
            )
            .map_err(db_error)?;
        let mut members = Vec::new();
        for row in rows {
            members.push(decode_member(row.map_err(db_error)?)?);
        }
        Ok(members)
    }

    /// One member of one binding, or `None`.
    pub fn channel_member(
        &self,
        binding_id: BindingId,
        peer_id: &PeerId,
    ) -> Result<Option<ChannelMemberRow>, StorageError> {
        let conn = self.lock();
        let raw: Option<RawMember> = conn
            .query_row(
                &format!(
                    "SELECT {MEMBER_COLUMNS} FROM channel_members \
                     WHERE binding_id = ?1 AND peer_id = ?2"
                ),
                params![binding_id.to_string(), peer_id.as_str()],
                raw_member,
            )
            .optional()
            .map_err(db_error)?;
        raw.map(decode_member).transpose()
    }

    /// Insert one member. A second row for the same peer is a constraint
    /// error.
    pub fn channel_insert_member(&self, row: &ChannelMemberRow) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO channel_members (binding_id, peer_id, role, state, display, added_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                row.binding_id.to_string(),
                row.peer_id.as_str(),
                row.role.as_str(),
                row.state.as_str(),
                row.display,
                to_millis(row.added_at),
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Create one binding, prime its `owner/active` member row, and delete the
    /// pending join that produced it, in one transaction.
    ///
    /// A member row that already exists under the binding is promoted to
    /// `owner` and `active`, so approval is idempotent at the storage layer
    /// even though the pending row is single-use.
    pub fn channel_create_binding_with_owner(
        &self,
        binding: &ChannelBindingRow,
        owner: &ChannelMemberRow,
        pending_id: PairingId,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        let tx = conn.unchecked_transaction().map_err(db_error)?;
        insert_binding(&tx, binding)?;
        tx.execute(
            "INSERT INTO channel_members (binding_id, peer_id, role, state, display, added_at) \
             VALUES (?1, ?2, 'owner', 'active', ?3, ?4) \
             ON CONFLICT(binding_id, peer_id) DO UPDATE SET role = 'owner', state = 'active'",
            params![
                owner.binding_id.to_string(),
                owner.peer_id.as_str(),
                owner.display,
                to_millis(owner.added_at),
            ],
        )
        .map_err(db_error)?;
        tx.execute(
            "DELETE FROM channel_pairing WHERE pending_id = ?1",
            params![pending_id.to_string()],
        )
        .map_err(db_error)?;
        tx.commit().map_err(db_error)
    }

    /// Flip one member to `active`, keeping its display when `display` is
    /// `None`. A missing row is inserted as an active member at `now`.
    pub fn channel_activate_member(
        &self,
        binding_id: BindingId,
        peer_id: &PeerId,
        display: Option<&str>,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO channel_members (binding_id, peer_id, role, state, display, added_at) \
             VALUES (?1, ?2, 'member', 'active', ?3, ?4) \
             ON CONFLICT(binding_id, peer_id) DO UPDATE SET \
                 state = 'active', \
                 display = COALESCE(excluded.display, channel_members.display)",
            params![
                binding_id.to_string(),
                peer_id.as_str(),
                display,
                to_millis(now)
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Remove one member, returning whether a row existed.
    pub fn channel_delete_member(
        &self,
        binding_id: BindingId,
        peer_id: &PeerId,
    ) -> Result<bool, StorageError> {
        let conn = self.lock();
        let deleted = conn
            .execute(
                "DELETE FROM channel_members WHERE binding_id = ?1 AND peer_id = ?2",
                params![binding_id.to_string(), peer_id.as_str()],
            )
            .map_err(db_error)?;
        Ok(deleted > 0)
    }

    /// Remove one member unless it is the Owner, returning whether a row was
    /// deleted.
    ///
    /// The role test is part of the `DELETE` so a concurrent transfer cannot
    /// leave the binding without an Owner between a check and the delete.
    pub fn channel_delete_member_unless_owner(
        &self,
        binding_id: BindingId,
        peer_id: &PeerId,
    ) -> Result<bool, StorageError> {
        let conn = self.lock();
        let deleted = conn
            .execute(
                "DELETE FROM channel_members \
                 WHERE binding_id = ?1 AND peer_id = ?2 AND role <> 'owner'",
                params![binding_id.to_string(), peer_id.as_str()],
            )
            .map_err(db_error)?;
        Ok(deleted > 0)
    }

    /// Insert one candidate when the binding still holds fewer than `cap`
    /// unexpired candidates, returning whether a row was inserted.
    ///
    /// Candidates older than `expire_before` are deleted in the same
    /// transaction, so an expired candidate neither blocks a new one nor stays
    /// readable. The count and the insert are one statement, so two writers
    /// racing at the boundary cannot both pass the cap. An existing row for the
    /// same peer also leaves the table unchanged.
    pub fn channel_insert_candidate(
        &self,
        row: &ChannelMemberRow,
        cap: u64,
        expire_before: Timestamp,
    ) -> Result<bool, StorageError> {
        let conn = self.lock();
        let tx = conn.unchecked_transaction().map_err(db_error)?;
        let expire_before = to_millis(expire_before);
        tx.execute(
            "DELETE FROM channel_members \
             WHERE binding_id = ?1 AND state = 'candidate' AND added_at < ?2",
            params![row.binding_id.to_string(), expire_before],
        )
        .map_err(db_error)?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO channel_members \
                 (binding_id, peer_id, role, state, display, added_at) \
                 SELECT ?1, ?2, 'member', 'candidate', ?3, ?4 \
                 WHERE (SELECT COUNT(*) FROM channel_members \
                        WHERE binding_id = ?1 AND state = 'candidate' \
                          AND added_at >= ?5) < ?6",
                params![
                    row.binding_id.to_string(),
                    row.peer_id.as_str(),
                    row.display,
                    to_millis(row.added_at),
                    expire_before,
                    i64::try_from(cap).unwrap_or(i64::MAX),
                ],
            )
            .map_err(db_error)?;
        tx.commit().map_err(db_error)?;
        Ok(inserted > 0)
    }

    /// Demote the current Owner and promote `peer_id`, in one transaction.
    pub fn channel_transfer_owner(
        &self,
        binding_id: BindingId,
        peer_id: &PeerId,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        let tx = conn.unchecked_transaction().map_err(db_error)?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM channel_members WHERE binding_id = ?1 AND peer_id = ?2",
                params![binding_id.to_string(), peer_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_error)?;
        if exists.is_none() {
            return Err(StorageError::Database {
                detail: format!("member {} does not exist in binding", peer_id.as_str()),
            });
        }
        tx.execute(
            "UPDATE channel_members SET role = 'member' \
             WHERE binding_id = ?1 AND role = 'owner' AND peer_id <> ?2",
            params![binding_id.to_string(), peer_id.as_str()],
        )
        .map_err(db_error)?;
        tx.execute(
            "UPDATE channel_members SET role = 'owner', state = 'active' \
             WHERE binding_id = ?1 AND peer_id = ?2",
            params![binding_id.to_string(), peer_id.as_str()],
        )
        .map_err(db_error)?;
        tx.commit().map_err(db_error)
    }

    /// The Owner of one binding, or `None`.
    pub fn channel_owner(
        &self,
        binding_id: BindingId,
    ) -> Result<Option<ChannelMemberRow>, StorageError> {
        let conn = self.lock();
        let raw: Option<RawMember> = conn
            .query_row(
                &format!(
                    "SELECT {MEMBER_COLUMNS} FROM channel_members \
                     WHERE binding_id = ?1 AND role = 'owner'"
                ),
                params![binding_id.to_string()],
                raw_member,
            )
            .optional()
            .map_err(db_error)?;
        raw.map(decode_member).transpose()
    }

    /// How many `candidate` members one binding holds.
    pub fn channel_candidate_count(&self, binding_id: BindingId) -> Result<u64, StorageError> {
        let conn = self.lock();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM channel_members \
                 WHERE binding_id = ?1 AND state = 'candidate'",
                params![binding_id.to_string()],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        count_to_u64(count)
    }

    /// Insert one pending message and prune the oldest beyond `keep` in the
    /// same conversation.
    pub fn channel_pending_insert(
        &self,
        row: &ChannelPendingMessageRow,
        keep: u32,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        let tx = conn.unchecked_transaction().map_err(db_error)?;
        let thread = thread_str(row.thread_id.as_ref());
        tx.execute(
            "INSERT OR IGNORE INTO channel_pending_messages \
             (binding_id, thread_id, platform_message_id, sender_id, sender_label, body, \
              received_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row.binding_id.to_string(),
                thread,
                row.platform_message_id,
                row.sender_id.as_str(),
                row.sender_label,
                row.body,
                to_millis(row.received_at),
            ],
        )
        .map_err(db_error)?;
        tx.execute(
            "DELETE FROM channel_pending_messages \
             WHERE binding_id = ?1 AND thread_id = ?2 AND platform_message_id NOT IN (\
                 SELECT platform_message_id FROM channel_pending_messages \
                 WHERE binding_id = ?1 AND thread_id = ?2 \
                 ORDER BY received_at DESC, rowid DESC LIMIT ?3)",
            params![row.binding_id.to_string(), thread, i64::from(keep)],
        )
        .map_err(db_error)?;
        tx.commit().map_err(db_error)
    }

    /// The pending messages of one conversation newer than `ttl_ms`, oldest
    /// first.
    pub fn channel_pending_for(
        &self,
        key: &ConversationKey,
        binding_id: BindingId,
        now: Timestamp,
        ttl_ms: i64,
    ) -> Result<Vec<ChannelPendingMessageRow>, StorageError> {
        let cutoff = now.as_millis() - ttl_ms;
        let conn = self.lock();
        let mut statement = conn
            .prepare(&format!(
                "SELECT {PENDING_COLUMNS} FROM channel_pending_messages \
                 WHERE binding_id = ?1 AND thread_id = ?2 AND received_at >= ?3 \
                 ORDER BY received_at, rowid"
            ))
            .map_err(db_error)?;
        let rows = statement
            .query_map(
                params![
                    binding_id.to_string(),
                    thread_str(key.thread_id.as_ref()),
                    cutoff
                ],
                raw_pending,
            )
            .map_err(db_error)?;
        let mut pending = Vec::new();
        for row in rows {
            pending.push(decode_pending(row.map_err(db_error)?)?);
        }
        Ok(pending)
    }

    /// Delete every pending message of one conversation.
    pub fn channel_pending_delete(
        &self,
        key: &ConversationKey,
        binding_id: BindingId,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM channel_pending_messages WHERE binding_id = ?1 AND thread_id = ?2",
            params![binding_id.to_string(), thread_str(key.thread_id.as_ref())],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// Clear the bindings and pending pairings of one bot in one transaction.
    ///
    /// Returns `(cleared_bindings, cleared_pairings)`.
    pub fn channel_clear_identity_data(
        &self,
        channel_id: &ChannelId,
        bot_id: &BotId,
    ) -> Result<(u64, u64), StorageError> {
        let conn = self.lock();
        let tx = conn.unchecked_transaction().map_err(db_error)?;
        // The binding delete cascades to the members, backlog, and scopes, but
        // the delete is explicit too: it keeps the clearing correct when a
        // connection is opened without `PRAGMA foreign_keys=ON`.
        for table in [
            "channel_members",
            "channel_pending_messages",
            "channel_session_scopes",
        ] {
            tx.execute(
                &format!(
                    "DELETE FROM {table} WHERE binding_id IN (\
                     SELECT binding_id FROM channel_bindings \
                     WHERE channel_id = ?1 AND bot_id = ?2)"
                ),
                params![channel_id.as_str(), bot_id.as_str()],
            )
            .map_err(db_error)?;
        }
        let bindings = tx
            .execute(
                "DELETE FROM channel_bindings WHERE channel_id = ?1 AND bot_id = ?2",
                params![channel_id.as_str(), bot_id.as_str()],
            )
            .map_err(db_error)?;
        let pairings = tx
            .execute(
                "DELETE FROM channel_pairing WHERE channel_id = ?1 AND bot_id = ?2",
                params![channel_id.as_str(), bot_id.as_str()],
            )
            .map_err(db_error)?;
        tx.commit().map_err(db_error)?;
        Ok((
            count_to_u64(bindings as i64)?,
            count_to_u64(pairings as i64)?,
        ))
    }
}
