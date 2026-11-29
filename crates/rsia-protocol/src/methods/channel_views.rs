//! Channel result views (spec 110 §3).
//!
//! The views are explicit whitelists: they never carry a stored target, an app
//! secret, or a secret reference.

use serde::{Deserialize, Serialize};

use crate::{
    AgentId, BindingId, BindingStatus, BotId, ChannelHealth, ChannelId, ChannelPhase,
    GroupToolProfile, MemberRole, MemberState, MemoryInjection, PairingId, PeerId, TargetKind,
    Timestamp, WorkspaceId,
};

/// One pairing binding.
///
/// `shared_dir` is the stored form, relative to the workspace primary root; an
/// absolute machine path never reaches the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelBindingView {
    pub binding_id: BindingId,
    pub channel_id: ChannelId,
    pub bot_id: BotId,
    pub target_kind: TargetKind,
    pub target_id: PeerId,
    pub label: Option<String>,
    pub status: BindingStatus,
    pub memory_injection: MemoryInjection,
    pub tool_profile: GroupToolProfile,
    pub shared_dir: Option<String>,
    pub paired_at: Timestamp,
}

/// The `channel.status` report for one bot.
///
/// Every field is always serialized; a removed bot reports `null` for
/// `agent_id` and `workspace_id` rather than omitting the keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotStatus {
    pub channel_id: ChannelId,
    pub bot_id: BotId,
    pub enabled: bool,
    pub health: ChannelHealth,
    pub phase: ChannelPhase,
    pub agent_id: Option<AgentId>,
    pub workspace_id: Option<WorkspaceId>,
    pub app_identity: String,
    pub last_inbound_at: Option<Timestamp>,
    pub last_outbound_at: Option<Timestamp>,
    pub pending_outbox: u64,
    pub active_runs: u32,
    pub reconnect_attempts: u32,
    pub degraded_reason: Option<String>,
}

/// The `channel.status` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelStatusView {
    pub bots: Vec<BotStatus>,
}

/// One pairing request awaiting approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPairing {
    pub pending_id: PairingId,
    pub channel_id: ChannelId,
    pub bot_id: BotId,
    pub target_kind: TargetKind,
    pub label: Option<String>,
    /// A non-identifying hint: a group's target prefix or a direct peer hash.
    pub target_hint: String,
    pub requester_label: Option<String>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

/// The `channel.pair.pending` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPairPendingView {
    pub pending: Vec<PendingPairing>,
}

/// One member of one binding.
///
/// A member row is visible to the local CLI only; it never carries a channel
/// identity or a stored target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberView {
    pub peer_id: PeerId,
    pub role: MemberRole,
    pub state: MemberState,
    pub display: Option<String>,
    pub added_at: Timestamp,
}

/// The `channel.member.list` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelMemberListView {
    pub members: Vec<MemberView>,
}
