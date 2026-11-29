//! Channel adapter contract (spec 110 §3.2 and §3.3).
//!
//! This crate holds the vocabulary every channel adapter shares: the value
//! types, the [`ChannelAdapter`] trait, and the [`InboundIngress`] admission
//! port. Concrete platforms implement these traits; the kernel depends on the
//! contract only.

mod adapter;
pub mod feishu;
mod render;
pub mod telegram;
mod time;
mod types;

pub use adapter::{ChannelAdapter, InboundIngress};
pub use render::{CARD_MAX_BYTES, card_parts, plain_parts, strip_markdown};
pub use rsia_protocol::{
    AgentId, BindingId, BotId, ChannelDomain, ChannelId, PartId, PeerId, PresetId, SessionId,
    Timestamp, TurnId, WorkspaceId,
};
pub use types::{
    ApprovalCard, ApprovalCardTone, ApprovalChoice, BotTarget, ChannelCapabilities, ChannelError,
    ChannelLifecycle, ChannelLifecycleKind, ConversationKey, GroupToolProfile, InboundEvent,
    IngestOutcome, ListenerHealth, MemberRole, MemberState, MemoryInjection, OutboundDraft,
    OutboundPart, PairingId, PartFormat, RejectReason, SecretFailure, SendErrorKind, SendFailure,
    SentPart, TargetKind, ThreadId, channel_producer,
};
