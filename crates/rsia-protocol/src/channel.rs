//! Channel identifiers and binding vocabulary (spec 110 §3).
//!
//! These types live in the protocol crate so storage, channel, and client
//! crates can share them without depending on one another.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;

use crate::{DomainError, ErrorCode};

/// A channel id: `[a-z0-9][a-z0-9_-]{0,31}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ChannelId(pub String);

impl ChannelId {
    /// Wrap a channel id that is already known to be valid.
    ///
    /// # Panics
    ///
    /// Panics when `value` does not match `[a-z0-9][a-z0-9_-]{0,31}`. Use
    /// [`ChannelId::parse`] when the value comes from outside the process.
    #[expect(
        clippy::panic,
        reason = "constructing a channel id from a literal is a programming invariant"
    )]
    pub fn new(value: impl Into<String>) -> Self {
        let value = value.into();
        match Self::parse(&value) {
            Ok(id) => id,
            Err(_) => panic!("channel id must match [a-z0-9][a-z0-9_-]{{0,31}}: {value}"),
        }
    }

    /// Validate `text` and return the channel id.
    pub fn parse(text: &str) -> Result<Self, DomainError> {
        if valid_lowercase_id(text) {
            Ok(Self(text.to_string()))
        } else {
            Err(invalid_id("channel_id"))
        }
    }

    /// The id as written on the wire.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ChannelId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ChannelId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(|_| serde::de::Error::custom("invalid channel_id"))
    }
}

/// A bot id inside one channel: `[a-z0-9][a-z0-9_-]{0,31}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct BotId(pub String);

impl BotId {
    /// Wrap a bot id that is already known to be valid.
    ///
    /// # Panics
    ///
    /// Panics when `value` does not match `[a-z0-9][a-z0-9_-]{0,31}`. Use
    /// [`BotId::parse`] when the value comes from outside the process.
    #[expect(
        clippy::panic,
        reason = "constructing a bot id from a literal is a programming invariant"
    )]
    pub fn new(value: impl Into<String>) -> Self {
        let value = value.into();
        match Self::parse(&value) {
            Ok(id) => id,
            Err(_) => panic!("bot id must match [a-z0-9][a-z0-9_-]{{0,31}}: {value}"),
        }
    }

    /// Validate `text` and return the bot id.
    pub fn parse(text: &str) -> Result<Self, DomainError> {
        if valid_lowercase_id(text) {
            Ok(Self(text.to_string()))
        } else {
            Err(invalid_id("bot_id"))
        }
    }

    /// The id as written on the wire.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BotId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for BotId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(|_| serde::de::Error::custom("invalid bot_id"))
    }
}

/// A peer id inside one channel. Opaque to the protocol; only non-empty.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PeerId(pub String);

impl PeerId {
    /// Wrap a non-empty peer id.
    ///
    /// # Panics
    ///
    /// Panics when `value` is empty. Use [`PeerId::parse`] when the value
    /// comes from outside the process.
    #[expect(clippy::panic, reason = "an empty peer id can never name a peer")]
    pub fn new(value: impl Into<String>) -> Self {
        let value = value.into();
        match Self::parse(&value) {
            Ok(id) => id,
            Err(_) => panic!("peer id must not be empty"),
        }
    }

    /// Reject an empty peer id.
    pub fn parse(text: &str) -> Result<Self, DomainError> {
        if text.is_empty() {
            Err(invalid_id("peer_id"))
        } else {
            Ok(Self(text.to_string()))
        }
    }

    /// The id as written on the wire.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PeerId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(|_| serde::de::Error::custom("invalid peer_id"))
    }
}

fn valid_lowercase_id(text: &str) -> bool {
    let mut bytes = text.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !matches!(first, b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    if text.len() > 32 {
        return false;
    }
    bytes.all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

fn invalid_id(field: &'static str) -> DomainError {
    DomainError::new(ErrorCode::Validation_, "invalid channel id")
        .with_details(json!({ "field": field }))
}

/// A binding lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingStatus {
    Normal,
    Frozen,
    Deleted,
}

/// The Feishu open-platform base.
pub const FEISHU_API_BASE: &str = "https://open.feishu.cn";
/// The Lark open-platform base.
pub const LARK_API_BASE: &str = "https://open.larksuite.com";

/// The two domains of the Feishu channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelDomain {
    Feishu,
    Lark,
}

impl ChannelDomain {
    /// Parse the configuration spelling.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "feishu" => Some(Self::Feishu),
            "lark" => Some(Self::Lark),
            _ => None,
        }
    }

    /// The wire name of the domain.
    pub const fn as_str(self) -> &'static str {
        match self {
            ChannelDomain::Feishu => "feishu",
            ChannelDomain::Lark => "lark",
        }
    }

    /// The open-platform base this domain reaches.
    pub const fn api_base(self) -> &'static str {
        match self {
            ChannelDomain::Feishu => FEISHU_API_BASE,
            ChannelDomain::Lark => LARK_API_BASE,
        }
    }

    /// Both domains are served by the single `feishu` channel.
    pub fn channel_id(self) -> ChannelId {
        ChannelId("feishu".to_string())
    }
}

/// The listener health of one bot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelHealth {
    Unknown,
    Healthy,
    Degraded,
}

/// The listener lifecycle phase of one bot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelPhase {
    Starting,
    Listening,
    RestartPending,
    Degraded,
    Stopped,
}

/// A thread inside one channel target.
///
/// Opaque to the protocol, exactly like [`PeerId`]: only non-empty. A direct
/// conversation usually has no thread; a group message may carry one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ThreadId(pub String);

impl ThreadId {
    /// Wrap a non-empty thread id.
    ///
    /// # Panics
    ///
    /// Panics when `value` is empty. Use [`ThreadId::parse`] when the value
    /// comes from outside the process.
    #[expect(clippy::panic, reason = "an empty thread id can never name a thread")]
    pub fn new(value: impl Into<String>) -> Self {
        let value = value.into();
        match Self::parse(&value) {
            Ok(id) => id,
            Err(_) => panic!("thread id must not be empty"),
        }
    }

    /// Reject an empty thread id.
    pub fn parse(text: &str) -> Result<Self, DomainError> {
        if text.is_empty() {
            Err(invalid_id("thread_id"))
        } else {
            Ok(Self(text.to_string()))
        }
    }

    /// The id as written on the wire.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ThreadId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ThreadId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(|_| serde::de::Error::custom("invalid thread_id"))
    }
}

/// What one conversation addresses inside a bot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// A one-to-one conversation.
    Direct,
    /// A group conversation.
    Group,
}

impl TargetKind {
    /// The wire name of the target kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            TargetKind::Direct => "direct",
            TargetKind::Group => "group",
        }
    }

    /// Parse the wire name.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "direct" => Some(TargetKind::Direct),
            "group" => Some(TargetKind::Group),
            _ => None,
        }
    }
}

/// The identity of one conversation with one bot.
///
/// Field order is the ordering: direct before group, then peer id, then
/// thread, so a `BTreeMap` keyed by this type groups predictably.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ConversationKey {
    pub channel_id: ChannelId,
    pub bot_id: BotId,
    pub target_kind: TargetKind,
    pub target_id: PeerId,
    pub thread_id: Option<ThreadId>,
}

/// Whether a group conversation may recall the bot's memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryInjection {
    /// Memory is injected into the group's context.
    On,
    /// Memory stays out of the group's context.
    Off,
}

impl MemoryInjection {
    /// The wire name of the setting.
    pub const fn as_str(self) -> &'static str {
        match self {
            MemoryInjection::On => "on",
            MemoryInjection::Off => "off",
        }
    }

    /// Parse the wire name.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "on" => Some(MemoryInjection::On),
            "off" => Some(MemoryInjection::Off),
            _ => None,
        }
    }
}

/// Which tools a group conversation may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupToolProfile {
    /// Inherit the bot's configured tool set.
    Inherit,
    /// Read-only tools only.
    ReadOnly,
    /// No tools.
    None,
}

impl GroupToolProfile {
    /// The wire name of the profile.
    pub const fn as_str(self) -> &'static str {
        match self {
            GroupToolProfile::Inherit => "inherit",
            GroupToolProfile::ReadOnly => "read_only",
            GroupToolProfile::None => "none",
        }
    }

    /// Parse the wire name.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "inherit" => Some(GroupToolProfile::Inherit),
            "read_only" => Some(GroupToolProfile::ReadOnly),
            "none" => Some(GroupToolProfile::None),
            _ => None,
        }
    }
}

/// The role of one member inside a group conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberRole {
    Owner,
    Member,
}

impl MemberRole {
    /// The wire name of the role.
    pub const fn as_str(self) -> &'static str {
        match self {
            MemberRole::Owner => "owner",
            MemberRole::Member => "member",
        }
    }

    /// Parse the wire name.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "owner" => Some(MemberRole::Owner),
            "member" => Some(MemberRole::Member),
            _ => None,
        }
    }
}

/// The admission state of one member inside a group conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberState {
    /// The member may talk to the bot.
    Active,
    /// The member is known but not yet admitted.
    Candidate,
}

impl MemberState {
    /// The wire name of the state.
    pub const fn as_str(self) -> &'static str {
        match self {
            MemberState::Active => "active",
            MemberState::Candidate => "candidate",
        }
    }

    /// Parse the wire name.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "active" => Some(MemberState::Active),
            "candidate" => Some(MemberState::Candidate),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ChannelDomain;

    #[test]
    fn the_feishu_domains_name_their_open_api_bases() {
        assert_eq!(ChannelDomain::Feishu.api_base(), "https://open.feishu.cn");
        assert_eq!(ChannelDomain::Lark.api_base(), "https://open.larksuite.com");
    }

    #[test]
    fn the_domain_parses_its_two_config_spellings() {
        assert_eq!(ChannelDomain::parse("feishu"), Some(ChannelDomain::Feishu));
        assert_eq!(ChannelDomain::parse("lark"), Some(ChannelDomain::Lark));
        assert_eq!(ChannelDomain::parse("feishu-cn"), None);
    }
}
