//! The `[channels]` deployment table (spec 110 §3.5, §3.6 rules 1, 2, 13,
//! 16).
//!
//! The typed shape mirrors the authored TOML exactly: the table is
//! per-platform, so `[channels.feishu]` and `[channels.telegram]` each carry a
//! channel master switch and every other child table name is a `bot_id`. A
//! platform table stays optional; an absent table (or an empty one) means the
//! channel is not configured and no bot exists.
//!
//! [`ChannelsConfig::resolve`] performs the pure validation (identifier
//! syntax, secret-reference shape, numeric ranges, and platform identity
//! uniqueness). Target existence is deployment state, not document syntax, so
//! the daemon checks it against the registry before a publication is accepted.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use url::Url;

use rsia_protocol::{AgentId, BotId, ChannelDomain, ChannelId, PresetId, WorkspaceId};

use super::{ConfigError, SecretSource};

/// The acknowledgement emoji used when a bot does not configure one.
pub const DEFAULT_ACK_EMOJI: &str = "OneSecond";
/// The delay between consecutive parts of one turn when a bot does not set one.
pub const DEFAULT_PART_INTERVAL_MS: u32 = 500;
/// The smallest accepted part interval; `0` would restore back-to-back sending.
pub const MIN_PART_INTERVAL_MS: u32 = 1;
/// The largest accepted part interval (spec 110.3 rule 2).
pub const MAX_PART_INTERVAL_MS: u32 = 5_000;
/// The longest accepted `ack_emoji`, in characters.
pub const MAX_ACK_EMOJI_CHARS: usize = 64;
/// The channel approval timeout used when a bot does not configure one.
pub const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 300;
/// The largest accepted channel approval timeout.
pub const MAX_APPROVAL_TIMEOUT_SECS: u64 = 3600;
/// The Telegram Bot API base used when a bot does not configure one.
pub const DEFAULT_TELEGRAM_API_BASE: &str = "https://api.telegram.org";

/// The `[channels]` table.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChannelsConfig {
    /// The Feishu channel, absent when it is not configured.
    #[serde(default, skip_serializing_if = "skip_empty_feishu")]
    pub feishu: Option<FeishuChannelConfig>,
    /// The Telegram channel, absent when it is not configured.
    #[serde(default, skip_serializing_if = "skip_empty_telegram")]
    pub telegram: Option<TelegramChannelConfig>,
}

impl ChannelsConfig {
    /// Whether this table configures at least one bot.
    ///
    /// An empty platform table is indistinguishable from an absent table for
    /// runtime purposes, so the publication digest folds the two together.
    #[must_use]
    pub fn has_bots(&self) -> bool {
        self.feishu
            .as_ref()
            .is_some_and(|feishu| !feishu.bots.is_empty())
            || self
                .telegram
                .as_ref()
                .is_some_and(|telegram| !telegram.bots.is_empty())
    }

    /// Resolve every configured bot, validating the document's pure rules.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` with the dotted path of the offending bot field
    /// (for example `channels.feishu.work.part_interval_ms`). A bot id that does not
    /// match [`BotId`]'s syntax is reported at `channels.<platform>.<bot>`, a
    /// duplicate Feishu `(domain, app_id)` at the second bot's `.app_id`, and a
    /// `bot_id` that appears on more than one platform at `channels.<channel>.<bot>`.
    /// The duplicate-Telegram-token rejection is defense in depth: bot
    /// references are derived from `(channel, bot_id)`, so two bots cannot
    /// share one entry. 33.4 added per-bot `store:` entries and sharing is
    /// still not possible.
    pub fn resolve(&self) -> Result<Vec<ResolvedBot>, ConfigError> {
        let mut bots = Vec::new();
        let mut identities: BTreeMap<String, String> = BTreeMap::new();
        let mut bot_ids: BTreeMap<BotId, String> = BTreeMap::new();
        if let Some(feishu) = &self.feishu {
            bots.reserve(feishu.bots.len());
            for (name, bot) in &feishu.bots {
                let resolved = resolve_feishu_bot(name, bot, feishu.enabled, &mut identities)?;
                if let Some(first) = bot_ids.insert(resolved.bot_id.clone(), "feishu".to_owned()) {
                    return Err(ConfigError::invalid(
                        format!("channels.feishu.{name}"),
                        format!("bot id is already used by channel {first}"),
                    ));
                }
                bots.push(resolved);
            }
        }
        if let Some(telegram) = &self.telegram {
            let mut tokens: BTreeMap<String, String> = BTreeMap::new();
            for (name, bot) in &telegram.bots {
                let resolved = resolve_telegram_bot(name, bot, telegram.enabled, &mut tokens)?;
                if let Some(first) = bot_ids.insert(resolved.bot_id.clone(), "telegram".to_owned())
                {
                    return Err(ConfigError::invalid(
                        format!("channels.telegram.{name}"),
                        format!("bot id is already used by channel {first}"),
                    ));
                }
                bots.push(resolved);
            }
        }
        Ok(bots)
    }
}

/// The fields every platform bot table shares.
struct PlatformBot {
    enabled: Option<bool>,
    part_interval_ms: Option<u32>,
    streaming: Option<bool>,
    heartbeat: bool,
    approval_timeout_secs: Option<u64>,
    approval_buttons: Option<bool>,
}

/// The validated fields every platform bot shares.
struct CommonBot {
    bot_id: BotId,
    enabled: bool,
    part_interval_ms: u32,
    streaming: bool,
    heartbeat: bool,
    approval_timeout_secs: u64,
    approval_buttons: bool,
}

/// Resolve the fields every platform bot table shares.
fn resolve_common(
    channel: &str,
    name: &str,
    table_enabled: bool,
    bot_id: BotId,
    bot: PlatformBot,
) -> Result<CommonBot, ConfigError> {
    let field = |key: &str| format!("channels.{channel}.{name}.{key}");
    let part_interval_ms = bot.part_interval_ms.unwrap_or(DEFAULT_PART_INTERVAL_MS);
    if !(MIN_PART_INTERVAL_MS..=MAX_PART_INTERVAL_MS).contains(&part_interval_ms) {
        return Err(ConfigError::invalid(
            field("part_interval_ms"),
            format!(
                "part_interval_ms must be in \
                 {MIN_PART_INTERVAL_MS}..={MAX_PART_INTERVAL_MS}"
            ),
        ));
    }
    let approval_timeout_secs = bot
        .approval_timeout_secs
        .unwrap_or(DEFAULT_APPROVAL_TIMEOUT_SECS);
    if !(1..=MAX_APPROVAL_TIMEOUT_SECS).contains(&approval_timeout_secs) {
        return Err(ConfigError::invalid(
            field("approval_timeout_secs"),
            format!("approval_timeout_secs must be in 1..={MAX_APPROVAL_TIMEOUT_SECS}"),
        ));
    }
    Ok(CommonBot {
        bot_id,
        enabled: table_enabled && bot.enabled.unwrap_or(true),
        part_interval_ms,
        streaming: bot.streaming.unwrap_or(false),
        heartbeat: bot.heartbeat,
        approval_timeout_secs,
        approval_buttons: bot.approval_buttons.unwrap_or(true),
    })
}

/// Parse one bot table name as a [`BotId`].
fn parse_bot_id(channel: &str, name: &str) -> Result<BotId, ConfigError> {
    BotId::parse(name).map_err(|_| {
        ConfigError::invalid(
            format!("channels.{channel}.{name}"),
            "bot id must match [a-z0-9][a-z0-9_-]{0,31}",
        )
    })
}

/// Resolve one `[channels.feishu.<bot_id>]` table.
fn resolve_feishu_bot(
    name: &str,
    bot: &FeishuBotConfig,
    table_enabled: bool,
    identities: &mut BTreeMap<String, String>,
) -> Result<ResolvedBot, ConfigError> {
    let field = |key: &str| format!("channels.feishu.{name}.{key}");
    let bot_id = parse_bot_id("feishu", name)?;
    if bot.app_id.is_empty() {
        return Err(ConfigError::invalid(
            field("app_id"),
            "app_id must not be empty",
        ));
    }
    validate_secret_ref(&bot.app_secret_ref, "feishu", &bot_id, "app_secret_ref")
        .map_err(|message| ConfigError::invalid(field("app_secret_ref"), message))?;
    let domain = match bot.domain.as_deref() {
        None => ChannelDomain::Feishu,
        Some(raw) => ChannelDomain::parse(raw).ok_or_else(|| {
            ConfigError::invalid(
                field("domain"),
                format!("{raw:?} is not one of \"feishu\" or \"lark\""),
            )
        })?,
    };
    let ack_emoji = bot.ack_emoji.as_deref().unwrap_or(DEFAULT_ACK_EMOJI);
    if ack_emoji.is_empty() || ack_emoji.chars().count() > MAX_ACK_EMOJI_CHARS {
        return Err(ConfigError::invalid(
            field("ack_emoji"),
            format!("ack_emoji must be 1..={MAX_ACK_EMOJI_CHARS} characters"),
        ));
    }
    let common = resolve_common(
        "feishu",
        name,
        table_enabled,
        bot_id,
        PlatformBot {
            enabled: bot.enabled,
            part_interval_ms: bot.part_interval_ms,
            streaming: bot.streaming,
            heartbeat: bot.heartbeat.unwrap_or(true),
            approval_timeout_secs: bot.approval_timeout_secs,
            approval_buttons: bot.approval_buttons,
        },
    )?;
    let app_identity = format!("{}:{}", domain.as_str(), bot.app_id);
    if let Some(first) = identities.insert(app_identity.clone(), name.to_owned()) {
        return Err(ConfigError::invalid(
            field("app_id"),
            format!("app_id is already used by bot {first:?}"),
        ));
    }
    Ok(ResolvedBot {
        channel_id: ChannelDomain::Feishu.channel_id(),
        bot_id: common.bot_id,
        enabled: common.enabled,
        agent_id: bot.agent_id.clone(),
        workspace_id: bot.workspace_id.clone(),
        preset_id: bot.preset_id,
        part_interval_ms: common.part_interval_ms,
        streaming: common.streaming,
        heartbeat: common.heartbeat,
        approval_timeout_secs: common.approval_timeout_secs,
        approval_buttons: common.approval_buttons,
        credential: BotCredential::Feishu {
            app_id: bot.app_id.clone(),
            domain,
            app_secret_ref: bot.app_secret_ref.clone(),
            ack_emoji: ack_emoji.to_owned(),
        },
        app_identity,
    })
}

/// Resolve one `[channels.telegram.<bot_id>]` table.
fn resolve_telegram_bot(
    name: &str,
    bot: &TelegramBotConfig,
    table_enabled: bool,
    tokens: &mut BTreeMap<String, String>,
) -> Result<ResolvedBot, ConfigError> {
    let field = |key: &str| format!("channels.telegram.{name}.{key}");
    let bot_id = parse_bot_id("telegram", name)?;
    validate_secret_ref(&bot.bot_token_ref, "telegram", &bot_id, "bot_token_ref")
        .map_err(|message| ConfigError::invalid(field("bot_token_ref"), message))?;
    let api_base = match bot.api_base.as_deref() {
        None => DEFAULT_TELEGRAM_API_BASE.to_owned(),
        Some(raw) => validate_api_base(raw)
            .map_err(|message| ConfigError::invalid(field("api_base"), message))?,
    };
    let proxy = match bot.proxy.as_deref() {
        None => None,
        Some(raw) => {
            validate_proxy(raw).map_err(|message| ConfigError::invalid(field("proxy"), message))?;
            Some(raw.to_owned())
        }
    };
    let common = resolve_common(
        "telegram",
        name,
        table_enabled,
        bot_id,
        PlatformBot {
            enabled: bot.enabled,
            part_interval_ms: bot.part_interval_ms,
            streaming: bot.streaming,
            heartbeat: false,
            approval_timeout_secs: bot.approval_timeout_secs,
            approval_buttons: bot.approval_buttons,
        },
    )?;
    let app_identity = format!("telegram:{}", bot.bot_token_ref);
    // Defense in depth: with per-bot derived references this branch cannot be
    // reached today, but keep it for a future explicitly shared `store:` ref.
    if let Some(first) = tokens.insert(app_identity.clone(), name.to_owned()) {
        return Err(ConfigError::invalid(
            field("bot_token_ref"),
            format!("bot_token_ref is already used by bot {first:?}"),
        ));
    }
    Ok(ResolvedBot {
        channel_id: ChannelId::new("telegram"),
        bot_id: common.bot_id,
        enabled: common.enabled,
        agent_id: bot.agent_id.clone(),
        workspace_id: bot.workspace_id.clone(),
        preset_id: bot.preset_id,
        part_interval_ms: common.part_interval_ms,
        streaming: common.streaming,
        heartbeat: common.heartbeat,
        approval_timeout_secs: common.approval_timeout_secs,
        approval_buttons: common.approval_buttons,
        credential: BotCredential::Telegram {
            bot_token_ref: bot.bot_token_ref.clone(),
            api_base,
            proxy,
        },
        app_identity,
    })
}

/// The `[channels.feishu]` table.
///
/// The switch is the only named key; every other member is a bot table keyed
/// by `bot_id`. `deny_unknown_fields` cannot combine with `flatten`, so
/// a `[channels.feishu.enabled]` table fails while the master switch is
/// deserialized, before [`ChannelsConfig::resolve`] runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeishuChannelConfig {
    /// The channel master switch; a bot starts only when this and its own
    /// switch are both true.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// One entry per bot id.
    #[serde(flatten)]
    pub bots: BTreeMap<String, FeishuBotConfig>,
}

impl Default for FeishuChannelConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bots: BTreeMap::new(),
        }
    }
}

/// One `[channels.feishu.<bot_id>]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeishuBotConfig {
    /// The per-bot switch; absent means enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// The agent this bot talks to.
    pub agent_id: AgentId,
    /// The workspace its sessions use.
    pub workspace_id: WorkspaceId,
    /// The preset its sessions use; absent means the agent's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<PresetId>,
    /// The application identifier; not a secret.
    pub app_id: String,
    /// One of the three secret-reference schemes.
    pub app_secret_ref: String,
    /// `feishu` (default) or `lark`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// The acknowledgement reaction; defaults to [`DEFAULT_ACK_EMOJI`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack_emoji: Option<String>,
    /// The delay between consecutive parts; defaults to
    /// [`DEFAULT_PART_INTERVAL_MS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_interval_ms: Option<u32>,
    /// Preview a long answer in one card while it streams; default off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streaming: Option<bool>,
    /// Send the long-connection heartbeat ping; default on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<bool>,
    /// The channel approval timeout in seconds; defaults to
    /// [`DEFAULT_APPROVAL_TIMEOUT_SECS`] and is accepted in
    /// `1..=MAX_APPROVAL_TIMEOUT_SECS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_timeout_secs: Option<u64>,
    /// Render approval prompts as clickable cards; absent means enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_buttons: Option<bool>,
}

/// The `[channels.telegram]` table.
///
/// The switch is the only named key; every other member is a bot table keyed
/// by `bot_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramChannelConfig {
    /// The channel master switch; a bot starts only when this and its own
    /// switch are both true.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// One entry per bot id.
    #[serde(flatten)]
    pub bots: BTreeMap<String, TelegramBotConfig>,
}

impl Default for TelegramChannelConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bots: BTreeMap::new(),
        }
    }
}

/// One `[channels.telegram.<bot_id>]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramBotConfig {
    /// The per-bot switch; absent means enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// The agent this bot talks to.
    pub agent_id: AgentId,
    /// The workspace its sessions use.
    pub workspace_id: WorkspaceId,
    /// The preset its sessions use; absent means the agent's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<PresetId>,
    /// The bot token reference, with its scheme prefix.
    pub bot_token_ref: String,
    /// The Bot API base; defaults to [`DEFAULT_TELEGRAM_API_BASE`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base: Option<String>,
    /// The proxy URL, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// The delay between consecutive parts; defaults to
    /// [`DEFAULT_PART_INTERVAL_MS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_interval_ms: Option<u32>,
    /// Preview a long answer in one message while it streams; default off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streaming: Option<bool>,
    /// The channel approval timeout in seconds; defaults to
    /// [`DEFAULT_APPROVAL_TIMEOUT_SECS`] and is accepted in
    /// `1..=MAX_APPROVAL_TIMEOUT_SECS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_timeout_secs: Option<u64>,
    /// Render approval prompts as inline keyboard buttons; absent means
    /// enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_buttons: Option<bool>,
}

/// The platform credential of one configured bot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BotCredential {
    /// A Feishu or Lark application.
    Feishu {
        /// The application identifier; not a secret.
        app_id: String,
        /// The domain this bot connects to.
        domain: ChannelDomain,
        /// The secret reference, with its scheme prefix.
        app_secret_ref: String,
        /// The acknowledgement reaction.
        ack_emoji: String,
    },
    /// A Telegram bot.
    Telegram {
        /// The bot token reference, with its scheme prefix.
        bot_token_ref: String,
        /// The Bot API base URL.
        api_base: String,
        /// The proxy URL, if any.
        proxy: Option<String>,
    },
}

impl BotCredential {
    /// The acknowledgement reaction this platform supports.
    #[must_use]
    pub fn ack_emoji(&self) -> Option<&str> {
        match self {
            Self::Feishu { ack_emoji, .. } => Some(ack_emoji),
            Self::Telegram { .. } => None,
        }
    }
}

/// One configured bot after validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBot {
    /// The platform this bot serves.
    pub channel_id: ChannelId,
    /// The configured table name.
    pub bot_id: BotId,
    /// The master switch AND the bot switch.
    pub enabled: bool,
    /// The agent this bot talks to.
    pub agent_id: AgentId,
    /// The workspace its sessions use.
    pub workspace_id: WorkspaceId,
    /// The preset its sessions use, if any.
    pub preset_id: Option<PresetId>,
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
    /// The platform credential.
    pub credential: BotCredential,
    /// `<domain>:<app_id>` or `telegram:<bot_token_ref>`; a change here
    /// invalidates the bot's bindings.
    pub app_identity: String,
}

/// The keychain account for one bot, derived from its channel and id.
#[must_use]
pub fn channel_account(channel: &str, bot_id: &str) -> String {
    format!("channel-{channel}-{bot_id}")
}

/// The managed-store entry id for one bot's channel credential.
#[must_use]
pub fn channel_entry_id(channel: &str, bot_id: &str) -> String {
    format!("channels/{channel}/{bot_id}")
}

/// The keychain account that holds one bot's secret.
#[must_use]
pub fn keychain_account(channel: &str, bot_id: &BotId) -> String {
    channel_account(channel, bot_id.as_str())
}

/// Validate one secret reference against the bot's derived `keychain:` account
/// or `store:` entry.
///
/// `key` is the authored field name, so a rejected reference names the field
/// the author wrote (`app_secret_ref` or `bot_token_ref`).
fn validate_secret_ref(
    secret_ref: &str,
    channel: &str,
    bot_id: &BotId,
    key: &str,
) -> Result<(), String> {
    SecretSource::parse_channel(secret_ref, channel, bot_id.as_str())
        .map(|_| ())
        .map_err(|error| format!("{key}: {}", error.message))
}

/// Validate one Telegram Bot API base and return it without a trailing `/`.
fn validate_api_base(raw: &str) -> Result<String, String> {
    let url = Url::parse(raw).map_err(|_| "api_base must be an absolute URL".to_owned())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("api_base must use the http or https scheme".to_owned());
    }
    if url.host_str().is_none() {
        return Err("api_base must include a host".to_owned());
    }
    if url
        .path_segments()
        .is_some_and(|mut segments| segments.any(|segment| segment.starts_with("bot")))
    {
        return Err("api_base must not include a bot path segment".to_owned());
    }
    Ok(raw.trim_end_matches('/').to_owned())
}

/// Validate one proxy URL: it must parse and name a host.
fn validate_proxy(raw: &str) -> Result<(), String> {
    let url = Url::parse(raw).map_err(|_| "proxy must be an absolute URL".to_owned())?;
    if url.host_str().is_none() {
        return Err("proxy must include a host".to_owned());
    }
    Ok(())
}

fn default_true() -> bool {
    true
}

/// Whether an absent or empty Feishu table should be skipped on serialize.
fn skip_empty_feishu(value: &Option<FeishuChannelConfig>) -> bool {
    value.as_ref().is_none_or(|feishu| feishu.bots.is_empty())
}

/// Whether an absent or empty Telegram table should be skipped on serialize.
fn skip_empty_telegram(value: &Option<TelegramChannelConfig>) -> bool {
    value
        .as_ref()
        .is_none_or(|telegram| telegram.bots.is_empty())
}
