//! Exact-host allow entries derived from operator configuration (spec 167).

use rsia_core::config::{DEFAULT_TELEGRAM_API_BASE, McpTransportKind};
use rsia_core::context::model_limits::host_of;
use rsia_core::sandbox::proxy::ProxyEntry;
use rsia_protocol::ChannelDomain;

use super::DeploymentConfig;

/// The shape of one derived allow entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivedShape {
    /// An exact host name.
    Host,
    /// An exact IP literal.
    IpLiteral,
}

impl DerivedShape {
    /// The doctor label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "exact host",
            Self::IpLiteral => "exact IP literal",
        }
    }
}

/// One effective allow entry derived from operator configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedAllow {
    /// The exact host or IP literal, ASCII lowercase.
    pub host: String,
    /// The config key path, or the built-in constant name.
    pub source: String,
    /// The entry shape.
    pub shape: DerivedShape,
}

/// Derive exact-host allow entries from the deployment's own URLs.
///
/// Sources are the provider `base_url`, every remote (`http`) `mcp.servers`
/// entry with a `url`, the effective Telegram Bot API base per bot, and the
/// built-in Feishu/Lark base selected by each bot's `domain`. Entries are
/// deduplicated by host, keeping the first source in that order. A URL whose
/// host is not an exact host or IP literal (for example a wildcard or an empty
/// authority) is skipped, so derivation can never widen the allowlist.
#[must_use]
pub fn derived_allow(config: &DeploymentConfig) -> Vec<DerivedAllow> {
    let mut out: Vec<DerivedAllow> = Vec::new();
    let mut push = |url: &str, source: String| {
        let host = host_of(url);
        let host = host
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let entry = match ProxyEntry::parse(&host) {
            Ok(entry @ (ProxyEntry::Host(_) | ProxyEntry::Ip(_))) => entry,
            _ => return,
        };
        if out.iter().any(|existing| existing.host == host) {
            return;
        }
        let shape = if matches!(entry, ProxyEntry::Ip(_)) {
            DerivedShape::IpLiteral
        } else {
            DerivedShape::Host
        };
        out.push(DerivedAllow {
            host,
            source,
            shape,
        });
    };
    for (index, provider) in config.providers.iter().enumerate() {
        push(&provider.base_url, format!("providers.{index}.base_url"));
    }
    if let Some(mcp) = &config.mcp {
        for (index, server) in mcp.servers.iter().enumerate() {
            if server.resolved_transport() == McpTransportKind::Http
                && let Some(url) = server.url.as_deref()
            {
                push(url, format!("mcp.servers.{index}.url"));
            }
        }
    }
    if let Some(channels) = &config.channels {
        if let Some(telegram) = &channels.telegram {
            for (bot, entry) in &telegram.bots {
                match entry.api_base.as_deref() {
                    Some(url) => push(url, format!("channels.telegram.{bot}.api_base")),
                    None => push(
                        DEFAULT_TELEGRAM_API_BASE,
                        "DEFAULT_TELEGRAM_API_BASE".to_owned(),
                    ),
                }
            }
        }
        if let Some(feishu) = &channels.feishu {
            for entry in feishu.bots.values() {
                let domain = match entry.domain.as_deref() {
                    None => ChannelDomain::Feishu,
                    Some(raw) => match ChannelDomain::parse(raw) {
                        Some(domain) => domain,
                        None => continue,
                    },
                };
                let source = match domain {
                    ChannelDomain::Feishu => "FEISHU_API_BASE",
                    ChannelDomain::Lark => "LARK_API_BASE",
                };
                push(domain.api_base(), source.to_owned());
            }
        }
    }
    out
}
