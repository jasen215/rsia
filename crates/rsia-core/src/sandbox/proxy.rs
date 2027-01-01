//! Proxy host patterns and the target decision (spec 139.1).
//!
//! Parsing is separate from matching so configuration can reject a bad
//! pattern at load time and the runtime matcher can be built once per proxy.

use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;

use crate::config::ConfigError;
use rsia_extension::ProxyEndpoint;
use rsia_protocol::{Timestamp, is_askable_private_ip};

use super::config::NetworkPolicy;

/// One parsed entry from `[sandbox.network.policy] allow` or `deny`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyEntry {
    /// An exact host name.
    Host(String),
    /// An exact IP literal.
    Ip(IpAddr),
    /// A suffix with the leading `*.` removed. It matches the apex itself and
    /// every strict subdomain, so one entry covers a whole site.
    Suffix(String),
}

impl ProxyEntry {
    /// Parse one configured entry.
    ///
    /// Accepts exactly three shapes: `host.example`, an exact IP literal, and
    /// `*.example.com`. Nothing is rewritten.
    ///
    /// # Errors
    ///
    /// Returns a readable reason when the entry is not one of those shapes.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() {
            return Err("the host pattern is empty".to_owned());
        }
        if raw.len() > 253 {
            return Err("the host pattern is longer than 253 bytes".to_owned());
        }
        if !raw.is_ascii() {
            return Err("the host pattern must be ASCII".to_owned());
        }
        if let Ok(ip) = raw.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }
        if raw
            .chars()
            .any(|ch| matches!(ch, '/' | '@' | ':' | '?' | '#') || ch.is_whitespace())
        {
            return Err(
                "the host pattern may not carry a scheme, path, userinfo, port, or whitespace"
                    .to_owned(),
            );
        }
        if let Some(suffix) = raw.strip_prefix("*.") {
            if suffix.contains('*') {
                return Err("only a single leading `*.` wildcard is allowed".to_owned());
            }
            validate_host(suffix)?;
            return Ok(Self::Suffix(suffix.to_owned()));
        }
        if raw.contains('*') {
            return Err("only a single leading `*.` wildcard is allowed".to_owned());
        }
        validate_host(raw)?;
        Ok(Self::Host(raw.to_owned()))
    }

    /// Whether a host name matches this entry.
    #[must_use]
    pub fn matches_host(&self, host: &str) -> bool {
        match self {
            Self::Host(expected) => expected.eq_ignore_ascii_case(host),
            Self::Suffix(suffix) => {
                host.eq_ignore_ascii_case(suffix)
                    || (host.len() > suffix.len() + 1
                        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
                        && host[host.len() - suffix.len()..].eq_ignore_ascii_case(suffix))
            }
            Self::Ip(_) => false,
        }
    }

    /// Whether an address matches this entry.
    #[must_use]
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        matches!(self, Self::Ip(expected) if *expected == ip)
    }
}

/// Validate dotted host labels: no empty label, at most 63 bytes each, only
/// ASCII alphanumerics and hyphens, and no leading or trailing hyphen.
fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("the host pattern has no host".to_owned());
    }
    for label in host.split('.') {
        if label.is_empty() {
            return Err("the host pattern has an empty label".to_owned());
        }
        if label.len() > 63 {
            return Err("a host label is longer than 63 bytes".to_owned());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("a host label may not start or end with a hyphen".to_owned());
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("a host label contains an invalid character".to_owned());
        }
    }
    Ok(())
}

/// Normalize one configured list: lowercase, validate, sort, and deduplicate.
///
/// # Errors
///
/// Returns `ConfigInvalid` naming `base[i]` for the first bad entry.
pub(crate) fn normalize(entries: &[String], base: &str) -> Result<Vec<String>, ConfigError> {
    let mut out = Vec::with_capacity(entries.len());
    for (index, raw) in entries.iter().enumerate() {
        if raw.trim() != raw {
            return Err(ConfigError::invalid(
                format!("{base}[{index}]"),
                "the host pattern has leading or trailing whitespace",
            ));
        }
        let lowered = raw.to_ascii_lowercase();
        ProxyEntry::parse(&lowered)
            .map_err(|message| ConfigError::invalid(format!("{base}[{index}]"), message))?;
        out.push(lowered);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

impl NetworkPolicy {
    /// Validate and normalize the two lists.
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` naming the offending entry.
    pub fn normalized(&self) -> Result<Self, ConfigError> {
        Ok(Self {
            allow: normalize(&self.allow, "sandbox.network.policy.allow")?,
            deny: normalize(&self.deny, "sandbox.network.policy.deny")?,
            on_denied: self.on_denied,
            allow_local_bind: self.allow_local_bind,
        })
    }

    /// Union the manual allowlist with extra exact-host entries.
    ///
    /// Entries are lowercased, sorted, and deduplicated with the manual list so
    /// the result has the same shape [`Self::normalized`] produces. An extra
    /// entry that is not an exact host or IP literal (a wildcard pattern or a
    /// malformed host) is ignored, so a caller cannot widen the list by
    /// accident. Deny and the remaining fields are unchanged.
    #[must_use]
    pub fn merged_with_allow(&self, extra: &[String]) -> Self {
        let mut allow = self.allow.clone();
        for entry in extra {
            let lowered = entry.to_ascii_lowercase();
            if matches!(
                ProxyEntry::parse(&lowered),
                Ok(ProxyEntry::Host(_) | ProxyEntry::Ip(_))
            ) {
                allow.push(lowered);
            }
        }
        allow.sort();
        allow.dedup();
        Self {
            allow,
            deny: self.deny.clone(),
            on_denied: self.on_denied,
            allow_local_bind: self.allow_local_bind,
        }
    }

    /// The number of allow entries the model line reports.
    #[must_use]
    pub fn allow_count(&self) -> usize {
        self.allow.len()
    }
}

/// What one target decision concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyDecision {
    /// The target may be reached at this exact address.
    Allowed(IpAddr),
    /// The target must be refused for this reason.
    Denied(ProxyDenialReason),
}

/// Why a target was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyDenialReason {
    /// No allow entry matched the target.
    Allowlist,
    /// A deny entry matched the target.
    Denylist,
    /// The target resolves to a private, loopback, link-local, or metadata
    /// address that no exact literal allowed.
    PrivateTarget,
}

impl ProxyDenialReason {
    /// The frozen reason code returned in the 403 body.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Allowlist => "blocked-by-allowlist",
            Self::Denylist => "blocked-by-denylist",
            Self::PrivateTarget => "blocked-by-private-target",
        }
    }
}

/// The parsed allow and deny entries a running proxy consults.
#[derive(Debug, Clone)]
pub struct ProxyMatcher {
    allow: Vec<ProxyEntry>,
    deny: Vec<ProxyEntry>,
}

impl ProxyMatcher {
    /// Build a matcher from a normalized policy.
    ///
    /// # Errors
    ///
    /// Returns the first parse failure. Configuration rejects these earlier,
    /// so a failure here means a programmatic caller bypassed resolution.
    pub fn new(policy: &NetworkPolicy) -> Result<Self, String> {
        let allow = parse_all(&policy.allow)?;
        let mut deny = parse_all(&policy.deny)?;
        // The self-test's probe host is reserved. It must always produce a
        // definite 403: under `on_denied = "ask"` an allowlist miss is held
        // for an approver, and the probe's two-second ceiling expires long
        // before a human answers, which would fail every self-test.
        let probe = ProxyEntry::Host(super::selftest::PROXY_PROBE_HOST.to_owned());
        if !deny.contains(&probe) {
            deny.push(probe);
        }
        Ok(Self { allow, deny })
    }

    /// The number of allow entries.
    #[must_use]
    pub fn allow_count(&self) -> usize {
        self.allow.len()
    }

    /// The denial a host pattern alone proves, before DNS resolution.
    ///
    /// A name outside the allowlist is refused without resolving it. An IP
    /// literal returns `Some(Denylist)` when a deny entry matches it, and
    /// `None` otherwise because its decision needs the address rules.
    #[must_use]
    pub fn decide_host_pattern(&self, host: &str) -> Option<ProxyDenialReason> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self
                .deny
                .iter()
                .any(|entry| entry.matches_ip(ip))
                .then_some(ProxyDenialReason::Denylist);
        }
        if self.deny.iter().any(|entry| entry.matches_host(host)) {
            return Some(ProxyDenialReason::Denylist);
        }
        if !self.allow.iter().any(|entry| entry.matches_host(host)) {
            return Some(ProxyDenialReason::Allowlist);
        }
        None
    }

    /// Decide a target from its name and one resolved address set.
    #[must_use]
    pub fn decide_resolved(&self, host: &str, addrs: &[IpAddr]) -> ProxyDecision {
        self.decide_with(host, addrs, false)
    }

    /// Decide a target from its name and already resolved addresses.
    #[must_use]
    pub fn decide(&self, host: &str, addrs: &[IpAddr]) -> ProxyDecision {
        self.decide_resolved(host, addrs)
    }

    /// Decide a target an approver released for this session.
    ///
    /// The allowlist host match is already satisfied by the grant, so it is
    /// skipped; the deny list, private-address classes, and the one-resolution
    /// rule still apply (spec 45.5 §3.4).
    #[must_use]
    pub fn decide_granted(&self, host: &str, addrs: &[IpAddr]) -> ProxyDecision {
        self.decide_with(host, addrs, true)
    }

    /// The shared resolution rules; `granted` skips only the allowlist match.
    fn decide_with(&self, host: &str, addrs: &[IpAddr], granted: bool) -> ProxyDecision {
        if self.deny.iter().any(|entry| entry.matches_host(host))
            || self
                .deny
                .iter()
                .any(|entry| addrs.iter().any(|ip| entry.matches_ip(*ip)))
        {
            return ProxyDecision::Denied(ProxyDenialReason::Denylist);
        }
        if let Ok(target) = host.parse::<IpAddr>() {
            if self.deny.iter().any(|entry| entry.matches_ip(target)) {
                return ProxyDecision::Denied(ProxyDenialReason::Denylist);
            }
            return decide_literal(target, &self.allow, granted);
        }
        if addrs.is_empty() {
            return ProxyDecision::Denied(ProxyDenialReason::Allowlist);
        }
        if addrs.iter().any(|ip| classify_ip(*ip) != IpClass::Public) {
            if !is_askable_private_target(host, addrs) {
                return ProxyDecision::Denied(ProxyDenialReason::PrivateTarget);
            }
            // The exact name `localhost` resolving into the askable set is the
            // only hostname exception: a grant or an explicit allow entry
            // releases it (spec 45.6 §3.2).
            if granted || self.allow.iter().any(|entry| entry.matches_host(host)) {
                return ProxyDecision::Allowed(addrs[0]);
            }
            return ProxyDecision::Denied(ProxyDenialReason::PrivateTarget);
        }
        if !granted && !self.allow.iter().any(|entry| entry.matches_host(host)) {
            return ProxyDecision::Denied(ProxyDenialReason::Allowlist);
        }
        ProxyDecision::Allowed(addrs[0])
    }
}

/// One proxy target, and the key of every network approval, session grant and
/// denial record (spec 309.3 §3.1). The port is never `0`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NetworkTarget {
    /// The lowercased host, or an IP literal.
    pub host: String,
    /// The authority port; `80` when a rewritten request omitted it.
    pub port: u16,
}

/// The `host:port` authority a target names, bracketing IPv6 literals.
///
/// This is the one place that renders a network target (spec 309.3 §3.1):
/// the approval card, the audit lines, and the model-visible denial list all
/// call it.
#[must_use]
pub fn format_authority(host: &str, port: u16) -> String {
    if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// One denial record read by the execution that triggered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyDenial {
    /// When the proxy refused the target.
    pub at: Timestamp,
    /// The target host name or literal, never a URL.
    pub host: String,
    /// The authority port of the refused target; never `0`.
    pub port: u16,
    /// The frozen reason code.
    pub reason: &'static str,
}

/// The execution-side view of one session's proxy.
pub trait SessionProxy: Send + Sync {
    /// The endpoint this execution must use.
    fn endpoint(&self) -> ProxyEndpoint;
    /// Whether the proxy is still accepting connections.
    fn is_listening(&self) -> bool;
    /// Every denial recorded at or after `since`.
    fn denials_since(&self, since: Timestamp) -> Vec<ProxyDenial>;
    /// The unix socket a bubblewrap bridge connects to, when the proxy bound
    /// one. Seatbelt never uses it.
    fn bridge_socket(&self) -> Option<PathBuf> {
        None
    }
}

fn parse_all(entries: &[String]) -> Result<Vec<ProxyEntry>, String> {
    entries
        .iter()
        .map(|entry| ProxyEntry::parse(entry))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpClass {
    Public,
    /// Loopback or RFC1918: askable when `on_denied = "ask"`.
    PrivateAskable,
    /// CGNAT, ULA, `0.0.0.0/8`, and the unspecified address: an exact allow
    /// entry is the only release, never an approval.
    PrivateSilent,
    LinkLocalOrMetadata,
}

fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(ip) => {
            if is_askable_private_ip(IpAddr::V4(ip)) {
                return IpClass::PrivateAskable;
            }
            if ip.is_unspecified() {
                return IpClass::PrivateSilent;
            }
            let octets = ip.octets();
            if octets[0] == 169 && octets[1] == 254 {
                return IpClass::LinkLocalOrMetadata;
            }
            if octets[0] == 100 && (64..=127).contains(&octets[1]) {
                return IpClass::PrivateSilent;
            }
            if octets[0] == 0 {
                return IpClass::PrivateSilent;
            }
            IpClass::Public
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return classify_ip(IpAddr::V4(mapped));
            }
            if is_askable_private_ip(IpAddr::V6(ip)) {
                return IpClass::PrivateAskable;
            }
            let segments = ip.segments();
            if ip.is_unspecified() {
                return IpClass::PrivateSilent;
            }
            if segments[0] & 0xfe00 == 0xfc00 {
                return IpClass::PrivateSilent;
            }
            if segments[0] & 0xffc0 == 0xfe80 {
                return IpClass::LinkLocalOrMetadata;
            }
            IpClass::Public
        }
    }
}

/// Whether `host` is an IP literal or the exact name `localhost`, and every
/// address it reached is loopback or RFC1918 (spec 45.6 §3.2).
#[must_use]
pub fn is_askable_private_target(host: &str, addrs: &[IpAddr]) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return classify_ip(ip) == IpClass::PrivateAskable;
    }
    if !host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    !addrs.is_empty()
        && addrs
            .iter()
            .all(|ip| classify_ip(*ip) == IpClass::PrivateAskable)
}

fn decide_literal(target: IpAddr, allow: &[ProxyEntry], granted: bool) -> ProxyDecision {
    let exact = allow.iter().any(|entry| entry.matches_ip(target));
    match classify_ip(target) {
        IpClass::LinkLocalOrMetadata => ProxyDecision::Denied(ProxyDenialReason::PrivateTarget),
        IpClass::PrivateAskable => {
            if exact || granted {
                ProxyDecision::Allowed(target)
            } else {
                ProxyDecision::Denied(ProxyDenialReason::PrivateTarget)
            }
        }
        IpClass::PrivateSilent => {
            if exact {
                ProxyDecision::Allowed(target)
            } else {
                ProxyDecision::Denied(ProxyDenialReason::PrivateTarget)
            }
        }
        IpClass::Public => {
            if exact || granted {
                ProxyDecision::Allowed(target)
            } else {
                ProxyDecision::Denied(ProxyDenialReason::Allowlist)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ProxyEntry;

    #[test]
    fn a_suffix_matches_the_apex_and_every_subdomain() {
        let entry = ProxyEntry::parse("*.example.com").unwrap();
        assert!(entry.matches_host("example.com"));
        assert!(entry.matches_host("a.example.com"));
        assert!(entry.matches_host("a.b.example.com"));
        assert!(!entry.matches_host("badexample.com"));
        assert!(!entry.matches_host("example.com.evil"));
    }
}
