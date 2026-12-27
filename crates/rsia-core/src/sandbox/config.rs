//! The `[sandbox]` configuration table (spec 53 §3).

use std::path::PathBuf;

use super::BackendPreference;
use super::KNOWN_TOOL_IDS;
use crate::config::ConfigError;
use rsia_protocol::BlobRef;
use rsia_protocol::security::ReadScope;
use serde::{Deserialize, Serialize};

/// The default `require_full_for` entry.
const DEFAULT_REQUIRE_FULL_TOOL: &str = crate::tools::shell::SHELL_EXEC_ID;
/// The default probe deadline in milliseconds.
const DEFAULT_PROBE_TIMEOUT_MS: u64 = 2_000;

/// Whether the sandbox policy permits IP egress. Defaults to `Deny`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkEgress {
    /// IP and unix socket egress must both be isolated; a backend that cannot
    /// produce this row is refused by the gate.
    #[default]
    Deny,
    /// IP egress is permitted; unix socket egress remains isolated where the
    /// backend can do so.
    Allow,
    /// The sandbox may reach only one loopback proxy endpoint; the proxy
    /// decides which targets are reachable.
    Proxy,
}

/// How the proxy treats a target outside the allowlist (spec 45.5 §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkOnDenied {
    /// Refuse the connection with a 403.
    #[default]
    Deny,
    /// Hold the connection and ask an approver for `once` or `session`.
    Ask,
}

/// Whether the Seatbelt profile grants the host scratch roots (spec 178, 309.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScratchTmp {
    /// The profile grants the trusted host scratch roots (spec 178 §3); the
    /// default since 309.1.
    #[default]
    Allow,
    /// The profile grants nothing beyond the workspace; restores the pre-309.1
    /// default.
    Deny,
}

/// The `[sandbox.fs]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct FsTable {
    /// The host scratch root policy (spec 178); absent means `allow` (309.1).
    pub scratch_tmp: Option<ScratchTmp>,
    /// The requested read scope; absent means `scoped` (spec 309 §3.1).
    pub read_scope: Option<ReadScope>,
}

/// The `[sandbox.network.policy]` table, also the effective policy shape.
///
/// All four fields have natural defaults, and resolution normalizes the two
/// lists, so no second policy type is needed. [`SandboxConfig::hash`]
/// serializes this directly and therefore changes when a list does.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NetworkPolicy {
    /// Exact hosts, exact IP literals, and `*.suffix` entries that may be
    /// reached through the proxy.
    pub allow: Vec<String>,
    /// Entries that are always refused, ahead of any allow entry.
    pub deny: Vec<String>,
    /// What an allowlist miss does (spec 45.5 §3.4).
    pub on_denied: NetworkOnDenied,
    /// Whether the sandbox may bind and listen on loopback TCP.
    pub allow_local_bind: bool,
}

/// The `[sandbox.network]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct NetworkTable {
    /// The egress policy.
    pub egress: Option<NetworkEgress>,
    /// The proxy target policy; only valid when `egress = "proxy"`.
    pub policy: Option<NetworkPolicy>,
}

/// The `[sandbox]` table as written in `config.toml`.
///
/// Every field is optional so one entry can be changed without restating the
/// rest. Absent means the spec default, not zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct SandboxTable {
    /// The requested backend.
    pub backend: Option<BackendPreference>,
    /// Tools that fail closed unless enforcement is full.
    pub require_full_for: Option<Vec<String>>,
    /// Whether an unavailable sandbox may be bypassed in danger-full-access.
    pub allow_unavailable: Option<bool>,
    /// Extra read-only roots.
    pub extra_read_paths: Option<Vec<PathBuf>>,
    /// Extra writable roots.
    pub extra_write_paths: Option<Vec<PathBuf>>,
    /// The `[sandbox.network]` table.
    pub network: Option<NetworkTable>,
    /// The `[sandbox.fs]` table.
    pub fs: Option<FsTable>,
    /// The per-step probe deadline in milliseconds.
    pub probe_timeout_ms: Option<u64>,
}

impl SandboxTable {
    /// Resolve the table into the effective [`SandboxConfig`].
    ///
    /// # Errors
    ///
    /// Returns `ConfigInvalid` when a `require_full_for` entry is not a
    /// registered tool id, or when `probe_timeout_ms` is zero.
    pub fn resolve(&self) -> Result<SandboxConfig, ConfigError> {
        let defaults = SandboxConfig::default();
        let require_full_for = match &self.require_full_for {
            Some(entries) => {
                let mut resolved = Vec::with_capacity(entries.len());
                for entry in entries {
                    let normalized = entry.to_ascii_lowercase();
                    if !KNOWN_TOOL_IDS.contains(&normalized.as_str()) {
                        return Err(ConfigError::invalid(
                            "sandbox.require_full_for",
                            format!("{entry} is not a registered tool id"),
                        ));
                    }
                    resolved.push(normalized);
                }
                resolved
            }
            None => defaults.require_full_for,
        };
        let probe_timeout_ms = self.probe_timeout_ms.unwrap_or(defaults.probe_timeout_ms);
        if probe_timeout_ms == 0 {
            return Err(ConfigError::invalid(
                "sandbox.probe_timeout_ms",
                "the probe timeout must be greater than zero",
            ));
        }
        let network_egress = self
            .network
            .as_ref()
            .and_then(|network| network.egress)
            .unwrap_or(defaults.network_egress);
        let policy_table = self
            .network
            .as_ref()
            .and_then(|network| network.policy.clone());
        let policy = match (network_egress, policy_table) {
            (NetworkEgress::Proxy, Some(policy)) => Some(policy.normalized()?),
            (NetworkEgress::Proxy, None) => Some(NetworkPolicy::default()),
            (_, Some(_)) => {
                return Err(ConfigError::invalid(
                    "sandbox.network.policy",
                    "the policy subtable is only valid when sandbox.network.egress = \"proxy\"",
                ));
            }
            (_, None) => None,
        };
        let scratch_tmp = self
            .fs
            .as_ref()
            .and_then(|fs| fs.scratch_tmp)
            .unwrap_or(defaults.scratch_tmp);
        let read_scope = self
            .fs
            .as_ref()
            .and_then(|fs| fs.read_scope)
            .unwrap_or(DEFAULT_READ_SCOPE);
        Ok(SandboxConfig {
            backend: self.backend.unwrap_or(defaults.backend),
            require_full_for,
            allow_unavailable: self.allow_unavailable.unwrap_or(defaults.allow_unavailable),
            extra_read_paths: self
                .extra_read_paths
                .clone()
                .unwrap_or(defaults.extra_read_paths),
            extra_write_paths: self
                .extra_write_paths
                .clone()
                .unwrap_or(defaults.extra_write_paths),
            network_egress,
            policy,
            scratch_tmp,
            read_scope,
            probe_timeout_ms,
        })
    }
}

/// The effective sandbox configuration after defaults are applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// The requested backend.
    pub backend: BackendPreference,
    /// Tools that fail closed unless enforcement is full.
    pub require_full_for: Vec<String>,
    /// Whether an unavailable sandbox may be bypassed in danger-full-access.
    pub allow_unavailable: bool,
    /// Extra read-only roots, canonicalized at ruleset construction.
    pub extra_read_paths: Vec<PathBuf>,
    /// Extra writable roots, canonicalized at ruleset construction.
    pub extra_write_paths: Vec<PathBuf>,
    /// Whether the sandbox policy permits IP egress.
    pub network_egress: NetworkEgress,
    /// The effective network policy, present exactly when egress is `proxy`.
    pub policy: Option<NetworkPolicy>,
    /// Whether the sandbox may write the host scratch roots (spec 178).
    #[serde(default)]
    pub scratch_tmp: ScratchTmp,
    /// The resolved read scope (spec 309 §3.1); defaults to `scoped` even
    /// though the enum's own default is `full_disk`.
    #[serde(default = "default_scoped_read_scope")]
    pub read_scope: ReadScope,
    /// The per-step probe deadline in milliseconds.
    pub probe_timeout_ms: u64,
}

fn default_scoped_read_scope() -> ReadScope {
    DEFAULT_READ_SCOPE
}

/// The read scope every absent configuration key resolves to (spec 309 §3.1).
const DEFAULT_READ_SCOPE: ReadScope = ReadScope::Scoped;

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            backend: BackendPreference::Auto,
            require_full_for: vec![DEFAULT_REQUIRE_FULL_TOOL.to_owned()],
            allow_unavailable: false,
            extra_read_paths: Vec::new(),
            extra_write_paths: Vec::new(),
            network_egress: NetworkEgress::Deny,
            policy: None,
            scratch_tmp: ScratchTmp::default(),
            read_scope: DEFAULT_READ_SCOPE,
            probe_timeout_ms: DEFAULT_PROBE_TIMEOUT_MS,
        }
    }
}

impl SandboxConfig {
    /// Whether `report` was probed under this configuration's egress policy.
    ///
    /// A cached report describes the policy it ran under; serving one probed
    /// under a different policy would describe capabilities this configuration
    /// never established.
    #[must_use]
    pub fn permits_report(&self, report: &super::ProbeReport) -> bool {
        report.config_hash == self.hash()
    }

    /// The hash of this configuration, used in the probe cache key.
    #[must_use]
    pub fn hash(&self) -> BlobRef {
        let bytes = serde_json::to_vec(self).expect("the sandbox config serializes to JSON");
        crate::context::blob_of(&bytes)
    }
}
