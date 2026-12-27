//! The sandbox probe views `security.status` carries (spec 53 §4.5).
//!
//! `rsia-protocol` cannot depend on the probing crate, so these closed enums
//! are the wire spelling of the core types and nothing else. They are defined
//! beside `views` and re-exported through it, so every caller keeps one path.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::security::ReadScope;

/// The backend the deployment asked the probe to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxPreferenceView {
    /// Probe the platform default order.
    Auto,
    /// Landlock, deferred to feature 53.1.
    Landlock,
    /// Bubblewrap on Linux.
    Bubblewrap,
    /// Firejail, deferred to feature 53.1.
    Firejail,
    /// Seatbelt on macOS.
    Seatbelt,
    /// Docker, deferred to feature 53.1.
    Docker,
    /// Explicitly no sandbox.
    None,
}

/// The backend the probe actually selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBackendView {
    /// Landlock, deferred to feature 53.1.
    Landlock,
    /// Bubblewrap on Linux.
    Bubblewrap,
    /// Firejail, deferred to feature 53.1.
    Firejail,
    /// Seatbelt on macOS.
    Seatbelt,
    /// Docker, deferred to feature 53.1.
    Docker,
    /// A Docker runtime helper, reserved for feature 53.1.
    DockerRuntime,
    /// No sandbox was selected.
    None,
}

impl SandboxBackendView {
    /// The `snake_case` wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Landlock => "landlock",
            Self::Bubblewrap => "bubblewrap",
            Self::Firejail => "firejail",
            Self::Seatbelt => "seatbelt",
            Self::Docker => "docker",
            Self::DockerRuntime => "docker_runtime",
            Self::None => "none",
        }
    }
}

/// How well one dimension, or the aggregate, is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementView {
    /// The dimension is fully isolated.
    Full,
    /// Some isolation exists, but not the full policy.
    Partial,
    /// The dimension is not isolated.
    Unavailable,
}

impl EnforcementView {
    /// The stable `snake_case` spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::Unavailable => "unavailable",
        }
    }
}

/// The egress policy the probe ran under.
///
/// `allow` means IP egress was permitted, so the aggregate enforcement can be
/// only partial even when the file-system dimension is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkEgressView {
    /// IP and unix socket egress are isolated.
    Deny,
    /// IP egress is permitted.
    Allow,
    /// IP egress is confined to a loopback proxy endpoint.
    Proxy,
}

impl NetworkEgressView {
    /// The stable `snake_case` spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Allow => "allow",
            Self::Proxy => "proxy",
        }
    }
}

/// The host scratch policy the probe or a live execution reports (spec 178).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScratchTmpView {
    /// The host scratch roots are denied.
    Deny,
    /// The configuration grants them.
    Allow,
    /// A one-shot escalation granted them for the current execution.
    Granted,
}

/// Whether a session proxy is currently listening.
///
/// It answers only that question: no host names, no allowlist size, and no
/// endpoint. The model-visible line carries the count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkProxyStatusView {
    /// Whether any session proxy is accepting connections.
    pub listening: bool,
    /// The sandbox-side bridge facts. Absent when the backend reaches the
    /// proxy directly, as Seatbelt does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<BridgeStatusView>,
}

/// The sandbox-side bridge facts `security.status` reports.
///
/// Only the fixed endpoint and its readiness: never a binary path, a socket
/// path, or a host name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeStatusView {
    /// The fixed loopback endpoint the payload's proxy variables name.
    pub listen: String,
    /// Whether the supervisor bound its listener and executed the payload.
    pub ready: bool,
}

/// The per-dimension result on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxDimensionsView {
    /// File-system isolation.
    pub files: EnforcementView,
    /// IP egress isolation.
    pub network: EnforcementView,
    /// Unix socket isolation.
    pub sockets: EnforcementView,
    /// Process visibility.
    pub process: EnforcementView,
}

/// The cached sandbox probe result `security.status` serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxStatusView {
    /// What the deployment asked for.
    pub requested: SandboxPreferenceView,
    /// What the probe selected.
    pub selected: SandboxBackendView,
    /// The aggregate enforcement of the selected backend.
    pub enforcement: EnforcementView,
    /// The per-dimension result.
    pub dimensions: SandboxDimensionsView,
    /// Whether `Auto` fell back to a different backend. Always false for an
    /// explicitly requested backend.
    pub fallback: bool,
    /// Why the probe reached this result, ending with the coverage caveat.
    pub reasons: Vec<String>,
    /// The kernel ABI, reserved for feature 53.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<u32>,
    /// The egress policy the probe ran under. Absent in payloads written
    /// before feature 139.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_egress: Option<NetworkEgressView>,
    /// Whether a session proxy is listening. Absent before feature 139.1 and
    /// when the egress policy is not `proxy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_proxy: Option<NetworkProxyStatusView>,
    /// The host scratch policy. Absent in payloads written before feature 178.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_tmp: Option<ScratchTmpView>,
    /// The effective read scope. Absent in payloads written before feature 309.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_scope: Option<ReadScope>,
    /// When the probe ran.
    pub probed_at: Timestamp,
}
