//! The probe report and enumeration types (spec 53 §3).
//!
//! `BackendPreference` is what configuration may ask for; `SandboxBackend` is
//! what a probe may actually select. They are deliberately distinct: `Auto`
//! exists only in the preference, and a selected backend is never a
//! preference-only spelling.

use super::bridge::BridgeFacts;
use super::config::NetworkEgress;
use rsia_extension::SandboxEnforcement;
use rsia_protocol::{BlobRef, SandboxMode, Timestamp};
use serde::{Deserialize, Serialize};

/// What the deployment asked the probe to do.
///
/// `Auto` lets the probe walk the platform order. Every other variant pins one
/// backend, and a pinned backend that is unavailable does not fall back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackendPreference {
    /// Probe the platform default order.
    #[default]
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

impl BackendPreference {
    /// The `snake_case` spelling used by configuration and reports.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Landlock => "landlock",
            Self::Bubblewrap => "bubblewrap",
            Self::Firejail => "firejail",
            Self::Seatbelt => "seatbelt",
            Self::Docker => "docker",
            Self::None => "none",
        }
    }
}

/// The backend a probe actually selected.
///
/// `Auto` is absent by construction. `DockerRuntime` is the container posture
/// (spec 53.1): it is selected when rsia runs inside a deployment's container,
/// without a second sandbox layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBackend {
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
    /// A Docker runtime helper, the posture of running inside a container
    /// (spec 53.1).
    DockerRuntime,
    /// No sandbox was selected.
    #[default]
    None,
}

impl SandboxBackend {
    /// The `snake_case` spelling used by reports.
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

/// The four isolation dimensions a report describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxDimension {
    /// File-system isolation.
    Files,
    /// IP egress isolation.
    Network,
    /// Unix socket isolation.
    Sockets,
    /// Process visibility, a diagnostic and self-test dimension.
    Process,
}

impl SandboxDimension {
    /// The `snake_case` spelling used in diagnostics and records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Network => "network",
            Self::Sockets => "sockets",
            Self::Process => "process",
        }
    }
}

/// How well one dimension is isolated.
///
/// The comparison order is `Full > Partial > Unavailable`, so a caller can ask
/// whether a measured dimension reaches the isolation a backend's expected row
/// promises. It is implemented by rank, not declaration order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DimensionState {
    /// The dimension is fully isolated.
    Full,
    /// Some isolation exists, but not the full policy.
    Partial,
    /// The dimension is not isolated.
    Unavailable,
}

impl DimensionState {
    /// The rank used by the ordering, higher meaning better isolated.
    const fn rank(self) -> u8 {
        match self {
            Self::Full => 2,
            Self::Partial => 1,
            Self::Unavailable => 0,
        }
    }
}

impl PartialOrd for DimensionState {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DimensionState {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

/// Whether a backend permits IP egress and unix socket egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkOutbound {
    /// Neither IP nor unix socket egress is permitted.
    Isolated,
    /// IP egress is permitted; unix socket egress is isolated except DNS.
    IpOnly,
    /// Both IP and unix socket egress are permitted.
    Open,
    /// IP egress is confined to one declared loopback endpoint, with no DNS
    /// and no unix-socket egress.
    ProxyEndpoint,
}

/// The per-dimension result of one probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxDimensions {
    /// File-system isolation.
    pub files: DimensionState,
    /// IP egress isolation.
    pub network: DimensionState,
    /// Unix socket isolation.
    pub sockets: DimensionState,
    /// Process visibility.
    pub process: DimensionState,
}

/// The launcher capabilities a probe established for one backend.
///
/// The fields mirror the flags the launcher can actually pass, not the policy
/// the deployment wants, so a backend row is a measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendCapabilities {
    /// Whether the launcher can create a network namespace.
    pub unshare_net: bool,
    /// Whether the launcher can create a PID namespace.
    pub unshare_pid: bool,
    /// Whether the sandbox permits outbound network access, and to what.
    pub network_outbound: NetworkOutbound,
}

impl SandboxDimensions {
    /// The aggregate enforcement of these dimensions.
    ///
    /// Only the file-system, network, and socket dimensions participate.
    /// Process visibility is a diagnostic and self-test dimension: it never
    /// raises the aggregate, so `Full` here always implies the isolation a
    /// caller requiring full enforcement depends on.
    #[must_use]
    pub const fn enforcement(self) -> SandboxEnforcement {
        use DimensionState::{Full, Unavailable};
        if matches!(self.files, Unavailable)
            && matches!(self.network, Unavailable)
            && matches!(self.sockets, Unavailable)
        {
            SandboxEnforcement::Unavailable
        } else if matches!(self.files, Full)
            && matches!(self.network, Full)
            && matches!(self.sockets, Full)
        {
            SandboxEnforcement::Full
        } else {
            SandboxEnforcement::Partial
        }
    }

    /// The dimensions the spec's §4.2 table assigns to one backend.
    ///
    /// Deferred backends (`Landlock`, `Firejail`, `Docker`) and `None` are all
    /// `Unavailable`: a backend this version never probes isolates nothing yet.
    /// `DockerRuntime` is the container posture, whose boundaries belong to the
    /// deployment, so no dimension is `Full`.
    #[must_use]
    pub const fn for_backend(
        backend: SandboxBackend,
        capabilities: BackendCapabilities,
    ) -> SandboxDimensions {
        use DimensionState::{Full, Partial, Unavailable};
        use NetworkOutbound::{IpOnly, Isolated, Open, ProxyEndpoint};
        match backend {
            SandboxBackend::Bubblewrap => {
                if matches!(capabilities.network_outbound, ProxyEndpoint) {
                    // The outer supervisor shares a namespace that has only
                    // `lo`, so egress exists but is confined to one endpoint.
                    return Self {
                        files: Full,
                        network: Partial,
                        sockets: Full,
                        process: if capabilities.unshare_pid {
                            Full
                        } else {
                            Unavailable
                        },
                    };
                }
                if capabilities.unshare_net && capabilities.unshare_pid {
                    Self::full()
                } else if capabilities.unshare_pid {
                    Self {
                        files: Full,
                        network: Unavailable,
                        sockets: Unavailable,
                        process: Full,
                    }
                } else {
                    Self {
                        files: Full,
                        network: Unavailable,
                        sockets: Unavailable,
                        process: Unavailable,
                    }
                }
            }
            SandboxBackend::Seatbelt => {
                let (network, sockets) = match capabilities.network_outbound {
                    Isolated => (Full, Full),
                    IpOnly => (Partial, Partial),
                    Open => (Partial, Unavailable),
                    ProxyEndpoint => (Partial, Full),
                };
                Self {
                    files: Full,
                    network,
                    sockets,
                    process: Full,
                }
            }
            SandboxBackend::DockerRuntime => Self::docker_runtime(false),
            SandboxBackend::Landlock
            | SandboxBackend::Firejail
            | SandboxBackend::Docker
            | SandboxBackend::None => Self {
                files: Unavailable,
                network: Unavailable,
                sockets: Unavailable,
                process: Unavailable,
            },
        }
    }

    /// Every dimension fully isolated.
    #[must_use]
    pub const fn full() -> SandboxDimensions {
        Self {
            files: DimensionState::Full,
            network: DimensionState::Full,
            sockets: DimensionState::Full,
            process: DimensionState::Full,
        }
    }

    /// The container posture's row: the deployment's boundary is real, but
    /// rsia enforced none of it, so no dimension is `Full`. A `proxy` egress
    /// policy has no bridge inside a container, so network is `Unavailable`.
    #[must_use]
    pub const fn docker_runtime(proxied: bool) -> SandboxDimensions {
        Self {
            files: DimensionState::Partial,
            network: if proxied {
                DimensionState::Unavailable
            } else {
                DimensionState::Partial
            },
            sockets: DimensionState::Partial,
            process: DimensionState::Partial,
        }
    }
}

/// The result of one candidate backend attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    /// The candidate was selected.
    Selected,
    /// The candidate's launcher was missing or unusable.
    Rejected,
    /// The candidate ran but failed its self-test.
    SelfTestFailed,
    /// The candidate is not probed in this version.
    Skipped,
    /// The candidate belongs to feature 53.1.
    Deferred,
}

/// One backend's attempt, with a fixed short identifier and a readable reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeAttempt {
    /// The candidate backend.
    pub backend: SandboxBackend,
    /// What happened to it.
    pub outcome: AttemptOutcome,
    /// A fixed short identifier plus a readable reason; never a secret.
    pub detail: String,
}

/// The full result of one probe, cached by the runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    /// What the deployment asked for.
    pub requested: BackendPreference,
    /// What the probe selected.
    pub selected: SandboxBackend,
    /// The aggregate enforcement of the selected backend.
    pub enforcement: SandboxEnforcement,
    /// The per-dimension result.
    pub dimensions: SandboxDimensions,
    /// Every attempt, in probing order.
    pub attempts: Vec<ProbeAttempt>,
    /// Whether `Auto` fell back to a different backend. Always false for an
    /// explicitly requested backend.
    pub fallback: bool,
    /// The kernel ABI, reserved for feature 53.1.
    pub abi: Option<u32>,
    /// The kernel version string, when known.
    pub kernel: Option<String>,
    /// The platform name.
    pub platform: String,
    /// When the probe ran.
    pub probed_at: Timestamp,
    /// The hash of the resolved sandbox configuration.
    pub config_hash: BlobRef,
    /// The egress policy this probe ran under.
    pub network_egress: NetworkEgress,
    /// The bridge a Linux `proxy` sandbox was proved to have. Absent for every
    /// other backend, including Seatbelt, which reaches the proxy directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<BridgeFacts>,
}

/// The five facts the model-visible policy segment states about this turn's
/// sandbox.
///
/// They are a resolved snapshot: the mode the turn runs under, how completely
/// the selected backend enforces isolation, which backend that is, how well the
/// filesystem itself is isolated, and the egress policy the probe ran under.
/// Keeping them in one value means the prompt can never show a mode, an
/// enforcement, an egress policy, and a filesystem row that came from two
/// different probe results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxFacts {
    /// The sandbox mode this turn runs under.
    pub mode: SandboxMode,
    /// How completely the selected backend enforces isolation.
    ///
    /// Retained as a contract fact for C4; the model-visible line no longer
    /// uses it as its subject.
    pub enforcement: SandboxEnforcement,
    /// The backend the probe selected.
    pub backend: SandboxBackend,
    /// How well the filesystem itself is isolated.
    ///
    /// This is the report's measured `files` dimension, not a value inferred
    /// from `enforcement` or the egress policy: a `deny` report whose files are
    /// `Full` while network and sockets are degraded must still say
    /// `files: isolated`.
    pub files: DimensionState,
    /// The network egress policy the probe proved.
    pub network_egress: NetworkEgress,
    /// The number of proxy allow entries, present exactly when egress is
    /// `proxy`.
    pub proxy_hosts: Option<usize>,
}
