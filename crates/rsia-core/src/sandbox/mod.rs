//! Sandbox backend probing and selection (spec 53).
//!
//! The module owns the report types, the `[sandbox]` configuration table, the
//! rule set a backend enforces, environment sanitation, host root discovery,
//! launcher resolution, failure classification, the cheap startup probe, and
//! the full self-tested probe runner behind `SandboxService::prepare`.

pub mod audit;
pub mod backend;
pub mod bridge;
mod cache;
pub mod classify;
pub mod client_env;
pub mod clock;
pub mod config;
pub mod container;
pub mod credential;
pub mod diagnosis;
pub mod env;
pub mod full_probe;
pub mod gate;
pub mod git;
mod host_tools;
pub mod launcher;
pub mod platform;
pub mod preset;
pub mod probe;
pub mod protected_fs;
pub mod proxy;
pub mod roots;
pub mod ruleset;
pub mod selftest;
pub mod service;
mod service_support;
pub mod socket;
pub mod ssh_agent;
pub mod status;
pub mod text;
pub mod types;
pub mod writable;

pub use crate::tools::shell::PolicyPathSet;
pub use audit::{NoopAudit, SandboxAuditEvent, SandboxAuditKind, SandboxAuditSink};
pub use backend::{CandidateBuilder, HandleProtected, SandboxHandle, SystemCandidateBuilder};
pub use bridge::{
    AlwaysReadyBridge, BRIDGE_FAILURE_EXIT, BRIDGE_LISTEN, BRIDGE_PORT, BRIDGE_SOCKET_ENV,
    BRIDGE_STDERR_PREFIX, BRIDGE_SUBCOMMAND, BridgeFacts, BridgeProbe, BridgeProbeFailure,
    SystemBridgeProbe,
};
pub use classify::{Classified, classify};
pub use client_env::{SocketReject, sanitize_path, validate_ssh_auth_sock};
pub use clock::{Clock, SystemClock};
pub use config::{
    FsTable, NetworkEgress, NetworkOnDenied, NetworkPolicy, NetworkTable, SandboxConfig,
    SandboxTable, ScratchTmp,
};
pub use container::{
    CGROUP_MARKERS, CONTAINER_UNRESOLVED, ContainerSignals, ContainerVerdict,
    DOCKER_RUNTIME_POSTURE, SignalMark,
};
pub use diagnosis::{DiagnosisClass, SandboxUnavailableDiagnosis, diagnose};
pub use env::{EnvError, EnvView, MapEnv, SystemEnv};
pub use full_probe::{ProbeContext, ProbeResult, full_probe};
pub use gate::{GateOutcome, SANDBOX_UNAVAILABLE};
pub use git::{HostAuthor, HostAuthorProbe, SystemHostAuthorProbe};
pub use host_tools::HostTools;
pub use launcher::{
    LAUNCHER_MISSING, Launcher, LauncherKind, Locator, RejectReason, SystemLocator,
    UNSUPPORTED_PLATFORM,
};
pub use platform::{Platform, PlatformFacts, PlatformInfo, detect_platform};
pub use preset::preset_sandbox;
pub use probe::{
    CONFIGURED_NONE, DEFERRED_TO_V0_2, PROXY_BRIDGE_DEFERRED, PROXY_BRIDGE_UNAVAILABLE,
    STARTUP_PROBE_ONLY, WINDOWS_DEFERRED, cheap_report,
};
pub use ruleset::{
    DenyKind, DenyPath, PathAccess, ProbeCanaries, ProbeError, RuleSet, SandboxPaths,
};
pub use selftest::{SandboxViolation, SelfTestFailure};
pub use service::{ProxySession, SandboxService, SandboxSession};
pub use types::{
    AttemptOutcome, BackendCapabilities, BackendPreference, DimensionState, NetworkOutbound,
    ProbeAttempt, ProbeReport, SandboxBackend, SandboxDimension, SandboxDimensions, SandboxFacts,
};

/// Every registered tool id that `require_full_for` may name.
///
/// The list is the exact declaration order of the builtin providers: shell,
/// file-system, then the wire meta tools.
pub const KNOWN_TOOL_IDS: &[&str] = &[
    crate::tools::shell::SHELL_EXEC_ID,
    crate::tools::fs::FS_READ_ID,
    crate::tools::fs::FS_LIST_ID,
    crate::tools::fs::FS_WRITE_ID,
    crate::tools::fs::FS_EDIT_ID,
    crate::tools::wire::META_SEARCH_ID,
    crate::tools::wire::META_DESCRIBE_ID,
];
