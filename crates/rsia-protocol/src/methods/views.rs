//! Result views for the method catalog (spec 24 §3.3).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::security::{
    EvaluatorVersion, ExecutionSurfaceReport, PolicyEpoch, PolicyNarrowingReason, SecuritySnapshot,
};
use crate::{
    AgentId, AttachmentId, AuditId, BlobRef, MessageId, PresetId, SandboxMode, SessionId,
    Timestamp, TurnId, WorkspaceId,
};

use super::common::{Capability, Disposition, EstopScope, Page};
use super::secret_state::SecretStateView;

/// Whether a workspace's checkout content may enter a turn automatically
/// (spec 240.3 §3.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceTrust {
    Trusted,
    #[default]
    Untrusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceTrustSource {
    Explicit,
    PersonalDefault,
    InteractiveDefault,
    FailClosedDefault,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTrustView {
    pub workspace_id: WorkspaceId,
    pub trust: WorkspaceTrust,
    pub source: WorkspaceTrustSource,
    pub has_project_resources: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTrustSetView {
    pub workspace_id: WorkspaceId,
    pub old_trust: WorkspaceTrust,
    pub trust: WorkspaceTrust,
    pub effective_from: String,
}

impl WorkspaceTrust {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "trusted" => Some(Self::Trusted),
            "untrusted" => Some(Self::Untrusted),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::Untrusted => "untrusted",
        }
    }

    /// The other trust state. A trust toggle has exactly two states, so the
    /// picker's "change" choice and the write target derive from one place.
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Trusted => Self::Untrusted,
            Self::Untrusted => Self::Trusted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSummary {
    pub agent_id: AgentId,
    pub name: String,
    pub default_preset_id: PresetId,
    pub preset_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentView {
    pub agent_id: AgentId,
    pub name: String,
    pub default_preset_id: PresetId,
    pub preset_generation: u64,
    pub root: String,
    pub presets: Vec<PresetRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCreateView {
    pub agent_id: AgentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<WorkspaceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_id: Option<String>,
    pub enabled: bool,
    pub generation: String,
    pub config_path: String,
    pub master_disabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soul_written: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSummary {
    pub handle: String,
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceListValue {
    pub revision: u64,
    pub page: Page<WorkspaceSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRemovedView {
    pub workspace_id: WorkspaceId,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRootView {
    pub path: String,
    pub mode: RootMode,
    pub primary: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootMode {
    Ro,
    Rw,
}

impl RootMode {
    /// The frozen wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ro => "ro",
            Self::Rw => "rw",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetSummary {
    pub preset_id: PresetId,
    pub generation: u64,
    pub prompt_hash: BlobRef,
    pub capability_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetView {
    pub preset_id: PresetId,
    pub generation: u64,
    pub prompt_hash: BlobRef,
    pub capability_count: u32,
    pub capabilities: Vec<Capability>,
    pub prompt_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetRef {
    pub preset_id: PresetId,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedPresetView {
    pub preset: PresetRef,
    pub prompt_hash: BlobRef,
    pub source: PresetSource,
    pub narrowing: PresetNarrowing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresetSource {
    Explicit,
    AgentDefault,
    DeploymentDefault,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetNarrowing {
    pub remove_tools: Vec<String>,
    pub remove_skills: Vec<String>,
    pub remove_capabilities: Vec<Capability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raise_approval: Option<ApprovalPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reduce_budget: Option<Budget>,
}

/// The approval policy a narrowing may only make stricter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalPolicy {
    Never,
    Ask,
    Always,
}

impl ApprovalPolicy {
    /// The frozen wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Ask => "ask",
            Self::Always => "always",
        }
    }

    /// Parse the frozen wire name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "never" => Some(Self::Never),
            "ask" => Some(Self::Ask),
            "always" => Some(Self::Always),
            _ => None,
        }
    }
}

/// A wire budget, with the fields feature 59's metering uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Budget {
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub wall_time_ms: u64,
    pub tool_calls: u32,
    pub network_bytes: u64,
    pub sandbox_fuel: u64,
    pub sandbox_memory_bytes: u64,
    pub cost_micros: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionHandle {
    pub session_id: SessionId,
    pub workspace_id: WorkspaceId,
    pub preset_id: PresetId,
    pub preset_generation: u64,
    pub preset_prompt_hash: BlobRef,
    pub workspace_generation: u64,
    pub last_seq: u64,
    /// The requested security profile; omitted when the session asked for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_profile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentHandle {
    pub attachment_id: AttachmentId,
    pub last_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: SessionId,
    pub agent_id: AgentId,
    pub workspace_id: String,
    pub created_at: Timestamp,
    pub last_seq: u64,
    pub turn_count: u32,
    pub archived: bool,
    /// The header origin; `None` is unknown and is omitted from the wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// The requested security profile; omitted when the session asked for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_profile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnReceipt {
    pub turn_id: TurnId,
    pub disposition: Disposition,
    /// The provider that served the turn's preferred candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// The model that served the turn's preferred candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The message this receipt accepted, for pairing with its `Message` event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<MessageId>,
    /// The session queue depth after acceptance; `0` for `started`.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub queue_depth: u32,
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonHealthView {
    pub protocol_version: String,
    pub uptime_ms: u64,
    /// Workspace ids whose `MEMORY.md` exceeds the injectable memory slice.
    ///
    /// Sorted, and omitted from the wire when every workspace is within
    /// budget.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspace_memory_over_budget: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonCapabilitiesView {
    pub protocol_version: String,
    pub methods: Vec<String>,
    pub notifications: Vec<String>,
    pub capabilities: Vec<Capability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobPutView {
    pub hash: BlobRef,
    pub bytes_received: u64,
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobGetView {
    pub chunk_b64: String,
    pub bytes_remaining: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigGetView {
    pub content: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tui: Option<TuiKeybindingsView>,
    /// The explicit `[tui] theme` value; `None` for `auto` or unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tui_theme: Option<String>,
    /// The explicit `[tui] notifications` switch; `None` means the default
    /// `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tui_notifications: Option<bool>,
}

/// The `[tui]` keybinding overrides a deployment config declares.
///
/// The inner map is the wire spelling of the `[tui]` table: action id to its
/// configured steps, serialized transparently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TuiKeybindingsView(pub BTreeMap<String, Vec<String>>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigStatusView {
    pub saved: String,
    pub applied: String,
    pub generation: String,
    pub restart_required: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cold_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overridden_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelChoiceView {
    pub provider_id: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The window to show: the declared one, otherwise the model-family or
    /// endpoint-family default (p225 §3.5).
    pub context_window: u32,
    /// The output ceiling to show: the declared one, otherwise the static
    /// formula over the displayed window.
    pub max_output_tokens: u32,
    /// The effective default level: the configured block when present, otherwise
    /// the built-in product profile. `None` when neither supplies one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    /// The effort levels this model accepts, in canonical order. Empty means
    /// the model declares no list, so all four are allowed (p60.20 §2, v1.4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported: Vec<String>,
    /// The capabilities the deployment declares for this model, in snake_case
    /// wire spelling. Empty means the deployment declares none, so clients
    /// must treat every capability as absent (spec 70.2 §3 rule 4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCatalogView {
    pub current: Option<ModelChoiceView>,
    pub source: ModelSourceView,
    pub choices: Vec<ModelChoiceView>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelSourceView {
    AgentPinned,
    DeploymentDefault,
    EnvOverride,
    SessionOverride,
}

/// The `session.model` result: the effective model triple after the override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionModelView {
    pub provider_id: String,
    pub model: String,
    pub source: ModelSourceView,
}

/// Where a session's effective effort level came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffortSourceView {
    SessionOverride,
    /// The effective non-override default: an explicit configuration block or a
    /// built-in product profile.
    #[default]
    ModelDefault,
}

/// The `session.effort` result: the effective level and its source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEffortView {
    /// `None` when the model has no effective default and no override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    pub source: EffortSourceView,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigApplyStatus {
    Applied,
    Validated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigApplyView {
    pub generation: String,
    pub status: ConfigApplyStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cold_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overridden_paths: Vec<String>,
}

/// One host or sandbox SSH capability state (spec 259 §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostCapabilityState {
    Available,
    Unavailable,
    Denied,
}

/// The SSH capability surface `security.status` reports (spec 259 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSshStatusView {
    pub host_git_ssh: HostCapabilityState,
    pub host_bare_ssh: HostCapabilityState,
    pub sandbox_git_https: HostCapabilityState,
    pub sandbox_ssh: HostCapabilityState,
    pub execution_target: String,
    pub authentication_refs: Vec<String>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityStatusView {
    pub engaged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionStatusView>,
    pub scope: EstopScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<SandboxStatusView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ssh: Option<HostSshStatusView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<Vec<McpServerStatusView>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<super::permissions::PermissionsStatusView>,
    /// The latest frozen turn of the requested session; present only when the
    /// query named a session that has frozen a turn (spec 240.1 §3.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture: Option<SessionPostureView>,
    /// Session-level policy projection; omitted until 315.3 has published a
    /// policy for the subject (spec 315.5 §3.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<SecurityPolicyView>,
    /// The daemon publication epoch, the single top-level authority; `0`
    /// means no policy has been published yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_epoch: Option<PolicyEpoch>,
    /// The daemon's current evaluator version, the single top-level authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluator_version: Option<EvaluatorVersion>,
    /// Policy store integrity for display; the verdict itself is 315.4's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_integrity: Option<PolicyIntegrityView>,
    /// Daemon-level execution surface coverage (spec 318 §3.1, 315.5 §3.1).
    /// Absent on payloads written before 318.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surfaces: Option<Vec<ExecutionSurfaceReport>>,
}

/// The session-level policy projection (spec 315.5 §3.1). It reuses 315.1's
/// `SecuritySnapshot` only: `SecuritySnapshotView` is not used on the wire
/// because its `narrowed_reasons` rejects unknown values as a whole payload
/// and its `surface_reports` would duplicate a top-level list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPolicyView {
    pub snapshot: SecuritySnapshot,
    pub narrowed_reasons: Vec<PolicyNarrowingReasonView>,
}

/// A narrowing reason as read from the wire. An unknown value is kept as
/// `Unknown` and fails closed so a newly added reason does not break an older
/// client's deserialization. Writes never produce `Unknown`: 315.2's compiler
/// and 315.3's publication check still use the 315.1 contract enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyNarrowingReasonView {
    Ceiling,
    Origin,
    Trust,
    PresetOrRule,
    ReadScopeFallback,
    /// A reason this client does not know; keeps the projection readable and fails closed.
    #[serde(other)]
    Unknown,
}

impl From<PolicyNarrowingReason> for PolicyNarrowingReasonView {
    fn from(reason: PolicyNarrowingReason) -> Self {
        match reason {
            PolicyNarrowingReason::Ceiling => Self::Ceiling,
            PolicyNarrowingReason::Origin => Self::Origin,
            PolicyNarrowingReason::Trust => Self::Trust,
            PolicyNarrowingReason::PresetOrRule => Self::PresetOrRule,
            PolicyNarrowingReason::ReadScopeFallback => Self::ReadScopeFallback,
        }
    }
}

/// The policy store integrity verdict for display (spec 315.5 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyIntegrityView {
    Match,
    Mismatch,
    New,
    /// A value this client does not know; keeps the status readable and fails closed.
    #[serde(other)]
    Unknown,
}

/// Which execution backend serves a connection (spec 268 §8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionStatusView {
    /// What the caller asked for: `host` or `process`.
    pub requested: String,
    /// What will actually run: `host` or the sandbox backend name.
    pub backend: String,
    /// Whether a requested backend fell back to another.
    pub fallback: bool,
    /// The isolation label: `none` for host.
    pub isolation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// `unrestricted` for host, the egress policy otherwise.
    pub network: String,
    /// `host` for host, the mounted roots scope otherwise.
    pub writable_scope: String,
    /// The startup host probe result.
    pub host_probe: String,
    /// Why the backend was chosen or fell back.
    #[serde(default)]
    pub reasons: Vec<String>,
}

/// The effective values one session's latest frozen turn ran under
/// (spec 240.1 §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPostureView {
    pub profile: String,
    pub sandbox: SandboxMode,
    pub approval: ApprovalPolicy,
    /// The workspace trust the turn froze.
    #[serde(default)]
    pub trust: WorkspaceTrust,
    /// Which backend this turn used, when the daemon knows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionStatusView>,
}

/// The lifecycle state a configured MCP server reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpServerState {
    /// The server is still starting up.
    Starting,
    /// The server is connected and its tools are available.
    Ready,
    /// The server requires an OAuth login before it can be reached.
    AuthRequired,
    /// The server failed to start or dropped its connection.
    Failed,
    /// The server is not running and cannot be reached.
    Unavailable,
    /// The server is configured but disabled.
    Disabled,
}

impl McpServerState {
    /// The wire spelling of the state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Ready => "ready",
            Self::AuthRequired => "auth_required",
            Self::Failed => "failed",
            Self::Unavailable => "unavailable",
            Self::Disabled => "disabled",
        }
    }
}

/// The status of one configured MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerStatusView {
    /// The configured server name.
    pub name: String,
    /// Where the server is in its lifecycle.
    pub state: McpServerState,
    /// How many tools the server exposes.
    pub tool_count: usize,
    /// The tool names, when the server is ready and the list is small enough.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    /// Whether the tool list was cut short.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tools_truncated: bool,
    /// The server's advertised instructions, when it sent any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    /// The failure detail, when the server did not reach `ready`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The outcome of a `mcp.login` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpLoginView {
    /// The configured server name.
    pub server: String,
    /// Where the server is in its lifecycle.
    pub state: McpServerState,
    /// Whether the caller will finish the login by hand.
    pub manual: bool,
    /// How many tools the server exposes.
    pub tool_count: usize,
    /// The pending login, when the flow has not finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_id: Option<String>,
    /// The URL the user opens to authorize, when the flow needs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_url: Option<String>,
    /// The failure detail, when the login could not start or finish.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

pub use super::sandbox_views::{
    BridgeStatusView, EnforcementView, NetworkEgressView, NetworkProxyStatusView,
    SandboxBackendView, SandboxDimensionsView, SandboxPreferenceView, SandboxStatusView,
    ScratchTmpView,
};

/// Feature 47 owns the body; feature 24 freezes the id and pagination wrapper.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: AuditId,
    #[serde(flatten)]
    pub fields: serde_json::Map<String, serde_json::Value>,
}

/// The finish reason a provider test reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReasonView {
    /// Natural stop.
    Stop,
    /// Output ceiling.
    Length,
    /// Tool calls requested.
    ToolCalls,
    /// Cancelled.
    Cancelled,
}

/// `provider.test`: the compat-sensitive shape of the request it sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRequestShapeView {
    /// The reasoning dialect that decided the fields.
    pub dialect: String,
    /// The effort the body carried, when it sent a reasoning field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    /// The compat field paths present in the body.
    pub fields: Vec<String>,
    /// The serialized request-body byte count.
    pub body_bytes: u64,
}

/// `provider.test`: one short, session-less request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderTestView {
    /// The provider that answered.
    pub provider_id: String,
    /// The model that was called.
    pub model: String,
    /// Wall-clock time for the call.
    pub latency_ms: u64,
    /// Prompt tokens.
    pub input_tokens: u64,
    /// Completion tokens.
    pub output_tokens: u64,
    /// Why the model stopped.
    pub finish_reason: FinishReasonView,
    /// The reasoning effort configured for the model, when one is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    /// Presence of the configured secret reference, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_state: Option<SecretStateView>,
    /// The reference that was described; it never contains the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    /// The shape of the request the probe actually sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_shape: Option<ProviderRequestShapeView>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AgentId, PresetId};

    fn agent_id() -> AgentId {
        AgentId::parse("agent-a").unwrap()
    }

    fn preset_id() -> PresetId {
        PresetId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1P").unwrap()
    }

    #[test]
    fn views_round_trip_with_their_declared_fields() {
        let view = AgentView {
            agent_id: agent_id(),
            name: "default".into(),
            default_preset_id: preset_id(),
            preset_generation: 2,
            root: "/agents/default".into(),
            presets: vec![],
        };
        let value = serde_json::to_value(&view).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 6);
        assert_eq!(serde_json::from_value::<AgentView>(value).unwrap(), view);
    }

    #[test]
    fn audit_record_keeps_unknown_fields_and_its_id() {
        let record: AuditRecord = serde_json::from_value(serde_json::json!({
            "id": "01JCE7Y8Z6QK4M2N8V3T5B9X1H", "action": "tool.call", "outcome": "ok"
        }))
        .unwrap();
        assert_eq!(record.id.to_string(), "01JCE7Y8Z6QK4M2N8V3T5B9X1H");
        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(value["action"], "tool.call");
    }

    #[test]
    fn root_mode_uses_the_cli_spelling() {
        assert_eq!(serde_json::to_string(&RootMode::Ro).unwrap(), r#""ro""#);
        assert_eq!(serde_json::to_string(&RootMode::Rw).unwrap(), r#""rw""#);
    }

    #[test]
    fn preset_narrowing_has_only_removals_and_one_raise() {
        let narrowing = PresetNarrowing {
            remove_tools: vec!["shell".into()],
            remove_skills: vec![],
            remove_capabilities: vec![Capability::Wasm],
            raise_approval: Some(ApprovalPolicy::Ask),
            reduce_budget: None,
        };
        let value = serde_json::to_value(&narrowing).unwrap();
        let keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "raise_approval",
                "remove_capabilities",
                "remove_skills",
                "remove_tools"
            ]
        );
    }
}
