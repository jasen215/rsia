//! The immutable per-turn context (spec 37 §3).
//!
//! Every field that decides the request bytes is frozen here at turn start:
//! the model and provider, the workspace generation and `cwd`, the sandbox and
//! approval facts, the preset binding, the configuration generation, the four
//! frozen hashes, the runtime facts, the resolved context budget, and the
//! effective limits. Fields are private and there is no `&mut` path, so a
//! running turn cannot observe a configuration change.
//!
//! The value is intentionally not `Clone`: consumers carry `Arc<TurnContext>`
//! and a copy would let two halves of a turn read different bytes.

use std::sync::{Arc, Mutex};

use rsia_extension::{
    BacklogEntry, Capability, GroupPathDisplay, InstructionSnapshot, MemorySnapshot, SkillSnapshot,
    ToolId, ToolSpec,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, Budget, GroupToolProfile, MessageId, PresetId, PromptMode,
    PromptRole, RoutePlan, SandboxMode, SessionId, Timestamp, TurnContextId, TurnId, WorkspaceId,
    WorkspaceTrust,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{EffectiveCapabilities, GoalConfig, PromptUpdate, ReasoningFormat};
use crate::context::budget::{BuiltContext, ContextBudget, ContextBudgetError};
use crate::context::error::ContextBuildError;
use crate::context::model_limits::{CatalogStatus, ModelCalibrationCell, ModelLimits};
use crate::context::prefix::PrefixTracker;
use crate::domain::SessionBinding;
use crate::sandbox::SandboxFacts;
use crate::todo::TodoItem;

use super::payload::{FrozenPrompt, ProviderConfigDigest};

/// The plugin snapshot hash v1 always records (spec 37 rule 19).
///
/// The value is `SHA-256("rsia.plugins/v1:empty")`. Plugins land in v3; until
/// then the field exists so its future writer has a stable placeholder.
pub const PLUGIN_EMPTY_HASH: &str =
    "657ccb4f5e9d3b37fc0a91b2aa6c58a17bdb7c86521bc49100a3392642eaedcf";

/// The parsed [`PLUGIN_EMPTY_HASH`].
///
/// # Panics
///
/// Never: the literal is a 64-character lowercase hex digest.
#[must_use]
pub fn plugin_empty_hash() -> BlobRef {
    BlobRef::parse(PLUGIN_EMPTY_HASH).expect("PLUGIN_EMPTY_HASH is a valid blob reference")
}

/// The immutable facts a single turn runs with (spec 37 §3).
///
/// Field order is the spec order and the persisted column order. There is no
/// `Clone` and no setter on purpose; the caller shares it as
/// `Arc<TurnContext>`.
///
/// The row payload is strict: the derive carries `deny_unknown_fields`, so a
/// reader rejects a row written by a newer writer. An `Option` field tolerates
/// absence, so old rows read as `None`; `#[serde(default)]` states that
/// contract explicitly for spec 37.2 rule 6 and does not move the version. A
/// required field or a removed key still moves the version. The per-turn
/// prompt payload is the forward-compatible surface, where new fields do not
/// move the version.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct TurnContext {
    pub(super) id: TurnContextId,
    pub(super) agent_id: AgentId,
    pub(super) session_id: SessionId,
    pub(super) turn_id: TurnId,
    pub(super) workspace_id: WorkspaceId,
    pub(super) workspace_generation: u64,
    pub(super) cwd: String,
    pub(super) model: String,
    pub(super) provider: String,
    pub(super) model_context_window: u32,
    pub(super) model_max_output_tokens: u32,
    pub(super) sandbox_mode: SandboxMode,
    /// The workspace trust read at turn start (spec 240.3 §3.5).
    #[serde(default)]
    pub(super) workspace_trust: WorkspaceTrust,
    /// Whether the local operator started this turn (spec 250 §4.3).
    ///
    /// A turn that started from a channel, cron delivery, or group
    /// conversation is not a local-operator turn. The write authorization
    /// gate never prompts for one of those.
    #[serde(default)]
    pub(super) local_operator: bool,
    pub(super) approval_policy: ApprovalPolicy,
    pub(super) permission_preset: String,
    pub(super) preset_id: PresetId,
    pub(super) preset_generation: u64,
    pub(super) preset_prompt_hash: BlobRef,
    pub(super) config_generation: u64,
    pub(super) tool_policy_hash: BlobRef,
    pub(super) skill_snapshot_hash: BlobRef,
    pub(super) skills_include_global: bool,
    pub(super) skill_tool_visible: bool,
    pub(super) include_runtime_context: bool,
    pub(super) include_policy_context: bool,
    pub(super) runtime_date: String,
    pub(super) runtime_timezone: String,
    pub(super) runtime_platform: String,
    pub(super) rsia_version: String,
    pub(super) plugin_snapshot_hash: BlobRef,
    pub(super) prompt_mode: PromptMode,
    pub(super) prompt_update: PromptUpdate,
    pub(super) prompt_inputs_hash: BlobRef,
    pub(super) system_prompt_hash: BlobRef,
    pub(super) context_budget: ContextBudget,
    pub(super) budget_limits: Budget,
    pub(super) plan_mode: bool,
    /// The session workspace when it was listed in `workspace_list.json` at
    /// turn start; `None` for a temporary workspace or one that has left the
    /// list (spec 37.2).
    #[serde(default)]
    pub(super) memory_scope: Option<WorkspaceId>,
    /// The route plan resolved once when the turn started (spec 124 rule 1).
    ///
    /// `None` means the agent configured no route and the turn runs the single
    /// `provider`/`model` pair, exactly as before routing existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) route: Option<RoutePlan>,
    /// The reasoning effort this turn sends, when one applies (p60.20).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) reasoning_effort: Option<crate::config::ReasoningEffort>,
    pub(super) created_at: Timestamp,
}

impl TurnContext {
    /// The turn context id carried by every event of this turn.
    #[must_use]
    pub fn id(&self) -> TurnContextId {
        self.id
    }

    /// The agent the turn runs as.
    #[must_use]
    pub fn agent_id(&self) -> AgentId {
        self.agent_id.clone()
    }

    /// The session the turn belongs to.
    #[must_use]
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// The turn this context was frozen for.
    #[must_use]
    pub fn turn_id(&self) -> TurnId {
        self.turn_id
    }

    /// The workspace generation the turn is bound to.
    #[must_use]
    pub fn workspace_id(&self) -> WorkspaceId {
        self.workspace_id.clone()
    }

    /// The workspace the frozen turn scope permits memory access to, or `None`
    /// when memory access is not permitted (spec 37.2).
    ///
    /// The field is a permission fact, not a file path: the memory store owns
    /// where the bytes live.
    #[must_use]
    pub fn memory_scope(&self) -> Option<&WorkspaceId> {
        self.memory_scope.as_ref()
    }

    /// The generation of the workspace definition the turn uses.
    #[must_use]
    pub fn workspace_generation(&self) -> u64 {
        self.workspace_generation
    }

    /// The frozen working directory.
    #[must_use]
    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    /// The selected model string as sent on the wire.
    #[must_use]
    pub fn model(&self) -> &str {
        &self.model
    }

    /// The selected provider id.
    #[must_use]
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// The route plan frozen at turn start, `None` for a single-provider turn.
    ///
    /// The entries keep configuration order and carry the skip reasons that
    /// were decidable before any request; a running turn cannot observe a
    /// later configuration change through this value.
    #[must_use]
    pub fn route(&self) -> Option<&RoutePlan> {
        self.route.as_ref()
    }

    /// The selected model's context window.
    #[must_use]
    pub fn model_context_window(&self) -> u32 {
        self.model_context_window
    }

    /// The selected model's maximum output tokens.
    #[must_use]
    pub fn model_max_output_tokens(&self) -> u32 {
        self.model_max_output_tokens
    }

    /// The frozen reasoning effort, `None` when the model has no reasoning.
    #[must_use]
    pub fn reasoning_effort(&self) -> Option<crate::config::ReasoningEffort> {
        self.reasoning_effort
    }

    /// The frozen sandbox mode.
    #[must_use]
    pub fn sandbox_mode(&self) -> SandboxMode {
        self.sandbox_mode
    }

    /// The workspace trust this turn froze.
    #[must_use]
    pub fn workspace_trust(&self) -> WorkspaceTrust {
        self.workspace_trust
    }

    /// Whether the local operator started this turn (spec 250 §4.3).
    #[must_use]
    pub fn local_operator(&self) -> bool {
        self.local_operator
    }

    /// The frozen approval policy.
    #[must_use]
    pub fn approval_policy(&self) -> ApprovalPolicy {
        self.approval_policy
    }

    /// The permission preset name.
    #[must_use]
    pub fn permission_preset(&self) -> &str {
        &self.permission_preset
    }

    /// The bound role preset id.
    #[must_use]
    pub fn preset_id(&self) -> PresetId {
        self.preset_id
    }

    /// The bound role preset generation.
    #[must_use]
    pub fn preset_generation(&self) -> u64 {
        self.preset_generation
    }

    /// The bound preset's prompt hash.
    #[must_use]
    pub fn preset_prompt_hash(&self) -> &BlobRef {
        &self.preset_prompt_hash
    }

    /// The configuration generation the turn read.
    #[must_use]
    pub fn config_generation(&self) -> u64 {
        self.config_generation
    }

    /// The hash of the frozen visible tool set.
    #[must_use]
    pub fn tool_policy_hash(&self) -> &BlobRef {
        &self.tool_policy_hash
    }

    /// The hash of the catalog-visible skill fields.
    #[must_use]
    pub fn skill_snapshot_hash(&self) -> &BlobRef {
        &self.skill_snapshot_hash
    }

    /// Whether the global skill directory was read.
    #[must_use]
    pub fn skills_include_global(&self) -> bool {
        self.skills_include_global
    }

    /// Whether `skill.manage` is in the frozen tool set.
    #[must_use]
    pub fn skill_tool_visible(&self) -> bool {
        self.skill_tool_visible
    }

    /// Whether the snapshot channel carries the runtime facts.
    #[must_use]
    pub fn include_runtime_context(&self) -> bool {
        self.include_runtime_context
    }

    /// Whether the snapshot channel carries the policy facts.
    #[must_use]
    pub fn include_policy_context(&self) -> bool {
        self.include_policy_context
    }

    /// The frozen date, `YYYY-MM-DD`.
    #[must_use]
    pub fn runtime_date(&self) -> &str {
        &self.runtime_date
    }

    /// The frozen IANA timezone name.
    #[must_use]
    pub fn runtime_timezone(&self) -> &str {
        &self.runtime_timezone
    }

    /// The frozen `<os>/<arch>` platform.
    #[must_use]
    pub fn runtime_platform(&self) -> &str {
        &self.runtime_platform
    }

    /// The RSIA version that served the turn.
    #[must_use]
    pub fn rsia_version(&self) -> &str {
        &self.rsia_version
    }

    /// The plugin snapshot hash; always [`PLUGIN_EMPTY_HASH`] in v1.
    #[must_use]
    pub fn plugin_snapshot_hash(&self) -> &BlobRef {
        &self.plugin_snapshot_hash
    }

    /// The frozen prompt mode.
    #[must_use]
    pub fn prompt_mode(&self) -> PromptMode {
        self.prompt_mode
    }

    /// The frozen prompt update strategy; always `InPlace` in v1.
    #[must_use]
    pub fn prompt_update(&self) -> PromptUpdate {
        self.prompt_update
    }

    /// The canonical digest of every `System` input.
    #[must_use]
    pub fn prompt_inputs_hash(&self) -> &BlobRef {
        &self.prompt_inputs_hash
    }

    /// The SHA-256 of the `System` bytes the turn sends.
    #[must_use]
    pub fn system_prompt_hash(&self) -> &BlobRef {
        &self.system_prompt_hash
    }

    /// The resolved context budget frozen for the turn.
    #[must_use]
    pub fn context_budget(&self) -> &ContextBudget {
        &self.context_budget
    }

    /// The effective limits frozen for the turn, excluding usage.
    #[must_use]
    pub fn budget_limits(&self) -> Budget {
        self.budget_limits
    }

    /// Whether the turn runs in plan mode.
    #[must_use]
    pub fn plan_mode(&self) -> bool {
        self.plan_mode
    }

    /// When the context was created.
    #[must_use]
    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }
}

/// The host's IANA time zone name, or `None` when the platform exposes none.
#[must_use]
pub fn host_iana_time_zone() -> Option<String> {
    jiff::Zoned::now()
        .time_zone()
        .iana_name()
        .map(str::to_string)
}

/// Runtime facts captured once at turn start (spec 37 rule 11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeFacts {
    /// `YYYY-MM-DD` in the local timezone.
    pub date: String,
    /// The IANA timezone name, `UTC` when the system zone has none.
    pub timezone: String,
    /// `<os>/<arch>`.
    pub platform: String,
    /// The RSIA package version.
    pub version: String,
    /// The frozen workspace roots, sorted with the primary first and
    /// annotated by the caller as `path (rw|ro[, primary])`.
    pub roots: Vec<String>,
}

impl RuntimeFacts {
    /// Captures the current date, timezone, platform, and version.
    ///
    /// The timezone falls back to `UTC` when the system zone has no IANA name,
    /// so a platform without zone metadata still produces a stable value.
    /// Roots start empty: the daemon resolves them from the pinned workspace
    /// generation and fills them in before building the context.
    ///
    /// # Errors
    ///
    /// Returns [`TurnContextError::InvalidRuntime`] if the local date cannot be
    /// formatted. In practice this never happens; the signature keeps the
    /// capture on the same fallible path as the rest of turn start.
    pub fn capture() -> Result<Self, TurnContextError> {
        let now = jiff::Zoned::now();
        let date = now.strftime("%Y-%m-%d").to_string();
        if date.len() != 10 {
            return Err(TurnContextError::InvalidRuntime(
                "local date is not YYYY-MM-DD",
            ));
        }
        let timezone = now
            .time_zone()
            .iana_name()
            .map_or_else(|| "UTC".to_owned(), str::to_owned);
        Ok(Self {
            date,
            timezone,
            platform: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
            version: env!("CARGO_PKG_VERSION").to_string(),
            roots: Vec::new(),
        })
    }
}

/// Everything the caller must freeze before a turn can start.
///
/// `provider_config_digest` is computed by the caller from the already-resolved
/// provider snapshot, so the pipeline never re-reads configuration.
#[derive(Debug, Clone)]
pub struct TurnContextInput {
    /// The id the turn's events and rows carry.
    pub id: TurnContextId,
    /// The session the turn belongs to.
    pub session_id: SessionId,
    /// The turn being started.
    pub turn_id: TurnId,
    /// The frozen session binding (agent, workspace, preset).
    pub session: SessionBinding,
    /// The frozen working directory.
    pub cwd: String,
    /// The selected provider id.
    pub provider: String,
    /// The selected model string.
    pub model: String,
    /// The resolved reasoning effort for this turn, when one applies.
    pub reasoning_effort: Option<crate::config::ReasoningEffort>,
    /// The resolved limits the turn freezes for every model call.
    pub model_limits: ModelLimits,
    /// The effective capabilities the turn freezes.
    pub effective_capabilities: EffectiveCapabilities,
    /// The calibration the turn reads and records against this route.
    pub model_calibration: Arc<ModelCalibrationCell>,
    /// The outcome of the catalog resolution for this turn.
    pub catalog_status: CatalogStatus,
    /// The Session's wire-prefix tracker.
    pub prefix_tracker: Arc<PrefixTracker>,
    /// The provider/account/model route key.
    pub prefix_route: String,
    /// The wire dialect used to map messages.
    pub wire_format: ReasoningFormat,
    /// The frozen sandbox mode.
    pub sandbox_mode: SandboxMode,
    /// The workspace trust read at turn start (spec 240.3 §3.5).
    pub workspace_trust: WorkspaceTrust,
    /// Whether the local operator started this turn (spec 250 §4.3).
    pub local_operator: bool,
    /// The resolved sandbox facts for the model-visible policy segment.
    ///
    /// `None` when no full probe has completed; the policy segment then states
    /// the mode alone rather than implying an enforcement it never proved.
    pub sandbox_facts: Option<SandboxFacts>,
    /// The frozen approval policy.
    pub approval_policy: ApprovalPolicy,
    /// The permission preset name.
    pub permission_preset: String,
    /// The configuration generation read at turn start.
    pub config_generation: u64,
    /// How the prompt is updated; v1 accepts only `InPlace`.
    pub prompt_update: PromptUpdate,
    /// The frozen prompt mode.
    pub prompt_mode: PromptMode,
    /// Which prompt role the turn runs as; `Parent` for every ordinary session.
    pub prompt_role: PromptRole,
    /// The frozen visible tool set.
    pub tools: Vec<ToolSpec>,
    /// The request-parameter digests of the frozen provider instance.
    pub provider_config_digest: ProviderConfigDigest,
    /// The selected instruction files.
    pub instructions: Arc<InstructionSnapshot>,
    /// The frozen skill catalog.
    pub skills: Arc<SkillSnapshot>,
    /// The workspace memory snapshot read at turn start (spec 128, spec 34.2).
    ///
    /// Ignored when [`Self::memory_scope`] is `None`: the build substitutes an
    /// empty snapshot so no caller can inject memory without a frozen scope
    /// (spec 37.2).
    pub memory: Arc<MemorySnapshot>,
    /// The user profile (`R/USER.md`), read once at turn start.
    ///
    /// `None` when the daemon found no profile; blank text emits no segment.
    /// It is Snapshot-channel content: it never enters `FrozenPrompt` or
    /// `system_prompt_hash`.
    pub user: Option<String>,
    /// The workspace the frozen turn scope permits memory access to (spec
    /// 37.2), `None` when memory access is not permitted.
    ///
    /// `None` for an ephemeral workspace and for one that has left the list.
    pub memory_scope: Option<WorkspaceId>,
    /// The group backlog frozen at dequeue (spec 110.2 §3.3).
    ///
    /// Empty for every non-group turn; it is Snapshot-channel content and never
    /// enters `FrozenPrompt` or the session history.
    pub group_backlog: Vec<BacklogEntry>,
    /// The display paths a group prompt may show (spec 110.2 §3.3).
    ///
    /// `None` for every non-group turn. It enters `FrozenPrompt` because the
    /// runtime context segment is part of the `System` bytes: a re-render must
    /// show the same display paths, never the host path.
    pub group_paths: Option<GroupPathDisplay>,
    /// The frozen group tool scope, `None` for a client-origin turn.
    ///
    /// It enters both `tool_policy_hash` and `prompt_inputs_hash`; a client turn
    /// appends nothing, so its bytes do not change.
    pub group_scope: Option<GroupScopeRecord>,
    /// The runtime facts captured at turn start.
    pub runtime: RuntimeFacts,
    /// The resolved context budget.
    pub context_budget: ContextBudget,
    /// The effective limits, excluding usage.
    pub budget_limits: Budget,
    /// Whether the turn runs in plan mode.
    pub plan_mode: bool,
    /// The route plan resolved once for this turn (spec 124 rule 1).
    ///
    /// `None` when the agent has no `route` table; the turn then uses the
    /// single `provider`/`model` pair.
    pub route: Option<RoutePlan>,
    /// When the context was created.
    pub created_at: Timestamp,
}

/// The frozen group tool facts that enter the two hashes (spec 110.2 §3.3).
///
/// A client-origin turn carries `None`, so its hash bytes are unchanged. A
/// group turn appends one tagged record: the profile, the narrowed
/// capabilities, the allow/exclude sets, the roots in order, and the cwd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupScopeRecord {
    /// The group tool posture.
    pub profile: GroupToolProfile,
    /// The capabilities the narrowed scope allows.
    pub capabilities: Vec<Capability>,
    /// When present, the only tool ids the scope allows.
    pub allowed_tools: Option<Vec<ToolId>>,
    /// The tool ids the scope removes.
    pub excluded_tools: Vec<ToolId>,
    /// The scope's roots, in order, as the turn sees them.
    pub roots: Vec<String>,
    /// The scope's working directory, when it pins one.
    pub cwd: Option<String>,
}

/// A completed turn-start build.
#[derive(Debug)]
pub struct TurnBuild {
    /// The immutable context, shared with the rest of the turn.
    pub context: Arc<TurnContext>,
    /// The frozen prompt inputs, shared with the rest of the turn.
    pub frozen: Arc<FrozenPrompt>,
    /// The first-turn budgeted context.
    pub built: BuiltContext,
    /// The calibration the turn reads and records against its route.
    pub model_calibration: Arc<ModelCalibrationCell>,
    /// The outcome of the catalog resolution for this turn.
    pub catalog_status: CatalogStatus,
    /// The Session's wire-prefix tracker.
    pub prefix_tracker: Arc<PrefixTracker>,
    /// The provider/account/model route key.
    pub prefix_route: String,
    /// The wire dialect used to map messages.
    pub wire_format: ReasoningFormat,
    /// The live active todo projection for this turn.
    pub active_todos: Arc<Mutex<Vec<TodoItem>>>,
    /// The goal configuration frozen at turn start (spec 144 §3.7).
    pub goal: GoalConfig,
    /// The live goal-round continuation for this turn.
    pub goal_round: Arc<Mutex<Option<String>>>,
    /// The workspace memory snapshot this turn froze at start (spec 128, spec 34.2).
    ///
    /// It deliberately does not enter `FrozenPrompt`: the segment is Snapshot
    /// channel content, so it never changes `system_prompt_hash`. It is empty
    /// when the frozen file exceeded the injectable slice; see
    /// [`Self::memory_over_slice`].
    pub memory: Arc<MemorySnapshot>,
    /// Whether the frozen `MEMORY.md` was over the injectable slice.
    ///
    /// The build drops such a snapshot from [`Self::memory`] once, so neither
    /// render path can pick it up; the model-call render records the drop in
    /// `context.built.truncated` instead of the channel budget doing it.
    pub memory_over_slice: bool,
    /// The user profile this turn froze at start.
    ///
    /// Like `memory`, it is Snapshot-channel content: a System re-render
    /// ignores it, while every model-call re-render carries the same text the
    /// first build received.
    pub user: Option<String>,
    /// The group backlog frozen at dequeue (spec 110.2 §3.3).
    ///
    /// Like `memory`, it is Snapshot-channel content: a System re-render
    /// ignores it, while every model-call re-render must carry the same
    /// snapshot the first build received.
    pub group_backlog: Vec<BacklogEntry>,
    /// The resolved sandbox facts every model call states in its policy
    /// segment.
    ///
    /// They are Snapshot-channel content, so they never enter `FrozenPrompt`
    /// or `system_prompt_hash`; the build carries them beside the build so a
    /// model-call re-render states the same facts as the first build.
    pub sandbox_facts: Option<SandboxFacts>,
}

impl TurnBuild {
    /// Which prompt role the turn runs as.
    ///
    /// The role is a prompt-input fact, so it lives only in the frozen payload;
    /// the turn context row stays role-free (spec 87.1 §3.3).
    #[must_use]
    pub fn prompt_role(&self) -> PromptRole {
        self.frozen.prompt_role
    }

    /// The limits the turn uses for every model call.
    ///
    /// A payload written before limits were frozen carries `None`; for it the
    /// row's window and output cap are the single source of arithmetic, rebuilt
    /// through [`ModelLimits::from_config`]. A restored payload's caller still
    /// re-resolves the limits for the current route.
    #[must_use]
    pub fn model_limits(&self) -> ModelLimits {
        self.frozen.model_limits.clone().unwrap_or_else(|| {
            ModelLimits::from_config(
                self.context.model_context_window(),
                self.context.model_max_output_tokens(),
            )
        })
    }

    /// The effective capabilities the turn runs with.
    ///
    /// A payload written before capabilities were frozen carries `None`; a
    /// replay path that has the configuration and cache should call
    /// [`FrozenPrompt::resolve_effective_capabilities`] instead of reading the
    /// kind default this accessor falls back to.
    #[must_use]
    pub fn effective_capabilities(&self) -> EffectiveCapabilities {
        self.frozen.effective_capabilities.unwrap_or_default()
    }
}

/// Why a turn context could not be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TurnContextError {
    /// v1 cannot assemble the prompt in history.
    #[error("prompt_update `InHistory` is not supported")]
    PromptUpdateUnsupported,
    /// Segment assembly failed.
    #[error(transparent)]
    ContextBuild(#[from] ContextBuildError),
    /// The budget allocation failed.
    #[error(transparent)]
    ContextBudget(#[from] ContextBudgetError),
    /// The caller named a provider the registry does not hold.
    #[error("provider config not found")]
    ProviderConfigNotFound,
    /// The caller named a model the provider does not hold.
    #[error("model not found")]
    ModelNotFound,
    /// A runtime fact is not representable.
    #[error("invalid runtime fact: {0}")]
    InvalidRuntime(&'static str),
    /// A message on the surface has no log event to take its `seq` from.
    #[error("message {message_id} has no log event")]
    MessageSeqMissing {
        /// The surface message id that could not be resolved.
        message_id: MessageId,
    },
}

#[cfg(test)]
mod tests {
    use super::RuntimeFacts;

    #[test]
    fn capture_records_a_parseable_iana_zone() {
        let facts = RuntimeFacts::capture().expect("runtime facts");
        assert!(!facts.timezone.is_empty());
        assert!(
            jiff::tz::TimeZone::get(&facts.timezone).is_ok(),
            "{}",
            facts.timezone
        );
    }
}
