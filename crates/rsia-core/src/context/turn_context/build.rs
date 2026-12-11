//! The turn-start build pipeline (spec 37 rules 6, 8, 13-16).
//!
//! [`build_turn_context`] is the single place a turn's `System` bytes are
//! produced. It assembles the built-in and snapshot contributors, runs the
//! budget allocation, renders the `System` channel, and hashes every frozen
//! input. [`FrozenPrompt::system_text`] re-runs the same pipeline from the
//! frozen snapshots, so the recorded `system_prompt_hash` can be re-derived
//! without reading disk.

use std::sync::Arc;

use rsia_extension::{
    BacklogEntry, ContextContributor, ContextRequest, GroupPathDisplay, InstructionSnapshot,
    MemorySnapshot, RuntimeSnapshot, SkillSnapshot, ToolSpec,
};
use rsia_protocol::{
    ApprovalPolicy, PresetId, PromptMode, PromptRole, SandboxMode, SessionId, TurnId, WorkspaceId,
};

use crate::context::budget::{
    BudgetInput, BuiltContext, ContextBudget, ContextBudgetError, HistoryPolicy,
    build_budgeted_context,
};
use crate::context::build::build_with_diagnostics;
use crate::context::canonical::{blob_of, canonical_json};
use crate::context::compaction::CompactionPolicy;
use crate::context::contributors::{
    AgentInstructionsContributor, CompactionSummaryContributor, GroupBacklogContributor,
    RuntimeContextContributor, SkillCatalogContributor, UserMemoryContributor,
    WorkspaceMemoryContributor,
};
use crate::context::model_limits::{ModelLimitDiagnostics, ModelLimits};
use crate::context::render::render_system;
use crate::context::turn_context::builtin::{
    BASE_PROMPT, SAFETY_PREAMBLE_VERSION, builtin_prompt_contributors,
};
use crate::sandbox::SandboxFacts;

use super::context::{RuntimeFacts, TurnBuild, TurnContext, TurnContextError, TurnContextInput};
use super::hashes::{PromptInputs, SystemCaps, prompt_inputs_hash, skill_snapshot_hash};
use super::payload::FrozenPrompt;
use super::tool_table::{skill_tool_visible, tool_policy_hash_with_group};

/// Builds the immutable turn context and the first budgeted context.
///
/// # Errors
///
/// Returns [`TurnContextError::PromptUpdateUnsupported`] for `InHistory`,
/// [`TurnContextError::ContextBuild`] when segment assembly fails, and
/// [`TurnContextError::ContextBudget`] when the window or configuration cannot
/// hold the context.
pub fn build_turn_context(input: TurnContextInput) -> Result<TurnBuild, TurnContextError> {
    if input.prompt_update == crate::config::PromptUpdate::InHistory {
        return Err(TurnContextError::PromptUpdateUnsupported);
    }
    if input.context_budget.compaction_summary
        < usize::try_from(CompactionPolicy::default().summary_max_tokens)
            .expect("the default summary token cap fits in usize")
    {
        return Err(ContextBudgetError::ConfigInvalid {
            field: "summary_max_tokens",
            value: input.context_budget.compaction_summary,
        }
        .into());
    }

    let skill_tool_visible = skill_tool_visible(&input.tools);
    let runtime = runtime_snapshot(&input);
    let group_backlog = input.group_backlog.clone();
    let memory_scope = input.memory_scope.clone();
    // Memory is only injectable for a listed (frozen) workspace scope. Without
    // one, drop whatever snapshot the caller passed so no caller can inject
    // memory for an ephemeral workspace (spec 37.2).
    //
    // A snapshot over the injectable slice is dropped here too, so the channel
    // budget never has to choose between memory and the other Snapshot
    // segments: the drop happens once, before either render path, and the
    // model-call render records it (`memory_over_slice`).
    let memory_over_slice = memory_scope.is_some()
        && !crate::memory::fits_slice(&input.memory.entries, input.context_budget.workspace_memory);
    let memory = if memory_scope.is_some() && !memory_over_slice {
        Arc::clone(&input.memory)
    } else {
        Arc::new(MemorySnapshot::default())
    };
    let pipeline = Pipeline {
        session_id: input.session_id,
        turn_id: input.turn_id,
        preset_id: input.session.preset_id,
        preset_generation: input.session.preset_generation,
        workspace_id: input.session.workspace_id.clone(),
        cwd: &input.cwd,
        instructions: input.instructions.clone(),
        skills: input.skills.clone(),
        memory: Arc::clone(&memory),
        user: input.user.clone(),
        group_backlog: input.group_backlog,
        group_paths: input.group_paths,
        runtime,
        skill_tool_visible,
        include_runtime_context: true,
        include_policy_context: true,
        prompt_mode: input.prompt_mode,
        prompt_role: input.prompt_role,
        sandbox_mode: input.sandbox_mode,
        approval_policy: input.approval_policy,
        permission_preset: &input.permission_preset,
        sandbox_facts: input.sandbox_facts,
    };

    let model_limit_diagnostics = ModelLimitDiagnostics::new(
        &input.model_limits,
        &input.model_calibration.snapshot(),
        input.catalog_status,
        input.effective_capabilities.vision_source,
    );
    let built = pipeline
        .build(
            &input.tools,
            &input.context_budget,
            &input.model_limits,
            None,
        )?
        .with_model_limit_diagnostics(model_limit_diagnostics);
    let system_text = render_system(&built.segments);
    let system_prompt_hash = blob_of(system_text.as_bytes());
    let skill_snapshot_hash = skill_snapshot_hash(&input.skills);
    let tool_policy_hash = tool_policy_hash_with_group(&input.tools, input.group_scope.as_ref());
    let protocol_version = super::builtin::subagent_protocol_version(input.prompt_role);
    let prompt_inputs_hash = prompt_inputs_hash(&PromptInputs {
        prompt_mode: input.prompt_mode,
        safety_version: SAFETY_PREAMBLE_VERSION,
        base_prompt: BASE_PROMPT,
        preset_prompt_hash: input.session.preset_prompt_hash.clone(),
        skill_snapshot_hash: skill_snapshot_hash.clone(),
        skills_include_global: input.skills.include_global,
        skill_tool_visible,
        caps: SystemCaps::from_budget(&input.context_budget),
        files: &input.instructions.files,
        subagent_protocol_version: protocol_version,
        group_scope: input.group_scope.as_ref(),
        memory_scope: memory_scope.as_ref(),
    });

    let context = TurnContext {
        id: input.id,
        agent_id: input.session.agent_id.clone(),
        session_id: input.session_id,
        turn_id: input.turn_id,
        workspace_id: input.session.workspace_id.clone(),
        workspace_generation: input.session.workspace_generation,
        cwd: input.cwd.clone(),
        model: input.model.clone(),
        provider: input.provider.clone(),
        reasoning_effort: input.reasoning_effort,
        model_context_window: input.model_limits.context_window,
        model_max_output_tokens: input.model_limits.model_max_output_tokens,
        sandbox_mode: input.sandbox_mode,
        workspace_trust: input.workspace_trust,
        local_operator: input.local_operator,
        approval_policy: input.approval_policy,
        permission_preset: input.permission_preset.clone(),
        preset_id: input.session.preset_id,
        preset_generation: input.session.preset_generation,
        preset_prompt_hash: input.session.preset_prompt_hash,
        config_generation: input.config_generation,
        tool_policy_hash,
        skill_snapshot_hash,
        skills_include_global: input.skills.include_global,
        skill_tool_visible,
        include_runtime_context: true,
        include_policy_context: true,
        runtime_date: input.runtime.date,
        runtime_timezone: input.runtime.timezone,
        runtime_platform: input.runtime.platform,
        rsia_version: input.runtime.version,
        plugin_snapshot_hash: super::context::plugin_empty_hash(),
        prompt_mode: input.prompt_mode,
        prompt_update: input.prompt_update,
        prompt_inputs_hash,
        system_prompt_hash,
        context_budget: input.context_budget,
        budget_limits: input.budget_limits,
        plan_mode: input.plan_mode,
        memory_scope,
        route: input.route,
        created_at: input.created_at,
    };

    let frozen = FrozenPrompt {
        instructions: (*input.instructions).clone(),
        skills: (*input.skills).clone(),
        runtime: pipeline.runtime.clone(),
        provider_config_digest: input.provider_config_digest,
        tools: input.tools,
        prompt_role: input.prompt_role,
        subagent_protocol_version: protocol_version.map(str::to_owned),
        model_limits: Some(input.model_limits),
        effective_capabilities: Some(input.effective_capabilities),
        group_paths: pipeline.group_paths.clone(),
    };

    Ok(TurnBuild {
        context: Arc::new(context),
        frozen: Arc::new(frozen),
        built,
        model_calibration: input.model_calibration,
        catalog_status: input.catalog_status,
        prefix_tracker: input.prefix_tracker,
        prefix_route: input.prefix_route,
        wire_format: input.wire_format,
        active_todos: Arc::new(std::sync::Mutex::new(Vec::new())),
        goal: crate::config::GoalConfig::default(),
        goal_round: Arc::new(std::sync::Mutex::new(None)),
        memory,
        memory_over_slice,
        user: input.user,
        group_backlog,
        sandbox_facts: input.sandbox_facts,
    })
}

impl FrozenPrompt {
    /// Re-renders the turn's `System` text from the frozen inputs.
    ///
    /// Within one binary version the render is byte-identical to the first
    /// build: the same contributors, flags, budget caps, and snapshots run, with
    /// no disk access, so its SHA-256 equals
    /// [`TurnContext::system_prompt_hash`]. A re-render after a binary upgrade
    /// can differ because code-owned segments (notably `BASE_PROMPT`) come from
    /// the current binary; see spec 34.1 §4.5.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`build_turn_context`] when the frozen values
    /// can no longer produce a context.
    pub fn system_text(&self, context: &TurnContext) -> Result<String, TurnContextError> {
        let pipeline = Pipeline::for_turn(context, self, None);
        let limits = self.model_limits.clone().unwrap_or_else(|| {
            ModelLimits::from_config(
                context.model_context_window(),
                context.model_max_output_tokens(),
            )
        });
        let built = pipeline.build(&self.tools, context.context_budget(), &limits, None)?;
        Ok(render_system(&built.segments))
    }
}

/// The frozen facts one pipeline run needs, shared by the first build and the
/// re-render so the two cannot drift.
pub(super) struct Pipeline<'a> {
    session_id: SessionId,
    turn_id: TurnId,
    preset_id: PresetId,
    preset_generation: u64,
    workspace_id: WorkspaceId,
    cwd: &'a str,
    instructions: Arc<InstructionSnapshot>,
    skills: Arc<SkillSnapshot>,
    memory: Arc<MemorySnapshot>,
    /// The frozen user profile; `None` for a System-text re-render.
    user: Option<String>,
    group_backlog: Vec<BacklogEntry>,
    /// The display paths a group prompt may show; `None` for a DM.
    group_paths: Option<GroupPathDisplay>,
    runtime: RuntimeSnapshot,
    skill_tool_visible: bool,
    include_runtime_context: bool,
    include_policy_context: bool,
    prompt_mode: PromptMode,
    prompt_role: PromptRole,
    sandbox_mode: SandboxMode,
    approval_policy: ApprovalPolicy,
    permission_preset: &'a str,
    sandbox_facts: Option<SandboxFacts>,
}

impl<'a> Pipeline<'a> {
    /// Reconstructs the pipeline from the frozen turn inputs.
    ///
    /// Both [`FrozenPrompt::system_text`] and every model-call rebuild use this
    /// constructor, so the `System` bytes cannot drift between them.
    pub(super) fn for_turn(
        context: &'a TurnContext,
        frozen: &'a FrozenPrompt,
        sandbox_facts: Option<SandboxFacts>,
    ) -> Self {
        let runtime = RuntimeSnapshot {
            date: context.runtime_date().to_string(),
            timezone: context.runtime_timezone().to_string(),
            platform: context.runtime_platform().to_string(),
            provider: context.provider().to_string(),
            model: context.model().to_string(),
            rsia_version: context.rsia_version().to_string(),
            roots: frozen.runtime.roots.clone(),
        };
        Self {
            session_id: context.session_id(),
            turn_id: context.turn_id(),
            preset_id: context.preset_id(),
            preset_generation: context.preset_generation(),
            workspace_id: context.workspace_id(),
            cwd: context.cwd(),
            instructions: Arc::new(frozen.instructions.clone()),
            skills: Arc::new(frozen.skills.clone()),
            // The frozen payload never carries memory (spec 128 §3.4), so a
            // System-text re-render sees an empty snapshot and stays byte
            // identical; model calls inject the turn's own snapshot below.
            memory: Arc::new(MemorySnapshot::default()),
            // The user profile is Snapshot-channel content too: a System
            // re-render sees none; a model-call render injects the turn's own
            // frozen text below.
            user: None,
            // The backlog is Snapshot-channel content and never part of the
            // System bytes. A System re-render sees none; a model-call render
            // injects the turn's own snapshot from `TurnBuild`.
            group_backlog: Vec::new(),
            // The display paths are part of the System bytes, so a re-render
            // must show the same ones; a host path must never appear.
            group_paths: frozen.group_paths.clone(),
            runtime,
            skill_tool_visible: skill_tool_visible(&frozen.tools),
            include_runtime_context: context.include_runtime_context(),
            include_policy_context: context.include_policy_context(),
            prompt_mode: context.prompt_mode(),
            prompt_role: frozen.prompt_role,
            sandbox_mode: context.sandbox_mode(),
            approval_policy: context.approval_policy(),
            permission_preset: context.permission_preset(),
            // The policy facts live only in the snapshot `PolicyContext`
            // segment, never in the frozen payload or the `System` bytes. A
            // model-call render passes the turn's own facts; a `System`-text
            // re-render passes `None` because that channel never carries the
            // segment.
            sandbox_facts,
        }
    }

    /// Builds the request from the frozen identifiers and snapshots.
    pub(super) fn request(&self) -> ContextRequest {
        ContextRequest::new(
            self.session_id,
            self.turn_id,
            self.preset_id,
            self.preset_generation,
            self.workspace_id.clone(),
            self.cwd,
        )
        .with_snapshots(
            self.instructions.clone(),
            self.skills.clone(),
            self.runtime.clone(),
        )
        .with_flags(
            self.skill_tool_visible,
            self.include_runtime_context,
            self.include_policy_context,
            self.prompt_mode,
        )
        .with_memory(Arc::clone(&self.memory))
        .with_user(self.user.clone())
        .with_group_backlog(self.group_backlog.clone())
        .with_group_paths(self.group_paths.clone())
        .with_role(self.prompt_role)
    }

    /// The built-in prompt pair plus the snapshot contributors.
    ///
    /// `compaction_summary` is the latest summary the caller read from the
    /// session log, or `None` when no compaction exists. The contributor wraps
    /// an owned copy so the returned list outlives the borrow; the pipeline
    /// re-reads it on every build rather than freezing it.
    /// v1 has no preset contributor: preset instructions are a v0.2 feature.
    pub(super) fn contributors(
        &self,
        compaction_summary: Option<&str>,
    ) -> Vec<Box<dyn ContextContributor>> {
        let mut contributors = builtin_prompt_contributors();
        contributors.push(Box::new(
            super::builtin::PolicyContextContributor::new(
                self.sandbox_mode,
                self.approval_policy,
                self.permission_preset,
            )
            .with_sandbox_facts(self.sandbox_facts),
        ));
        contributors.push(Box::new(AgentInstructionsContributor));
        contributors.push(Box::new(SkillCatalogContributor));
        contributors.push(Box::new(RuntimeContextContributor));
        contributors.push(Box::new(GroupBacklogContributor));
        contributors.push(Box::new(WorkspaceMemoryContributor));
        contributors.push(Box::new(UserMemoryContributor));
        let summary = compaction_summary.map(str::to_owned);
        contributors.push(Box::new(CompactionSummaryContributor::new(move || {
            summary.clone()
        })));
        contributors
    }

    /// Assembles, budget-allocates, and returns the built context.
    fn build(
        &self,
        tools: &[ToolSpec],
        budget: &ContextBudget,
        limits: &ModelLimits,
        compaction_summary: Option<&str>,
    ) -> Result<BuiltContext, TurnContextError> {
        let request = self.request();
        let contributors = self.contributors(compaction_summary);
        let (segments, diagnostics) = build_with_diagnostics(&request, &contributors)?;

        let tool_table_json = serde_json::to_value(tools)
            .map(|value| canonical_json(&value))
            .expect("a tool spec list is always serializable");

        let built = build_budgeted_context(BudgetInput {
            request: &request,
            segments,
            deduped: diagnostics.deduped,
            history: &[],
            history_policy: HistoryPolicy::AppendOnly,
            history_pin: None,
            tool_table_json: &tool_table_json,
            tools,
            tool_count: tools.len(),
            budget: budget.clone(),
            context_window: limits.context_window,
            call_input_limit: limits.call_input_limit(0),
            model_max_output_tokens: limits.model_max_output_tokens,
            reserved_output_tokens: 0,
            system_prompt_hash: "",
            truncated_total_prior: 0,
        })?;
        Ok(built)
    }
}

/// Projects the captured runtime facts into the snapshot the contributors read.
///
/// Workspace roots are copied unchanged: the caller supplies them sorted with
/// the primary first, already annotated as `path (rw|ro[, primary])`.
fn runtime_snapshot(input: &TurnContextInput) -> RuntimeSnapshot {
    let RuntimeFacts {
        date,
        timezone,
        platform,
        version,
        roots,
    } = &input.runtime;
    RuntimeSnapshot {
        date: date.clone(),
        timezone: timezone.clone(),
        platform: platform.clone(),
        provider: input.provider.clone(),
        model: input.model.clone(),
        rsia_version: version.clone(),
        roots: roots.clone(),
    }
}
