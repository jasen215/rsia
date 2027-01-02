#![allow(dead_code, unused_imports)]
//! p37 acceptance sweep for the immutable turn context and its build pipeline
//! (spec 37 rules 5, 6, 8, 14).
//!
//! The fixture fixes every hash input, so two builds of the same input must
//! agree byte for byte, the frozen prompt must re-render to the same `System`
//! bytes, and a change must name the one group it touched.

use std::sync::Arc;

use rsia_core::config::PromptUpdate;
use rsia_core::context::blob_of;
use rsia_core::context::budget::ContextBudget;
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
};
use rsia_core::context::turn_context::{
    BASE_PROMPT, RuntimeFacts, SAFETY_PREAMBLE, StaleField, TurnBuild, TurnContext,
    TurnContextError, TurnContextFacts, TurnContextInput, build_turn_context, stale_event,
    stale_fields,
};
use rsia_core::context::{
    ContextBudgetError, InstructionBinding, SkillAction, SkillManageArgs,
    WorkspaceInstructionBinding, execute_skill_manage, scan_instructions, system_fixed_cost,
};
use rsia_core::domain::SessionBinding;
use rsia_extension::{
    InstructionFile, InstructionScope, InstructionSnapshot, SkillEntry, SkillScope, SkillSkip,
    SkillSkipReason, SkillSnapshot, SkillSource, ToolId, ToolSource, ToolSpec,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, Budget, EventKind, PresetId, PromptMode, PromptRole,
    SandboxMode, SessionId, Timestamp, TurnContextId, TurnId, WorkspaceId, WorkspaceTrust,
};

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const OTHER_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn blob(hex: &str) -> BlobRef {
    BlobRef::parse(hex).unwrap()
}

fn input() -> TurnContextInput {
    let agent_id = AgentId::parse("agent-a").unwrap();
    let workspace_id = WorkspaceId::parse("workspace-a").unwrap();
    let preset_id = PresetId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAX").unwrap();
    TurnContextInput {
        id: TurnContextId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAY").unwrap(),
        session_id: SessionId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAZ").unwrap(),
        turn_id: TurnId::parse("01ARZ3NDEKTSV4RRFFQ69G5FB0").unwrap(),
        session: SessionBinding {
            agent_id,
            workspace_id,
            workspace_generation: 3,
            preset_id,
            preset_generation: 2,
            preset_prompt_hash: blob(OTHER_SHA256),
            security_profile: None,
        },
        cwd: "/work".to_string(),
        provider: "openai".to_string(),
        model: "gpt-test".to_string(),
        reasoning_effort: None,
        model_limits: ModelLimits::from_config(128_000, 4_096),
        effective_capabilities: rsia_core::config::EffectiveCapabilities::default(),
        model_calibration: Arc::new(ModelCalibrationCell::detached(ModelCalibration::default())),
        catalog_status: CatalogStatus::NotConfigured,
        prefix_tracker: std::sync::Arc::new(rsia_core::context::prefix::PrefixTracker::detached()),
        prefix_route: "test|model".into(),
        wire_format: rsia_core::config::ReasoningFormat::OpenRouter,
        sandbox_mode: SandboxMode::WorkspaceWrite,
        workspace_trust: WorkspaceTrust::Trusted,
        local_operator: true,
        sandbox_facts: None,
        approval_policy: ApprovalPolicy::Ask,
        permission_preset: "standard".to_string(),
        config_generation: 7,
        prompt_update: PromptUpdate::InPlace,
        prompt_mode: PromptMode::Composed,
        prompt_role: PromptRole::Parent,
        tools: vec![ToolSpec::new(
            ToolId::new("skill.manage").unwrap(),
            "skill_manage",
            "Load a skill body by name.",
            serde_json::json!({"type": "object"}),
            ToolSource::Builtin,
        )],
        provider_config_digest: rsia_core::context::turn_context::ProviderConfigDigest {
            compat: blob(EMPTY_SHA256),
            reasoning: blob(EMPTY_SHA256),
            timeouts: blob(EMPTY_SHA256),
            retry: blob(EMPTY_SHA256),
        },
        instructions: Arc::new(InstructionSnapshot {
            files: vec![InstructionFile {
                path: "/abs/workspaces/a/SOUL.md".into(),
                logical_path: "workspaces/a/SOUL.md".into(),
                content: "instructions".into(),
                scope: InstructionScope::Workspace,
            }],
            skipped: vec![],
        }),
        skills: Arc::new(SkillSnapshot {
            entries: vec![SkillEntry {
                name: "lint".into(),
                description: "Run the linter".into(),
                scope: SkillScope::Global,
                source: SkillSource::Global,
                body: "skill body".into(),
                canonical_dir: None,
            }],
            skipped: vec![],
            include_global: true,
        }),
        memory: Arc::new(rsia_extension::MemorySnapshot::default()),
        user: None,
        memory_scope: None,
        group_backlog: Vec::new(),
        group_paths: None,
        group_scope: None,
        runtime: RuntimeFacts {
            date: "2026-11-01".into(),
            timezone: "Asia/Shanghai".into(),
            platform: "macos/aarch64".into(),
            version: "0.1.0".into(),
            roots: vec![],
        },
        context_budget: ContextBudget::default(),
        budget_limits: Budget::default(),
        plan_mode: false,
        route: None,
        created_at: Timestamp::from_millis(0),
    }
}

fn facts_from(context: &TurnContext) -> TurnContextFacts {
    TurnContextFacts {
        config_generation: context.config_generation(),
        provider: context.provider().to_string(),
        model: context.model().to_string(),
        cwd: context.cwd().to_string(),
        workspace_id: context.workspace_id(),
        workspace_generation: context.workspace_generation(),
        preset_prompt_hash: context.preset_prompt_hash().clone(),
    }
}

#[test]
fn hashes_are_reproducible_and_match_the_rendered_system() {
    let first = build_turn_context(input());
    let second = build_turn_context(input());
    let (first, second) = (first.unwrap(), second.unwrap());
    assert_eq!(
        first.context.prompt_inputs_hash(),
        second.context.prompt_inputs_hash()
    );
    assert_eq!(
        first.context.system_prompt_hash(),
        second.context.system_prompt_hash()
    );
    assert_eq!(
        first.context.tool_policy_hash(),
        second.context.tool_policy_hash()
    );
    let text = first.frozen.system_text(&first.context).unwrap();
    assert_eq!(
        blob_of(text.as_bytes()),
        *first.context.system_prompt_hash()
    );
}

#[test]
fn model_limits_are_frozen_and_fall_back_to_the_row() {
    let mut source = input();
    source.model_limits = ModelLimits::from_config(131_072, 8_192);
    source.model_limits.max_input_tokens = Some(120_000);
    let build = build_turn_context(source).unwrap();
    assert_eq!(
        build.model_limits(),
        build.frozen.model_limits.clone().unwrap()
    );
    assert_eq!(
        build.model_limits(),
        ModelLimits {
            max_input_tokens: Some(120_000),
            ..ModelLimits::from_config(131_072, 8_192)
        }
    );

    let mut frozen = (*build.frozen).clone();
    frozen.model_limits = None;
    let restored = TurnBuild {
        context: build.context,
        frozen: Arc::new(frozen),
        built: build.built,
        model_calibration: build.model_calibration,
        catalog_status: build.catalog_status,
        prefix_tracker: build.prefix_tracker,
        prefix_route: build.prefix_route,
        wire_format: build.wire_format,
        active_todos: Arc::new(std::sync::Mutex::new(Vec::new())),
        goal: build.goal,
        goal_round: build.goal_round,
        memory: build.memory,
        memory_over_slice: build.memory_over_slice,
        user: build.user,
        group_backlog: build.group_backlog,
        sandbox_facts: build.sandbox_facts,
    };
    assert_eq!(
        restored.model_limits(),
        ModelLimits::from_config(131_072, 8_192)
    );
}

#[test]
fn instruction_content_changes_both_prompt_hashes_but_skill_body_does_not() {
    let base = build_turn_context(input()).unwrap();
    let mut changed = input();
    changed.instructions = Arc::new(InstructionSnapshot {
        files: vec![InstructionFile {
            path: "/abs/workspaces/a/SOUL.md".into(),
            logical_path: "workspaces/a/SOUL.md".into(),
            content: "different".into(),
            scope: InstructionScope::Workspace,
        }],
        skipped: vec![],
    });
    let changed = build_turn_context(changed).unwrap();
    assert_ne!(
        base.context.prompt_inputs_hash(),
        changed.context.prompt_inputs_hash()
    );
    assert_ne!(
        base.context.system_prompt_hash(),
        changed.context.system_prompt_hash()
    );

    let base = build_turn_context(input()).unwrap();
    let mut body = input();
    let mut skills = (*body.skills).clone();
    skills.entries[0].body = "new body".into();
    body.skills = Arc::new(skills);
    let body = build_turn_context(body).unwrap();
    assert_eq!(
        base.context.skill_snapshot_hash(),
        body.context.skill_snapshot_hash()
    );
    assert_eq!(
        base.context.system_prompt_hash(),
        body.context.system_prompt_hash()
    );
}

#[test]
fn skill_visibility_changes_the_system_prefix_but_runtime_and_policy_flags_do_not() {
    let visible = input();
    let visible_ctx = build_turn_context(visible).unwrap();
    let mut hidden = input();
    hidden.tools.clear();
    let hidden_ctx = build_turn_context(hidden).unwrap();
    assert!(!hidden_ctx.context.skill_tool_visible());
    assert_ne!(
        visible_ctx.context.system_prompt_hash(),
        hidden_ctx.context.system_prompt_hash()
    );
    assert!(visible_ctx.context.include_runtime_context());
    assert!(visible_ctx.context.include_policy_context());
}

#[test]
fn in_history_prompt_update_is_rejected() {
    let mut bad = input();
    bad.prompt_update = PromptUpdate::InHistory;
    assert!(matches!(
        build_turn_context(bad),
        Err(TurnContextError::PromptUpdateUnsupported)
    ));
}

#[test]
fn workspace_roots_are_frozen_in_the_runtime_snapshot() {
    let mut with_roots = input();
    with_roots.runtime.roots = vec!["/a (rw, primary)".into(), "/b (ro)".into()];
    let built = build_turn_context(with_roots).unwrap();
    assert_eq!(
        built.frozen.runtime.roots,
        vec!["/a (rw, primary)".to_string(), "/b (ro)".to_string()]
    );

    let snapshot = rsia_core::context::render_snapshot(&built.built.segments);
    assert!(
        snapshot.contains("- workspace roots: /a (rw, primary), /b (ro)"),
        "snapshot must render the frozen roots: {snapshot}"
    );

    // Roots are a snapshot segment; the System text must not carry them.
    let system = built.frozen.system_text(&built.context).unwrap();
    assert!(!system.contains("/a (rw, primary)"));
    assert!(!system.contains("/b (ro)"));
}

#[test]
fn stale_fields_follow_rule_five() {
    let built = build_turn_context(input()).unwrap();
    let mut facts = facts_from(&built.context);
    assert!(stale_fields(&built.context, &facts).is_empty());
    facts.model = "other".into();
    facts.cwd = "/elsewhere".into();
    facts.workspace_generation += 1;
    assert_eq!(
        stale_fields(&built.context, &facts),
        vec![
            StaleField::ProviderModel,
            StaleField::Cwd,
            StaleField::Workspace
        ]
    );
    assert_eq!(
        stale_event(StaleField::ConfigGeneration).kind(),
        EventKind::Custom
    );
}

// ---------------------------------------------------------------------------
// Acceptance coverage added with the p37 golden task (AC-1, AC-2, AC-7,
// AC-11, AC-13, AC-16, AC-18, AC-19, AC-21, AC-22, AC-27).
// ---------------------------------------------------------------------------

/// A build input whose instruction snapshot is the discovery result for
/// `cwd`, leaving every other hash input fixed.
fn input_with_files(cwd: &std::path::Path, instructions: InstructionSnapshot) -> TurnContextInput {
    let mut input = input();
    input.cwd = cwd.to_string_lossy().into_owned();
    input.instructions = Arc::new(instructions);
    input
}

/// Scan the instruction binding a daemon would scan, with fixed ids.
fn scan(
    home: &std::path::Path,
    root: &std::path::Path,
    cwd: &std::path::Path,
) -> InstructionSnapshot {
    let workspace_id = WorkspaceId::parse("workspace-a").unwrap();
    scan_instructions(&InstructionBinding {
        home,
        workspace: Some(WorkspaceInstructionBinding {
            id: &workspace_id,
            primary_root: Some(root),
        }),
        cwd,
        include_workspace_context: true,
    })
}

fn write(path: &std::path::Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn a_built_context_never_changes_when_inputs_change() {
    let first = build_turn_context(input()).unwrap();
    let before = (
        first.context.prompt_inputs_hash().clone(),
        first.context.system_prompt_hash().clone(),
        first.context.config_generation(),
        first.context.context_budget().agent_instructions,
        first.frozen.system_text(&first.context).unwrap(),
    );

    // AC-1: two reads of the same frozen value agree.
    assert_eq!(first.context.prompt_inputs_hash(), &before.0);
    assert_eq!(first.context.system_prompt_hash(), &before.1);
    assert_eq!(first.context.config_generation(), before.2);

    // AC-2 / AC-27: a configuration change (generation and a `[context]` cap)
    // and an instruction edit are next-turn inputs only.
    let mut changed = input();
    changed.config_generation += 1;
    changed.context_budget.agent_instructions += 1;
    changed.instructions = Arc::new(InstructionSnapshot {
        files: vec![InstructionFile {
            path: "/abs/workspaces/a/SOUL.md".into(),
            logical_path: "workspaces/a/SOUL.md".into(),
            content: "rewritten".into(),
            scope: InstructionScope::Workspace,
        }],
        skipped: vec![],
    });
    let next = build_turn_context(changed).unwrap();

    assert_eq!(first.context.prompt_inputs_hash(), &before.0);
    assert_eq!(first.context.system_prompt_hash(), &before.1);
    assert_eq!(first.context.config_generation(), before.2);
    assert_eq!(first.context.context_budget().agent_instructions, before.3);
    assert_eq!(
        first.frozen.system_text(&first.context).unwrap(),
        before.4,
        "re-rendering the frozen prompt must not read the changed inputs"
    );

    assert_ne!(next.context.prompt_inputs_hash(), &before.0);
    assert_ne!(next.context.system_prompt_hash(), &before.1);
    assert_eq!(next.context.config_generation(), before.2 + 1);
    assert_eq!(
        next.context.context_budget().agent_instructions,
        before.3 + 1
    );
}

#[test]
fn snapshot_switches_are_on_and_render_outside_the_system_channel() {
    let built = build_turn_context(input()).unwrap();
    assert!(built.context.include_runtime_context());
    assert!(built.context.include_policy_context());

    let system = built.frozen.system_text(&built.context).unwrap();
    let snapshot = rsia_core::context::render_snapshot(&built.built.segments);
    assert!(
        snapshot.contains("# Policy") && snapshot.contains("- sandbox: workspace_write"),
        "the policy facts belong to the snapshot channel: {snapshot}"
    );
    assert!(
        snapshot.contains("# Runtime context"),
        "the runtime facts belong to the snapshot channel: {snapshot}"
    );
    // AC-21: neither switch can move the system bytes in v1.
    assert!(!system.contains("- sandbox: workspace_write"));
    assert!(!system.contains("# Policy"));
    assert!(!system.contains("# Runtime context"));
}

#[test]
fn the_frozen_skill_catalog_ignores_later_catalog_edits() {
    let built = build_turn_context(input()).unwrap();
    let before = (
        built.context.prompt_inputs_hash().clone(),
        built.context.system_prompt_hash().clone(),
        built.context.skill_snapshot_hash().clone(),
        built.frozen.system_text(&built.context).unwrap(),
    );

    // AC-13 / AC-16: adding a workspace skill, deleting the global one, and
    // flipping `include_global` are next-turn inputs only. The edited catalog
    // is the input of a second build, mirroring a rescan.
    let next_snapshot = SkillSnapshot {
        entries: vec![SkillEntry {
            name: "deploy".into(),
            description: "Ship it".into(),
            scope: SkillScope::Workspace,
            source: SkillSource::Central,
            body: "different".into(),
            canonical_dir: None,
        }],
        skipped: vec![],
        include_global: false,
    };
    let mut next_input = input();
    next_input.skills = Arc::new(next_snapshot.clone());
    let next = build_turn_context(next_input).unwrap();
    assert_ne!(next.context.skill_snapshot_hash(), &before.2);
    assert_ne!(next.context.prompt_inputs_hash(), &before.0);
    assert_ne!(next.context.system_prompt_hash(), &before.1);

    assert_eq!(built.context.skill_snapshot_hash(), &before.2);
    assert_eq!(built.frozen.skills.entries.len(), 1);
    assert_eq!(built.frozen.skills.entries[0].name, "lint");
    assert!(built.frozen.skills.include_global);
    assert_eq!(
        built.frozen.system_text(&built.context).unwrap(),
        before.3,
        "the frozen catalog is the only body source"
    );

    // AC-18: `skill.manage` reads the frozen body, not the workspace.
    let read = execute_skill_manage(
        &SkillManageArgs {
            action: SkillAction::Read,
            name: Some("lint".into()),
        },
        &built.frozen.skills,
    )
    .unwrap();
    assert_eq!(read.body.as_deref(), Some("skill body"));

    assert_eq!(built.context.prompt_inputs_hash(), &before.0);
    assert_eq!(built.context.system_prompt_hash(), &before.1);
}

#[test]
fn shadowed_skips_do_not_change_the_skill_hash() {
    let mut shadowing = input();
    shadowing.skills = Arc::new(SkillSnapshot {
        entries: vec![SkillEntry {
            name: "lint".into(),
            description: "Run the linter".into(),
            scope: SkillScope::Global,
            source: SkillSource::Global,
            body: "skill body".into(),
            canonical_dir: None,
        }],
        skipped: vec![SkillSkip {
            path: "lint/SKILL.md".into(),
            reason: SkillSkipReason::Shadowed,
        }],
        include_global: true,
    });
    let shadowing = build_turn_context(shadowing).unwrap();
    let unshadowed = build_turn_context(input()).unwrap();

    // AC-19: the same visible name with a shadowed global entry keeps the
    // hash; the shadow is a `Shadowed` skip, not a payload section.
    assert_eq!(
        shadowing.context.skill_snapshot_hash(),
        unshadowed.context.skill_snapshot_hash()
    );
    let (payload, _) =
        rsia_core::context::FrozenPayload::from_prompt(shadowing.context.id(), &shadowing.frozen);
    assert!(
        payload
            .skill_skipped
            .iter()
            .any(|skip| skip.reason == SkillSkipReason::Shadowed)
    );
    let value = serde_json::to_value(&payload).unwrap();
    assert!(value.get("skill_shadowed").is_none());
}

#[test]
fn instruction_discovery_reads_chain_files_only() {
    let base = tempfile::tempdir().unwrap();
    let home = base.path().join("home");
    let root = base.path().join("project");
    let cwd = root.join("sub");
    let agent = "agent-a";
    let workspace = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
    write(&home.join("agents").join(agent).join("SOUL.md"), "soul one");
    write(&home.join("USER.md"), "user one");
    write(
        &home.join("agents").join(agent).join("AGENT.md"),
        "---\nidentity: scout\n---\nagent body",
    );
    write(
        &home.join("agents").join(agent).join("AGENTS.md"),
        "agent notes",
    );
    write(
        &home.join("workspaces").join(workspace).join("AGENTS.md"),
        "workspace notes",
    );
    write(&root.join("AGENTS.md"), "root notes");
    std::fs::create_dir_all(&cwd).unwrap();
    // A file above the primary root must never be read.
    write(&base.path().join("AGENTS.md"), "above root");

    let before = build_turn_context(input_with_files(&cwd, scan(&home, &root, &cwd))).unwrap();

    let logical = |build: &rsia_core::context::turn_context::TurnBuild| -> Vec<String> {
        let mut paths = logical_paths_of(build);
        paths.sort();
        paths
    };
    // AC-7: identity files, the legacy AGENT.md, and the workspace-level
    // AGENTS.md are never read.
    let paths = logical(&before);
    assert!(!paths.contains(&format!("agents/{agent}/AGENT.md")));
    assert!(paths.contains(&"AGENTS.md".to_string()));
    assert!(!paths.contains(&format!("agents/{agent}/SOUL.md")));
    assert!(!paths.contains(&"USER.md".to_string()));
    assert!(!paths.contains(&format!("workspaces/{workspace}/AGENTS.md")));

    // Editing identity files or a file above the primary root changes nothing.
    write(&home.join("agents").join(agent).join("SOUL.md"), "soul two");
    write(&home.join("USER.md"), "user two");
    write(&base.path().join("AGENTS.md"), "above root, edited");
    let after = build_turn_context(input_with_files(&cwd, scan(&home, &root, &cwd))).unwrap();
    assert_eq!(
        before.context.prompt_inputs_hash(),
        after.context.prompt_inputs_hash(),
        "identity files are never read"
    );
    assert_eq!(
        before.context.system_prompt_hash(),
        after.context.system_prompt_hash()
    );

    // AC-11: adding a file in the chain changes both hashes.
    write(&cwd.join("AGENTS.md"), "sub notes");
    let with_chain = build_turn_context(input_with_files(&cwd, scan(&home, &root, &cwd))).unwrap();
    assert_ne!(
        after.context.prompt_inputs_hash(),
        with_chain.context.prompt_inputs_hash()
    );
    assert_ne!(
        after.context.system_prompt_hash(),
        with_chain.context.system_prompt_hash()
    );
}

#[test]
fn a_budget_below_the_fixed_segments_fails_without_truncating_base() {
    let total = 800;
    // The total leaves total / 4 = 200 tokens for the tool table, which the
    // one-tool fixture stays under, while Safety+Base is about 970 tokens on
    // its own; the fixed-segment check is therefore the one that fails.
    assert!(
        system_fixed_cost(SAFETY_PREAMBLE, BASE_PROMPT) > total,
        "the fixture no longer overflows"
    );
    let mut input = input();
    input.context_budget.total = Some(total);
    let err = build_turn_context(input).unwrap_err();
    match err {
        TurnContextError::ContextBudget(ContextBudgetError::ContextBudgetTooSmall(short)) => {
            assert_eq!(short.reason, "fixed segments exceed the budget");
            assert!(short.needed > short.available);
        }
        other => panic!("expected a too-small budget, got {other:?}"),
    }
}

/// The logical paths of a build's frozen instruction snapshot.
fn logical_paths_of(build: &rsia_core::context::turn_context::TurnBuild) -> Vec<String> {
    build
        .frozen
        .instructions
        .files
        .iter()
        .map(|file| file.logical_path.clone())
        .collect()
}

/// Every model call states the same sandbox facts as the first build, and the
/// `System` channel never carries them.
#[test]
fn a_model_call_render_states_the_turns_sandbox_facts() {
    let facts = rsia_core::sandbox::SandboxFacts {
        mode: SandboxMode::WorkspaceWrite,
        enforcement: rsia_extension::SandboxEnforcement::Full,
        backend: rsia_core::sandbox::SandboxBackend::Seatbelt,
        files: rsia_core::sandbox::DimensionState::Full,
        network_egress: rsia_core::sandbox::NetworkEgress::Deny,
        proxy_hosts: None,
    };
    let mut source = input();
    source.sandbox_facts = Some(facts);
    let build = build_turn_context(source).unwrap();
    assert_eq!(build.sandbox_facts, Some(facts));

    let rendered = build.render_candidates().unwrap();
    assert!(rendered.snapshot.contains("network: isolated"));
    assert!(rendered.snapshot.contains("backend: seatbelt"));

    let system = build.frozen.system_text(&build.context).unwrap();
    assert!(!system.contains("network: isolated"));
    assert!(!system.contains("files: isolated"));
}

/// The plan resolved at turn start is frozen verbatim on the context.
#[test]
fn the_route_plan_is_frozen_in_the_turn_context() {
    let plan = rsia_protocol::RoutePlan {
        max_attempts: 3,
        entries: vec![rsia_protocol::RouteEntry {
            candidate: rsia_protocol::CandidateRef {
                provider_id: "a".into(),
                model: "m".into(),
            },
            skip: None,
        }],
    };
    let mut input = input();
    input.route = Some(plan.clone());
    let build = build_turn_context(input).expect("the context builds");
    assert_eq!(build.context.route(), Some(&plan));
}

#[test]
fn a_context_row_without_workspace_trust_reads_untrusted() {
    let built = build_turn_context(input()).expect("build");
    let mut value = serde_json::to_value(built.context.as_ref()).expect("row");
    value
        .as_object_mut()
        .expect("object")
        .remove("workspace_trust");
    let restored: TurnContext = serde_json::from_value(value).expect("old row");
    assert_eq!(restored.workspace_trust(), WorkspaceTrust::Untrusted);
}

#[test]
fn a_context_row_without_local_operator_reads_not_local() {
    let built = build_turn_context(input()).expect("build");
    assert!(built.context.local_operator());
    let mut value = serde_json::to_value(built.context.as_ref()).expect("row");
    value
        .as_object_mut()
        .expect("object")
        .remove("local_operator");
    let restored: TurnContext = serde_json::from_value(value).expect("old row");
    assert!(!restored.local_operator());
}
