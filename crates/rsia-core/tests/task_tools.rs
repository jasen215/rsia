#![allow(dead_code, unused_imports)]
//! 87.2 tool surface, role visibility, and policy hash (spec 87.2 §3.4, §3.9).

use std::collections::BTreeSet;
use std::sync::Arc;

use rsia_core::config::PromptUpdate;
use rsia_core::context::blob_of;
use rsia_core::context::budget::ContextBudget;
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
};
use rsia_core::context::turn_context::tool_policy_hash;
use rsia_core::context::turn_context::{
    ProviderConfigDigest, RuntimeFacts, TurnBuild, TurnContextInput, build_turn_context,
};
use rsia_core::domain::SessionBinding;
use rsia_core::tools::{
    TASK_COMPLETE_DESCRIPTION, TASK_COMPLETE_DESCRIPTION_VERSION, TASK_DELEGATE_DESCRIPTION,
    TASK_DELEGATE_DESCRIPTION_VERSION, ToolRegistry, ToolView, TurnToolSet, builtin_tool_specs,
    task_complete_spec, task_delegate_spec,
};
use rsia_extension::{
    InstructionSnapshot, Registration, RegistrationHost, SkillSnapshot, ToolError, ToolId, ToolSpec,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, Budget, PresetId, PromptMode, PromptRole, SandboxMode,
    SessionId, Timestamp, TurnContextId, TurnId, WorkspaceId,
};

const DELEGATE_V2: &str = include_str!("fixtures/task_delegate_description_v2.txt");
const COMPLETE_V1: &str = include_str!("fixtures/task_complete_description_v1.txt");

fn view(role: PromptRole, allowed: Option<BTreeSet<rsia_extension::ToolId>>) -> ToolView {
    ToolView {
        preset_id: None,
        preset_generation: 0,
        capabilities: rsia_extension::Capability::ALL.to_vec(),
        max_count: 0,
        max_tool_tokens: 0,
        role,
        allowed_tool_ids: allowed,
        excluded_tool_ids: BTreeSet::new(),
        excluded_tool_prefixes: Vec::new(),
    }
}

fn visible(role: PromptRole, allowed: Option<BTreeSet<rsia_extension::ToolId>>) -> Vec<String> {
    let host = std::sync::Arc::new(RegistrationHost::new(0));
    let registry = ToolRegistry::new(host);
    let _registration = registry
        .register_provider(
            "builtin",
            std::sync::Arc::new(rsia_core::tools::BuiltinToolProvider::new(
                builtin_tool_specs(),
            )),
        )
        .expect("catalog registers");
    registry
        .visible(&view(role, allowed))
        .specs
        .into_iter()
        .map(|spec| spec.id.as_str().to_owned())
        .collect()
}

fn turn_set(role: PromptRole, allowed: Option<BTreeSet<ToolId>>) -> (Registration, TurnToolSet) {
    let host = std::sync::Arc::new(RegistrationHost::new(0));
    let registry = ToolRegistry::new(host);
    let registration = registry
        .register_provider(
            "builtin",
            std::sync::Arc::new(rsia_core::tools::BuiltinToolProvider::new(
                builtin_tool_specs(),
            )),
        )
        .expect("catalog registers");
    let set = registry.open_turn(view(role, allowed));
    (registration, set)
}

#[test]
fn descriptions_and_versions_are_frozen() {
    let delegate = DELEGATE_V2.strip_suffix('\n').expect("one final newline");
    let complete = COMPLETE_V1.strip_suffix('\n').expect("one final newline");
    assert_eq!(TASK_DELEGATE_DESCRIPTION, delegate);
    assert_eq!(TASK_COMPLETE_DESCRIPTION, complete);
    assert_eq!(
        TASK_DELEGATE_DESCRIPTION_VERSION,
        "rsia.task-delegate-description/v2"
    );
    assert_eq!(
        TASK_COMPLETE_DESCRIPTION_VERSION,
        "rsia.task-complete-description/v1"
    );
    assert!(TASK_DELEGATE_DESCRIPTION.is_ascii());
    assert!(TASK_COMPLETE_DESCRIPTION.is_ascii());
}

#[test]
fn the_specs_carry_the_frozen_ids_names_and_schemas() {
    let delegate = task_delegate_spec();
    assert_eq!(delegate.id.as_str(), "task.delegate");
    assert_eq!(delegate.name, "task_delegate");
    assert_eq!(delegate.description, TASK_DELEGATE_DESCRIPTION);
    assert_eq!(delegate.timeout_ms, u64::MAX);
    assert_eq!(delegate.max_output_bytes, 64 * 1024);
    assert_eq!(
        delegate.schema["required"],
        serde_json::json!(["objective", "acceptance"])
    );

    let complete = task_complete_spec();
    assert_eq!(complete.id.as_str(), "task.complete");
    assert_eq!(complete.name, "task_complete");
    assert_eq!(
        complete.schema["required"],
        serde_json::json!(["status", "summary", "budget_used"])
    );
}

#[test]
fn the_catalog_is_twenty_three_builtins() {
    let specs = builtin_tool_specs();
    let ids: Vec<&str> = specs.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "fs.read",
            "fs.list",
            "fs.write",
            "fs.edit",
            "shell.exec",
            "shell.session",
            "ssh.exec",
            "skill.manage",
            "memory.write",
            "todo.write",
            "goal.create",
            "goal.read",
            "goal.update",
            "cron.create",
            "cron.list",
            "cron.get",
            "cron.update",
            "cron.delete",
            "task.delegate",
            "task.complete",
            "git.fetch",
            "git.push",
            "permission.request"
        ]
    );
}

#[test]
fn removed_delegation_parameters_are_rejected_by_the_schema() {
    let spec = task_delegate_spec();
    let base = serde_json::json!({"objective": "x", "acceptance": ["y"]});
    assert!(rsia_core::tools::validate_call_args(&spec, &base).is_ok());
    for field in ["budget", "deadline", "tools", "max_turns"] {
        let mut call = base.clone();
        call[field] = serde_json::json!(null);
        assert!(
            rsia_core::tools::validate_call_args(&spec, &call).is_err(),
            "{field} must be rejected"
        );
    }
}

#[test]
fn the_parent_sees_delegate_and_never_complete() {
    let ids = visible(PromptRole::Parent, None);
    assert!(ids.contains(&"task.delegate".to_owned()));
    assert!(!ids.contains(&"task.complete".to_owned()));
}

#[test]
fn the_child_sees_complete_and_never_delegate() {
    let ids = visible(PromptRole::Subagent, None);
    assert!(ids.contains(&"task.complete".to_owned()));
    assert!(!ids.contains(&"task.delegate".to_owned()));
}

#[test]
fn an_allowlist_restricts_the_view_but_never_removes_task_complete() {
    let allowed: BTreeSet<_> = ["fs.read", "task.complete"]
        .into_iter()
        .filter_map(|id| rsia_extension::ToolId::new(id).ok())
        .collect();
    let ids = visible(PromptRole::Subagent, Some(allowed));
    assert_eq!(ids, ["fs.read", "task.complete"]);
}

#[test]
fn role_hidden_tools_never_resolve_or_enter_the_pool() {
    let (_registration, parent) = turn_set(PromptRole::Parent, None);
    assert_eq!(
        parent.resolve_call("task_complete"),
        Err(ToolError::ToolNotFound)
    );
    assert_eq!(
        parent.describe(&["task_complete".to_owned()]),
        Err(ToolError::ToolNotFound)
    );
    assert!(
        parent
            .search("task_complete", None)
            .unwrap()
            .iter()
            .all(|summary| summary.name != "task_complete")
    );
    assert_eq!(
        parent.resolve_call("task_delegate").unwrap().as_str(),
        "task.delegate"
    );

    // Depth is one: the child has no delegation tool at any setting.
    let (_registration, child) = turn_set(PromptRole::Subagent, None);
    assert_eq!(
        child.resolve_call("task_delegate"),
        Err(ToolError::ToolNotFound)
    );
    assert_eq!(
        child.describe(&["task_delegate".to_owned()]),
        Err(ToolError::ToolNotFound)
    );
    assert!(
        child
            .search("task_delegate", None)
            .unwrap()
            .iter()
            .all(|summary| summary.name != "task_delegate")
    );
    assert_eq!(
        child.resolve_call("task_complete").unwrap().as_str(),
        "task.complete"
    );
}

#[test]
fn an_allowlist_bounds_search_resolution_and_activation() {
    let allowed: BTreeSet<ToolId> = ["fs.read"]
        .into_iter()
        .filter_map(|id| ToolId::new(id).ok())
        .collect();
    let (_registration, child) = turn_set(PromptRole::Subagent, Some(allowed));

    // `shell.exec` is in the catalog and the target's capabilities, so only the
    // allow-list can hide it.
    assert_eq!(
        child.resolve_call("shell_exec"),
        Err(ToolError::ToolNotFound)
    );
    assert_eq!(
        child.describe(&["shell_exec".to_owned()]),
        Err(ToolError::ToolNotFound)
    );
    // `fs.read`'s description names `shell_exec` as the fallback for an
    // overlong line, so a "shell" search can surface it. The allow-list is the
    // only bound that hides `shell_exec`, so the result set must be exactly
    // the one allowed tool.
    let results = child.search("shell", None).unwrap();
    assert_eq!(
        results
            .iter()
            .map(|summary| summary.name.as_str())
            .collect::<Vec<_>>(),
        ["fs_read"]
    );

    assert_eq!(child.resolve_call("fs_read").unwrap().as_str(), "fs.read");
    assert_eq!(
        child.resolve_call("task_complete").unwrap().as_str(),
        "task.complete"
    );
}

#[test]
fn changing_a_description_changes_the_policy_hash() {
    let mut changed = task_delegate_spec();
    changed.description.push_str("\nOne more sentence.");
    assert_ne!(
        tool_policy_hash(&[task_delegate_spec()]),
        tool_policy_hash(&[changed])
    );
}

#[test]
fn the_tool_policy_hash_covers_both_task_tools() {
    let baseline = tool_policy_hash(&[task_delegate_spec()]);
    let with_complete = tool_policy_hash(&[task_delegate_spec(), task_complete_spec()]);
    assert_ne!(baseline, with_complete);
}

/// SHA-256 of the empty input, used as a fixed stand-in blob.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn empty_blob() -> BlobRef {
    BlobRef::parse(EMPTY_SHA256).expect("a 64-character hex blob")
}

/// The same turn input the golden fixture pins, with only `tools` varying.
fn parent_input(tools: Vec<ToolSpec>) -> TurnContextInput {
    TurnContextInput {
        id: TurnContextId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAY").unwrap(),
        session_id: SessionId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAZ").unwrap(),
        turn_id: TurnId::parse("01ARZ3NDEKTSV4RRFFQ69G5FB0").unwrap(),
        session: SessionBinding {
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            workspace_generation: 3,
            preset_id: PresetId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAX").unwrap(),
            preset_generation: 2,
            preset_prompt_hash: empty_blob(),
            security_profile: None,
        },
        cwd: "/work".to_string(),
        provider: "test".to_string(),
        model: "test-model".to_string(),
        reasoning_effort: None,
        model_limits: ModelLimits::from_config(128_000, 4_096),
        effective_capabilities: rsia_core::config::EffectiveCapabilities::default(),
        model_calibration: Arc::new(ModelCalibrationCell::detached(ModelCalibration::default())),
        catalog_status: CatalogStatus::NotConfigured,
        prefix_tracker: std::sync::Arc::new(rsia_core::context::prefix::PrefixTracker::detached()),
        prefix_route: "test|model".into(),
        wire_format: rsia_core::config::ReasoningFormat::OpenRouter,
        sandbox_mode: SandboxMode::WorkspaceWrite,
        workspace_trust: rsia_protocol::WorkspaceTrust::Trusted,
        local_operator: true,
        sandbox_facts: None,
        approval_policy: ApprovalPolicy::Ask,
        permission_preset: "standard".to_string(),
        config_generation: 1,
        prompt_update: PromptUpdate::InPlace,
        prompt_mode: PromptMode::Composed,
        prompt_role: PromptRole::Parent,
        tools,
        provider_config_digest: ProviderConfigDigest {
            compat: empty_blob(),
            reasoning: empty_blob(),
            timeouts: empty_blob(),
            retry: empty_blob(),
        },
        instructions: Arc::new(InstructionSnapshot {
            files: Vec::new(),
            skipped: Vec::new(),
        }),
        skills: Arc::new(SkillSnapshot {
            entries: Vec::new(),
            skipped: Vec::new(),
            include_global: true,
        }),
        memory: Arc::new(rsia_extension::MemorySnapshot::default()),
        user: None,
        memory_scope: None,
        group_backlog: Vec::new(),
        group_paths: None,
        group_scope: None,
        runtime: RuntimeFacts {
            date: "2026-11-01".to_string(),
            timezone: "Asia/Shanghai".to_string(),
            platform: "macos/aarch64".to_string(),
            version: "0.1.0".to_string(),
            roots: Vec::new(),
        },
        context_budget: ContextBudget::default(),
        budget_limits: Budget::default(),
        plan_mode: false,
        route: None,
        created_at: Timestamp::from_millis(0),
    }
}

fn without_task_tools() -> Vec<ToolSpec> {
    builtin_tool_specs()
        .into_iter()
        .filter(|spec| spec.id.as_str() != "task.delegate" && spec.id.as_str() != "task.complete")
        .collect()
}

fn system_text(build: &TurnBuild) -> String {
    build
        .frozen
        .system_text(&build.context)
        .expect("the frozen prompt re-renders")
}

#[test]
fn a_parent_view_keeps_its_system_and_hashes_and_only_the_tool_table_changes() {
    let with_tasks = builtin_tool_specs();
    let base = without_task_tools();
    assert_eq!(with_tasks.len(), base.len() + 2, "the two task tools");

    let parent = build_turn_context(parent_input(with_tasks)).expect("the parent view builds");
    let baseline = build_turn_context(parent_input(base)).expect("the baseline view builds");

    // The System channel is tool-agnostic, so both its text and both prompt
    // hashes stay identical.
    assert_eq!(system_text(&parent), system_text(&baseline));
    assert_eq!(
        parent.context.system_prompt_hash(),
        baseline.context.system_prompt_hash()
    );
    assert_eq!(
        parent.context.prompt_inputs_hash(),
        baseline.context.prompt_inputs_hash()
    );
    assert_eq!(
        blob_of(system_text(&parent).as_bytes()),
        *parent.context.system_prompt_hash()
    );

    // Only the tool table moves.
    assert_ne!(
        parent.context.tool_policy_hash(),
        baseline.context.tool_policy_hash()
    );
}
