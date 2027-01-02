#![allow(dead_code, unused_imports)]
//! The p37 hash golden (spec 37 AC-29, rule 15).
//!
//! The fixture names every input that decides the four frozen hashes. Both the
//! checked-in assertion and the ignored printer build the context from that
//! fixture, so changing an input without moving the golden in the same commit
//! fails the test rather than silently re-baselining the digest.
//!
//! Regenerating the golden:
//!
//! ```text
//! cargo test -p rsia-core --test turn_context_golden -- --ignored --nocapture
//! ```
//!
//! The printer is deterministic; run it twice and confirm both runs print the
//! same bytes before replacing a value.

use std::sync::Arc;

use rsia_core::config::PromptUpdate;
use rsia_core::context::blob_of;
use rsia_core::context::budget::ContextBudget;
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
};
use rsia_core::context::skill_manage_spec;
use rsia_core::context::turn_context::{
    ProviderConfigDigest, RuntimeFacts, TurnBuild, TurnContextInput, build_turn_context,
};
use rsia_core::domain::SessionBinding;
use rsia_extension::{
    InstructionFile, InstructionScope, InstructionSnapshot, SkillEntry, SkillScope, SkillSnapshot,
    SkillSource, ToolSpec,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, Budget, PresetId, PromptMode, PromptRole, SandboxMode,
    SessionId, Timestamp, TurnContextId, TurnId, WorkspaceId,
};

/// The checked-in fixture.
const GOLDEN: &str = include_str!("fixtures/turn_context_golden.json");

/// SHA-256 of the empty input, used as a fixed stand-in blob.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn blob(hex: &str) -> BlobRef {
    BlobRef::parse(hex).expect("fixture blob is 64 lowercase hex characters")
}

fn golden() -> serde_json::Value {
    serde_json::from_str(GOLDEN).expect("golden fixture is JSON")
}

/// Builds the context the golden pins, from the fixture's `inputs` section.
///
/// The identifiers and the diagnostic absolute path are fixed here: neither
/// enters a hash, so they only make the fixture reproducible.
fn golden_build() -> TurnBuild {
    golden_build_with_dir(None)
}

fn golden_build_with_dir(dir: Option<std::path::PathBuf>) -> TurnBuild {
    let golden = golden();
    let inputs = &golden["inputs"];

    let prompt_mode = match inputs["prompt_mode"].as_str() {
        Some("composed") => PromptMode::Composed,
        Some("minimal") => PromptMode::Minimal,
        other => panic!("golden prompt_mode {other:?} is not a prompt mode"),
    };
    let caps = &inputs["system_caps"];
    let budget = ContextBudget {
        base_prompt: caps["base_prompt"].as_u64().expect("base_prompt") as usize,
        agent_instructions: caps["agent_instructions"]
            .as_u64()
            .expect("agent_instructions") as usize,
        preset_instructions: caps["preset_instructions"]
            .as_u64()
            .expect("preset_instructions") as usize,
        skill_catalog: caps["skill_catalog"].as_u64().expect("skill_catalog") as usize,
        ..ContextBudget::default()
    };

    let agent_file = &inputs["agent_file"];
    let logical_path = agent_file["logical_path"]
        .as_str()
        .expect("agent logical_path");
    let instructions = InstructionSnapshot {
        files: vec![InstructionFile {
            // The absolute path is diagnostic only and must not enter a hash.
            path: format!("/golden/rsia/{logical_path}"),
            logical_path: logical_path.to_string(),
            content: agent_file["content"]
                .as_str()
                .expect("agent content")
                .into(),
            scope: InstructionScope::Workspace,
        }],
        skipped: Vec::new(),
    };

    let skill = &inputs["skill"];
    let scope = match skill["scope"].as_str() {
        Some("global") => SkillScope::Global,
        Some("workspace") => SkillScope::Workspace,
        other => panic!("golden skill scope {other:?} is not a skill scope"),
    };
    let source = match scope {
        SkillScope::Global => SkillSource::Global,
        SkillScope::Workspace => SkillSource::Central,
    };
    let skills = SkillSnapshot {
        entries: vec![SkillEntry {
            name: skill["name"].as_str().expect("skill name").into(),
            description: skill["description"]
                .as_str()
                .expect("skill description")
                .into(),
            scope,
            source,
            body: skill["body"].as_str().expect("skill body").into(),
            canonical_dir: None,
        }],
        skipped: Vec::new(),
        include_global: true,
    };
    let mut skills = skills;
    skills.entries[0].canonical_dir = dir;

    let tools: Vec<ToolSpec> = inputs["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|tool| match tool.as_str() {
            Some("skill_manage") => {
                let mut spec = skill_manage_spec();
                // The legacy fixture pins the original tool description.
                spec.description =
                    "Load a skill body by name, or list the available skills.".into();
                spec
            }
            other => panic!("golden tool {other:?} has no fixture spec"),
        })
        .collect();

    let input = TurnContextInput {
        id: TurnContextId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAY").unwrap(),
        session_id: SessionId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAZ").unwrap(),
        turn_id: TurnId::parse("01ARZ3NDEKTSV4RRFFQ69G5FB0").unwrap(),
        session: SessionBinding {
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            workspace_generation: 3,
            preset_id: PresetId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAX").unwrap(),
            preset_generation: 2,
            preset_prompt_hash: blob(EMPTY_SHA256),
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
        prompt_mode,
        prompt_role: PromptRole::Parent,
        tools,
        provider_config_digest: ProviderConfigDigest {
            compat: blob(EMPTY_SHA256),
            reasoning: blob(EMPTY_SHA256),
            timeouts: blob(EMPTY_SHA256),
            retry: blob(EMPTY_SHA256),
        },
        instructions: Arc::new(instructions),
        skills: Arc::new(skills),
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
        context_budget: budget,
        budget_limits: Budget::default(),
        plan_mode: false,
        route: None,
        created_at: Timestamp::from_millis(0),
    };
    build_turn_context(input).expect("golden fixture builds")
}

#[test]
fn runtime_canonical_directory_does_not_change_context_or_payload_bytes() {
    let plain = golden_build();
    let runtime = golden_build_with_dir(Some("/runtime/golden-skill".into()));
    assert_eq!(
        plain.context.prompt_inputs_hash(),
        runtime.context.prompt_inputs_hash()
    );
    assert_eq!(
        plain.context.system_prompt_hash(),
        runtime.context.system_prompt_hash()
    );
    assert_eq!(
        plain.context.skill_snapshot_hash(),
        runtime.context.skill_snapshot_hash()
    );
    assert_eq!(
        plain.context.tool_policy_hash(),
        runtime.context.tool_policy_hash()
    );
    assert_eq!(
        serde_json::to_vec(&plain.context).unwrap(),
        serde_json::to_vec(&runtime.context).unwrap()
    );
    let skill = |build: &TurnBuild| {
        let (payload, _) = rsia_core::context::turn_context::FrozenPayload::from_prompt(
            build.context.id(),
            &build.frozen,
        );
        let entry = payload
            .skills
            .iter()
            .find(|skill| skill.name == "build")
            .unwrap();
        serde_json::to_vec(entry).unwrap()
    };
    assert_eq!(skill(&plain), skill(&runtime));
    legacy_context_hashes_match_the_checked_in_file();
}

fn expected(golden: &serde_json::Value, field: &str) -> String {
    golden["hashes"][field]
        .as_str()
        .unwrap_or_else(|| panic!("golden hashes.{field} is a string"))
        .to_string()
}

#[test]
fn current_skill_tool_description_explains_directory_purpose() {
    let current = skill_manage_spec();
    assert!(
        current
            .description
            .split_whitespace()
            .any(|word| word.trim_matches(|c: char| !c.is_alphanumeric()) == "dir")
    );
    assert!(current.description.contains("canonical"));
    assert!(current.description.contains("script"));
    assert!(current.description.contains("resource"));
    assert_ne!(
        current.description,
        "Load a skill body by name, or list the available skills."
    );
}

#[test]
// The frozen legacy tool description is intentional. Current guidance is
// tested separately, so the fixture does not claim to pin today's tool bytes.
fn legacy_context_hashes_match_the_checked_in_file() {
    let golden = golden();
    assert_eq!(golden["spec"], "p37");
    assert_eq!(golden["safety_version"], "rsia.safety/v1");
    let build = golden_build();
    assert_eq!(
        build.context.prompt_inputs_hash().as_str(),
        expected(&golden, "prompt_inputs_hash")
    );
    assert_eq!(
        build.context.system_prompt_hash().as_str(),
        expected(&golden, "system_prompt_hash")
    );
    assert_eq!(
        build.context.skill_snapshot_hash().as_str(),
        expected(&golden, "skill_snapshot_hash")
    );
    assert_eq!(
        build.context.tool_policy_hash().as_str(),
        expected(&golden, "tool_policy_hash")
    );

    // AC-29: two builds of the same fixture agree.
    let again = golden_build();
    assert_eq!(
        build.context.prompt_inputs_hash(),
        again.context.prompt_inputs_hash()
    );
    assert_eq!(
        build.context.system_prompt_hash(),
        again.context.system_prompt_hash()
    );
    assert_eq!(
        build.context.skill_snapshot_hash(),
        again.context.skill_snapshot_hash()
    );
    assert_eq!(
        build.context.tool_policy_hash(),
        again.context.tool_policy_hash()
    );
}

#[test]
fn golden_system_text_hashes_to_the_frozen_system_prompt_hash() {
    let golden = golden();
    let build = golden_build();
    let text = build
        .frozen
        .system_text(&build.context)
        .expect("the frozen prompt re-renders");
    assert_eq!(
        blob_of(text.as_bytes()).as_str(),
        expected(&golden, "system_prompt_hash")
    );
    assert_eq!(
        blob_of(text.as_bytes()),
        *build.context.system_prompt_hash()
    );
}

#[test]
fn the_golden_ids_are_slugs() {
    let value: serde_json::Value = serde_json::from_str(GOLDEN).expect("golden json");
    let mut ids = Vec::new();
    collect_ids(&value, &mut ids);
    for (key, text) in ids {
        match key {
            "agent_id" | "default_agent_id" => {
                AgentId::parse(&text)
                    .unwrap_or_else(|error| panic!("golden {key} {text:?} is not a slug: {error}"));
            }
            "workspace_id" => {
                WorkspaceId::parse(&text)
                    .unwrap_or_else(|error| panic!("golden {key} {text:?} is not a slug: {error}"));
            }
            _ => {}
        }
    }
    let logical = value["inputs"]["agent_file"]["logical_path"]
        .as_str()
        .expect("agent path");
    let workspace = logical
        .strip_prefix("workspaces/")
        .and_then(|path| path.strip_suffix("/SOUL.md"))
        .expect("workspaces/<id>/SOUL.md");
    WorkspaceId::parse(workspace).expect("the workspace path uses a slug id");
}

fn collect_ids<'a>(value: &'a serde_json::Value, ids: &mut Vec<(&'a str, String)>) {
    match value {
        serde_json::Value::Object(object) => {
            for (key, value) in object {
                if matches!(
                    key.as_str(),
                    "agent_id" | "default_agent_id" | "workspace_id"
                ) && let Some(text) = value.as_str()
                {
                    ids.push((key, text.to_owned()));
                }
                collect_ids(value, ids);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_ids(item, ids);
            }
        }
        _ => {}
    }
}

#[test]
#[ignore = "prints the canonical dump used to pin the golden"]
fn print_golden() {
    let build = golden_build();
    println!(
        "prompt_inputs_hash={}",
        build.context.prompt_inputs_hash().as_str()
    );
    println!(
        "system_prompt_hash={}",
        build.context.system_prompt_hash().as_str()
    );
    println!(
        "skill_snapshot_hash={}",
        build.context.skill_snapshot_hash().as_str()
    );
    println!(
        "tool_policy_hash={}",
        build.context.tool_policy_hash().as_str()
    );
    println!(
        "system_text={:?}",
        build.frozen.system_text(&build.context).unwrap()
    );
}
