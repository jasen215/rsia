#![allow(dead_code, unused_imports)]
//! The `WorkspaceMemory` snapshot segment (spec 128 §3.3, §3.4).

use std::sync::Arc;

use rsia_core::config::PromptUpdate;
use rsia_core::context::budget::ContextBudget;
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
};
use rsia_core::context::turn_context::{
    ProviderConfigDigest, RuntimeFacts, TurnBuild, TurnContextInput, build_turn_context,
};
use rsia_core::context::{SNAPSHOT_INTRO, render_snapshot};
use rsia_core::domain::SessionBinding;
use rsia_core::memory::{memory_slice, section_overhead, snapshot_tokens};
use rsia_extension::{
    InstructionSnapshot, MemorySnapshot, SegmentKind, SkillSnapshot, SnapshotInput,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, Budget, PresetId, PromptMode, PromptRole, SandboxMode,
    SessionId, Timestamp, TurnContextId, TurnId, WorkspaceId,
};

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn blob(hex: &str) -> BlobRef {
    BlobRef::parse(hex).unwrap()
}

fn input(entries: Vec<String>) -> TurnContextInput {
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
            preset_prompt_hash: blob(EMPTY_SHA256),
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
        prefix_tracker: Arc::new(rsia_core::context::prefix::PrefixTracker::detached()),
        prefix_route: "test|model".into(),
        wire_format: rsia_core::config::ReasoningFormat::OpenRouter,
        sandbox_mode: SandboxMode::WorkspaceWrite,
        workspace_trust: rsia_protocol::WorkspaceTrust::Trusted,
        local_operator: true,
        sandbox_facts: None,
        approval_policy: ApprovalPolicy::Ask,
        permission_preset: "standard".to_string(),
        config_generation: 7,
        prompt_update: PromptUpdate::InPlace,
        prompt_mode: PromptMode::Composed,
        prompt_role: PromptRole::Parent,
        tools: Vec::new(),
        provider_config_digest: ProviderConfigDigest {
            compat: blob(EMPTY_SHA256),
            reasoning: blob(EMPTY_SHA256),
            timeouts: blob(EMPTY_SHA256),
            retry: blob(EMPTY_SHA256),
        },
        instructions: Arc::new(InstructionSnapshot::default()),
        skills: Arc::new(SkillSnapshot::default()),
        memory: Arc::new(MemorySnapshot { entries }),
        user: None,
        memory_scope: Some(WorkspaceId::parse("workspace-a").unwrap()),
        group_backlog: Vec::new(),
        group_paths: None,
        group_scope: None,
        runtime: RuntimeFacts {
            date: "2026-11-01".into(),
            timezone: "UTC".into(),
            platform: "linux/x86_64".into(),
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

fn build_with_memory(entries: Vec<String>) -> TurnBuild {
    build_turn_context(input(entries)).expect("the turn builds")
}

fn build_with_user(user: Option<String>) -> TurnBuild {
    let mut input = input(Vec::new());
    input.user = user;
    build_turn_context(input).expect("the turn builds")
}

fn build_with_budget(entries: Vec<String>, workspace_memory: usize) -> TurnBuild {
    let mut input = input(entries);
    input.context_budget.workspace_memory = workspace_memory;
    build_turn_context(input).expect("the turn builds")
}

fn memory_segments(build: &TurnBuild) -> Vec<rsia_extension::Segment> {
    build
        .built
        .segments
        .iter()
        .filter(|segment| segment.kind == SegmentKind::WorkspaceMemory)
        .cloned()
        .collect()
}

fn budgeted_snapshot(build: &TurnBuild) -> String {
    render_snapshot(&build.built.segments)
}

#[test]
fn a_non_empty_snapshot_emits_the_workspace_memory_segment() {
    let build = build_with_memory(vec!["alpha".into(), "beta".into()]);
    let segments = memory_segments(&build);
    assert_eq!(segments.len(), 1, "exactly one WorkspaceMemory segment");
    let segment = &segments[0];
    assert_eq!(segment.source, "workspace_memory");
    assert_eq!(segment.content, "alpha\nbeta");
    assert!(!segment.compressible);
    assert_eq!(segment.priority, 30);

    let snapshot = build.render_candidates().unwrap().snapshot;
    assert!(
        snapshot.contains("# Workspace memory\n\nalpha\nbeta"),
        "{snapshot}"
    );
}

#[test]
fn an_empty_snapshot_emits_no_segment() {
    let build = build_with_memory(Vec::new());
    assert!(memory_segments(&build).is_empty());
    assert!(
        !build
            .render_candidates()
            .unwrap()
            .snapshot
            .contains("# Workspace memory")
    );
}

#[test]
fn a_budget_below_the_section_overhead_emits_no_segment() {
    let build = build_with_budget(vec!["alpha".into()], section_overhead() - 1);
    assert!(memory_segments(&build).is_empty());
    assert!(
        !budgeted_snapshot(&build).contains("# Workspace memory"),
        "an empty slice injects no memory"
    );
}

#[test]
fn a_whole_segment_is_dropped_when_it_exceeds_the_budget() {
    let build = build_with_budget(vec!["e".repeat(240)], section_overhead() + 10);
    assert!(
        memory_segments(&build).is_empty(),
        "the segment is dropped whole, never truncated"
    );
    assert!(
        !budgeted_snapshot(&build).contains("# Workspace memory"),
        "the dropped segment is absent from the snapshot"
    );
}

#[test]
fn a_memory_line_that_looks_like_a_snapshot_boundary_is_escaped() {
    let build = build_with_memory(vec![SNAPSHOT_INTRO.to_string()]);
    let snapshot = build.render_candidates().unwrap().snapshot;
    assert!(
        snapshot.contains(&format!("\\{SNAPSHOT_INTRO}")),
        "the boundary line is escaped: {snapshot}"
    );
}

#[test]
fn memory_never_changes_the_system_prompt_hash_but_changes_the_snapshot_hash() {
    let a = build_with_memory(vec!["alpha".into()]);
    let b = build_with_memory(vec!["beta".into()]);

    assert_eq!(
        a.context.system_prompt_hash(),
        b.context.system_prompt_hash()
    );
    let a_system = a.frozen.system_text(&a.context).unwrap();
    let b_system = b.frozen.system_text(&b.context).unwrap();
    assert_eq!(a_system, b_system);
    assert!(
        !a_system.contains("Workspace memory"),
        "memory never enters the System channel"
    );

    let call = |build: &TurnBuild| {
        build
            .build_model_call(
                build.render_candidates().unwrap(),
                &[],
                SnapshotInput::Inline,
                0,
                0,
            )
            .unwrap()
            .snapshot_hash
    };
    assert!(call(&a).is_some());
    assert_ne!(call(&a), call(&b));
}

#[test]
fn a_missing_memory_scope_suppresses_the_workspace_memory_segment() {
    let mut input = input(vec!["alpha".into()]);
    input.memory_scope = None;
    let build = build_turn_context(input).expect("the turn builds");

    assert!(memory_segments(&build).is_empty());
    assert!(
        !budgeted_snapshot(&build).contains("# Workspace memory"),
        "a turn without a scope injects no memory"
    );
    assert!(build.memory.entries.is_empty());
}

#[test]
fn memory_slice_is_min_1800_and_budget_minus_overhead() {
    assert_eq!(memory_slice(4_000), 1_800);
    assert_eq!(memory_slice(1_000), 1_000 - section_overhead());
    assert_eq!(memory_slice(section_overhead()), 0);
    assert_eq!(memory_slice(0), 0, "the subtraction saturates");
}

#[test]
fn a_user_profile_becomes_the_user_memory_segment() {
    let build = build_with_user(Some("Prefers Chinese.\n".into()));
    let segments: Vec<_> = build
        .built
        .segments
        .iter()
        .filter(|segment| segment.kind == SegmentKind::UserMemory)
        .collect();
    assert_eq!(segments.len(), 1, "exactly one UserMemory segment");
    let segment = segments[0];
    assert_eq!(segment.source, "user_memory");
    assert!(
        segment.content.contains("Prefers Chinese."),
        "{}",
        segment.content
    );
    assert!(!segment.compressible);
    assert_eq!(segment.priority, 0);

    let snapshot = build.render_candidates().unwrap().snapshot;
    assert!(snapshot.contains("# User memory"), "{snapshot}");
    assert!(snapshot.contains("Prefers Chinese."), "{snapshot}");

    // The profile is Snapshot-channel content: it never reaches the System text.
    let system = build.frozen.system_text(&build.context).unwrap();
    assert!(
        !system.contains("Prefers Chinese."),
        "the profile is Snapshot-channel content"
    );
}

#[test]
fn an_empty_or_missing_user_profile_emits_nothing() {
    for user in [None, Some("  \n".to_string())] {
        let build = build_with_user(user);
        assert!(
            !build
                .built
                .segments
                .iter()
                .any(|segment| segment.kind == SegmentKind::UserMemory),
            "an empty or missing profile emits no UserMemory segment"
        );
        assert!(
            !build
                .render_candidates()
                .unwrap()
                .snapshot
                .contains("# User memory")
        );
    }
}

#[test]
fn a_body_of_exactly_the_slice_is_kept() {
    // The other side of the same boundary: `memory_slice` at the default
    // budget is 1_800 tokens, so a body of exactly that many is injected.
    let entries = vec!["x".repeat(4 * 1_800)];
    assert_eq!(snapshot_tokens(&entries), 1_800);
    assert_eq!(snapshot_tokens(&entries), memory_slice(4_000));

    let build = build_with_memory(entries);
    assert!(
        !memory_segments(&build).is_empty(),
        "a body of exactly the slice is injected"
    );
    assert!(budgeted_snapshot(&build).contains("# Workspace memory"));
    assert!(
        !build
            .built
            .truncated
            .iter()
            .any(|record| record.kind == SegmentKind::WorkspaceMemory),
        "nothing is dropped at the slice"
    );
}

#[test]
fn a_hand_written_file_over_the_slice_is_dropped_and_truncated() {
    // One hand-written line whose rule-19 estimate is exactly 1801 tokens,
    // one more than the default slice.
    let entries = vec!["x".repeat(4 * 1_801)];
    assert_eq!(snapshot_tokens(&entries), 1_801);

    let build = build_with_memory(entries);
    assert!(
        memory_segments(&build).is_empty(),
        "an over-slice snapshot emits no WorkspaceMemory segment"
    );
    // The build drops the snapshot once, before either render path, so the
    // channel budget never records it; the model-call render does.
    assert!(
        build.memory_over_slice,
        "the build remembers the drop for the render"
    );
    let recorded = build
        .built
        .truncated
        .iter()
        .chain(build.render_candidates().unwrap().pre_truncated.iter())
        .filter(|record| {
            record.kind == SegmentKind::WorkspaceMemory && record.source == "workspace_memory"
        })
        .count();
    assert_eq!(recorded, 1, "the dropped segment is recorded exactly once");
    assert!(!budgeted_snapshot(&build).contains("# Workspace memory"));
}

#[test]
fn an_over_slice_snapshot_is_not_the_wire_candidate() {
    // The unbudgeted `RenderedCandidates.snapshot` is what the kernel appends
    // as the trailing Snapshot message, so the over-slice check has to happen
    // before the budget runs, not only inside it.
    let entries = vec!["x".repeat(4 * 1_801)];
    let build = build_with_memory(entries);

    let candidates = build.render_candidates().expect("the candidates render");
    assert!(
        !candidates.snapshot.contains("# Workspace memory"),
        "the wire text carries no over-slice memory"
    );
    assert!(
        !candidates
            .segments
            .iter()
            .any(|segment| segment.kind == SegmentKind::WorkspaceMemory),
        "the over-slice segment never reaches the budget"
    );
    assert_eq!(
        candidates.pre_truncated.len(),
        1,
        "the drop is carried to the budget record"
    );

    let built = build
        .build_model_call(candidates, &[], SnapshotInput::Inline, 0, 0)
        .expect("the model call builds");
    assert!(
        built.truncated.iter().any(|record| {
            record.kind == SegmentKind::WorkspaceMemory && record.source == "workspace_memory"
        }),
        "the model call records the drop: {:?}",
        built.truncated
    );
}
