#![allow(dead_code, unused_imports)]
//! 87.1 acceptance for the subagent prompt segment (spec 87.1 §3.2, §3.3).

use std::sync::Arc;

use rsia_core::config::PromptUpdate;
use rsia_core::context::budget::{BudgetInput, ContextBudget, build_budgeted_context};
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
};
use rsia_core::context::render::render_system;
use rsia_core::context::turn_context::{
    BASE_PROMPT, FrozenPayload, FrozenPayloadError, FrozenPrompt, ProviderConfigDigest,
    RuntimeFacts, SAFETY_PREAMBLE, SUBAGENT_PROTOCOL, SUBAGENT_PROTOCOL_VERSION,
    SubagentProtocolContributor, TurnContextInput, build_turn_context, builtin_prompt_contributors,
    subagent_protocol_version,
};
use rsia_core::context::{
    AgentInstructionsContributor, ContextBudgetError, ContextBuildError, blob_of, build,
    estimate_tokens, system_fixed_cost, system_fixed_cost_with_protocol,
};
use rsia_core::domain::SessionBinding;
use rsia_extension::{
    BudgetClass, ContextContributor, ContextError, ContextRequest, ContributorId, InstructionFile,
    InstructionScope, InstructionSnapshot, RuntimeSnapshot, Segment, SegmentChannel, SegmentKind,
    SkillSnapshot,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, Budget, PresetId, PromptMode, PromptRole, SandboxMode,
    SessionId, Timestamp, TurnContextId, TurnId, WorkspaceId,
};

const PROTOCOL_V2: &str = include_str!("fixtures/subagent_protocol_v2.txt");

/// Asserts every marker appears once, in the given order.
fn assert_marker_order(text: &str, markers: &[&str]) {
    let positions: Vec<usize> = markers
        .iter()
        .map(|marker| {
            text.find(marker)
                .unwrap_or_else(|| panic!("{marker} is missing"))
        })
        .collect();
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "markers are out of order at {positions:?}"
    );
}

fn request_with(role: PromptRole, prompt_mode: PromptMode) -> ContextRequest {
    ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        0,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/tmp",
    )
    .with_flags(true, true, true, prompt_mode)
    .with_role(role)
}

struct StaticContributor {
    id: ContributorId,
    kind: SegmentKind,
    content: &'static str,
}

impl StaticContributor {
    fn new(id: &str, kind: SegmentKind, content: &'static str) -> Self {
        Self {
            id: ContributorId::new(id).expect("test contributor id is non-empty"),
            kind,
            content,
        }
    }
}

impl ContextContributor for StaticContributor {
    fn id(&self) -> ContributorId {
        self.id.clone()
    }

    fn priority(&self) -> u16 {
        0
    }

    fn budget_class(&self) -> BudgetClass {
        BudgetClass::Compressible
    }

    fn contribute(&self, _req: &ContextRequest) -> Result<Vec<Segment>, ContextError> {
        Ok(vec![Segment::new(
            self.kind,
            self.id.as_str(),
            self.content,
            0,
            BudgetClass::Compressible,
            true,
        )])
    }
}

#[test]
fn protocol_text_and_version_are_frozen() {
    let expected = PROTOCOL_V2
        .strip_suffix('\n')
        .expect("the fixture holds the text plus exactly one final newline");
    assert_eq!(SUBAGENT_PROTOCOL, expected);
    assert_eq!(SUBAGENT_PROTOCOL_VERSION, "rsia.subagent-protocol/v2");
    assert!(SUBAGENT_PROTOCOL.starts_with("You are a subagent working inside the RSIA runtime."));
    assert!(SUBAGENT_PROTOCOL.is_ascii());
    assert!(!SUBAGENT_PROTOCOL.ends_with(char::is_whitespace));
    for (index, line) in SUBAGENT_PROTOCOL.split('\n').enumerate() {
        assert_eq!(
            line,
            line.trim_end(),
            "line {index} has trailing whitespace"
        );
    }
    // No task, parent id, workspace path, model name, date, or budget number.
    assert!(!SUBAGENT_PROTOCOL.chars().any(|c| c.is_ascii_digit()));
    assert!(!SUBAGENT_PROTOCOL.contains('/'));
    assert!(!SUBAGENT_PROTOCOL.contains('\\'));
}

#[test]
fn protocol_estimate_stays_under_the_cap() {
    let tokens = estimate_tokens(SUBAGENT_PROTOCOL);
    assert!(tokens <= 600, "SUBAGENT_PROTOCOL estimates {tokens} tokens");
    let budget = ContextBudget::default();
    let fixed =
        system_fixed_cost_with_protocol(SAFETY_PREAMBLE, BASE_PROMPT, Some(SUBAGENT_PROTOCOL));
    assert!(fixed <= budget.effective_total(1_000_000, 991_808).unwrap());
}

#[test]
fn builtin_contributors_are_safety_base_and_protocol() {
    let contributors = builtin_prompt_contributors();
    let ids: Vec<String> = contributors
        .iter()
        .map(|c| c.id().as_str().to_owned())
        .collect();
    assert_eq!(ids, ["safety", "base", "subagent_protocol"]);
    let protocol = contributors
        .iter()
        .find(|c| c.id().as_str() == "subagent_protocol")
        .expect("the protocol contributor is in the builtin list");
    assert_eq!(protocol.priority(), 0);
    assert_eq!(protocol.budget_class(), BudgetClass::Fixed);
}

#[test]
fn parent_build_has_no_protocol_segment() {
    let segments = build(
        &request_with(PromptRole::Parent, PromptMode::Composed),
        &builtin_prompt_contributors(),
    )
    .unwrap();
    assert!(
        !segments
            .iter()
            .any(|s| s.kind == SegmentKind::SubagentProtocol)
    );
}

#[test]
fn subagent_build_has_exactly_one_protocol_segment_with_the_frozen_contract() {
    let segments = build(
        &request_with(PromptRole::Subagent, PromptMode::Composed),
        &builtin_prompt_contributors(),
    )
    .unwrap();
    let protocol: Vec<&Segment> = segments
        .iter()
        .filter(|s| s.kind == SegmentKind::SubagentProtocol)
        .collect();
    assert_eq!(protocol.len(), 1);
    let segment = protocol[0];
    assert_eq!(segment.source, "subagent_protocol");
    assert_eq!(segment.channel, SegmentChannel::System);
    assert_eq!(segment.priority, 0);
    assert_eq!(segment.budget_class, BudgetClass::Fixed);
    assert!(!segment.compressible);
    assert_eq!(segment.content, SUBAGENT_PROTOCOL);
}

#[test]
fn subagent_protocol_survives_every_prompt_mode_and_flag() {
    for mode in [PromptMode::Composed, PromptMode::Minimal] {
        let req = request_with(PromptRole::Subagent, mode).with_flags(false, false, false, mode);
        let segments = build(&req, &builtin_prompt_contributors()).unwrap();
        assert_eq!(
            segments
                .iter()
                .find(|s| s.kind == SegmentKind::SubagentProtocol)
                .map(|s| s.content.as_str()),
            Some(SUBAGENT_PROTOCOL),
            "protocol missing under {mode:?}"
        );
    }
}

#[test]
fn subagent_system_renders_safety_base_agent_protocol_preset_skills() {
    let mut contributors = builtin_prompt_contributors();
    contributors.push(Box::new(StaticContributor::new(
        "agent",
        SegmentKind::AgentInstructions,
        "AGENT-BODY",
    )));
    contributors.push(Box::new(StaticContributor::new(
        "preset",
        SegmentKind::PresetInstructions,
        "PRESET-BODY",
    )));
    contributors.push(Box::new(StaticContributor::new(
        "skills",
        SegmentKind::SkillCatalog,
        "SKILLS-BODY",
    )));
    let segments = build(
        &request_with(PromptRole::Subagent, PromptMode::Composed),
        &contributors,
    )
    .unwrap();
    let text = render_system(&segments);
    let markers = [
        "You are an agent running inside the RSIA runtime.",
        "You are RSIA",
        "AGENT-BODY",
        "You are a subagent",
        "PRESET-BODY",
        "SKILLS-BODY",
    ];
    assert_marker_order(&text, &markers);
}

#[test]
fn version_is_present_only_for_subagents() {
    assert_eq!(subagent_protocol_version(PromptRole::Parent), None);
    assert_eq!(
        subagent_protocol_version(PromptRole::Subagent),
        Some(SUBAGENT_PROTOCOL_VERSION)
    );
    let contributor = SubagentProtocolContributor;
    assert_eq!(contributor.id().as_str(), "subagent_protocol");
}

#[test]
fn subagent_build_fails_closed_without_the_protocol() {
    let contributors: Vec<Box<dyn ContextContributor>> = vec![
        Box::new(StaticContributor::new(
            "safety",
            SegmentKind::SafetyPreamble,
            "safe",
        )),
        Box::new(StaticContributor::new(
            "base",
            SegmentKind::BasePrompt,
            "base",
        )),
    ];
    let result = build(
        &request_with(PromptRole::Subagent, PromptMode::Composed),
        &contributors,
    );
    assert_eq!(result, Err(ContextBuildError::MissingSubagentProtocol));
}

#[test]
fn parent_build_does_not_require_the_protocol() {
    let contributors: Vec<Box<dyn ContextContributor>> = vec![
        Box::new(StaticContributor::new(
            "safety",
            SegmentKind::SafetyPreamble,
            "safe",
        )),
        Box::new(StaticContributor::new(
            "base",
            SegmentKind::BasePrompt,
            "base",
        )),
    ];
    assert!(
        build(
            &request_with(PromptRole::Parent, PromptMode::Composed),
            &contributors
        )
        .is_ok()
    );
}

#[test]
fn a_contributor_error_still_fails_a_subagent_build() {
    struct ErrContributor;

    impl ContextContributor for ErrContributor {
        fn id(&self) -> ContributorId {
            ContributorId::new("protocol_err").expect("test contributor id is non-empty")
        }
        fn priority(&self) -> u16 {
            0
        }
        fn budget_class(&self) -> BudgetClass {
            BudgetClass::Fixed
        }
        fn contribute(&self, _req: &ContextRequest) -> Result<Vec<Segment>, ContextError> {
            Err(ContextError::InvalidRequest {
                message: "unavailable".to_owned(),
            })
        }
    }

    let contributors: Vec<Box<dyn ContextContributor>> = vec![
        Box::new(StaticContributor::new(
            "safety",
            SegmentKind::SafetyPreamble,
            "safe",
        )),
        Box::new(StaticContributor::new(
            "base",
            SegmentKind::BasePrompt,
            "base",
        )),
        Box::new(ErrContributor),
    ];
    let result = build(
        &request_with(PromptRole::Subagent, PromptMode::Composed),
        &contributors,
    );
    assert_eq!(result, Err(ContextBuildError::MissingSubagentProtocol));
}

fn budget_input<'a>(
    request: &'a ContextRequest,
    segments: Vec<Segment>,
    budget: ContextBudget,
    tools: &'a [rsia_extension::ToolSpec],
) -> BudgetInput<'a> {
    BudgetInput {
        request,
        segments,
        deduped: Vec::new(),
        history: &[],
        history_policy: rsia_core::context::HistoryPolicy::AppendOnly,
        history_pin: None,
        tool_table_json: "[]",
        tools,
        tool_count: tools.len(),
        budget,
        context_window: 1_000_000,
        call_input_limit: 1_000_000,
        model_max_output_tokens: 8_192,
        reserved_output_tokens: 0,
        system_prompt_hash: "",
        truncated_total_prior: 0,
    }
}

#[test]
fn protocol_fixed_cost_is_zero_for_a_parent_and_additive_for_a_subagent() {
    assert_eq!(
        system_fixed_cost_with_protocol("s", "b", None),
        system_fixed_cost("s", "b")
    );
    let with_protocol = system_fixed_cost_with_protocol("s", "b", Some(SUBAGENT_PROTOCOL));
    assert_eq!(
        with_protocol,
        system_fixed_cost("s", "b") + estimate_tokens("\n\n") + estimate_tokens(SUBAGENT_PROTOCOL)
    );
}

#[test]
fn protocol_pushes_the_fixed_total_over_a_budget_that_exactly_fits_a_parent() {
    let parent = request_with(PromptRole::Parent, PromptMode::Composed);
    let subagent = request_with(PromptRole::Subagent, PromptMode::Composed);
    let parent_segments = build(&parent, &builtin_prompt_contributors()).unwrap();
    let subagent_segments = build(&subagent, &builtin_prompt_contributors()).unwrap();

    let budget = ContextBudget {
        total: Some(system_fixed_cost(SAFETY_PREAMBLE, BASE_PROMPT) + estimate_tokens("[]")),
        ..ContextBudget::default()
    };
    let tools: Vec<rsia_extension::ToolSpec> = Vec::new();

    let parent_built = build_budgeted_context(budget_input(
        &parent,
        parent_segments,
        budget.clone(),
        &tools,
    ))
    .expect("a parent fits exactly");
    assert_eq!(parent_built.tokens_estimated, budget.total.unwrap());

    let subagent_result =
        build_budgeted_context(budget_input(&subagent, subagent_segments, budget, &tools));
    assert!(matches!(
        subagent_result,
        Err(ContextBudgetError::ContextBudgetTooSmall(_))
    ));
}

#[test]
fn budgeted_subagent_segments_place_the_protocol_between_agent_and_preset() {
    let mut contributors = builtin_prompt_contributors();
    contributors.push(Box::new(AgentInstructionsContributor));
    contributors.push(Box::new(StaticContributor::new(
        "preset",
        SegmentKind::PresetInstructions,
        "PRESET-BODY",
    )));
    // The budget rebuilds `AgentInstructions` from the request snapshot, so the
    // instruction file must live there; a contributor segment would be ignored.
    let request = request_with(PromptRole::Subagent, PromptMode::Composed).with_snapshots(
        Arc::new(InstructionSnapshot {
            files: vec![InstructionFile {
                path: "/abs/AGENT.md".into(),
                logical_path: "AGENT.md".into(),
                content: "AGENT-BODY".into(),
                scope: InstructionScope::Workspace,
            }],
            skipped: Vec::new(),
        }),
        Arc::new(SkillSnapshot::default()),
        RuntimeSnapshot::default(),
    );
    let segments = build(&request, &contributors).unwrap();
    let tools: Vec<rsia_extension::ToolSpec> = Vec::new();
    let built = build_budgeted_context(budget_input(
        &request,
        segments,
        ContextBudget::default(),
        &tools,
    ))
    .unwrap();
    // `render_system` sorts by kind order, so the render, not the physical
    // segment vector, is what decides AC-1.
    let text = render_system(&built.segments);
    let markers = [
        "You are an agent running inside the RSIA runtime.",
        "You are RSIA",
        "AGENT-BODY",
        "You are a subagent",
        "PRESET-BODY",
    ];
    assert_marker_order(&text, &markers);

    let system_kinds: Vec<SegmentKind> = built
        .segments
        .iter()
        .filter(|s| s.channel == SegmentChannel::System)
        .map(|s| s.kind)
        .collect();
    assert_eq!(
        system_kinds,
        vec![
            SegmentKind::SafetyPreamble,
            SegmentKind::BasePrompt,
            SegmentKind::AgentInstructions,
            SegmentKind::SubagentProtocol,
            SegmentKind::PresetInstructions,
        ]
    );
}

fn input_with_role(role: PromptRole) -> TurnContextInput {
    TurnContextInput {
        id: TurnContextId::new(),
        session_id: SessionId::new(),
        turn_id: TurnId::new(),
        session: SessionBinding {
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            workspace_generation: 1,
            preset_id: PresetId::new(),
            preset_generation: 1,
            preset_prompt_hash: blob_of(b"preset"),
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
        approval_policy: ApprovalPolicy::Never,
        permission_preset: "standard".to_string(),
        config_generation: 1,
        prompt_update: PromptUpdate::InPlace,
        prompt_mode: PromptMode::Composed,
        prompt_role: role,
        tools: Vec::new(),
        provider_config_digest: ProviderConfigDigest {
            compat: blob_of(b"compat"),
            reasoning: blob_of(b"reasoning"),
            timeouts: blob_of(b"timeouts"),
            retry: blob_of(b"retry"),
        },
        instructions: Arc::new(InstructionSnapshot {
            files: Vec::new(),
            skipped: Vec::new(),
        }),
        skills: Arc::new(SkillSnapshot::default()),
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

#[test]
fn subagent_rerender_from_payload_is_byte_identical() {
    let build = build_turn_context(input_with_role(PromptRole::Subagent))
        .expect("the subagent turn context builds");
    assert!(
        render_system(&build.built.segments).contains(SUBAGENT_PROTOCOL),
        "the first build carries the protocol"
    );

    let (payload, blobs) = FrozenPayload::from_prompt(build.context.id(), &build.frozen);
    let mut read = |hash: &BlobRef| {
        blobs
            .iter()
            .find(|blob| blob.hash == *hash)
            .map(|blob| blob.bytes.clone())
            .ok_or(FrozenPayloadError::MissingBlob(hash.clone()))
    };
    let restored = FrozenPrompt::from_payload(&payload, &mut read).unwrap();
    let text = restored.system_text(&build.context).unwrap();
    let again = restored.system_text(&build.context).unwrap();
    assert_eq!(text, again, "two re-renders agree byte for byte");
    assert!(text.contains(SUBAGENT_PROTOCOL));
    assert_eq!(
        blob_of(text.as_bytes()),
        *build.context.system_prompt_hash()
    );
}

#[test]
fn parent_system_excludes_the_protocol_and_differs_from_the_subagent() {
    let parent_build =
        build_turn_context(input_with_role(PromptRole::Parent)).expect("parent build");
    let subagent_build =
        build_turn_context(input_with_role(PromptRole::Subagent)).expect("subagent build");

    let parent_text = render_system(&parent_build.built.segments);
    assert!(!parent_text.contains(SUBAGENT_PROTOCOL));
    assert!(!parent_text.contains("## Delegation"));
    assert_ne!(
        parent_build.context.prompt_inputs_hash(),
        subagent_build.context.prompt_inputs_hash()
    );
    assert_ne!(
        parent_build.context.system_prompt_hash(),
        subagent_build.context.system_prompt_hash()
    );
    assert_eq!(
        blob_of(parent_text.as_bytes()),
        *parent_build.context.system_prompt_hash()
    );
}
