#![allow(dead_code, unused_imports)]
//! p37 acceptance for the code-built prompt segments (spec 34 §3, spec 37
//! rule 6).
//!
//! The safety preamble, the base prompt, and the policy context are produced
//! by the kernel rather than by callers: the safety and base contributors are
//! unconditional, the policy contributor is gated only by `build`'s
//! `finalize`, and the policy text renders in the snapshot channel so it can
//! never enter the system prompt hash.

use std::sync::Arc;

use rsia_core::context::budget::ContextBudget;
use rsia_core::context::build;
use rsia_core::context::render::{render_snapshot, render_system};
use rsia_core::context::turn_context::{
    BASE_PROMPT, PolicyContextContributor, SAFETY_PREAMBLE, SAFETY_PREAMBLE_VERSION,
    builtin_prompt_contributors,
};
use rsia_core::context::{
    AgentInstructionsContributor, RuntimeContextContributor, SKILL_CATALOG_INTRO,
    SkillCatalogContributor, estimate_tokens, system_fixed_cost,
};
use rsia_extension::{
    BudgetClass, ContextContributor, ContextError, ContextRequest, ContributorId, InstructionFile,
    InstructionScope, InstructionSnapshot, RuntimeSnapshot, Segment, SegmentChannel, SegmentKind,
    SkillEntry, SkillScope, SkillSnapshot, SkillSource,
};
use rsia_protocol::{
    ApprovalPolicy, PresetId, PromptMode, SandboxMode, SessionId, TurnId, WorkspaceId,
};

const BASE_PROMPT_V2: &str = include_str!("fixtures/base_prompt_v2.txt");

struct StaticContributor {
    segment: Segment,
}

impl ContextContributor for StaticContributor {
    fn id(&self) -> ContributorId {
        ContributorId::new(self.segment.source.clone()).expect("test contributor id is non-empty")
    }

    fn priority(&self) -> u16 {
        0
    }

    fn budget_class(&self) -> BudgetClass {
        BudgetClass::Fixed
    }

    fn contribute(&self, _req: &ContextRequest) -> Result<Vec<Segment>, ContextError> {
        Ok(vec![self.segment.clone()])
    }
}

fn request() -> ContextRequest {
    ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        0,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/tmp",
    )
    .with_snapshots(
        Arc::new(InstructionSnapshot::default()),
        Arc::new(SkillSnapshot::default()),
        RuntimeSnapshot::default(),
    )
}

fn segments_with_policy() -> Vec<Segment> {
    let req = request();
    let mut contributors = builtin_prompt_contributors();
    contributors.push(Box::new(PolicyContextContributor::new(
        SandboxMode::WorkspaceWrite,
        ApprovalPolicy::Ask,
        "workspace-write",
    )));
    build(&req, &contributors).unwrap()
}

#[test]
fn builtin_contributors_have_fixed_ids_and_budget() {
    let contributors = builtin_prompt_contributors();
    assert_eq!(contributors.len(), 3);
    let ids: Vec<String> = contributors
        .iter()
        .map(|c| c.id().as_str().to_owned())
        .collect();
    assert_eq!(ids, ["safety", "base", "subagent_protocol"]);
    for contributor in &contributors {
        assert_eq!(contributor.priority(), 0);
        assert_eq!(contributor.budget_class(), BudgetClass::Fixed);
    }
}

#[test]
fn builtin_contributors_emit_safety_base_and_policy_once() {
    let req = request();
    let mut contributors = builtin_prompt_contributors();
    contributors.push(Box::new(PolicyContextContributor::new(
        SandboxMode::WorkspaceWrite,
        ApprovalPolicy::Ask,
        "workspace-write",
    )));
    let segments = build(&req, &contributors).unwrap();
    assert_eq!(
        segments
            .iter()
            .filter(|s| s.kind == SegmentKind::SafetyPreamble)
            .count(),
        1
    );
    assert_eq!(
        segments
            .iter()
            .filter(|s| s.kind == SegmentKind::BasePrompt)
            .count(),
        1
    );
    let policy = segments
        .iter()
        .find(|s| s.kind == SegmentKind::PolicyContext)
        .unwrap();
    assert_eq!(
        policy.content,
        "- sandbox: workspace_write\n- approval: ask\n- permission preset: workspace-write"
    );
}

#[test]
fn base_prompt_matches_the_frozen_v2_text() {
    let expected = BASE_PROMPT_V2
        .strip_suffix('\n')
        .expect("the fixture holds the text plus exactly one final newline");
    assert_eq!(BASE_PROMPT, expected);
}

#[test]
fn safety_preamble_text_and_version_are_frozen() {
    assert_eq!(SAFETY_PREAMBLE_VERSION, "rsia.safety/v1");
    assert!(SAFETY_PREAMBLE.starts_with("You are an agent running inside the RSIA runtime."));
}

#[test]
fn base_prompt_is_printable_ascii_without_template_or_environment() {
    assert!(!BASE_PROMPT.starts_with(char::is_whitespace));
    assert!(!BASE_PROMPT.ends_with(char::is_whitespace));
    for (index, line) in BASE_PROMPT.split('\n').enumerate() {
        assert!(
            line.chars().all(|c| (' '..='~').contains(&c)),
            "line {index} is not printable ASCII"
        );
        assert_eq!(
            line,
            line.trim_end(),
            "line {index} has trailing whitespace"
        );
    }
    for forbidden in ['{', '}', '$', '`', '/', '\\'] {
        assert!(
            !BASE_PROMPT.contains(forbidden),
            "prompt contains {forbidden:?}"
        );
    }
    // Digits stand in for dates, versions, ports, and paths, which AC-2 bans.
    assert!(!BASE_PROMPT.chars().any(|c| c.is_ascii_digit()));
}

#[test]
fn base_prompt_fits_a_quarter_of_the_default_budget() {
    let quarter = ContextBudget::default().base_prompt / 4;
    let tokens = estimate_tokens(BASE_PROMPT);
    assert!(tokens <= quarter, "BASE_PROMPT estimates {tokens} tokens");
    let fixed = system_fixed_cost(SAFETY_PREAMBLE, BASE_PROMPT);
    let default_total = ContextBudget::default()
        .effective_total(100_000, 98_976)
        .unwrap();
    assert!(fixed <= default_total);
}

#[test]
fn safety_and_base_survive_every_prompt_mode_and_flag() {
    let contributors = builtin_prompt_contributors();
    for mode in [PromptMode::Composed, PromptMode::Minimal] {
        let req = request().with_flags(false, false, false, mode);
        let segments = build(&req, &contributors).unwrap();
        assert_eq!(
            segments
                .iter()
                .find(|s| s.kind == SegmentKind::SafetyPreamble)
                .map(|s| s.content.as_str()),
            Some(SAFETY_PREAMBLE),
            "safety preamble missing under {mode:?}"
        );
        assert_eq!(
            segments
                .iter()
                .find(|s| s.kind == SegmentKind::BasePrompt)
                .map(|s| s.content.as_str()),
            Some(BASE_PROMPT),
            "base prompt missing under {mode:?}"
        );
    }
}

#[test]
fn policy_segment_is_snapshot_only() {
    let segments = segments_with_policy();
    let policy = segments
        .iter()
        .find(|s| s.kind == SegmentKind::PolicyContext)
        .unwrap();
    assert_eq!(policy.channel, SegmentChannel::Snapshot);
    assert_eq!(policy.source, "policy");
    assert!(policy.priority == 0);
    assert!(!render_system(&segments).contains("permission preset:"));
    assert!(render_snapshot(&segments).contains("permission preset: workspace-write"));
}

#[test]
fn policy_contributor_honours_the_include_flag() {
    let contributors = {
        let mut list = builtin_prompt_contributors();
        list.push(Box::new(PolicyContextContributor::new(
            SandboxMode::ReadOnly,
            ApprovalPolicy::Never,
            "read-only",
        )));
        list
    };
    let req = request().with_flags(false, true, false, PromptMode::Composed);
    let segments = build(&req, &contributors).unwrap();
    assert!(
        !segments
            .iter()
            .any(|s| s.kind == SegmentKind::PolicyContext)
    );
}

#[test]
fn policy_contributor_renders_each_enum_value() {
    for (sandbox, approval, sandbox_line, approval_line) in [
        (
            SandboxMode::ReadOnly,
            ApprovalPolicy::Never,
            "read_only",
            "never",
        ),
        (
            SandboxMode::WorkspaceWrite,
            ApprovalPolicy::Ask,
            "workspace_write",
            "ask",
        ),
        (
            SandboxMode::DangerFullAccess,
            ApprovalPolicy::Always,
            "danger_full_access",
            "always",
        ),
    ] {
        let mut contributors = builtin_prompt_contributors();
        contributors.push(Box::new(PolicyContextContributor::new(
            sandbox, approval, "p",
        )));
        let segments = build(&request(), &contributors).unwrap();
        let policy = segments
            .iter()
            .find(|s| s.kind == SegmentKind::PolicyContext)
            .unwrap();
        assert_eq!(
            policy.content,
            format!(
                "- sandbox: {sandbox_line}\n- approval: {approval_line}\n- permission preset: p"
            )
        );
    }
}

#[test]
fn system_segments_render_in_the_fixed_order() {
    // The skill catalog segment is gated by `skill_tool_visible`, which
    // `request()` leaves false; the guard targets the full composed render.
    let req = request()
        .with_flags(true, true, true, PromptMode::Composed)
        .with_snapshots(
            Arc::new(InstructionSnapshot {
                files: vec![InstructionFile {
                    path: "/abs/workspaces/a/SOUL.md".into(),
                    logical_path: "workspaces/a/SOUL.md".into(),
                    content: "agent body".into(),
                    scope: InstructionScope::Workspace,
                }],
                skipped: Vec::new(),
            }),
            Arc::new(SkillSnapshot {
                entries: vec![SkillEntry {
                    name: "build".into(),
                    description: "Build the project".into(),
                    scope: SkillScope::Global,
                    source: SkillSource::Global,
                    body: "cargo build".into(),
                    canonical_dir: None,
                }],
                skipped: Vec::new(),
                include_global: true,
            }),
            RuntimeSnapshot::default(),
        );
    let mut contributors = builtin_prompt_contributors();
    contributors.push(Box::new(AgentInstructionsContributor));
    contributors.push(Box::new(StaticContributor {
        segment: Segment::new(
            SegmentKind::PresetInstructions,
            "preset",
            "preset body",
            0,
            BudgetClass::Fixed,
            false,
        ),
    }));
    contributors.push(Box::new(SkillCatalogContributor));
    let segments = build(&req, &contributors).unwrap();
    assert_eq!(
        render_system(&segments),
        format!(
            "{SAFETY_PREAMBLE}\n\n{BASE_PROMPT}\n\nagent body\n\npreset body\n\n{SKILL_CATALOG_INTRO}\n- build: Build the project"
        )
    );
}

#[test]
fn minimal_mode_keeps_safety_base_and_policy_but_drops_runtime() {
    let req = request().with_flags(false, true, true, PromptMode::Minimal);
    let mut contributors = builtin_prompt_contributors();
    contributors.push(Box::new(PolicyContextContributor::new(
        SandboxMode::WorkspaceWrite,
        ApprovalPolicy::Ask,
        "workspace-write",
    )));
    contributors.push(Box::new(RuntimeContextContributor));
    let segments = build(&req, &contributors).unwrap();
    let system = render_system(&segments);
    assert!(system.starts_with(SAFETY_PREAMBLE));
    assert!(system.contains(BASE_PROMPT));
    assert!(
        segments
            .iter()
            .any(|s| s.kind == SegmentKind::PolicyContext)
    );
    assert!(
        !segments
            .iter()
            .any(|s| s.kind == SegmentKind::RuntimeContext)
    );
}

#[test]
fn soul_body_renders_after_base_and_before_the_project_chain() {
    let files = vec![
        (
            "workspaces/a/SOUL.md",
            "soul body",
            InstructionScope::Workspace,
        ),
        ("AGENTS.md", "home body", InstructionScope::User),
        ("proj/AGENTS.md", "chain body", InstructionScope::Chain),
    ];
    let req = request().with_snapshots(
        Arc::new(InstructionSnapshot {
            files: files
                .into_iter()
                .map(|(logical, content, scope)| InstructionFile {
                    path: format!("/abs/{logical}"),
                    logical_path: logical.to_string(),
                    content: content.to_string(),
                    scope,
                })
                .collect(),
            skipped: Vec::new(),
        }),
        Arc::new(SkillSnapshot::default()),
        RuntimeSnapshot::default(),
    );
    let mut contributors = builtin_prompt_contributors();
    contributors.push(Box::new(AgentInstructionsContributor));
    let system = render_system(&build(&req, &contributors).unwrap());
    let base = system.find(BASE_PROMPT).expect("base renders");
    let soul = system.find("soul body").expect("soul body renders");
    let home = system.find("home body").expect("home body renders");
    let chain = system.find("chain body").expect("chain body renders");
    // This pins `AgentInstructionsContributor`'s supplied-order join, not
    // discovery order; the fixture carries one file per scope to exercise the
    // ordering contract.
    assert!(base < soul && soul < home && home < chain);
}

#[test]
fn s07_the_base_prompt_states_the_shell_dependency_rule() {
    for needle in ["wait_for_previous", "run in parallel", "never infers"] {
        assert!(
            BASE_PROMPT.contains(needle),
            "missing {needle} in the base prompt"
        );
    }
}
