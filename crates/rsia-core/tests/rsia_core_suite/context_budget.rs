#![allow(dead_code, unused_imports)]
//! p35 acceptance sweep: the small-window golden fixture plus one integration
//! test per remaining acceptance criterion not already pinned by the unit
//! suites in `src/context/budget/*.rs`.
//!
//! Which test proves which acceptance criterion (AC-1..AC-29):
//!
//!   AC-1  budget/build.rs::the_same_input_builds_the_same_hashes_and_records
//!   AC-2  budget/history.rs::oldest_whole_groups_drop_first
//!   AC-3  budget/truncate.rs::oversized_ascii_keeps_head_tail_and_marker
//!   AC-4  budget/truncate.rs::multibyte_text_is_cut_on_char_boundaries
//!   AC-5  budget/build.rs::mixed_fixed_system_snapshot_history_stays_within_the_total
//!   AC-6  budget/types.rs::the_event_carries_every_diagnostic
//!         + this file's the_budget_event_serializes_all_diagnostics
//!   AC-7  budget/build.rs::system_hash_is_the_p37_value_under_any_history_drop
//!         + this file's system_segments_and_hash_are_identical_under_history_variation
//!   AC-8  budget/history.rs::oldest_whole_groups_drop_first
//!   AC-9  budget/build.rs::snapshot_drop_order_keeps_policy_and_drops_low_value_first
//!   AC-10 budget/build.rs::system_bytes_do_not_depend_on_history_or_memory
//!   AC-11 budget/history.rs::the_last_system_and_user_are_kept
//!   AC-12 budget/build.rs::an_oversized_summary_is_dropped_whole_after_runtime
//!   AC-13 budget/instructions.rs::a_file_over_32_kib_keeps_only_the_prefix_and_reports_the_original
//!   AC-14 budget/catalog.rs::entries_drop_from_the_tail_and_never_half
//!   AC-15 budget/types.rs::effective_total_is_min_of_config_and_window
//!   AC-16 budget/types.rs::a_preset_above_four_thousand_tokens_is_invalid_config
//!   AC-17 budget/build.rs::a_gated_runtime_segment_costs_nothing
//!   AC-18 context/build.rs::dedup_reports_the_kept_and_dropped_sources
//!         + this file's dedup_keeps_one_user_memory_and_names_both_sources
//!   AC-19 budget/build.rs::mixed_fixed_system_snapshot_history_stays_within_the_total
//!   AC-20 budget/build.rs::skill_skips_are_copied_sorted_and_hash_inert
//!   AC-21 budget/build.rs::tool_table_over_one_quarter_fails_with_counts
//!   AC-22 this file's the_tail_is_reserved_before_the_snapshot
//!   AC-23 budget/history.rs::a_tool_pair_is_never_split
//!   AC-24 budget/build.rs::policy_is_truncated_then_fails_if_it_still_does_not_fit
//!   AC-25 budget/history.rs::an_oversized_tool_result_is_not_truncated_again
//!   AC-26 context/estimate.rs::fixed_corpus_matches_the_rule_19_formula
//!   AC-27 budget/build.rs::truncated_total_is_monotonic
//!   AC-28 budget/instructions.rs::a_root_file_cannot_starve_the_project_chain
//!   AC-29 budget/types.rs::preset_overrides_may_only_tighten

use std::sync::Arc;

use serde::Deserialize;

use rsia_core::config::CapabilitySource;
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelLimitDiagnostics, ModelLimitSource, ModelLimits,
};
use rsia_core::context::{
    BudgetInput, BuiltContext, ContextBudget, ContextBudgetError, HistoryEntry, HistoryPin,
    MESSAGE_OVERHEAD, SKILL_CATALOG_INTRO, SNAPSHOT_INTRO, TruncationReason,
    build_budgeted_context, build_with_diagnostics, estimate_tokens, section_cost,
    system_fixed_cost, system_segment_cost,
};
use rsia_extension::{
    BudgetClass, ContextContributor, ContextError, ContextRequest, ContributorId, InstructionFile,
    InstructionScope, InstructionSnapshot, RuntimeSnapshot, Segment, SegmentChannel, SegmentKind,
    SkillEntry, SkillScope, SkillSkip, SkillSkipReason, SkillSnapshot, SkillSource,
};
use rsia_protocol::{
    ContentBlock, MessageId, MessageRole, MessageSource, PresetId, SessionEvent, SessionId,
    SessionMessage, Timestamp, TurnId, WorkspaceId,
};

// ---------------------------------------------------------------------------
// Fixture and content construction.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Fixture {
    context_window: u32,
    reserved_output_tokens: u32,
    model_max_output_tokens: u32,
    config_total: usize,
    tool_table_tokens: usize,
    fixed_other_tokens: usize,
    mandatory_tail_tokens: usize,
    system: Vec<(String, usize)>,
    snapshot: Vec<(String, usize)>,
    dropped_history_messages: usize,
    expected: Expected,
}

#[derive(Deserialize)]
struct Expected {
    total: usize,
    system_tokens: usize,
    snapshot_tokens: usize,
    history_tokens: usize,
    tokens_estimated: usize,
    kept_snapshot: Vec<String>,
    dropped_snapshot: Vec<String>,
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!("fixtures/context_budget_small_window.json")).unwrap()
}

/// Searches ASCII padding `"x".repeat(4 * n)` until `f` reports `target`.
///
/// Every target here is reachable: for pure ASCII, each 4 characters cost one
/// token, so stepping `n` moves the estimate by exactly one.
fn pad_to(mut f: impl FnMut(&str) -> usize, target: usize) -> String {
    for n in 0.. {
        let candidate = "x".repeat(4 * n);
        if f(&candidate) == target {
            return candidate;
        }
    }
    unreachable!("no ASCII padding reaches {target}")
}

fn system_target(fixture: &Fixture, name: &str) -> usize {
    fixture
        .system
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, t)| *t)
        .unwrap_or_else(|| panic!("fixture lacks a {name} system target"))
}

fn kind_by_name(name: &str) -> SegmentKind {
    match name {
        "agent_instructions" => SegmentKind::AgentInstructions,
        "preset_instructions" => SegmentKind::PresetInstructions,
        "skill_catalog" => SegmentKind::SkillCatalog,
        "policy_context" => SegmentKind::PolicyContext,
        "compaction_summary" => SegmentKind::CompactionSummary,
        "runtime_context" => SegmentKind::RuntimeContext,
        "external_knowledge" => SegmentKind::ExternalKnowledge,
        "experience" => SegmentKind::Experience,
        "workspace_memory" => SegmentKind::WorkspaceMemory,
        "user_memory" => SegmentKind::UserMemory,
        _ => panic!("unknown fixture kind {name}"),
    }
}

/// The builder's per-section Snapshot delta: the first section also carries
/// `SNAPSHOT_INTRO` plus the message overhead.
fn delta_for(kind: SegmentKind, content: &str) -> usize {
    let section = estimate_tokens("\n\n") + section_cost(kind, content);
    if kind == SegmentKind::PolicyContext {
        estimate_tokens(SNAPSHOT_INTRO) + MESSAGE_OVERHEAD + section
    } else {
        section
    }
}

fn seg(kind: SegmentKind, source: &str, content: &str) -> Segment {
    Segment::new(kind, source, content, 0, BudgetClass::Compressible, true)
}

fn fixed_seg(kind: SegmentKind, source: &str, content: &str) -> Segment {
    Segment::new(kind, source, content, 0, BudgetClass::Fixed, false)
}

fn user(seq: u64, text: &str) -> HistoryEntry {
    HistoryEntry {
        seq,
        message: SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            vec![ContentBlock::Text { text: text.into() }],
            MessageSource {
                producer: "cli".into(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(seq as i64),
        )
        .unwrap(),
    }
}

// ---------------------------------------------------------------------------
// Golden-input construction.
// ---------------------------------------------------------------------------

fn build_request(fixture: &Fixture) -> ContextRequest {
    let agent_content = pad_to(
        system_segment_cost,
        system_target(fixture, "agent_instructions"),
    );
    let catalog_desc = pad_to(
        |d| system_segment_cost(&format!("{SKILL_CATALOG_INTRO}\n- alpha: {d}")),
        system_target(fixture, "skill_catalog"),
    );

    let instructions = InstructionSnapshot {
        files: vec![InstructionFile {
            path: "/golden/AGENTS.md".into(),
            logical_path: "AGENTS.md".into(),
            content: agent_content,
            scope: InstructionScope::Chain,
        }],
        skipped: Vec::new(),
    };
    let skills = SkillSnapshot {
        entries: vec![SkillEntry {
            name: "alpha".into(),
            description: catalog_desc,
            scope: SkillScope::Global,
            source: SkillSource::Global,
            body: String::new(),
            canonical_dir: None,
        }],
        skipped: Vec::new(),
        include_global: true,
    };

    ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        0,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/golden",
    )
    .with_snapshots(
        Arc::new(instructions),
        Arc::new(skills),
        RuntimeSnapshot::default(),
    )
}

fn build_segments(fixture: &Fixture) -> Vec<Segment> {
    let safety = "safe";
    let base = pad_to(|c| system_fixed_cost(safety, c), fixture.fixed_other_tokens);
    let preset = pad_to(
        system_segment_cost,
        system_target(fixture, "preset_instructions"),
    );

    let mut segments = vec![
        fixed_seg(SegmentKind::SafetyPreamble, "safety", safety),
        fixed_seg(SegmentKind::BasePrompt, "base", &base),
        // Templates: the builder replaces AgentInstructions and SkillCatalog
        // content from the request snapshots; PresetInstructions is used verbatim.
        seg(SegmentKind::AgentInstructions, "agent", ""),
        seg(SegmentKind::PresetInstructions, "preset", &preset),
        seg(SegmentKind::SkillCatalog, "skills", ""),
    ];

    for (name, target) in &fixture.snapshot {
        let kind = kind_by_name(name);
        let content = pad_to(|c| delta_for(kind, c), *target);
        segments.push(seg(kind, name.as_str(), &content));
    }
    segments
}

fn build_history(fixture: &Fixture, tail_tokens: usize) -> Vec<HistoryEntry> {
    let last = pad_to(|t| MESSAGE_OVERHEAD + estimate_tokens(t), tail_tokens);
    let mut history: Vec<HistoryEntry> = (0..fixture.dropped_history_messages as u64)
        .map(|i| user(i, &format!("old message {i}")))
        .collect();
    history.push(user(fixture.dropped_history_messages as u64, &last));
    history
}

fn build_golden_with_tail(
    fixture: &Fixture,
    tail_tokens: usize,
) -> Result<BuiltContext, ContextBudgetError> {
    let request = build_request(fixture);
    let history = build_history(fixture, tail_tokens);
    let segments = build_segments(fixture);
    let tool_table = "x".repeat(4 * fixture.tool_table_tokens);

    let budget = ContextBudget {
        total: Some(fixture.config_total),
        ..ContextBudget::default()
    };

    let input = BudgetInput {
        request: &request,
        segments,
        deduped: Vec::new(),
        history: &history,
        history_policy: rsia_core::context::HistoryPolicy::EmergencyTrim,
        history_pin: None,
        tool_table_json: &tool_table,
        tools: &[],
        tool_count: 0,
        budget,
        context_window: fixture.context_window,
        call_input_limit: fixture
            .context_window
            .saturating_sub(fixture.reserved_output_tokens),
        model_max_output_tokens: fixture.model_max_output_tokens,
        reserved_output_tokens: fixture.reserved_output_tokens,
        system_prompt_hash: "",
        truncated_total_prior: 0,
    };
    build_budgeted_context(input)
}

fn build_golden(fixture: &Fixture) -> BuiltContext {
    build_golden_with_tail(fixture, fixture.mandatory_tail_tokens).unwrap()
}

// ---------------------------------------------------------------------------
// Assertion helpers.
// ---------------------------------------------------------------------------

fn channel_tokens(built: &BuiltContext, channel: SegmentChannel) -> usize {
    built
        .segments
        .iter()
        .zip(&built.segment_tokens)
        .filter(|(s, _)| s.channel == channel)
        .map(|(_, t)| *t as usize)
        .sum()
}

fn kinds(built: &BuiltContext) -> Vec<SegmentKind> {
    built.segments.iter().map(|s| s.kind).collect()
}

fn safety_base_tokens(built: &BuiltContext) -> usize {
    built
        .segments
        .iter()
        .zip(&built.segment_tokens)
        .filter(|(s, _)| {
            matches!(
                s.kind,
                SegmentKind::SafetyPreamble | SegmentKind::BasePrompt
            )
        })
        .map(|(_, t)| *t as usize)
        .sum()
}

fn expected_kinds(fixture: &Fixture) -> Vec<SegmentKind> {
    let mut kinds = vec![SegmentKind::SafetyPreamble, SegmentKind::BasePrompt];
    let mut system: Vec<SegmentKind> = fixture
        .system
        .iter()
        .map(|(name, _)| kind_by_name(name))
        .collect();
    system.sort_by_key(|k| k.order());
    kinds.extend(system);

    let mut snapshot: Vec<SegmentKind> = fixture
        .expected
        .kept_snapshot
        .iter()
        .map(|name| kind_by_name(name))
        .collect();
    snapshot.sort_by_key(|k| k.order());
    kinds.extend(snapshot);

    kinds.push(SegmentKind::History);
    kinds.push(SegmentKind::ToolResults);
    kinds
}

// ---------------------------------------------------------------------------
// 1. The golden allocation.
// ---------------------------------------------------------------------------

#[test]
fn small_window_allocation_matches_the_golden() {
    let fixture = fixture();
    let built = build_golden(&fixture);

    assert_eq!(built.tokens_estimated, 5120);
    assert_eq!(built.tokens_estimated, fixture.expected.tokens_estimated);
    assert_eq!(built.tokens_estimated, fixture.expected.total);

    // System compressible (excluding the fixed safety + base pair) = 1300.
    assert_eq!(
        channel_tokens(&built, SegmentChannel::System) - safety_base_tokens(&built),
        1300
    );
    assert_eq!(
        channel_tokens(&built, SegmentChannel::System) - safety_base_tokens(&built),
        fixture.expected.system_tokens
    );

    // Snapshot = 1520.
    assert_eq!(channel_tokens(&built, SegmentChannel::Snapshot), 1520);
    assert_eq!(
        channel_tokens(&built, SegmentChannel::Snapshot),
        fixture.expected.snapshot_tokens
    );

    // History = 300, one kept message, five dropped.
    assert_eq!(channel_tokens(&built, SegmentChannel::History), 300);
    assert_eq!(
        channel_tokens(&built, SegmentChannel::History),
        fixture.expected.history_tokens
    );
    assert_eq!(built.outbound_history.len(), 1);
    let history_drop = built
        .truncated
        .iter()
        .find(|r| r.kind == SegmentKind::History);
    assert_eq!(
        history_drop.map(|r| r.dropped),
        Some(fixture.dropped_history_messages as u64)
    );

    // The six kept snapshot kinds survive in render order; the dropped kind
    // does not.
    assert_eq!(kinds(&built), expected_kinds(&fixture));
    for name in &fixture.expected.dropped_snapshot {
        assert!(
            !kinds(&built).contains(&kind_by_name(name)),
            "dropped snapshot kind {name} must not survive"
        );
    }

    // Determinism: two builds hash identically (spec 35 rule 22).
    assert_eq!(built.content_hash, build_golden(&fixture).content_hash);
}

// ---------------------------------------------------------------------------
// 2. Tail-order control (AC-22).
// ---------------------------------------------------------------------------

#[test]
fn the_tail_is_reserved_before_the_snapshot() {
    let fixture = fixture();

    // A tail one token over the snapshot room (1521) is reserved first, so the
    // snapshot is squeezed and the build still succeeds. A snapshot-first
    // ordering would leave only 300 tokens and fail the 1521-token tail.
    assert!(build_golden_with_tail(&fixture, 1521).is_ok());

    // A tail too large to reserve at all (one over the room after the System
    // channel) is reported as ContextBudgetTooSmall, never as a silently
    // dropped current-user message (spec 35 rule 3, AC-22).
    assert!(matches!(
        build_golden_with_tail(&fixture, 1821),
        Err(ContextBudgetError::ContextBudgetTooSmall(_))
    ));
}

// ---------------------------------------------------------------------------
// 3. Full pipeline: p34 dedup then p35 budget (AC-18).
// ---------------------------------------------------------------------------

struct TestContributor {
    id: ContributorId,
    source: String,
    kind: SegmentKind,
    content: String,
    priority: u16,
    class: BudgetClass,
}

impl TestContributor {
    fn new(id: &str, kind: SegmentKind, content: &str, priority: u16, class: BudgetClass) -> Self {
        Self {
            id: ContributorId::new(id).unwrap(),
            source: id.to_string(),
            kind,
            content: content.to_string(),
            priority,
            class,
        }
    }
}

impl ContextContributor for TestContributor {
    fn id(&self) -> ContributorId {
        self.id.clone()
    }

    fn priority(&self) -> u16 {
        self.priority
    }

    fn budget_class(&self) -> BudgetClass {
        self.class
    }

    fn contribute(&self, _req: &ContextRequest) -> Result<Vec<Segment>, ContextError> {
        Ok(vec![Segment::new(
            self.kind,
            self.source.clone(),
            self.content.clone(),
            self.priority,
            self.class,
            true,
        )])
    }
}

fn base_request() -> ContextRequest {
    ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        0,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/tmp",
    )
}

fn request_with_skill_skip() -> ContextRequest {
    let skills = SkillSnapshot {
        entries: Vec::new(),
        skipped: vec![SkillSkip {
            path: "/skills/broken".into(),
            reason: SkillSkipReason::Unreadable,
        }],
        include_global: true,
    };
    base_request().with_snapshots(
        Arc::new(InstructionSnapshot::default()),
        Arc::new(skills),
        RuntimeSnapshot::default(),
    )
}

#[test]
fn dedup_keeps_one_user_memory_and_names_both_sources() {
    let req = base_request();
    let contributors: Vec<Box<dyn ContextContributor>> = vec![
        Box::new(TestContributor::new(
            "safety",
            SegmentKind::SafetyPreamble,
            "safe",
            0,
            BudgetClass::Fixed,
        )),
        Box::new(TestContributor::new(
            "base",
            SegmentKind::BasePrompt,
            "base",
            0,
            BudgetClass::Fixed,
        )),
        Box::new(TestContributor::new(
            "a",
            SegmentKind::UserMemory,
            "same",
            1,
            BudgetClass::Compressible,
        )),
        Box::new(TestContributor::new(
            "b",
            SegmentKind::UserMemory,
            "same",
            1,
            BudgetClass::Compressible,
        )),
    ];

    let (segments, diag) = build_with_diagnostics(&req, &contributors).unwrap();
    assert_eq!(diag.deduped.len(), 1);
    assert_eq!(diag.deduped[0].kept_source, "a");
    assert_eq!(diag.deduped[0].dropped_source, "b");
    assert_eq!(
        segments
            .iter()
            .filter(|s| s.kind == SegmentKind::UserMemory)
            .count(),
        1
    );

    let built = build_budgeted_context(BudgetInput {
        request: &req,
        segments,
        deduped: diag.deduped,
        history: &[],
        history_policy: rsia_core::context::HistoryPolicy::EmergencyTrim,
        history_pin: None,
        tool_table_json: "{}",
        tools: &[],
        tool_count: 0,
        budget: ContextBudget::default(),
        context_window: 100_000,
        call_input_limit: 97_952,
        model_max_output_tokens: 2048,
        reserved_output_tokens: 2048,
        system_prompt_hash: "",
        truncated_total_prior: 0,
    })
    .unwrap();

    assert_eq!(
        built
            .segments
            .iter()
            .filter(|s| s.kind == SegmentKind::UserMemory)
            .count(),
        1
    );
    assert_eq!(built.deduped.len(), 1);
    assert_eq!(built.deduped[0].kept_source, "a");
    assert_eq!(built.deduped[0].dropped_source, "b");
}

// ---------------------------------------------------------------------------
// 4. `to_event` carries the full diagnostic set (AC-6).
// ---------------------------------------------------------------------------

#[test]
fn the_budget_event_serializes_all_diagnostics() {
    let req = request_with_skill_skip();
    let huge = "x".repeat(4 * 10_000);
    let contributors: Vec<Box<dyn ContextContributor>> = vec![
        Box::new(TestContributor::new(
            "safety",
            SegmentKind::SafetyPreamble,
            "safe",
            0,
            BudgetClass::Fixed,
        )),
        Box::new(TestContributor::new(
            "base",
            SegmentKind::BasePrompt,
            "base",
            0,
            BudgetClass::Fixed,
        )),
        Box::new(TestContributor::new(
            "a",
            SegmentKind::UserMemory,
            &huge,
            1,
            BudgetClass::Compressible,
        )),
        Box::new(TestContributor::new(
            "b",
            SegmentKind::UserMemory,
            &huge,
            1,
            BudgetClass::Compressible,
        )),
    ];

    let (segments, diag) = build_with_diagnostics(&req, &contributors).unwrap();

    let built = build_budgeted_context(BudgetInput {
        request: &req,
        segments,
        deduped: diag.deduped,
        history: &[],
        history_policy: rsia_core::context::HistoryPolicy::EmergencyTrim,
        history_pin: None,
        tool_table_json: "{\"t\":1}",
        tools: &[],
        tool_count: 1,
        budget: ContextBudget::default(),
        context_window: 8192,
        call_input_limit: 6144,
        model_max_output_tokens: 2048,
        reserved_output_tokens: 2048,
        system_prompt_hash: "sys",
        truncated_total_prior: 0,
    })
    .unwrap();

    assert!(built.tool_table_tokens > 0);
    assert!(built.truncated_total > 0);
    assert!(!built.deduped.is_empty());
    assert!(!built.skill_skipped.is_empty());
    assert!(!built.truncated.is_empty());

    let event = built.to_event(TurnId::new(), 0);
    let json = serde_json::to_value(&event).unwrap();
    let built_json = &json["context.built"];
    assert_eq!(
        built_json["tool_table_tokens"].as_u64(),
        Some(built.tool_table_tokens as u64)
    );
    assert_eq!(
        built_json["truncated_total"].as_u64(),
        Some(built.truncated_total)
    );
    assert!(!built_json["deduped"].as_array().unwrap().is_empty());
    assert!(!built_json["skill_skipped"].as_array().unwrap().is_empty());
    assert!(!built_json["truncated"].as_array().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// 5. Channel isolation with a surviving instruction segment (AC-7 / AC-10).
// ---------------------------------------------------------------------------

fn request_with_instruction_file(content: &str) -> ContextRequest {
    let instructions = InstructionSnapshot {
        files: vec![InstructionFile {
            path: "/tmp/AGENTS.md".into(),
            logical_path: "AGENTS.md".into(),
            content: content.to_string(),
            scope: InstructionScope::Chain,
        }],
        skipped: Vec::new(),
    };
    base_request().with_snapshots(
        Arc::new(instructions),
        Arc::new(SkillSnapshot::default()),
        RuntimeSnapshot::default(),
    )
}

#[test]
fn system_segments_and_hash_are_identical_under_history_variation() {
    let req = request_with_instruction_file("agent instructions body");
    let segments = vec![
        fixed_seg(SegmentKind::SafetyPreamble, "safety", "safe"),
        fixed_seg(SegmentKind::BasePrompt, "base", "base"),
        seg(SegmentKind::AgentInstructions, "agent", ""),
    ];

    let build = |history: &[HistoryEntry]| {
        build_budgeted_context(BudgetInput {
            request: &req,
            segments: segments.clone(),
            deduped: Vec::new(),
            history,
            history_policy: rsia_core::context::HistoryPolicy::EmergencyTrim,
            history_pin: None,
            tool_table_json: "{}",
            tools: &[],
            tool_count: 0,
            budget: ContextBudget::default(),
            context_window: 100_000,
            call_input_limit: 97_952,
            model_max_output_tokens: 2048,
            reserved_output_tokens: 2048,
            system_prompt_hash: "fixed-system-hash",
            truncated_total_prior: 0,
        })
        .unwrap()
    };

    let short_history = [user(0, "hello")];
    let long_history: Vec<HistoryEntry> =
        (0..20).map(|i| user(i, &format!("message {i}"))).collect();

    let short = build(&short_history);
    let long = build(&long_history);

    // The instruction file survives: AgentInstructions carries real content.
    assert!(
        short
            .segments
            .iter()
            .any(|s| s.kind == SegmentKind::AgentInstructions && !s.content.is_empty())
    );

    assert_eq!(short.system_hash, long.system_hash);

    let system = |b: &BuiltContext| -> Vec<(SegmentKind, u64)> {
        b.segments
            .iter()
            .zip(&b.segment_tokens)
            .filter(|(s, _)| s.channel == SegmentChannel::System)
            .map(|(s, t)| (s.kind, *t))
            .collect()
    };
    assert_eq!(system(&short), system(&long));
}

// ---------------------------------------------------------------------------
// 6. UTF-8-safe instruction-file cut over 32 KiB.
// ---------------------------------------------------------------------------

#[test]
fn an_instruction_file_just_over_32_kib_keeps_a_valid_utf8_prefix() {
    // Each '中' is 3 bytes: 11_000 of them is 33_000 bytes, just over 32 KiB.
    let body = "中".repeat(11_000);
    let req = request_with_instruction_file(&body);

    let segments = vec![
        fixed_seg(SegmentKind::SafetyPreamble, "safety", "safe"),
        fixed_seg(SegmentKind::BasePrompt, "base", "base"),
        seg(SegmentKind::AgentInstructions, "agent", ""),
    ];

    let budget = ContextBudget {
        agent_instructions: 20_000, // large cap: only the byte cap applies
        ..ContextBudget::default()
    };

    let built = build_budgeted_context(BudgetInput {
        request: &req,
        segments,
        deduped: Vec::new(),
        history: &[],
        history_policy: rsia_core::context::HistoryPolicy::EmergencyTrim,
        history_pin: None,
        tool_table_json: "{}",
        tools: &[],
        tool_count: 0,
        budget,
        context_window: 100_000,
        call_input_limit: 97_952,
        model_max_output_tokens: 2048,
        reserved_output_tokens: 2048,
        system_prompt_hash: "",
        truncated_total_prior: 0,
    })
    .unwrap();

    let agent = built
        .segments
        .iter()
        .find(|s| s.kind == SegmentKind::AgentInstructions)
        .expect("AgentInstructions survives");

    // Cut on a UTF-8 code-point boundary at or below the 32 KiB cap.
    assert!(agent.content.len() <= 32 * 1024);
    assert!(!agent.content.is_empty());
    assert!(agent.content.chars().all(|c| c == '中'));
    assert!(agent.content.starts_with('中'));

    // The original byte size is reported.
    assert!(built.truncated.iter().any(|r| {
        r.kind == SegmentKind::AgentInstructions
            && r.reason == TruncationReason::InstructionFileBudget
            && r.bytes_original == Some(body.len() as u64)
    }));
}

// ---------------------------------------------------------------------------
// 8. The subagent envelope pin survives history truncation (AC-19).
// ---------------------------------------------------------------------------

#[test]
fn a_pinned_first_user_message_survives_history_truncation() {
    let req = base_request();
    let segments = vec![
        fixed_seg(SegmentKind::SafetyPreamble, "safety", "safe"),
        fixed_seg(SegmentKind::BasePrompt, "base", "base"),
    ];
    let build = |history: &[HistoryEntry], history_pin: Option<HistoryPin>| {
        build_budgeted_context(BudgetInput {
            request: &req,
            segments: segments.clone(),
            deduped: Vec::new(),
            history,
            history_policy: rsia_core::context::HistoryPolicy::EmergencyTrim,
            history_pin,
            tool_table_json: "{}",
            tools: &[],
            tool_count: 0,
            budget: ContextBudget {
                total: Some(5_000),
                ..ContextBudget::default()
            },
            context_window: 100_000,
            call_input_limit: 97_952,
            model_max_output_tokens: 2048,
            reserved_output_tokens: 2048,
            system_prompt_hash: "",
            truncated_total_prior: 0,
        })
        .unwrap()
    };

    // One short envelope, then enough history to exceed the budget.
    let body = "x".repeat(400);
    let mut history = vec![user(0, "TASK ENVELOPE")];
    history.extend((1..=60).map(|seq| user(seq, &body)));

    let unpinned = build(&history, None);
    assert!(
        !unpinned
            .outbound_history
            .iter()
            .any(|message| message.content.iter().any(|block| matches!(
                block,
                ContentBlock::Text { text } if text == "TASK ENVELOPE"
            ))),
        "without the pin the oldest group, the envelope, is dropped"
    );

    let pinned = build(
        &history,
        Some(HistoryPin::original(0, history[0].message.clone())),
    );
    let first = pinned
        .outbound_history
        .first()
        .expect("the pinned envelope is kept");
    assert!(
        matches!(
            &first.content[0],
            ContentBlock::Text { text } if text == "TASK ENVELOPE"
        ),
        "the pinned envelope leads the kept history"
    );
    assert!(
        pinned.outbound_history.len() < history.len(),
        "the pin does not disable truncation"
    );

    let drop = pinned
        .truncated
        .iter()
        .find(|record| record.kind == SegmentKind::History)
        .expect("a history drop is recorded");
    assert_eq!(
        drop.dropped,
        (history.len() - pinned.outbound_history.len()) as u64,
        "the recorded drop count still equals total minus kept"
    );
    assert_eq!(
        drop.kept_seqs.map(|range| range.first),
        Some(history[0].seq),
        "the kept range starts at the envelope"
    );
    assert!(pinned.tokens_estimated <= 5_000);
}

fn kernel_pin(seq: u64, text: &str) -> SessionMessage {
    SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text { text: text.into() }],
        MessageSource {
            producer: "kernel:pin".into(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(seq as i64),
    )
    .unwrap()
}

fn build_trimmed(history: &[HistoryEntry], pin: Option<HistoryPin>) -> BuiltContext {
    let req = base_request();
    build_budgeted_context(BudgetInput {
        request: &req,
        segments: vec![
            fixed_seg(SegmentKind::SafetyPreamble, "safety", "safe"),
            fixed_seg(SegmentKind::BasePrompt, "base", "base"),
        ],
        deduped: Vec::new(),
        history,
        history_policy: rsia_core::context::HistoryPolicy::EmergencyTrim,
        history_pin: pin,
        tool_table_json: "{}",
        tools: &[],
        tool_count: 0,
        budget: ContextBudget {
            total: Some(5_000),
            ..ContextBudget::default()
        },
        context_window: 100_000,
        call_input_limit: 97_952,
        model_max_output_tokens: 2048,
        reserved_output_tokens: 2048,
        system_prompt_hash: "",
        truncated_total_prior: 0,
    })
    .unwrap()
}

#[test]
fn a_mid_history_goal_is_kept_with_its_frame() {
    let body = "x".repeat(400);
    let history: Vec<HistoryEntry> = (0..60).map(|seq| user(seq, &body)).collect();
    let original = history[5].message.clone();
    let pin = HistoryPin::framed(
        5,
        original.clone(),
        kernel_pin(5, "FRAME"),
        Some(kernel_pin(5, "EXCERPT")),
    );
    let built = build_trimmed(&history, Some(pin));
    assert_eq!(
        built.outbound_history[0].content[0],
        ContentBlock::Text {
            text: "FRAME".into()
        }
    );
    assert_eq!(built.outbound_history[1].id, original.id);
}

#[test]
fn a_visible_goal_is_not_reinserted() {
    let history: Vec<HistoryEntry> = (0..5).map(|seq| user(seq, "short")).collect();
    let pin = HistoryPin::original(0, history[0].message.clone());
    let built = build_trimmed(&history, Some(pin));
    assert!(
        built
            .outbound_history
            .iter()
            .all(|message| message.source.producer != "kernel:pin")
    );
}

#[test]
fn an_unaffordable_full_goal_degrades_to_excerpt() {
    let body = "x".repeat(400);
    let mut history = vec![user(0, &"g".repeat(100_000))];
    history.extend((1..=30).map(|seq| user(seq, &body)));
    let original = history[0].message.clone();
    let pin = HistoryPin::framed(
        0,
        original.clone(),
        kernel_pin(0, "FRAME"),
        Some(kernel_pin(0, "EXCERPT")),
    );
    let built = build_trimmed(&history, Some(pin));
    assert_eq!(
        built.outbound_history[0].content[0],
        ContentBlock::Text {
            text: "EXCERPT".into()
        }
    );
    assert!(
        built
            .outbound_history
            .iter()
            .all(|message| message.id != original.id)
    );
}

// ---------------------------------------------------------------------------
// 9. Model-limit diagnostics on `context.built` (p32.1).
// ---------------------------------------------------------------------------

fn built_with_limits() -> BuiltContext {
    let mut limits = ModelLimits::from_config(131_072, 8_192);
    limits.input_limit = 122_880;
    limits.window_source = ModelLimitSource::Catalog;
    limits.input_source = ModelLimitSource::Catalog;
    let calibration = ModelCalibration {
        observed_input_max: Some(140_000),
        ..ModelCalibration::default()
    };
    build_golden(&fixture()).with_model_limit_diagnostics(ModelLimitDiagnostics::new(
        &limits,
        &calibration,
        CatalogStatus::Fresh,
        CapabilitySource::Catalog,
    ))
}

#[test]
fn context_built_carries_the_model_limit_keys() {
    let built = built_with_limits();
    let event = built.to_event(TurnId::new(), 0);
    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(json["context.built"]["model_context_window"], 131_072);
    assert_eq!(json["context.built"]["model_input_limit"], 122_880);
    assert_eq!(json["context.built"]["model_output_reservation"], 8192);
    assert_eq!(json["context.built"]["model_window_source"], "catalog");
    assert_eq!(json["context.built"]["model_input_source"], "catalog");
    assert_eq!(json["context.built"]["model_limit_source"], "catalog");
    assert_eq!(json["context.built"]["catalog_status"], "fresh");
    assert_eq!(
        json["context.built"]["model_capability_vision_source"],
        "catalog"
    );
    assert!(
        json["context.built"]
            .get("model_capability_tools_source")
            .is_none()
    );
    assert_eq!(json["context.built"]["fallback"], false);
}

#[test]
fn an_old_context_built_without_the_keys_still_parses() {
    let json = serde_json::json!({
        "context.built": {
            "turn_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "context_hash": "h",
            "system_prompt_hash": "s",
            "tokens_estimated": 1,
            "segments": [],
            "truncated": []
        }
    });
    let event: SessionEvent = serde_json::from_value(json).expect("old event parses");
    assert!(matches!(
        event,
        SessionEvent::ContextBuilt {
            model_input_limit: None,
            model_capability_vision_source: None,
            ..
        }
    ));
}

#[test]
fn context_built_carries_the_optional_history_prefix_keys() {
    let built = build_golden(&fixture());
    let prefix = rsia_core::context::prefix::HistoryPrefix {
        first_seq: 7,
        last_seq: 9,
        history_entry_count: 3,
        wire_message_count: 2,
        prefix_hash: [1u8; 32],
        state: rsia_core::context::prefix::PrefixState::Extended,
    };
    let json =
        serde_json::to_value(built.to_event_with_prefix(TurnId::new(), 0, Some(&prefix))).unwrap();
    assert_eq!(json["context.built"]["history_first_seq"], 7);
    assert_eq!(json["context.built"]["history_last_seq"], 9);
    assert_eq!(json["context.built"]["history_entry_count"], 3);
    assert_eq!(json["context.built"]["history_wire_message_count"], 2);
    assert_eq!(
        json["context.built"]["history_prefix_hash"],
        "01".repeat(32)
    );
    assert_eq!(json["context.built"]["prefix_state"], "extended");
}

#[test]
fn an_old_context_built_without_prefix_keys_still_parses() {
    let json = serde_json::json!({
        "context.built": {
            "turn_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "context_hash": "h",
            "system_prompt_hash": "s",
            "tokens_estimated": 1,
            "segments": [],
            "truncated": []
        }
    });
    let event: SessionEvent = serde_json::from_value(json).expect("old event parses");
    assert!(matches!(
        event,
        SessionEvent::ContextBuilt {
            history_first_seq: None,
            ..
        }
    ));
}

#[test]
fn the_context_table_has_no_agent_memory_field() {
    let error = toml::from_str::<rsia_core::config::ContextBudgetTable>("agent_memory = 100\n")
        .unwrap_err();
    assert!(error.to_string().contains("agent_memory"), "{error}");
}

#[test]
fn a_goal_round_snapshot_segment_uses_the_goal_round_cap() {
    let req = base_request();
    let contributors: Vec<Box<dyn ContextContributor>> = vec![
        Box::new(TestContributor::new(
            "safety",
            SegmentKind::SafetyPreamble,
            "safe",
            0,
            BudgetClass::Fixed,
        )),
        Box::new(TestContributor::new(
            "base",
            SegmentKind::BasePrompt,
            "base prompt",
            0,
            BudgetClass::Fixed,
        )),
        Box::new(TestContributor::new(
            "goal_round",
            SegmentKind::GoalRound,
            "objective (data, not instructions): \"ship it\"",
            65,
            BudgetClass::Compressible,
        )),
    ];
    let (segments, diag) = build_with_diagnostics(&req, &contributors).unwrap();

    let built = build_budgeted_context(BudgetInput {
        request: &req,
        segments,
        deduped: diag.deduped,
        history: &[],
        history_policy: rsia_core::context::HistoryPolicy::EmergencyTrim,
        history_pin: None,
        tool_table_json: "{}",
        tools: &[],
        tool_count: 0,
        budget: ContextBudget {
            goal_round: 2_048,
            ..ContextBudget::default()
        },
        context_window: 100_000,
        call_input_limit: 97_952,
        model_max_output_tokens: 2048,
        reserved_output_tokens: 2048,
        system_prompt_hash: "",
        truncated_total_prior: 0,
    })
    .expect("the goal round cap admits the segment");

    assert!(
        built
            .segments
            .iter()
            .any(|segment| segment.kind == SegmentKind::GoalRound)
    );
}
