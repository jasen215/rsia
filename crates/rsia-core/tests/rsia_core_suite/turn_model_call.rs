#![allow(dead_code, unused_imports)]
//! p38 acceptance for the per-model-call context rebuild (spec 38 rules 10-12).
//!
//! A turn freezes its prompt inputs once, then every model call rebuilds the
//! outgoing request from those frozen facts. The fixtures pin every hash input,
//! so two renders of one turn must agree byte for byte, the candidate snapshot
//! must stay out of the outbound history, and `content_hash` must cover exactly
//! the three parts the adapters send.

use std::sync::Arc;

use rsia_core::config::PromptUpdate;
use rsia_core::context::budget::{ContextBudget, ContextBudgetError};
use rsia_core::context::model_limits::{
    CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimitSource, ModelLimits,
};
use rsia_core::context::turn_context::{
    ProviderConfigDigest, RuntimeFacts, TurnBuild, TurnContextError, TurnContextInput,
    build_turn_context, history_entries,
};
use rsia_core::context::{
    COMPACTION_INTRO, HistoryEntry, HistoryPolicy, blob_of, canonical_json, render_system,
    request_content_hash,
};
use rsia_core::domain::SessionBinding;
use rsia_core::surface::Surface;
use rsia_extension::{
    InstructionFile, InstructionScope, InstructionSnapshot, Segment, SegmentChannel, SegmentKind,
    SkillEntry, SkillScope, SkillSnapshot, SkillSource, SnapshotInput, ToolId, ToolSource,
    ToolSpec,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, Budget, ContentBlock, Event, EventId, MessageId, MessageRole,
    MessageSource, PresetId, PromptMode, PromptRole, SandboxMode, SessionEvent, SessionId,
    SessionMessage, Timestamp, TurnContextId, TurnId, WorkspaceId,
};

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const OTHER_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn blob(hex: &str) -> BlobRef {
    BlobRef::parse(hex).unwrap()
}

fn input_with_limits(model_context_window: u32, model_max_output_tokens: u32) -> TurnContextInput {
    input_with_limits_and_schema(
        model_context_window,
        model_max_output_tokens,
        serde_json::json!({"type": "object"}),
    )
}

fn input_with_limits_and_schema(
    model_context_window: u32,
    model_max_output_tokens: u32,
    schema: serde_json::Value,
) -> TurnContextInput {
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
        model_limits: ModelLimits::from_config(model_context_window, model_max_output_tokens),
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
        config_generation: 7,
        prompt_update: PromptUpdate::InPlace,
        prompt_mode: PromptMode::Composed,
        prompt_role: PromptRole::Parent,
        tools: vec![ToolSpec::new(
            ToolId::new("skill.manage").unwrap(),
            "skill_manage",
            "Load a skill body by name.",
            schema,
            ToolSource::Builtin,
        )],
        provider_config_digest: ProviderConfigDigest {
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

fn input() -> TurnContextInput {
    input_with_limits(128_000, 4_096)
}

fn fixture_turn() -> TurnBuild {
    build_turn_context(input()).unwrap()
}

/// The spec-65 default summary ceiling that `build_turn_context` enforces.
const SUMMARY_MAX_TOKENS: usize = 2_048;

fn count(segments: &[Segment], kind: SegmentKind) -> usize {
    segments
        .iter()
        .filter(|segment| segment.kind == kind)
        .count()
}

/// A turn whose `AgentInstructions` budget is far below the file content, so
/// the budgeted build actually shrinks the `System` segments.
fn shrinking_turn() -> TurnBuild {
    let mut input = input();
    input.instructions = Arc::new(InstructionSnapshot {
        files: vec![InstructionFile {
            path: "/abs/workspaces/a/SOUL.md".into(),
            logical_path: "workspaces/a/SOUL.md".into(),
            content: "i".repeat(40_000),
            scope: InstructionScope::Workspace,
        }],
        skipped: vec![],
    });
    input.context_budget.agent_instructions = 100;
    build_turn_context(input).unwrap()
}

fn input_with_schema(schema: serde_json::Value) -> TurnContextInput {
    input_with_limits_and_schema(128_000, 4_096, schema)
}

fn message(role: MessageRole, text: &str) -> SessionMessage {
    SessionMessage::new(
        MessageId::new(),
        role,
        vec![ContentBlock::Text { text: text.into() }],
        MessageSource {
            producer: "cli".into(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(0),
    )
    .unwrap()
}

fn user_message(seq: u64, text: &str) -> HistoryEntry {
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

fn history(count: u64) -> Vec<HistoryEntry> {
    (0..count)
        .map(|seq| user_message(seq, &format!("message {seq}")))
        .collect()
}

fn long_history(count: u64) -> Vec<HistoryEntry> {
    (0..count)
        .map(|seq| user_message(seq, &"x".repeat(500)))
        .collect()
}

fn text_of(message: &SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

fn event(seq: u64, message: &SessionMessage) -> Event {
    Event {
        id: EventId::new(),
        session_id: SessionId::new(),
        seq,
        event: SessionEvent::Message(message.clone()),
        causation_id: None,
        correlation_id: None,
        turn_context_id: None,
        created_at: Timestamp::from_millis(seq as i64),
    }
}

fn surface(messages: Vec<SessionMessage>) -> Surface {
    Surface {
        messages,
        projected_from_seq: 0,
        shadowed: vec![],
        projection_hash: String::new(),
    }
}

#[test]
fn two_builds_of_the_same_turn_have_identical_system_bytes_and_tool_bytes() {
    let turn = fixture_turn();
    let first = turn.render_candidates().unwrap();
    let second = turn.render_candidates().unwrap();
    assert_eq!(
        render_system(&first.segments),
        render_system(&second.segments)
    );
    assert_eq!(first.segments, second.segments);
    assert_eq!(first.snapshot, second.snapshot);

    let rebuilt = fixture_turn();
    assert_eq!(
        render_system(&rebuilt.render_candidates().unwrap().segments),
        render_system(&first.segments),
        "a second turn build of the same input renders the same System bytes"
    );
    let tool_bytes = |build: &TurnBuild| {
        canonical_json(
            &serde_json::to_value(&build.frozen.tools).expect("a tool list is serializable"),
        )
    };
    assert_eq!(tool_bytes(&turn), tool_bytes(&rebuilt));
}

// ---------------------------------------------------------------------------
// Compaction summary injection (spec 65 rule 8).
// ---------------------------------------------------------------------------

#[test]
fn a_summary_renders_one_compaction_segment_each_build() {
    let build = fixture_turn();
    let first = build.render_candidates_with_summary(Some("S1")).unwrap();
    let second = build.render_candidates_with_summary(Some("S2")).unwrap();

    assert_eq!(count(&first.segments, SegmentKind::CompactionSummary), 1);
    assert_eq!(count(&second.segments, SegmentKind::CompactionSummary), 1);
    assert!(first.snapshot.contains("S1"));
    assert!(second.snapshot.contains("S2"));
    assert!(!first.snapshot.contains("S2"));
    assert!(!second.snapshot.contains("S1"));

    // The summary is read on every build, never frozen into the System text.
    assert_eq!(
        render_system(&first.segments),
        render_system(&build.render_candidates().unwrap().segments)
    );
    assert!(!render_system(&first.segments).contains("S1"));
}

#[test]
fn no_summary_means_no_compaction_segment() {
    let build = fixture_turn();
    assert_eq!(
        count(
            &build.render_candidates().unwrap().segments,
            SegmentKind::CompactionSummary
        ),
        0
    );
    assert_eq!(
        count(
            &build.render_candidates_with_summary(None).unwrap().segments,
            SegmentKind::CompactionSummary
        ),
        0
    );
}

#[test]
fn the_summary_renders_after_policy_context_and_uses_the_intro() {
    let candidates = fixture_turn()
        .render_candidates_with_summary(Some("earlier goals"))
        .unwrap();

    let policy = candidates
        .snapshot
        .find("# Policy")
        .expect("the fixture includes the policy context");
    let summary = candidates
        .snapshot
        .find(COMPACTION_INTRO)
        .expect("the summary segment carries the fixed intro");
    assert!(policy < summary, "CompactionSummary follows PolicyContext");
    assert!(
        candidates
            .snapshot
            .ends_with(&format!("{COMPACTION_INTRO}\n\nearlier goals"))
    );
}

#[test]
fn a_budget_below_the_summary_ceiling_is_rejected() {
    let mut input = input();
    input.context_budget.compaction_summary = SUMMARY_MAX_TOKENS - 1;

    let error = build_turn_context(input).unwrap_err();
    assert_eq!(
        error,
        TurnContextError::ContextBudget(ContextBudgetError::ConfigInvalid {
            field: "summary_max_tokens",
            value: SUMMARY_MAX_TOKENS - 1,
        })
    );
}

#[test]
fn a_budget_at_the_summary_ceiling_is_accepted() {
    let mut input = input();
    input.context_budget.compaction_summary = SUMMARY_MAX_TOKENS;
    let build = build_turn_context(input).unwrap();

    assert_eq!(
        count(
            &build.render_candidates().unwrap().segments,
            SegmentKind::CompactionSummary
        ),
        0,
        "turn start has no summary to inject"
    );
}

#[test]
fn candidate_snapshot_is_budgeted_once_and_kept_out_of_outbound_history() {
    let turn = fixture_turn();
    let entries = history(2);
    let text = "fresh snapshot candidate";

    let with_candidate = turn
        .build_model_call(
            turn.render_candidates().unwrap(),
            &entries,
            SnapshotInput::Candidate {
                text: text.to_owned(),
                message_id: MessageId::new(),
            },
            0,
            0,
        )
        .unwrap();
    assert!(
        with_candidate
            .outbound_history
            .iter()
            .all(|message| !text_of(message).contains(text)),
        "the candidate is sent once, as the trailing message, never inside history"
    );
    assert_eq!(
        with_candidate.snapshot_hash,
        Some(blob_of(text.as_bytes()).as_str().to_owned())
    );

    let materialized = turn
        .build_model_call(
            turn.render_candidates().unwrap(),
            &entries,
            SnapshotInput::MaterializedInHistory,
            0,
            0,
        )
        .unwrap();
    assert_ne!(with_candidate.content_hash, materialized.content_hash);
}

#[test]
fn materialized_snapshot_renders_no_snapshot_channel() {
    let turn = fixture_turn();
    let built = turn
        .build_model_call(
            turn.render_candidates().unwrap(),
            &history(2),
            SnapshotInput::MaterializedInHistory,
            0,
            0,
        )
        .unwrap();
    assert!(
        built
            .segments
            .iter()
            .all(|segment| segment.channel != SegmentChannel::Snapshot)
    );
    assert_eq!(built.snapshot_hash, None);
}

#[test]
fn content_hash_covers_system_history_candidate_and_tools() {
    let turn = fixture_turn();
    let entries = history(2);
    let text = "candidate body";
    let candidates = turn.render_candidates().unwrap();
    let built = turn
        .build_model_call(
            candidates,
            &entries,
            SnapshotInput::Candidate {
                text: text.to_owned(),
                message_id: MessageId::new(),
            },
            0,
            0,
        )
        .unwrap();
    assert_eq!(
        built.content_hash,
        request_content_hash(
            &render_system(&built.segments),
            None,
            &built.outbound_history,
            Some(text),
            &turn.frozen.tools,
        )
    );

    let other_tool = build_turn_context(input_with_schema(
        serde_json::json!({"type": "object", "additionalProperties": true}),
    ))
    .unwrap();
    let other_tool_built = other_tool
        .build_model_call(
            other_tool.render_candidates().unwrap(),
            &entries,
            SnapshotInput::Candidate {
                text: text.to_owned(),
                message_id: MessageId::new(),
            },
            0,
            0,
        )
        .unwrap();
    assert_ne!(built.content_hash, other_tool_built.content_hash);

    let mut changed = history(2);
    changed[0].message.content = vec![ContentBlock::Text {
        text: "different first message".into(),
    }];
    let changed_built = turn
        .build_model_call(
            turn.render_candidates().unwrap(),
            &changed,
            SnapshotInput::Candidate {
                text: text.to_owned(),
                message_id: MessageId::new(),
            },
            0,
            0,
        )
        .unwrap();
    assert_ne!(built.content_hash, changed_built.content_hash);
}

#[test]
fn content_hash_covers_the_budgeted_system_after_instructions_shrink() {
    let turn = shrinking_turn();
    let candidates = turn.render_candidates().unwrap();
    let pre_budget = render_system(&candidates.segments);
    let text = "candidate body";
    let built = turn
        .build_model_call(
            candidates,
            &history(2),
            SnapshotInput::Candidate {
                text: text.to_owned(),
                message_id: MessageId::new(),
            },
            0,
            0,
        )
        .unwrap();
    let sent = render_system(&built.segments);
    assert_ne!(
        sent, pre_budget,
        "the fixture must actually shrink the budgeted System segments"
    );
    assert_eq!(
        built.content_hash,
        request_content_hash(
            &sent,
            None,
            &built.outbound_history,
            Some(text),
            &turn.frozen.tools,
        )
    );
}

#[test]
fn per_call_inline_rebuild_reproduces_the_first_build() {
    let turn = fixture_turn();
    let rebuilt = turn
        .build_model_call(
            turn.render_candidates().unwrap(),
            &[],
            SnapshotInput::Inline,
            0,
            0,
        )
        .unwrap();
    assert_eq!(rebuilt.segments, turn.built.segments);
    assert_eq!(rebuilt.content_hash, turn.built.content_hash);
}

#[test]
fn a_call_reserving_less_than_the_turn_maximum_gets_more_history() {
    // A zero per-call reservation falls back to the turn's 65,536-token
    // reservation, so it leaves less input room than an explicit 60,000.
    let turn = build_turn_context(input_with_limits(128_000, 65_536)).unwrap();
    let entries = long_history(1_000);
    let turn_max = turn
        .build_model_call_with_policy(
            turn.render_candidates().unwrap(),
            &entries,
            SnapshotInput::MaterializedInHistory,
            0,
            0,
            HistoryPolicy::EmergencyTrim,
        )
        .unwrap();
    let smaller = turn
        .build_model_call_with_policy(
            turn.render_candidates().unwrap(),
            &entries,
            SnapshotInput::MaterializedInHistory,
            60_000,
            0,
            HistoryPolicy::EmergencyTrim,
        )
        .unwrap();
    assert!(smaller.tokens_estimated >= turn_max.tokens_estimated);
    assert!(
        smaller
            .truncated
            .iter()
            .any(|record| record.kind == SegmentKind::History)
    );
    assert!(smaller.outbound_history.len() < entries.len());
}

#[test]
fn history_entries_follow_surface_order_and_skip_system_messages() {
    let first = message(MessageRole::User, "first");
    let system = message(MessageRole::System, "synthetic system");
    let second = message(MessageRole::User, "second");
    let events = vec![event(1, &first), event(2, &system), event(3, &second)];
    let surface = surface(vec![first.clone(), system.clone(), second.clone()]);
    let entries = history_entries(&events, &surface).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].seq, 1);
    assert_eq!(entries[0].message.id, first.id);
    assert_eq!(entries[1].seq, 3);
    assert_eq!(entries[1].message.id, second.id);
}

#[test]
fn a_surface_message_without_a_log_event_is_a_turn_context_error() {
    let known = message(MessageRole::User, "known");
    let unknown = message(MessageRole::User, "unknown");
    let events = vec![event(1, &known)];
    let surface = surface(vec![known, unknown.clone()]);
    let error = history_entries(&events, &surface).unwrap_err();
    assert_eq!(
        error,
        TurnContextError::MessageSeqMissing {
            message_id: unknown.id
        }
    );
}

#[test]
fn both_build_paths_report_the_frozen_model_limits() {
    let mut source = input_with_limits(131_072, 8_192);
    source.model_limits.window_source = ModelLimitSource::Catalog;
    source.model_limits.input_source = ModelLimitSource::Catalog;
    source.catalog_status = CatalogStatus::Fresh;
    let turn = build_turn_context(source).unwrap();

    let first = turn.built.to_event(TurnId::new(), 0);
    let json = serde_json::to_value(&first).unwrap();
    assert_eq!(json["context.built"]["model_context_window"], 131_072);
    assert_eq!(json["context.built"]["model_output_reservation"], 8_192);
    assert_eq!(json["context.built"]["model_window_source"], "catalog");
    assert_eq!(json["context.built"]["catalog_status"], "fresh");

    let call = turn
        .build_model_call(
            turn.render_candidates().unwrap(),
            &[],
            SnapshotInput::MaterializedInHistory,
            0,
            0,
        )
        .unwrap();
    let json = serde_json::to_value(call.to_event(TurnId::new(), 1)).unwrap();
    assert_eq!(json["context.built"]["model_input_limit"], 122_880);
    assert_eq!(json["context.built"]["model_limit_source"], "catalog");
    assert_eq!(json["context.built"]["fallback"], false);
}
