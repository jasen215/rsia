#![allow(dead_code, unused_imports)]
//! p38.0 §3.4: the three snapshot modes, `outbound_history`, and the
//! canonical `rsia.request/v1` content hash.

use rsia_core::context::{
    BudgetInput, BuiltContext, ContextBudget, ContextBudgetError, HistoryEntry, MESSAGE_OVERHEAD,
    build_budgeted_context, estimate_tokens,
};
use rsia_extension::{
    BudgetClass, ContextRequest, Segment, SegmentKind, SnapshotInput, ToolId, ToolSource, ToolSpec,
};
use rsia_protocol::{
    ContentBlock, ContextForm, MessageId, MessageRole, MessageSource, PresetId, SessionId,
    SessionMessage, Timestamp, TurnId, WorkspaceId,
};

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn request() -> ContextRequest {
    ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        0,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/tmp",
    )
}

fn seg(kind: SegmentKind, source: &str, content: &str) -> Segment {
    Segment::new(kind, source, content, 0, BudgetClass::Fixed, false)
}

fn system_segments() -> Vec<Segment> {
    vec![
        seg(SegmentKind::SafetyPreamble, "s", "safe"),
        seg(SegmentKind::BasePrompt, "b", "base prompt"),
    ]
}

fn snapshot_segments() -> Vec<Segment> {
    let mut segments = system_segments();
    segments.push(seg(SegmentKind::UserMemory, "memory", "remember this"));
    segments
}

fn message(role: MessageRole, form: Option<ContextForm>, text: &str) -> SessionMessage {
    SessionMessage::new(
        MessageId::new(),
        role,
        vec![ContentBlock::Text {
            text: text.to_string(),
        }],
        MessageSource {
            producer: "agent".into(),
            form,
        },
        None,
        false,
        Timestamp::from_millis(1_793_232_000_000),
    )
    .expect("a text message without a tool call id is legal")
}

fn history() -> Vec<HistoryEntry> {
    vec![
        HistoryEntry {
            seq: 1,
            message: message(MessageRole::User, None, "first"),
        },
        HistoryEntry {
            seq: 2,
            message: message(MessageRole::Assistant, None, "second"),
        },
    ]
}

fn history_with_snapshot() -> Vec<HistoryEntry> {
    let mut entries = history();
    entries.push(HistoryEntry {
        seq: 3,
        message: message(
            MessageRole::User,
            Some(ContextForm::Snapshot),
            "materialized snapshot",
        ),
    });
    entries
}

fn tool(id: &str, schema: serde_json::Value) -> ToolSpec {
    ToolSpec::new(
        ToolId::new(id).expect("valid tool id"),
        format!("{id}_name"),
        format!("{id} description"),
        schema,
        ToolSource::Builtin,
    )
}

fn tools() -> Vec<ToolSpec> {
    vec![
        tool(
            "fs.write",
            serde_json::json!({"type": "object", "properties": {"b": 2, "a": 1}}),
        ),
        tool("fs.read", serde_json::json!({"type": "object"})),
    ]
}

fn build_with(
    req: ContextRequest,
    segments: Vec<Segment>,
    history: &[HistoryEntry],
    tools: &[ToolSpec],
) -> Result<BuiltContext, ContextBudgetError> {
    let tool_table_json = serde_json::to_string(tools).expect("a tool list serializes");
    build_budgeted_context(BudgetInput {
        request: &req,
        segments,
        deduped: Vec::new(),
        history,
        history_policy: rsia_core::context::HistoryPolicy::AppendOnly,
        history_pin: None,
        tools,
        tool_table_json: &tool_table_json,
        tool_count: tools.len(),
        budget: ContextBudget::default(),
        context_window: 8192,
        call_input_limit: 6144,
        model_max_output_tokens: 2048,
        reserved_output_tokens: 2048,
        system_prompt_hash: "",
        truncated_total_prior: 0,
    })
}

fn build(
    req: ContextRequest,
    segments: Vec<Segment>,
    history: &[HistoryEntry],
) -> Result<BuiltContext, ContextBudgetError> {
    build_with(req, segments, history, &tools())
}

fn sha256_hex(text: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(text.as_bytes());
    let mut hex = String::new();
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn snapshot_segment_count(built: &BuiltContext) -> usize {
    built
        .segments
        .iter()
        .filter(|segment| segment.channel == rsia_extension::SegmentChannel::Snapshot)
        .count()
}

#[test]
fn the_default_snapshot_mode_is_inline_and_byte_identical_to_explicit_inline() {
    let implicit = build(request(), snapshot_segments(), &history()).unwrap();
    let explicit = build(
        request().with_snapshot(SnapshotInput::Inline),
        snapshot_segments(),
        &history(),
    )
    .unwrap();
    assert_eq!(implicit.segments, explicit.segments);
    assert_eq!(implicit.segment_tokens, explicit.segment_tokens);
    assert_eq!(implicit.tokens_estimated, explicit.tokens_estimated);
    assert_eq!(implicit.snapshot_hash, explicit.snapshot_hash);
    assert_eq!(implicit.content_hash, explicit.content_hash);
    assert!(snapshot_segment_count(&implicit) > 0);
}

#[test]
fn inline_with_no_snapshot_content_has_no_snapshot_hash() {
    let built = build(request(), system_segments(), &history()).unwrap();
    assert_eq!(built.snapshot_hash, None);
}

#[test]
fn materialized_in_history_renders_no_snapshot_channel() {
    let inline = build(request(), snapshot_segments(), &history()).unwrap();
    let materialized = build(
        request().with_snapshot(SnapshotInput::MaterializedInHistory),
        snapshot_segments(),
        &history(),
    )
    .unwrap();
    assert!(snapshot_segment_count(&inline) > 0);
    assert_eq!(snapshot_segment_count(&materialized), 0);
    assert!(materialized.tokens_estimated < inline.tokens_estimated);
    assert_eq!(materialized.snapshot_hash, None);
    assert_eq!(materialized.outbound_history.len(), history().len());
}

#[test]
fn materialized_in_history_hashes_the_last_snapshot_message() {
    let built = build(
        request().with_snapshot(SnapshotInput::MaterializedInHistory),
        snapshot_segments(),
        &history_with_snapshot(),
    )
    .unwrap();
    assert_eq!(
        built.snapshot_hash,
        Some(sha256_hex("materialized snapshot"))
    );
    assert_eq!(built.outbound_history.len(), history_with_snapshot().len());
}

#[test]
fn a_candidate_is_counted_once_and_excluded_from_outbound_history() {
    let base = build(
        request().with_snapshot(SnapshotInput::MaterializedInHistory),
        snapshot_segments(),
        &history(),
    )
    .unwrap();
    let candidate = build(
        request().with_snapshot(SnapshotInput::Candidate {
            text: "hello".into(),
            message_id: MessageId::new(),
        }),
        snapshot_segments(),
        &history(),
    )
    .unwrap();
    assert_eq!(snapshot_segment_count(&candidate), 0);
    assert_eq!(
        candidate.tokens_estimated,
        base.tokens_estimated + MESSAGE_OVERHEAD + estimate_tokens("hello")
    );
    assert_eq!(candidate.snapshot_hash, Some(sha256_hex("hello")));
    assert_eq!(candidate.outbound_history.len(), history().len());
    assert_ne!(candidate.content_hash, base.content_hash);
}

#[test]
fn an_empty_candidate_is_invalid_config() {
    let error = build(
        request().with_snapshot(SnapshotInput::Candidate {
            text: String::new(),
            message_id: MessageId::new(),
        }),
        system_segments(),
        &history(),
    )
    .unwrap_err();
    assert!(matches!(error, ContextBudgetError::ConfigInvalid { .. }));
}

#[test]
fn the_content_hash_is_stable_and_sensitive_to_history_and_tools() {
    let first = build(request(), system_segments(), &history()).unwrap();
    let second = build(request(), system_segments(), &history()).unwrap();
    assert_eq!(first.content_hash, second.content_hash);
    assert_ne!(first.content_hash, EMPTY_SHA256);

    let mut changed_history = history();
    changed_history[0].message = message(MessageRole::User, None, "first!");
    let changed = build(request(), system_segments(), &changed_history).unwrap();
    assert_ne!(first.content_hash, changed.content_hash);

    let mut changed_tools = tools();
    changed_tools[1] = tool("fs.read", serde_json::json!({"type": "object", "x": 1}));
    let changed = build_with(request(), system_segments(), &history(), &changed_tools).unwrap();
    assert_ne!(first.content_hash, changed.content_hash);

    let reordered = [tools()[1].clone(), tools()[0].clone()];
    let reordered = build_with(request(), system_segments(), &history(), &reordered).unwrap();
    assert_eq!(
        first.content_hash, reordered.content_hash,
        "tool order must not leak into the hash"
    );
}

#[test]
fn the_content_hash_matches_its_golden() {
    let built = build(request(), system_segments(), &history()).unwrap();
    assert_eq!(
        built.content_hash,
        "2b99dbeeac9730cf61cb245a2120180178f7dea85cfa333267b7c0c39d996af8"
    );
}
