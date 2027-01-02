#![allow(dead_code, unused_imports)]
//! The `GroupBacklog` snapshot segment (spec 110.2 §3.3).
//!
//! The backlog is context a group produced while the bot was not addressed. It
//! renders into its own Snapshot section, is the first Snapshot kind dropped,
//! and contributes nothing when there is no backlog.

use rsia_core::context::{
    BudgetInput, ContextBudget, GROUP_BACKLOG_HEADER, GROUP_BACKLOG_TOKEN_CAP,
    GroupBacklogContributor, HistoryPolicy, backlog_content_token_cap, build_budgeted_context,
    estimate_tokens, render_group_backlog,
};
use rsia_extension::{
    BacklogEntry, BudgetClass, ContextContributor, ContextRequest, Segment, SegmentKind,
};
use rsia_protocol::{PresetId, SessionId, TurnId, WorkspaceId};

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

fn seg(kind: SegmentKind, content: &str) -> Segment {
    Segment::new(kind, kind.as_str(), content, 0, BudgetClass::Fixed, true)
}

/// Builds the smallest snapshot context, so a kind's own cap decides whether
/// it survives.
fn build_kinds(sections: &[(SegmentKind, String)]) -> Vec<SegmentKind> {
    let req = ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        0,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/tmp",
    );
    let mut segments = vec![
        seg(SegmentKind::SafetyPreamble, "safe"),
        seg(SegmentKind::BasePrompt, "base"),
    ];
    for (kind, content) in sections {
        segments.push(seg(*kind, content));
    }
    let built = build_budgeted_context(BudgetInput {
        request: &req,
        segments,
        deduped: Vec::new(),
        history: &[],
        history_policy: HistoryPolicy::AppendOnly,
        history_pin: None,
        tool_table_json: "{}",
        tools: &[],
        tool_count: 0,
        budget: ContextBudget {
            total: Some(8_192),
            ..ContextBudget::default()
        },
        context_window: 8_192,
        call_input_limit: 6_144,
        model_max_output_tokens: 2_048,
        reserved_output_tokens: 2_048,
        system_prompt_hash: "",
        truncated_total_prior: 0,
    })
    .expect("the context builds");
    built.segments.iter().map(|segment| segment.kind).collect()
}

/// One entry whose rendered backlog is exactly `target` tokens.
fn entry_with_render_tokens(target: usize) -> BacklogEntry {
    let mut entry = BacklogEntry {
        sender: "a".into(),
        text: String::new(),
    };
    let rendered = |entry: &BacklogEntry| {
        let entries = std::slice::from_ref(entry);
        estimate_tokens(&render_group_backlog(entries))
    };
    while rendered(&entry) < target {
        entry.text.push('x');
    }
    if rendered(&entry) > target {
        entry.text.pop();
    }
    let current = rendered(&entry);
    assert!(current <= target);
    entry.text.push_str(&"z".repeat(target - current));
    assert_eq!(rendered(&entry), target);
    entry
}

#[test]
fn backlog_is_rendered_as_a_snapshot_section() {
    let req = request().with_group_backlog(vec![
        BacklogEntry {
            sender: "Alice".into(),
            text: "morning".into(),
        },
        BacklogEntry {
            sender: "Bob".into(),
            text: "release delayed to the afternoon".into(),
        },
    ]);

    let segments = GroupBacklogContributor
        .contribute(&req)
        .expect("the contributor answers");

    assert_eq!(segments.len(), 1);
    let segment = &segments[0];
    assert_eq!(segment.kind, SegmentKind::GroupBacklog);
    assert_eq!(segment.source, "channel.backlog");
    assert_eq!(segment.budget_class, BudgetClass::Compressible);
    assert!(!segment.compressible);
    assert_eq!(
        segment.content,
        format!("{GROUP_BACKLOG_HEADER}\nAlice: morning\nBob: release delayed to the afternoon")
    );
}

#[test]
fn an_empty_backlog_contributes_no_segment() {
    let segments = GroupBacklogContributor
        .contribute(&request())
        .expect("the contributor answers");
    assert!(segments.is_empty());
}

#[test]
fn a_backlog_frozen_at_the_content_cap_survives_the_builder() {
    let cap = backlog_content_token_cap();
    assert!(cap < GROUP_BACKLOG_TOKEN_CAP);

    let entry = entry_with_render_tokens(cap);
    let content = render_group_backlog(std::slice::from_ref(&entry));
    assert_eq!(estimate_tokens(&content), cap);

    let kinds = build_kinds(&[(SegmentKind::GroupBacklog, content)]);
    assert!(
        kinds.contains(&SegmentKind::GroupBacklog),
        "a backlog at the content share survives: {kinds:?}"
    );
}

#[test]
fn an_over_cap_backlog_is_dropped_whole_by_the_builder() {
    let cap = backlog_content_token_cap();
    let entry = entry_with_render_tokens(cap + 64);
    let content = render_group_backlog(std::slice::from_ref(&entry));

    let kinds = build_kinds(&[(SegmentKind::GroupBacklog, content)]);
    assert!(
        !kinds.contains(&SegmentKind::GroupBacklog),
        "the builder drops an over-cap section instead of splitting it: {kinds:?}"
    );
}

#[test]
fn a_tight_snapshot_drops_the_backlog_before_lower_value_kinds() {
    let backlog = render_group_backlog(std::slice::from_ref(&entry_with_render_tokens(1_600)));
    let kinds = build_kinds(&[
        (SegmentKind::RuntimeContext, "r".repeat(400)),
        (SegmentKind::UserMemory, "u".repeat(400)),
        (SegmentKind::GroupBacklog, backlog),
    ]);

    assert!(!kinds.contains(&SegmentKind::GroupBacklog));
    assert!(kinds.contains(&SegmentKind::UserMemory));
    assert!(kinds.contains(&SegmentKind::RuntimeContext));
}

#[test]
fn a_budget_that_fits_only_the_runtime_drops_user_memory_and_the_backlog() {
    let backlog = render_group_backlog(std::slice::from_ref(&entry_with_render_tokens(100)));
    let kinds = build_kinds(&[
        (SegmentKind::RuntimeContext, "r".repeat(400)),
        (SegmentKind::UserMemory, "u".repeat(4_000)),
        (SegmentKind::GroupBacklog, backlog),
    ]);

    assert!(kinds.contains(&SegmentKind::RuntimeContext));
    assert!(!kinds.contains(&SegmentKind::UserMemory));
    assert!(!kinds.contains(&SegmentKind::GroupBacklog));
}
