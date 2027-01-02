//! Notification-to-delta mapping (spec 60.0 §6).

use crate::support;

use rsia_protocol::{NotificationEnvelope, Timestamp, ToolCallId, TurnId};
use rsia_ui_model::{
    ApplyReport, InteractionTone, Mapper, NoticeLevel, ToolStatus, UiBlock, UiNode, UiNodeId,
    UiNodeKind,
};
use serde_json::json;
use support::{CALL, MSG, TURN, TURN2, empty_page, node_text, session_envelope, stream_envelope};

#[test]
fn three_message_deltas_produce_one_node_and_a_rising_revision() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    for (revision, offset, text) in [(1, 0, "hel"), (2, 3, "lo"), (3, 5, "!")] {
        let env = session_envelope(
            "message.delta",
            1,
            2,
            json!({
                "turn_id": TURN,
                "message_id": MSG,
                "revision": revision,
                "offset": offset,
                "text": text
            }),
        );
        assert_eq!(mapper.apply(&mut page, &env), ApplyReport::Applied);
    }
    assert_eq!(page.nodes.len(), 1);
    assert_eq!(node_text(&page.nodes[0]), "hello!");
    assert_eq!(page.nodes[0].revision, 3);
}

#[test]
fn a_non_contiguous_delta_is_ignored_until_the_gap_is_filled() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let first = session_envelope(
        "message.delta",
        1,
        2,
        json!({
            "turn_id": TURN,
            "message_id": MSG,
            "revision": 1,
            "offset": 0,
            "text": "hel"
        }),
    );
    assert_eq!(mapper.apply(&mut page, &first), ApplyReport::Applied);

    let gap = session_envelope(
        "message.delta",
        2,
        3,
        json!({
            "turn_id": TURN,
            "message_id": MSG,
            "revision": 2,
            "offset": 5,
            "text": "lo"
        }),
    );
    assert_eq!(mapper.apply(&mut page, &gap), ApplyReport::Ignored);
    assert_eq!(node_text(&page.nodes[0]), "hel");

    let filled = session_envelope(
        "message.delta",
        3,
        4,
        json!({
            "turn_id": TURN,
            "message_id": MSG,
            "revision": 2,
            "offset": 3,
            "text": "lo"
        }),
    );
    assert_eq!(mapper.apply(&mut page, &filled), ApplyReport::Applied);
    assert_eq!(node_text(&page.nodes[0]), "hello");
}

#[test]
fn a_suffix_only_first_delta_requires_a_page_and_changes_nothing() {
    let mut page = empty_page();
    page.last_seq = 3;
    let before = page.clone();
    let mut mapper = Mapper::new();
    let suffix = session_envelope(
        "message.delta",
        1,
        4,
        json!({
            "turn_id": TURN,
            "message_id": MSG,
            "revision": 2,
            "offset": 5,
            "text": "lo"
        }),
    );
    assert_eq!(mapper.apply(&mut page, &suffix), ApplyReport::NeedsPage);
    assert_eq!(page, before);
}

#[test]
fn message_created_adopts_the_persisted_seq_without_the_completion_frame() {
    let mut page = empty_page();
    page.last_seq = 4;
    let mut mapper = Mapper::new();
    let delta = stream_envelope(
        "message.delta",
        1,
        json!({
            "turn_id": TURN,
            "message_id": MSG,
            "revision": 1,
            "offset": 0,
            "text": "hi"
        }),
    );
    assert_eq!(mapper.apply(&mut page, &delta), ApplyReport::Applied);
    assert_eq!(page.nodes[0].seq, 4);

    let completed = session_envelope(
        "message.completed",
        2,
        7,
        json!({"turn_id": TURN, "message_id": MSG}),
    );
    assert_eq!(mapper.apply(&mut page, &completed), ApplyReport::Applied);
    assert_eq!(page.nodes[0].seq, 4, "completion never rewrites the seq");

    let created = session_envelope(
        "message.created",
        3,
        7,
        json!({
            "message_id": MSG,
            "role": "assistant",
            "content": [{"type": "text", "text": "hi"}],
            "producer": "kernel:model"
        }),
    );
    assert_eq!(mapper.apply(&mut page, &created), ApplyReport::Applied);
    assert_eq!(page.nodes[0].seq, 7, "the persisted message owns the seq");
    assert!(page.last_seq >= 7);
}

#[test]
fn a_complete_todo_notification_avoids_the_page_query() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let env = session_envelope(
        "todo.updated",
        1,
        5,
        json!({
            "version": 2,
            "fingerprint": "f",
            "item_count": 1,
            "todos": [{"content": "Write tests", "status": "in_progress"}]
        }),
    );
    assert_eq!(mapper.apply(&mut page, &env), ApplyReport::Applied);
    assert_eq!(page.facts.todo.unwrap().items[0].content, "Write tests");
}

#[test]
fn a_partial_todo_notification_requires_a_page() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let env = session_envelope(
        "todo.updated",
        1,
        5,
        json!({
            "version": 2,
            "fingerprint": "f",
            "item_count": 3,
            "todos": [{"content": "one", "status": "pending"}]
        }),
    );
    assert_eq!(mapper.apply(&mut page, &env), ApplyReport::NeedsPage);
    assert!(page.facts.todo.is_none());
}

#[test]
fn todo_updated_without_todos_requires_a_page() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let env = session_envelope(
        "todo.updated",
        1,
        5,
        json!({"version": 2, "fingerprint": "f", "item_count": 1}),
    );
    assert_eq!(mapper.apply(&mut page, &env), ApplyReport::NeedsPage);
    assert!(page.facts.todo.is_none());
    assert_eq!(page.last_seq, 0);
}

#[test]
fn five_unknown_events_emit_one_notice() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    for seq in 1..=5 {
        let env = session_envelope("future.thing", 1, seq, json!({}));
        assert_eq!(mapper.apply(&mut page, &env), ApplyReport::Unknown);
    }
    assert_eq!(page.nodes.len(), 1);
    assert!(matches!(
        page.nodes[0].kind,
        UiNodeKind::Notice {
            level: NoticeLevel::Info,
            ..
        }
    ));
    assert_eq!(page.last_seq, 0);
}

#[test]
fn a_known_method_resets_the_unknown_streak() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    for seq in 1..=5 {
        mapper.apply(
            &mut page,
            &session_envelope("future.thing", seq, seq, json!({})),
        );
    }
    mapper.apply(
        &mut page,
        &session_envelope("turn.started", 6, 6, json!({"turn_id": TURN})),
    );
    for seq in 7..=11 {
        mapper.apply(
            &mut page,
            &session_envelope("future.thing", seq, seq, json!({})),
        );
    }
    let notices = page
        .nodes
        .iter()
        .filter(|node| matches!(node.kind, UiNodeKind::Notice { .. }))
        .count();
    assert_eq!(notices, 2);
}

#[test]
fn approval_and_turn_events_patch_facts_without_nodes() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let started = session_envelope("turn.started", 1, 1, json!({"turn_id": TURN}));
    mapper.apply(&mut page, &started);
    assert_eq!(
        page.facts.active_turn,
        Some(TurnId::parse(TURN).expect("fixture turn id"))
    );

    let requested = session_envelope(
        "approval.requested",
        1,
        2,
        json!({
            "approval_id": "a",
            "kind": "tool",
            "tool_id": "shell",
            "turn_id": TURN,
            "summary": "run rm",
            "deadline": 0,
            "can_remember": true
        }),
    );
    mapper.apply(&mut page, &requested);
    let pending = page.facts.pending_interaction.clone().unwrap();
    assert_eq!(pending.id, "a");
    assert_eq!(pending.title, "shell");
    assert_eq!(pending.detail, "run rm");
    assert_eq!(pending.options.len(), 3);
    let ids: Vec<&str> = pending
        .options
        .iter()
        .map(|option| option.id.as_str())
        .collect();
    assert_eq!(ids, ["allow_once", "always_allow", "deny"]);
    let tones: Vec<Option<InteractionTone>> =
        pending.options.iter().map(|option| option.tone).collect();
    assert_eq!(tones, [None, None, Some(InteractionTone::Danger)]);

    let decided = session_envelope(
        "approval.decided",
        1,
        3,
        json!({"approval_id": "a", "decision": "allow", "decided_by": "user"}),
    );
    mapper.apply(&mut page, &decided);
    assert!(page.facts.pending_interaction.is_none());
    assert!(page.nodes.is_empty());
}

#[test]
fn an_approval_without_a_tool_id_falls_back_to_its_kind() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let requested = session_envelope(
        "approval.requested",
        1,
        2,
        json!({
            "approval_id": "a",
            "kind": "tool",
            "turn_id": TURN,
            "summary": "run rm",
            "deadline": 0
        }),
    );
    mapper.apply(&mut page, &requested);
    let pending = page.facts.pending_interaction.clone().unwrap();
    assert_eq!(pending.title, "tool");
}

#[test]
fn a_live_approval_without_can_remember_omits_the_project_option() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let requested = session_envelope(
        "approval.requested",
        1,
        2,
        json!({
            "approval_id": "a",
            "kind": "tool",
            "tool_id": "shell",
            "turn_id": TURN,
            "summary": "run rm",
            "deadline": 0,
            "suggestions": [{
                "scope": "project",
                "matcher": {"type": "command_prefix", "argv": ["rm"]},
                "summary": "always allow rm (this project)"
            }]
        }),
    );
    mapper.apply(&mut page, &requested);
    let pending = page.facts.pending_interaction.clone().unwrap();
    let ids: Vec<&str> = pending
        .options
        .iter()
        .map(|option| option.id.as_str())
        .collect();
    assert_eq!(ids, ["allow_once", "deny"], "`a` is not offered");
    assert_eq!(pending.can_remember, None);
    assert_eq!(pending.suggestions.len(), 1);
    assert_eq!(
        pending.suggestions[0].summary,
        "always allow rm (this project)"
    );
}

#[test]
fn a_live_approval_with_can_remember_false_omits_the_project_option() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let requested = session_envelope(
        "approval.requested",
        1,
        2,
        json!({
            "approval_id": "a",
            "kind": "tool",
            "tool_id": "shell",
            "turn_id": TURN,
            "summary": "run rm",
            "deadline": 0,
            "can_remember": false,
            "suggestions": [{
                "scope": "project",
                "matcher": {"type": "command_prefix", "argv": ["rm"]},
                "summary": "always allow rm (this project)"
            }]
        }),
    );
    mapper.apply(&mut page, &requested);
    let pending = page.facts.pending_interaction.clone().unwrap();
    let ids: Vec<&str> = pending
        .options
        .iter()
        .map(|option| option.id.as_str())
        .collect();
    assert_eq!(ids, ["allow_once", "deny"], "`a` is not offered");
    assert_eq!(pending.can_remember, Some(false));
}

#[test]
fn a_live_approval_with_an_undecodable_suggestion_keeps_the_fallback_label() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let requested = session_envelope(
        "approval.requested",
        1,
        2,
        json!({
            "approval_id": "a",
            "kind": "tool",
            "tool_id": "shell",
            "turn_id": TURN,
            "summary": "run rm",
            "deadline": 0,
            "can_remember": true,
            "suggestions": "not-an-array"
        }),
    );
    mapper.apply(&mut page, &requested);
    let pending = page.facts.pending_interaction.clone().unwrap();
    let project = pending
        .options
        .iter()
        .find(|option| option.id == "always_allow")
        .expect("the project option exists");
    assert_eq!(project.label, "Always allow");
    assert_eq!(pending.can_remember, Some(true));
}

#[test]
fn a_live_approval_with_can_remember_session_offers_the_session_option() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let requested = session_envelope(
        "approval.requested",
        1,
        2,
        json!({
            "approval_id": "a",
            "kind": "tool",
            "tool_id": "shell",
            "turn_id": TURN,
            "summary": "run cargo test",
            "deadline": 0,
            "can_remember": true,
            "can_remember_session": true,
            "suggestions": [{
                "scope": "project",
                "matcher": {"type": "command_prefix", "argv": ["cargo", "test"]},
                "summary": "always allow cargo test (this project)"
            }]
        }),
    );
    mapper.apply(&mut page, &requested);
    let pending = page.facts.pending_interaction.clone().unwrap();
    assert_eq!(pending.can_remember_session, Some(true));
    let ids: Vec<&str> = pending
        .options
        .iter()
        .map(|option| option.id.as_str())
        .collect();
    assert_eq!(ids, ["allow_once", "always_allow", "allow_session", "deny"]);
    let session = pending
        .options
        .iter()
        .find(|option| option.id == "allow_session")
        .expect("the session option exists");
    assert_eq!(session.label, "always allow cargo test (this project)");
}

/// A card with no suggestion and a session choice names what the choice
/// remembers instead of copying the "Always allow" fallback (spec 302 §2.1
/// item 8).
#[test]
fn a_no_suggestion_live_approval_labels_the_session_choice() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let requested = session_envelope(
        "approval.requested",
        1,
        2,
        json!({
            "approval_id": "a",
            "kind": "tool",
            "tool_id": "shell",
            "turn_id": TURN,
            "summary": "gh api repos/foo/bar",
            "deadline": 0,
            "can_remember": false,
            "can_remember_session": true,
            "suggestions": []
        }),
    );
    mapper.apply(&mut page, &requested);
    let pending = page.facts.pending_interaction.clone().unwrap();
    let ids: Vec<&str> = pending
        .options
        .iter()
        .map(|option| option.id.as_str())
        .collect();
    assert_eq!(ids, ["allow_once", "allow_session", "deny"]);
    let session = pending
        .options
        .iter()
        .find(|option| option.id == "allow_session")
        .expect("the session option exists");
    assert_eq!(session.label, "Allow for this session");
}

#[test]
fn a_live_approval_without_can_remember_session_omits_the_session_option() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let requested = session_envelope(
        "approval.requested",
        1,
        2,
        json!({
            "approval_id": "a",
            "kind": "tool",
            "tool_id": "shell",
            "turn_id": TURN,
            "summary": "run rm",
            "deadline": 0,
            "can_remember": true,
            "suggestions": [{
                "scope": "project",
                "matcher": {"type": "command_prefix", "argv": ["rm"]},
                "summary": "always allow rm (this project)"
            }]
        }),
    );
    mapper.apply(&mut page, &requested);
    let pending = page.facts.pending_interaction.clone().unwrap();
    assert_eq!(pending.can_remember_session, None);
    assert!(
        pending
            .options
            .iter()
            .all(|option| option.id != "allow_session"),
        "no session option without the flag"
    );
}

#[test]
fn a_live_approval_uses_the_suggestion_summary_as_the_project_label() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let requested = session_envelope(
        "approval.requested",
        1,
        2,
        json!({
            "approval_id": "a",
            "kind": "tool",
            "tool_id": "shell",
            "turn_id": TURN,
            "summary": "run cargo test",
            "deadline": 0,
            "can_remember": true,
            "suggestions": [{
                "scope": "project",
                "matcher": {"type": "command_prefix", "argv": ["cargo", "test"]},
                "summary": "always allow cargo test (this project)"
            }]
        }),
    );
    mapper.apply(&mut page, &requested);
    let pending = page.facts.pending_interaction.clone().unwrap();
    let project = pending
        .options
        .iter()
        .find(|option| option.id == "always_allow")
        .expect("the project option exists");
    assert_eq!(project.label, "always allow cargo test (this project)");
    assert_eq!(pending.can_remember, Some(true));
}

#[test]
fn tool_call_then_result_updates_the_same_node() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let call = session_envelope(
        "tool.call",
        10,
        2,
        json!({
            "turn_id": TURN,
            "tool_call_id": CALL,
            "tool_id": "bash",
            "args_preview": "ls -la"
        }),
    );
    assert_eq!(mapper.apply(&mut page, &call), ApplyReport::Applied);
    assert_eq!(page.nodes.len(), 1);
    match &page.nodes[0].kind {
        UiNodeKind::ToolCall {
            tool,
            args_summary,
            status,
            ..
        } => {
            assert_eq!(tool, "bash");
            assert_eq!(args_summary, "ls -la");
            assert_eq!(*status, ToolStatus::Running);
        }
        other => panic!("expected a tool call node, got {other:?}"),
    }

    let result = session_envelope(
        "tool.result",
        11,
        3,
        json!({
            "turn_id": TURN,
            "tool_call_id": CALL,
            "status": "ok",
            "result_summary": "total 0",
            "truncated": true
        }),
    );
    assert_eq!(mapper.apply(&mut page, &result), ApplyReport::Applied);
    assert_eq!(page.nodes.len(), 1);
    match &page.nodes[0].kind {
        UiNodeKind::ToolCall {
            args_summary,
            status,
            result_summary,
            truncated,
            ..
        } => {
            assert_eq!(args_summary, "ls -la");
            assert_eq!(*status, ToolStatus::Ok);
            assert_eq!(result_summary, "total 0");
            assert!(*truncated);
        }
        other => panic!("expected a tool call node, got {other:?}"),
    }
    assert_eq!(page.nodes[0].revision, 2);
}

#[test]
fn a_tool_result_never_downgrades_a_failure_to_ok() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            10,
            2,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "bash",
                "args_preview": "false"
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            11,
            3,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "failed",
                "result_summary": "boom",
                "truncated": false
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            12,
            4,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "ok",
                "result_summary": "late",
                "truncated": false
            }),
        ),
    );
    match &page.nodes[0].kind {
        UiNodeKind::ToolCall {
            status,
            result_summary,
            truncated,
            ..
        } => {
            assert_eq!(*status, ToolStatus::Failed);
            assert_eq!(result_summary, "boom");
            assert!(!*truncated);
        }
        other => panic!("expected a tool call node, got {other:?}"),
    }
}

#[test]
fn the_real_error_and_ok_status_vocabulary_maps_to_tool_status() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            10,
            2,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "bash",
                "args_preview": "run"
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            11,
            3,
            json!({"turn_id": TURN, "tool_call_id": CALL, "status": "error"}),
        ),
    );
    match &page.nodes[0].kind {
        UiNodeKind::ToolCall { status, .. } => assert_eq!(*status, ToolStatus::Failed),
        other => panic!("expected a tool call node, got {other:?}"),
    }
}

#[test]
fn turn_finished_clears_the_turn_and_patches_usage() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope("turn.started", 1, 1, json!({"turn_id": TURN})),
    );
    let finished = session_envelope(
        "turn.finished",
        2,
        2,
        json!({
            "turn_id": TURN,
            "reason": "completed",
            "usage": {
                "budget": {
                    "tokens_in": 10,
                    "tokens_out": 5,
                    "wall_time_ms": 20,
                    "tool_calls": 1,
                    "network_bytes": 0,
                    "sandbox_fuel": 0,
                    "sandbox_memory_bytes": 0,
                    "cost_micros": 7
                },
                "cache_read_tokens": 2,
                "cache_write_tokens": 1,
                "estimated": false
            }
        }),
    );
    assert_eq!(mapper.apply(&mut page, &finished), ApplyReport::Applied);
    assert!(page.facts.active_turn.is_none());
    let usage = page.facts.usage.expect("usage is patched");
    assert_eq!(usage.context_tokens, None);
    assert_eq!(usage.context_window, None);
    assert_eq!(usage.output_tokens, Some(5));
    assert_eq!(usage.cached_tokens, Some(2));
    assert_eq!(usage.cost_micros, Some(7));
    let cache = usage.cache.expect("the turn cache is recorded");
    assert!(cache.session.is_none());
    let turn = cache.turn.expect("this turn reported cache usage");
    assert_eq!(turn.read_tokens, 2);
    assert_eq!(turn.write_tokens, Some(1));
    assert_eq!(turn.prompt_tokens, 10);
    assert!(page.nodes.is_empty());
}

#[test]
fn a_zero_cost_and_null_usage_leave_the_cost_unknown() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "turn.finished",
            2,
            2,
            json!({
                "turn_id": TURN,
                "reason": "completed",
                "usage": {
                    "budget": {
                        "tokens_in": 3,
                        "tokens_out": 4,
                        "wall_time_ms": 1,
                        "tool_calls": 0,
                        "network_bytes": 0,
                        "sandbox_fuel": 0,
                        "sandbox_memory_bytes": 0,
                        "cost_micros": 0
                    },
                    "cache_read_tokens": 0,
                    "cache_write_tokens": 0,
                    "estimated": true
                }
            }),
        ),
    );
    let usage = page.facts.usage.clone().expect("usage is patched");
    assert_eq!(usage.output_tokens, Some(4));
    assert_eq!(usage.cached_tokens, Some(0));
    assert_eq!(usage.cost_micros, None);

    mapper.apply(
        &mut page,
        &session_envelope(
            "turn.finished",
            3,
            3,
            json!({"turn_id": TURN, "reason": "failed", "usage": null}),
        ),
    );
    assert_eq!(page.facts.usage, Some(usage));
}

#[test]
fn a_turn_finished_without_usage_clears_only_the_turn_cache() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let session =
        rsia_ui_model::CacheCountsView::new(Some(2_400), Some(300), 2_600).expect("valid session");
    let turn = rsia_ui_model::CacheCountsView::new(Some(1_200), None, 1_250).expect("valid turn");
    page.facts.usage = Some(rsia_ui_model::UsageView {
        output_tokens: Some(5),
        cache: Some(rsia_ui_model::CacheUsageView {
            session: Some(session),
            turn: Some(turn),
        }),
        ..rsia_ui_model::UsageView::default()
    });
    let finished = session_envelope(
        "turn.finished",
        2,
        2,
        json!({"turn_id": TURN, "reason": "cancelled", "usage": null}),
    );
    assert_eq!(mapper.apply(&mut page, &finished), ApplyReport::Applied);
    let usage = page.facts.usage.expect("usage is preserved");
    assert_eq!(usage.output_tokens, Some(5));
    let cache = usage.cache.expect("the session scope is preserved");
    assert_eq!(cache.session.expect("session scope").read_tokens, 2_400);
    assert!(cache.turn.is_none());
}

#[test]
fn session_warning_appends_a_warning_notice() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let env = session_envelope(
        "session.warning",
        3,
        4,
        json!({"code": "usage", "message": "near limit"}),
    );
    assert_eq!(mapper.apply(&mut page, &env), ApplyReport::Applied);
    assert_eq!(page.nodes.len(), 1);
    assert!(matches!(
        &page.nodes[0].kind,
        UiNodeKind::Notice {
            level: NoticeLevel::Warning,
            text,
        } if text == "near limit"
    ));
}

#[test]
fn message_completed_stops_streaming() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "message.delta",
            1,
            2,
            json!({
                "turn_id": TURN,
                "message_id": MSG,
                "revision": 1,
                "offset": 0,
                "text": "done"
            }),
        ),
    );
    page.facts.usage = Some(rsia_ui_model::UsageView::default());
    let completed = session_envelope(
        "message.completed",
        2,
        3,
        json!({"turn_id": TURN, "message_id": MSG, "context_tokens": 4321}),
    );
    assert_eq!(mapper.apply(&mut page, &completed), ApplyReport::Applied);
    assert_eq!(
        page.facts
            .usage
            .as_ref()
            .and_then(|usage| usage.context_tokens),
        Some(4321)
    );
    assert_eq!(page.nodes.len(), 1);
    match &page.nodes[0].kind {
        UiNodeKind::AssistantMessage {
            streaming, error, ..
        } => {
            assert!(!streaming);
            assert!(error.is_none());
        }
        other => panic!("expected an assistant message node, got {other:?}"),
    }
    assert_eq!(page.nodes[0].revision, 2);
    assert_eq!(node_text(&page.nodes[0]), "done");
}

#[test]
fn applied_envelopes_advance_the_watermark_but_needs_page_does_not() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let delta = session_envelope(
        "message.delta",
        1,
        5,
        json!({
            "turn_id": TURN,
            "message_id": MSG,
            "revision": 1,
            "offset": 0,
            "text": "x"
        }),
    );
    mapper.apply(&mut page, &delta);
    assert_eq!(page.last_seq, 5);

    let partial = session_envelope(
        "todo.updated",
        2,
        9,
        json!({
            "version": 2,
            "fingerprint": "f",
            "item_count": 3,
            "todos": [{"content": "one", "status": "pending"}]
        }),
    );
    mapper.apply(&mut page, &partial);
    assert_eq!(page.last_seq, 5);
}

fn assistant_page_node(blocks: Vec<UiBlock>, revision: u32) -> UiNode {
    UiNode {
        id: UiNodeId(format!("message:{MSG}")),
        seq: 1,
        turn_id: Some(TurnId::parse(TURN).expect("fixture turn id")),
        created_at: Timestamp::from_millis(0),
        revision,
        kind: UiNodeKind::AssistantMessage {
            blocks,
            streaming: true,
            error: None,
        },
    }
}

fn tool_page_node() -> UiNode {
    UiNode {
        id: UiNodeId(format!("call:{CALL}")),
        seq: 2,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::ToolCall {
            call_id: ToolCallId::parse(CALL).expect("fixture tool call id"),
            parent_call_id: None,
            tool: "bash".to_string(),
            args_summary: "echo fixture".to_string(),
            status: ToolStatus::Running,
            elapsed_ms: None,
            result_summary: String::new(),
            truncated: false,
            receipt: None,
        },
    }
}

#[test]
fn a_delta_updates_a_page_loaded_assistant_node_by_prefixed_id() {
    let mut page = empty_page();
    page.last_seq = 1;
    page.nodes
        .push(assistant_page_node(vec![UiBlock::Text("hel".into())], 1));
    let mut mapper = Mapper::new();
    let delta = session_envelope(
        "message.delta",
        1,
        2,
        json!({
            "turn_id": TURN,
            "message_id": MSG,
            "revision": 2,
            "offset": 3,
            "text": "lo"
        }),
    );
    assert_eq!(mapper.apply(&mut page, &delta), ApplyReport::Applied);
    assert_eq!(
        page.nodes.len(),
        1,
        "the page node must be updated in place"
    );
    assert_eq!(page.nodes[0].id.0, format!("message:{MSG}"));
    assert_eq!(page.nodes[0].revision, 2);
    assert_eq!(node_text(&page.nodes[0]), "hello");
}

#[test]
fn a_tool_result_updates_a_page_loaded_tool_node_by_prefixed_id() {
    let mut page = empty_page();
    page.last_seq = 2;
    page.nodes.push(tool_page_node());
    let mut mapper = Mapper::new();
    let result = session_envelope(
        "tool.result",
        1,
        3,
        json!({
            "tool_call_id": CALL,
            "status": "ok",
            "result_summary": "done"
        }),
    );
    assert_eq!(mapper.apply(&mut page, &result), ApplyReport::Applied);
    assert_eq!(
        page.nodes.len(),
        1,
        "the page node must be updated in place"
    );
    assert_eq!(page.nodes[0].id.0, format!("call:{CALL}"));
    assert_eq!(page.nodes[0].revision, 2);
}

#[test]
fn live_nodes_never_use_bare_ids() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "message.delta",
            1,
            2,
            json!({
                "turn_id": TURN,
                "message_id": MSG,
                "revision": 1,
                "offset": 0,
                "text": "hi"
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            2,
            3,
            json!({"tool_call_id": CALL, "tool_id": "bash"}),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope("session.warning", 3, 4, json!({"message": "careful"})),
    );

    assert_eq!(page.nodes.len(), 3);
    for node in &page.nodes {
        assert!(
            ["message:", "call:", "event:"]
                .iter()
                .any(|prefix| node.id.0.starts_with(prefix)),
            "node id {} must carry a projection prefix",
            node.id.0
        );
        assert_ne!(node.id.0, MSG);
        assert_ne!(node.id.0, CALL);
    }
}

#[test]
fn a_completion_for_an_unseen_message_is_ignored() {
    let mut page = empty_page();
    page.last_seq = 2;
    let mut mapper = Mapper::new();
    let completed = session_envelope(
        "message.completed",
        1,
        9,
        json!({"turn_id": TURN, "message_id": MSG}),
    );
    // The projection omits a tool-call-only assistant bubble, so an absent
    // node is expected and must not trigger a refetch loop.
    assert_eq!(mapper.apply(&mut page, &completed), ApplyReport::Ignored);
    assert!(page.nodes.is_empty(), "an ignored completion adds no node");
    assert_eq!(page.last_seq, 9);
}

#[test]
fn step_usage_is_the_difference_between_two_completions() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    assert_eq!(
        mapper.apply(&mut page, &completed(1, TURN, 300, 1200)),
        ApplyReport::Ignored
    );
    assert_eq!(page.facts.usage.as_ref().unwrap().step_output_tokens, None);

    assert_eq!(
        mapper.apply(&mut page, &completed(2, TURN, 900, 3400)),
        ApplyReport::Ignored
    );
    let usage = page.facts.usage.as_ref().unwrap();
    assert_eq!(usage.step_output_tokens, Some(600));
    assert_eq!(usage.step_wall_time_ms, Some(2200));
}

#[test]
fn a_step_on_a_visible_assistant_node_is_applied() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let created = session_envelope(
        "message.created",
        1,
        1,
        message_created_payload("assistant", json!({})),
    );
    assert_eq!(mapper.apply(&mut page, &created), ApplyReport::Applied);
    assert_eq!(
        mapper.apply(&mut page, &completed(2, TURN, 300, 1200)),
        ApplyReport::Applied
    );
    assert_eq!(
        mapper.apply(&mut page, &completed(3, TURN, 900, 3400)),
        ApplyReport::Applied
    );
    assert_eq!(
        page.facts.usage.as_ref().unwrap().step_output_tokens,
        Some(600)
    );
}

#[test]
fn a_stale_turn_finished_does_not_clear_a_live_step() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(&mut page, &completed(1, TURN2, 300, 1200));
    mapper.apply(&mut page, &completed(2, TURN2, 800, 3000));

    let stale = session_envelope(
        "turn.finished",
        3,
        10,
        json!({"turn_id": TURN, "usage": null}),
    );
    assert_eq!(mapper.apply(&mut page, &stale), ApplyReport::Applied);
    let usage = page.facts.usage.as_ref().unwrap();
    assert_eq!(usage.step_output_tokens, Some(500));
    assert_eq!(usage.step_wall_time_ms, Some(1800));
}

#[test]
fn a_step_without_a_completion_merges_into_the_next_difference() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(&mut page, &completed(1, TURN, 300, 1200));
    // Two model calls happened, but only the second produced a completion.
    mapper.apply(&mut page, &completed(2, TURN, 1100, 3400));
    let usage = page.facts.usage.as_ref().unwrap();
    assert_eq!(usage.step_output_tokens, Some(800));
    assert_eq!(usage.step_wall_time_ms, Some(2200));
}

#[test]
fn a_new_turn_or_a_rollback_rebuilds_the_baseline() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(&mut page, &completed(1, TURN, 900, 3400));

    mapper.apply(&mut page, &completed(2, TURN2, 300, 1200));
    assert_eq!(page.facts.usage.as_ref().unwrap().step_output_tokens, None);
    mapper.apply(&mut page, &completed(3, TURN2, 800, 3000));
    assert_eq!(
        page.facts.usage.as_ref().unwrap().step_output_tokens,
        Some(500)
    );
    assert_eq!(
        page.facts.usage.as_ref().unwrap().step_wall_time_ms,
        Some(1800)
    );

    mapper.apply(&mut page, &completed(4, TURN2, 100, 200));
    assert_eq!(page.facts.usage.as_ref().unwrap().step_output_tokens, None);
    mapper.apply(&mut page, &completed(5, TURN2, 300, 400));
    assert_eq!(
        page.facts.usage.as_ref().unwrap().step_output_tokens,
        Some(200)
    );
    assert_eq!(
        page.facts.usage.as_ref().unwrap().step_wall_time_ms,
        Some(200)
    );
}

#[test]
fn turn_finished_keeps_the_last_step_and_the_turn_total() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(&mut page, &completed(1, TURN, 300, 1200));
    mapper.apply(&mut page, &completed(2, TURN, 900, 3400));

    let finished = session_envelope(
        "turn.finished",
        3,
        10,
        json!({
            "turn_id": TURN,
            "usage": {
                "budget": {"tokens_out": 900, "wall_time_ms": 3400},
                "cache_read_tokens": 0,
                "cache_write_tokens": 0,
                "estimated": false
            }
        }),
    );
    assert_eq!(mapper.apply(&mut page, &finished), ApplyReport::Applied);
    let usage = page.facts.usage.as_ref().unwrap();
    assert_eq!(usage.step_output_tokens, Some(600));
    assert_eq!(usage.step_wall_time_ms, Some(2200));
    assert_eq!(usage.output_tokens, Some(900));

    // A new turn starts its own cumulative baseline at zero.
    mapper.apply(
        &mut page,
        &session_envelope("turn.started", 4, 11, json!({"turn_id": TURN2})),
    );
    mapper.apply(&mut page, &completed(5, TURN2, 1_000, 4_000));
    assert_eq!(
        page.facts.usage.as_ref().unwrap().step_output_tokens,
        Some(1_000)
    );
    mapper.apply(&mut page, &completed(6, TURN2, 1_500, 5_000));
    assert_eq!(
        page.facts.usage.as_ref().unwrap().step_output_tokens,
        Some(500)
    );
}

#[test]
fn the_first_completion_of_a_started_turn_settles_a_step() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope("turn.started", 1, 1, json!({"turn_id": TURN})),
    );
    mapper.apply(&mut page, &completed(2, TURN, 500, 1000));
    let usage = page.facts.usage.as_ref().unwrap();
    assert_eq!(usage.step_output_tokens, Some(500));
    assert_eq!(usage.step_wall_time_ms, Some(1000));
}

#[test]
fn a_replayed_turn_start_leaves_the_step_baseline_alone() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(&mut page, &completed(1, TURN, 500, 1_000));

    let started = session_envelope("turn.started", 2, 1, json!({ "turn_id": TURN }));
    assert_eq!(
        mapper.apply_with_replay(&mut page, &started, true),
        ApplyReport::Applied
    );
    mapper.apply(&mut page, &completed(3, TURN, 800, 2_000));

    // Without the replay guard the cursor would have been zeroed and this
    // completion would report the whole turn as one 800-token step.
    assert_eq!(
        page.facts.usage.as_ref().unwrap().step_output_tokens,
        Some(300)
    );
    assert_eq!(
        page.facts.usage.as_ref().unwrap().step_wall_time_ms,
        Some(1_000)
    );
}

#[test]
fn the_last_step_rate_survives_turn_end() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope("turn.started", 1, 1, json!({"turn_id": TURN})),
    );
    mapper.apply(&mut page, &completed(2, TURN, 500, 1000));
    mapper.apply(&mut page, &completed(3, TURN, 900, 1800));

    let finished = session_envelope(
        "turn.finished",
        4,
        10,
        json!({"turn_id": TURN, "usage": null}),
    );
    mapper.apply(&mut page, &finished);

    let usage = page.facts.usage.as_ref().unwrap();
    assert_eq!(usage.step_output_tokens, Some(400));
    assert_eq!(usage.step_wall_time_ms, Some(800));

    mapper.apply(
        &mut page,
        &session_envelope("turn.started", 5, 11, json!({"turn_id": TURN2})),
    );
    let usage = page.facts.usage.as_ref().unwrap();
    assert_eq!(usage.step_output_tokens, Some(400));
    assert_eq!(usage.step_wall_time_ms, Some(800));

    mapper.apply(&mut page, &completed(6, TURN2, 300, 600));
    let usage = page.facts.usage.as_ref().unwrap();
    assert_eq!(usage.step_output_tokens, Some(300));
    assert_eq!(usage.step_wall_time_ms, Some(600));
}

fn completed(seed: u64, turn: &str, tokens_out: u64, wall_time_ms: u64) -> NotificationEnvelope {
    session_envelope(
        "message.completed",
        seed,
        9,
        json!({
            "turn_id": turn,
            "message_id": MSG,
            "usage": {
                "budget": {"tokens_out": tokens_out, "wall_time_ms": wall_time_ms},
                "cache_read_tokens": 0,
                "cache_write_tokens": 0,
                "estimated": false
            }
        }),
    )
}

#[test]
fn a_completion_without_a_message_id_is_still_ignored() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let completed = session_envelope("message.completed", 1, 9, json!({"turn_id": TURN}));
    assert_eq!(mapper.apply(&mut page, &completed), ApplyReport::Ignored);
    assert!(page.nodes.is_empty());
    assert_eq!(page.last_seq, 9);
}

#[test]
fn attachment_notifications_are_known_and_never_emit_a_notice() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    for seq in 1..=5 {
        let method = if seq % 2 == 0 {
            "attachment.closed"
        } else {
            "attachment.opened"
        };
        assert_eq!(
            mapper.apply(&mut page, &session_envelope(method, seq, seq, json!({}))),
            ApplyReport::Ignored
        );
    }
    assert!(
        page.nodes.is_empty(),
        "attachments are not transcript nodes"
    );

    // The streak was reset by each attachment: one unknown is only one.
    let unknown = session_envelope("future.thing", 6, 6, json!({}));
    assert_eq!(mapper.apply(&mut page, &unknown), ApplyReport::Unknown);
    assert!(page.nodes.is_empty(), "a streak of one emits no notice");
}

fn message_created_payload(role: &str, extra: serde_json::Value) -> serde_json::Value {
    let mut payload = json!({
        "message_id": MSG,
        "role": role,
        "content": [{"type": "text", "text": "hello"}],
        "producer": "rsia-tui",
    });
    if let (Some(base), Some(extra)) = (payload.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    payload
}

#[test]
fn message_created_user_appends_one_node_and_reports_the_id() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let env = session_envelope(
        "message.created",
        5,
        5,
        message_created_payload("user", json!({})),
    );
    assert_eq!(mapper.apply(&mut page, &env), ApplyReport::Applied);
    assert_eq!(page.nodes.len(), 1);
    assert_eq!(page.nodes[0].id.0, format!("message:{}", MSG));
    assert!(matches!(
        &page.nodes[0].kind,
        UiNodeKind::UserMessage { text, .. } if text == "hello"
    ));
    let echoes = mapper.take_user_messages();
    assert_eq!(echoes.len(), 1);
    assert_eq!(echoes[0].to_string(), MSG);
    assert!(mapper.take_user_messages().is_empty(), "drained once");
}

#[test]
fn snapshot_user_message_creates_no_node() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let env = session_envelope(
        "message.created",
        5,
        5,
        message_created_payload("user", json!({"form": "snapshot"})),
    );
    assert_eq!(mapper.apply(&mut page, &env), ApplyReport::Applied);
    assert!(page.nodes.is_empty());
    assert!(mapper.take_user_messages().is_empty());
}

#[test]
fn assistant_message_creates_bubble_and_queued_calls_without_touching_results() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let result = session_envelope(
        "tool.result",
        6,
        6,
        json!({"tool_call_id": CALL, "status": "ok"}),
    );
    mapper.apply(&mut page, &result);
    let status_after_result = match &page.nodes[0].kind {
        UiNodeKind::ToolCall { status, .. } => *status,
        _ => panic!("expected a tool card"),
    };
    assert_eq!(status_after_result, ToolStatus::Ok);

    let env = session_envelope(
        "message.created",
        7,
        7,
        json!({
            "message_id": MSG,
            "role": "assistant",
            "content": [
                {"type": "text", "text": "working"},
                {"type": "tool_call", "id": CALL, "name": "fs.read", "args": {}}
            ],
            "producer": "kernel:model",
        }),
    );
    assert_eq!(mapper.apply(&mut page, &env), ApplyReport::Applied);
    assert!(
        page.nodes
            .iter()
            .any(|node| node.id.0 == format!("message:{}", MSG)),
        "a text bubble is present"
    );
    let call = page
        .nodes
        .iter()
        .find(|node| node.id.0 == format!("call:{CALL}"))
        .expect("the call card exists");
    let UiNodeKind::ToolCall { status, .. } = &call.kind else {
        panic!("expected a tool card");
    };
    assert_eq!(*status, ToolStatus::Ok, "the result is not rolled back");
}

#[test]
fn a_replayed_ok_never_rolls_back_a_terminal_failure() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let call = rsia_protocol::ToolCallId::parse(CALL).unwrap();
    let failed = rsia_ui_model::project::ToolResultView {
        summary: "boom".into(),
        truncated: false,
        bash: None,
    };
    rsia_ui_model::project::project_tool_result(
        &mut page.nodes,
        call,
        true,
        &failed,
        rsia_ui_model::project::NodeStamp {
            seq: 5,
            event_id: rsia_protocol::EventId::new(),
            turn_id: None,
            created_at: Timestamp::from_millis(0),
        },
    );
    let replayed = session_envelope(
        "message.created",
        22,
        6,
        json!({
            "message_id": MSG,
            "role": "tool",
            "tool_call_id": CALL,
            "is_error": false,
            "result": {"summary": "late ok", "truncated": false}
        }),
    );
    mapper.apply(&mut page, &replayed);
    let UiNodeKind::ToolCall {
        status,
        result_summary,
        ..
    } = &page.nodes[0].kind
    else {
        panic!("expected a tool card");
    };
    assert_eq!(*status, ToolStatus::Failed);
    assert_eq!(result_summary, "boom");
}

#[test]
fn a_bare_tool_result_keeps_the_delivered_summary() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let created = session_envelope(
        "message.created",
        20,
        20,
        json!({
            "message_id": MSG,
            "role": "tool",
            "tool_call_id": CALL,
            "is_error": false,
            "result": {"summary": "real output", "truncated": false}
        }),
    );
    mapper.apply(&mut page, &created);
    // The live-only enhancement carries no summary, only the status.
    let result = session_envelope(
        "tool.result",
        21,
        20,
        json!({"tool_call_id": CALL, "status": "ok"}),
    );
    mapper.apply(&mut page, &result);
    let call = page
        .nodes
        .iter()
        .find(|node| node.id.0 == format!("call:{CALL}"))
        .expect("the card exists");
    let UiNodeKind::ToolCall { result_summary, .. } = &call.kind else {
        panic!("expected a tool card");
    };
    assert_eq!(result_summary, "real output");
}

#[test]
fn tool_message_without_a_call_is_not_dropped() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let env = session_envelope(
        "message.created",
        8,
        8,
        json!({
            "message_id": MSG,
            "role": "tool",
            "tool_call_id": CALL,
            "is_error": false,
            "result": {"summary": "orphan output", "truncated": false}
        }),
    );
    assert_eq!(mapper.apply(&mut page, &env), ApplyReport::Applied);
    let call = page
        .nodes
        .iter()
        .find(|node| node.id.0 == format!("call:{CALL}"))
        .expect("the orphan result keeps a card");
    let UiNodeKind::ToolCall {
        status,
        result_summary,
        ..
    } = &call.kind
    else {
        panic!("expected a tool card");
    };
    assert_eq!(*status, ToolStatus::Ok);
    assert_eq!(result_summary, "orphan output");
}

#[test]
fn compaction_and_notice_create_nodes_with_event_ids() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let compaction = session_envelope(
        "compaction.created",
        9,
        9,
        json!({"summary": "compacted", "tokens_before": 10}),
    );
    mapper.apply(&mut page, &compaction);
    let notice = session_envelope(
        "notice.appended",
        10,
        10,
        json!({"kind": "session.archived", "text": "archived"}),
    );
    mapper.apply(&mut page, &notice);

    assert!(page.nodes.iter().any(|node| {
        node.id.0 == "compaction:01JCE7Y8Z6QK4M2N8V3T5B9X09"
            && matches!(&node.kind, UiNodeKind::Compaction { summary, .. } if summary == "compacted")
    }));
    assert!(page.nodes.iter().any(|node| {
        node.id.0 == "event:01JCE7Y8Z6QK4M2N8V3T5B9X10"
            && matches!(&node.kind, UiNodeKind::Notice { level: NoticeLevel::Info, text } if text == "archived")
    }));
}

#[test]
fn event_appended_rewind_and_reset_need_a_page() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    for kind in ["rewind", "reset"] {
        let env = session_envelope("event.appended", 11, 11, json!({"kind": kind}));
        assert_eq!(
            mapper.apply(&mut page, &env),
            ApplyReport::NeedsPage,
            "{kind}"
        );
    }
    let env = session_envelope("event.appended", 12, 12, json!({"kind": "context.built"}));
    assert_eq!(mapper.apply(&mut page, &env), ApplyReport::Ignored);
    assert_eq!(page.last_seq, 12, "a hole still advances the watermark");
}

#[test]
fn an_existing_tool_card_keeps_its_index_and_rises_one_revision() {
    let mut page = support::page_with(&[(5, "message:later", 1)]);
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            10,
            2,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "shell.exec",
                "args_preview": "{\"command\":\"ls\"}"
            }),
        ),
    );
    assert_eq!(page.nodes[0].id.0, format!("call:{CALL}"));

    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            11,
            3,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "ok",
                "result_summary": "done",
                "truncated": false
            }),
        ),
    );

    assert_eq!(page.nodes[0].id.0, format!("call:{CALL}"));
    assert_eq!(page.nodes[1].id.0, "message:later");
    assert_eq!(page.nodes[0].revision, 2);
}

#[test]
fn a_frame_with_a_lower_seq_changes_nothing() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            10,
            5,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "shell.exec",
                "args_preview": "{\"command\":\"ls\"}"
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            11,
            6,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "ok",
                "result_summary": "done",
                "truncated": false
            }),
        ),
    );
    let before = page.nodes[0].clone();

    let report = mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            12,
            4,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "failed",
                "result_summary": "late",
                "truncated": false
            }),
        ),
    );

    assert_eq!(report, ApplyReport::Ignored);
    assert_eq!(page.nodes[0], before);
}

#[test]
fn a_running_frame_cannot_reopen_a_terminal_card() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            10,
            2,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "shell.exec",
                "args_preview": "{\"command\":\"false\"}"
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            11,
            3,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "failed",
                "result_summary": "boom",
                "truncated": false
            }),
        ),
    );
    let before = page.nodes[0].clone();

    let report = mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            12,
            4,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "shell.exec",
                "args_preview": "{\"command\":\"again\"}"
            }),
        ),
    );

    assert_eq!(report, ApplyReport::Ignored);
    assert_eq!(page.nodes[0], before);
}

#[test]
fn a_terminal_card_only_accepts_an_identical_duplicate() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            10,
            2,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "shell.exec",
                "args_preview": "{\"command\":\"false\"}"
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            11,
            3,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "failed",
                "result_summary": "boom",
                "truncated": false
            }),
        ),
    );

    let duplicate = mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            12,
            4,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "failed",
                "result_summary": "boom",
                "truncated": false
            }),
        ),
    );
    assert_eq!(duplicate, ApplyReport::Applied);
    assert_eq!(page.nodes[0].revision, 3);

    let different_body = mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            13,
            5,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "failed",
                "result_summary": "rewritten",
                "truncated": false
            }),
        ),
    );
    assert_eq!(different_body, ApplyReport::Ignored);
    assert_eq!(page.nodes[0].revision, 3);

    let different_status = mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            14,
            6,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "denied",
                "result_summary": "boom",
                "truncated": false
            }),
        ),
    );
    assert_eq!(different_status, ApplyReport::Ignored);
    assert_eq!(page.nodes[0].revision, 3);

    match &page.nodes[0].kind {
        UiNodeKind::ToolCall {
            status,
            result_summary,
            ..
        } => {
            assert_eq!(*status, ToolStatus::Failed);
            assert_eq!(result_summary, "boom");
        }
        other => panic!("expected a tool card, got {other:?}"),
    }
}

#[test]
fn denied_timeout_and_cancelled_keep_their_status() {
    for (spelling, expected) in [
        ("denied", ToolStatus::Denied),
        ("timeout", ToolStatus::Timeout),
        ("cancelled", ToolStatus::Cancelled),
    ] {
        let mut page = empty_page();
        let mut mapper = Mapper::new();
        mapper.apply(
            &mut page,
            &session_envelope(
                "tool.call",
                10,
                2,
                json!({
                    "turn_id": TURN,
                    "tool_call_id": CALL,
                    "tool_id": "shell.exec",
                    "args_preview": "{}"
                }),
            ),
        );
        mapper.apply(
            &mut page,
            &session_envelope(
                "tool.result",
                11,
                3,
                json!({
                    "turn_id": TURN,
                    "tool_call_id": CALL,
                    "status": spelling,
                    "result_summary": "x",
                    "truncated": false
                }),
            ),
        );
        match &page.nodes[0].kind {
            UiNodeKind::ToolCall { status, .. } => assert_eq!(*status, expected, "{spelling}"),
            other => panic!("expected a tool card, got {other:?}"),
        }
    }
}

#[test]
fn an_unknown_status_spelling_is_not_terminal() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            10,
            2,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "shell.exec",
                "args_preview": "{}"
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            11,
            3,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "mystery",
                "result_summary": "x",
                "truncated": false
            }),
        ),
    );
    match &page.nodes[0].kind {
        UiNodeKind::ToolCall { status, .. } => assert_eq!(*status, ToolStatus::Unknown),
        other => panic!("expected a tool card, got {other:?}"),
    }

    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            12,
            4,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "ok",
                "result_summary": "x",
                "truncated": false
            }),
        ),
    );
    match &page.nodes[0].kind {
        UiNodeKind::ToolCall { status, .. } => assert_eq!(*status, ToolStatus::Ok),
        other => panic!("expected a tool card, got {other:?}"),
    }
}

#[test]
fn a_late_frame_without_a_seq_keeps_the_placeholder_seq() {
    const OTHER: &str = "01JCE7Y8Z6QK4M2N8V3T5B9C2A";
    let mut page = empty_page();
    page.last_seq = 7;
    let mut mapper = Mapper::new();
    let late = session_envelope(
        "tool.call",
        10,
        0,
        json!({
            "turn_id": TURN,
            "tool_call_id": CALL,
            "tool_id": "shell.exec",
            "args_preview": "{}"
        }),
    );
    let late = rsia_protocol::NotificationEnvelope { seq: None, ..late };
    assert_eq!(mapper.apply(&mut page, &late), ApplyReport::Applied);
    assert_eq!(page.nodes[0].seq, 7);

    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            11,
            8,
            json!({
                "turn_id": TURN,
                "tool_call_id": OTHER,
                "tool_id": "shell.exec",
                "args_preview": "{}"
            }),
        ),
    );
    assert_eq!(page.nodes[0].id.0, format!("call:{CALL}"));
    assert_eq!(page.nodes[0].seq, 7);
}

#[test]
fn nodes_keep_seq_then_id_order_when_frames_arrive_late() {
    const OTHER: &str = "01JCE7Y8Z6QK4M2N8V3T5B9C2A";
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            10,
            5,
            json!({
                "turn_id": TURN,
                "tool_call_id": OTHER,
                "status": "ok",
                "result_summary": "later",
                "truncated": false
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            11,
            3,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "shell.exec",
                "args_preview": "{}"
            }),
        ),
    );
    let ids: Vec<String> = page.nodes.iter().map(|node| node.id.0.clone()).collect();
    assert_eq!(ids, vec![format!("call:{CALL}"), format!("call:{OTHER}")]);
}

#[test]
fn a_live_tool_call_stores_the_display_summary_and_raw_name() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            10,
            2,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "shell.exec",
                "args_preview": "{\"command\":\"git diff --stat\"}"
            }),
        ),
    );
    match &page.nodes[0].kind {
        UiNodeKind::ToolCall {
            tool, args_summary, ..
        } => {
            assert_eq!(tool, "shell.exec");
            assert_eq!(args_summary, "git diff --stat");
        }
        other => panic!("expected a tool card, got {other:?}"),
    }
}

#[test]
fn a_tool_message_cannot_rewrite_a_terminal_card() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            10,
            2,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "shell.exec",
                "args_preview": "{}"
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            11,
            3,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "ok",
                "result_summary": "first",
                "truncated": false
            }),
        ),
    );
    let before = page.nodes[0].clone();

    let conflicting = mapper.apply(
        &mut page,
        &session_envelope(
            "message.created",
            12,
            4,
            json!({
                "message_id": MSG,
                "role": "tool",
                "tool_call_id": CALL,
                "is_error": true,
                "result": {"summary": "second", "truncated": false}
            }),
        ),
    );
    assert_eq!(conflicting, ApplyReport::Ignored);
    assert_eq!(page.nodes[0], before);

    let duplicate = mapper.apply(
        &mut page,
        &session_envelope(
            "message.created",
            13,
            5,
            json!({
                "message_id": MSG,
                "role": "tool",
                "tool_call_id": CALL,
                "is_error": false,
                "result": {"summary": "first", "truncated": false}
            }),
        ),
    );
    assert_eq!(duplicate, ApplyReport::Applied);
    assert_eq!(page.nodes[0].revision, before.revision + 1);
    let UiNodeKind::ToolCall {
        status,
        result_summary,
        ..
    } = &page.nodes[0].kind
    else {
        panic!("expected a tool card");
    };
    assert_eq!(*status, ToolStatus::Ok);
    assert_eq!(result_summary, "first");
}

#[test]
fn a_child_result_cannot_change_the_parent_card() {
    const CHILD: &str = "01JCE7Y8Z6QK4M2N8V3T5B9C2A";
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            10,
            2,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "shell.exec",
                "args_preview": "{}"
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            11,
            3,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "ok",
                "result_summary": "parent",
                "truncated": false
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            12,
            4,
            json!({
                "turn_id": TURN,
                "tool_call_id": CHILD,
                "tool_id": "shell.exec",
                "parent_call_id": CALL,
                "args_preview": "{}"
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            13,
            5,
            json!({
                "turn_id": TURN,
                "tool_call_id": CHILD,
                "status": "failed",
                "result_summary": "child",
                "truncated": false
            }),
        ),
    );

    let parent = page
        .nodes
        .iter()
        .find(|node| node.id.0 == format!("call:{CALL}"))
        .expect("parent card");
    let UiNodeKind::ToolCall {
        status,
        result_summary,
        ..
    } = &parent.kind
    else {
        panic!("expected a tool card");
    };
    assert_eq!(*status, ToolStatus::Ok);
    assert_eq!(result_summary, "parent");
    assert_eq!(parent.revision, 2);
}

#[test]
fn a_repeated_tool_call_does_not_erase_the_body() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            10,
            2,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "shell.exec",
                "args_preview": "{}"
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.result",
            11,
            3,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "status": "running",
                "result_summary": "partial",
                "truncated": false
            }),
        ),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "tool.call",
            12,
            4,
            json!({
                "turn_id": TURN,
                "tool_call_id": CALL,
                "tool_id": "shell.exec",
                "args_preview": "{}"
            }),
        ),
    );
    let UiNodeKind::ToolCall {
        status,
        result_summary,
        ..
    } = &page.nodes[0].kind
    else {
        panic!("expected a tool card");
    };
    assert_eq!(*status, ToolStatus::Running);
    assert_eq!(result_summary, "partial");
}

#[test]
fn an_unreported_cache_count_clears_the_previous_value() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "turn.finished",
            1,
            1,
            json!({
                "turn_id": TURN,
                "reason": "completed",
                "usage": {
                    "budget": {
                        "tokens_in": 10,
                        "tokens_out": 5,
                        "wall_time_ms": 1,
                        "tool_calls": 0,
                        "network_bytes": 0,
                        "sandbox_fuel": 0,
                        "sandbox_memory_bytes": 0,
                        "cost_micros": 0
                    },
                    "cache_read_tokens": 2,
                    "estimated": false
                }
            }),
        ),
    );
    assert_eq!(page.facts.usage.as_ref().unwrap().cached_tokens, Some(2));
    assert!(page.facts.usage.as_ref().unwrap().cache.is_some());

    mapper.apply(
        &mut page,
        &session_envelope(
            "turn.finished",
            2,
            2,
            json!({
                "turn_id": TURN,
                "reason": "completed",
                "usage": {
                    "budget": {
                        "tokens_in": 4,
                        "tokens_out": 3,
                        "wall_time_ms": 1,
                        "tool_calls": 0,
                        "network_bytes": 0,
                        "sandbox_fuel": 0,
                        "sandbox_memory_bytes": 0,
                        "cost_micros": 0
                    },
                    "estimated": false
                }
            }),
        ),
    );
    assert_eq!(page.facts.usage.as_ref().unwrap().cached_tokens, None);
    assert!(page.facts.usage.as_ref().unwrap().cache.is_none());
}

#[test]
fn a_live_approval_projects_the_display() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "approval.requested",
            1,
            2,
            json!({
                "approval_id": "a",
                "kind": "tool",
                "tool_id": "shell.exec",
                "turn_id": TURN,
                "summary": "shell command level=confirm",
                "deadline": 0,
                "display": {"action": "run_command", "target": "cargo test"}
            }),
        ),
    );
    let pending = page.facts.pending_interaction.unwrap();
    let display = pending.display.expect("a display");
    assert_eq!(display.action, rsia_protocol::ApprovalAction::RunCommand);
    assert_eq!(display.target, "cargo test");
}

#[test]
fn a_legacy_request_without_display_projects_none() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "approval.requested",
            1,
            2,
            json!({
                "approval_id": "a",
                "kind": "tool",
                "tool_id": "shell.exec",
                "turn_id": TURN,
                "summary": "run rm",
                "deadline": 0
            }),
        ),
    );
    assert!(page.facts.pending_interaction.unwrap().display.is_none());
}

#[test]
fn an_unknown_action_keeps_the_target() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "approval.requested",
            1,
            2,
            json!({
                "approval_id": "a", "kind": "tool", "tool_id": "shell.exec",
                "turn_id": TURN, "summary": "s", "deadline": 0,
                "display": {"action": "format_disk", "target": "/dev/sda"}
            }),
        ),
    );
    let display = page.facts.pending_interaction.unwrap().display.unwrap();
    assert_eq!(display.action, rsia_protocol::ApprovalAction::Other);
    assert_eq!(display.target, "/dev/sda");
}

#[test]
fn a_failed_turn_finished_adds_an_error_notice() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope("turn.started", 1, 1, json!({"turn_id": TURN})),
    );
    let finished = session_envelope(
        "turn.finished",
        2,
        2,
        json!({
            "turn_id": TURN,
            "reason": "failed",
            "error_code": "internal_error",
            "usage": null
        }),
    );
    assert_eq!(mapper.apply(&mut page, &finished), ApplyReport::Applied);

    assert_eq!(page.nodes.len(), 1);
    let node = &page.nodes[0];
    assert_eq!(node.id.0, "event:01JCE7Y8Z6QK4M2N8V3T5B9X02");
    assert_eq!(node.seq, 2);
    assert_eq!(
        node.turn_id,
        Some(TurnId::parse(TURN).expect("fixture turn"))
    );
    assert!(matches!(
        &node.kind,
        UiNodeKind::Notice {
            level: NoticeLevel::Error,
            text,
        } if text == "turn failed: internal_error"
    ));
}

#[test]
fn a_failed_turn_finished_without_a_code_uses_unknown() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "turn.finished",
            2,
            2,
            json!({"turn_id": TURN, "reason": "failed", "usage": null}),
        ),
    );
    assert!(matches!(
        &page.nodes[0].kind,
        UiNodeKind::Notice { text, .. } if text == "turn failed: unknown"
    ));
}

#[test]
fn a_cancelled_turn_finished_adds_no_notice() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope("turn.started", 1, 1, json!({"turn_id": TURN})),
    );
    mapper.apply(
        &mut page,
        &session_envelope(
            "turn.finished",
            2,
            2,
            json!({"turn_id": TURN, "reason": "cancelled", "usage": null}),
        ),
    );
    assert!(page.nodes.is_empty());
}

#[test]
fn a_turn_finished_keeps_the_session_cache_snapshot() {
    use rsia_ui_model::{CacheCountsView, CacheUsageView, UsageView};

    let mut page = empty_page();
    page.facts.usage = Some(UsageView {
        cache: Some(CacheUsageView {
            session: CacheCountsView::new(Some(9), None, 10),
            turn: None,
        }),
        ..UsageView::default()
    });
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "turn.finished",
            2,
            2,
            json!({
                "turn_id": TURN,
                "reason": "completed",
                "usage": {
                    "budget": {"tokens_in": 10, "tokens_out": 5, "cost_micros": 0},
                    "cache_read_tokens": 2,
                    "estimated": false
                }
            }),
        ),
    );
    let cache = page.facts.usage.unwrap().cache.expect("cache");
    assert_eq!(cache.session.unwrap().read_tokens, 9);
    assert_eq!(cache.turn.unwrap().read_tokens, 2);
}

#[test]
fn an_estimated_turn_reports_no_cache() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    mapper.apply(
        &mut page,
        &session_envelope(
            "turn.finished",
            1,
            1,
            json!({
                "turn_id": TURN,
                "reason": "completed",
                "usage": {
                    "budget": {"tokens_in": 10, "tokens_out": 5, "cost_micros": 0},
                    "cache_read_tokens": 5,
                    "estimated": true
                }
            }),
        ),
    );
    assert!(page.facts.usage.unwrap().cache.is_none());
}

#[test]
fn a_duplicate_turn_finished_is_idempotent() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let envelope = session_envelope(
        "turn.finished",
        1,
        1,
        json!({
            "turn_id": TURN,
            "reason": "completed",
            "usage": {
                "budget": {"tokens_in": 1000, "tokens_out": 5, "cost_micros": 0},
                "cache_read_tokens": 900,
                "estimated": false
            }
        }),
    );
    mapper.apply(&mut page, &envelope);
    let first = page.facts.usage.clone();
    mapper.apply(&mut page, &envelope);
    assert_eq!(page.facts.usage, first);
}

#[test]
fn a_provider_retry_notice_is_a_warning() {
    let mut page = empty_page();
    let mut mapper = Mapper::new();
    let notice = session_envelope(
        "notice.appended",
        12,
        12,
        json!({
            "kind": "provider.retry",
            "text": "provider scheduled 1 retry; last failure: provider_unavailable (HTTP 429) from p/m"
        }),
    );
    mapper.apply(&mut page, &notice);
    assert!(page.nodes.iter().any(|node| matches!(
        &node.kind,
        UiNodeKind::Notice { level: NoticeLevel::Warning, text }
            if text.starts_with("provider scheduled 1 retry")
    )));
}
