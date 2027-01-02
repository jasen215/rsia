#![allow(dead_code, unused_imports)]
//! Acceptance suite for p61 (spec 61 §7, AC-1..AC-16).
//!
//! The TUI never matches `tool.call` / `tool.result`: AC-1 feeds the shared
//! reducer a `NodeUpsert` fixture. AC-14 is partly a source review; the frame
//! test only proves an `Unknown` node renders and no renderer mutates it.

use crate::support;

use rsia_keymap::Action;
use rsia_protocol::ToolCallId;
use rsia_tui::{
    DetailLevel, ResumeStatus, ToolStatus, ViewEffect, apply_view_action, status_glyph,
    status_rows, view::transcript_lines,
};
use rsia_ui_model::{UiDelta, UiFacts, UiModel, UiNodeId, UiNodeKind, UsageView};
use support::{
    bash_card, bash_title, card, facts, headless_text, notice, rendered_at, rendered_bash,
    result_rows_at, tool_card, view, view_with_nodes,
};

fn result_lines(text: &str) -> usize {
    text.lines()
        .filter(|line| line.trim_start().starts_with("result line"))
        .count()
}

#[test]
fn ac1_a_tool_call_node_produces_a_card() {
    let mut view = view();
    let page = rsia_ui_model::apply(
        view.page.clone(),
        UiDelta::NodeUpsert {
            node: tool_card(ToolStatus::Ok, None, "", "result line 1", false, None),
        },
    );
    view.page = page;
    assert!(headless_text(&view, 80, 24).contains("✓ bash"));
}

#[test]
fn ac2_nine_states_use_the_frozen_glyphs() {
    for status in [
        ToolStatus::Queued,
        ToolStatus::Preparing,
        ToolStatus::Running,
        ToolStatus::Ok,
        ToolStatus::Failed,
        ToolStatus::Denied,
        ToolStatus::Timeout,
        ToolStatus::Cancelled,
        ToolStatus::Unknown,
    ] {
        let view = view_with_nodes(vec![tool_card(status, None, "", "", false, None)]);
        let text = headless_text(&view, 80, 24);
        let expected = format!("{} bash", status_glyph(status));
        assert!(text.contains(&expected), "missing {expected}: {text}");
    }
}

#[test]
fn ac3_summary_caps_are_exact() {
    let body = (1..=30)
        .map(|n| format!("result line {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let node = tool_card(ToolStatus::Ok, None, "", &body, false, None);
    assert_eq!(result_rows_at(&node, DetailLevel::Details, 80, false), 3);
    assert_eq!(result_rows_at(&node, DetailLevel::All, 80, false), 20);
    assert!(rendered_at(&node, DetailLevel::All, 80, false).contains("… +10 lines"));
    assert_eq!(result_rows_at(&node, DetailLevel::Overview, 80, false), 0);
    assert_eq!(result_rows_at(&node, DetailLevel::Details, 39, false), 1);

    let failed = tool_card(ToolStatus::Failed, None, "", &body, false, None);
    assert_eq!(result_rows_at(&failed, DetailLevel::Overview, 80, false), 1);

    let long = tool_card(
        ToolStatus::Ok,
        None,
        "a".repeat(90).as_str(),
        "",
        false,
        None,
    );
    for line in rendered_at(&long, DetailLevel::Details, 24, false).lines() {
        assert!(line.chars().count() <= 24, "line too wide: {line}");
    }
}

#[test]
fn ac4_receipt_and_truncation_rules() {
    let signed = tool_card(
        ToolStatus::Ok,
        None,
        "",
        "done",
        false,
        Some(rsia_protocol::ReceiptId::new()),
    );
    assert!(rendered_at(&signed, DetailLevel::Details, 80, false).contains("✓ signed"));

    let unsigned = tool_card(ToolStatus::Ok, None, "", "done", false, None);
    let text = rendered_at(&unsigned, DetailLevel::Details, 80, false);
    assert!(text.contains('✓'));
    assert!(!text.contains("signed"));

    let failed = tool_card(
        ToolStatus::Failed,
        None,
        "",
        "boom",
        false,
        Some(rsia_protocol::ReceiptId::new()),
    );
    let text = rendered_at(&failed, DetailLevel::Details, 80, false);
    assert!(text.contains('✗'));
    assert!(!text.contains("signed"));

    let truncated = tool_card(ToolStatus::Ok, None, "", "done", true, None);
    assert!(
        !rendered_at(&truncated, DetailLevel::Details, 80, false).contains("truncated"),
        "the card carries no truncation marker row"
    );
}

#[test]
fn ac5_identity_row_at_120_80_40_and_below() {
    for width in [120_u16, 80, 40] {
        let row = status_rows(&facts(), "a", "w", "s", width)[0].to_string();
        assert!(row.contains("w(s)"), "width {width}: {row}");
        assert!(row.contains("model[high]"), "width {width}: {row}");
    }
    let cleaned = status_rows(&facts(), "a|b", "", "w", 80)[0].to_string();
    assert!(cleaned.starts_with("-"), "empty workspace: {cleaned}");
    let control = status_rows(&facts(), "a\nb", "w", "s", 80)[0].to_string();
    assert!(control.starts_with("w(s)"), "control chars: {control}");
    for width in [23_u16, 20] {
        let rows = status_rows(
            &facts(),
            "agent-is-long",
            "workspace-is-long",
            "session-is-long",
            width,
        );
        assert_eq!(rows.len(), 1);
        assert!(rows[0].to_string().chars().count() <= usize::from(width));
    }
    assert_eq!(status_rows(&facts(), "a", "w", "s", 39).len(), 1);
}

#[test]
fn ac6_detail_cycle_resets_expansion() {
    let mut view = view_with_nodes(vec![card("card0", "result line 1")]);
    for expected in [
        DetailLevel::Details,
        DetailLevel::All,
        DetailLevel::Overview,
    ] {
        view.expanded_tool = Some(UiNodeId("card0".into()));
        assert_eq!(
            apply_view_action(&mut view, Action::DetailCycle),
            ViewEffect::Redraw
        );
        assert_eq!(view.detail, expected);
        assert_eq!(view.expanded_tool, None);
    }
}

#[test]
fn ac7_only_the_newest_card_expands_to_the_all_cap() {
    let body = (1..=30)
        .map(|n| format!("result line {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut view = view_with_nodes(vec![
        card("card0", &body),
        card("card1", &body),
        card("card2", &body),
    ]);
    apply_view_action(&mut view, Action::CardExpand);
    assert_eq!(view.expanded_tool, Some(UiNodeId("card2".into())));

    let counts = view
        .page
        .nodes
        .iter()
        .map(|node| {
            let expanded = view.expanded_tool.as_ref() == Some(&node.id);
            result_lines(&rendered_at(node, DetailLevel::Overview, 80, expanded))
        })
        .collect::<Vec<_>>();
    assert_eq!(counts, vec![0, 0, 20]);

    apply_view_action(&mut view, Action::CardExpand);
    assert_eq!(view.expanded_tool, None);
}

#[test]
fn ac8_connection_glyphs_are_top_bar_only() {
    for (status, glyph) in [
        (ResumeStatus::Attached, '●'),
        (ResumeStatus::Connecting, '◌'),
        (
            ResumeStatus::Reconnecting {
                attempt: 1,
                next_delay: std::time::Duration::from_secs(1),
            },
            '◌',
        ),
        (ResumeStatus::Failed { reason: "x".into() }, '○'),
        (ResumeStatus::Closed, '○'),
    ] {
        let mut view = view();
        view.connection = status;
        let frame = headless_text(&view, 80, 24);
        assert!(frame.lines().next().unwrap().ends_with(glyph));
        let bottom: String = frame.lines().rev().take(2).collect();
        assert!(!bottom.contains('●'));
        assert!(!bottom.contains('◌'));
        assert!(!bottom.contains('○'));
    }
}

#[test]
fn ac9_fold_marker_position_and_count() {
    let mut nodes = Vec::new();
    for index in 0..201 {
        nodes.push(card(&format!("card{index}"), &format!("card {index}")));
    }
    nodes.insert(2, notice("between"));
    let mut view = view_with_nodes(nodes);
    view.detail = DetailLevel::Details;
    view.expanded_tool = Some(UiNodeId("card0".into()));
    let text = headless_text(&view, 100, 800);
    assert_eq!(text.matches("earlier tool calls").count(), 1);
    assert!(text.contains("… 1 earlier tool calls"));
    assert!(text.contains("between"));
    assert!(text.contains("card 200"));
    assert!(!text.contains("card 0"));
}

#[test]
fn ac10_seq_order_and_turn_spacing() {
    let t1 = rsia_protocol::TurnId::new();
    let t2 = rsia_protocol::TurnId::new();
    let t3 = rsia_protocol::TurnId::new();
    let mut nodes = vec![
        card("a", "card 1"),
        card("b", "card 2"),
        card("c", "card 3"),
    ];
    nodes[0].turn_id = Some(t3);
    nodes[1].turn_id = Some(t1);
    nodes[2].turn_id = Some(t2);
    let mut view = view_with_nodes(nodes);
    view.detail = DetailLevel::Details;
    let text = headless_text(&view, 80, 40);
    assert!(text.find("card 1").unwrap() < text.find("card 2").unwrap());
    assert!(text.find("card 2").unwrap() < text.find("card 3").unwrap());

    let t1 = rsia_protocol::TurnId::new();
    let t2 = rsia_protocol::TurnId::new();
    let turns = [None, None, Some(t1), Some(t1), Some(t2), Some(t2)];
    let mut nodes = (1..=6)
        .map(|index| card(&format!("turn{index}"), &format!("turn{index}")))
        .collect::<Vec<_>>();
    for (node, turn) in nodes.iter_mut().zip(turns) {
        node.turn_id = turn;
    }
    let mut view = view_with_nodes(nodes);
    view.detail = DetailLevel::Details;
    let lines = transcript_lines(&view, 80);
    let text = lines
        .iter()
        .map(|line| line.to_string())
        .collect::<Vec<_>>();
    let pos = |name: &str| text.iter().position(|line| line.contains(name)).unwrap();
    // Separator rows are padded to the frame width, so blankness is the trimmed text.
    // One turn separator plus the trailing blank before the composer.
    assert_eq!(text.iter().filter(|line| line.trim().is_empty()).count(), 2);
    assert_eq!(pos("turn3") - pos("turn2"), 2);
    assert_eq!(pos("turn5") - pos("turn4"), 3);
}

#[test]
fn ac11_ten_thousand_lines_are_bounded() {
    let body = (1..=10_000)
        .map(|n| format!("result line {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let node = tool_card(ToolStatus::Ok, None, "", &body, false, None);
    let text = rendered_at(&node, DetailLevel::All, 80, false);
    assert_eq!(result_rows_at(&node, DetailLevel::All, 80, false), 20);
    assert!(text.contains("… +9980 lines"));
    assert!(!text.contains("result line 21"));
    assert!(!text.contains("result line 10000"));

    let tail = (1..=10_000)
        .map(|n| format!("line {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let node = bash_card(Some(0), false, None, &tail, false, None);
    let text = rendered_bash(&node, DetailLevel::All, 80, true, None);
    assert!(text.contains("line 9999"));
    assert!(!text.contains("line 9000"));
}

#[test]
fn ac12_nested_calls_keep_the_child() {
    let mut child = card("child", "result line 1");
    if let UiNodeKind::ToolCall { parent_call_id, .. } = &mut child.kind {
        *parent_call_id = Some(ToolCallId::new());
    }
    let view = view_with_nodes(vec![child]);
    let text = headless_text(&view, 80, 24);
    assert!(text.contains("↳"));
}

#[test]
fn ac13_bash_fixtures() {
    assert!(bash_title(&bash_card(Some(0), false, None, "", false, None), None).contains("✓ bash"));
    assert!(bash_title(&bash_card(Some(2), false, None, "", false, None), None).contains("✗ bash"));
    assert!(bash_title(&bash_card(None, true, None, "", false, None), None).contains("■ bash"));
    assert!(
        bash_title(
            &bash_card(
                None,
                false,
                Some(rsia_protocol::TurnId::new()),
                "",
                false,
                None
            ),
            None
        )
        .contains("? bash")
    );
    assert!(bash_title(&bash_card(None, false, None, "", false, None), None).contains("▶ bash"));

    let node = bash_card(Some(0), false, None, "one\ntwo\nthree\nfour", false, None);
    let text = rendered_bash(&node, DetailLevel::Details, 80, false, None);
    assert!(text.contains("  four"));
    assert!(!text.contains("  one"));

    let node = bash_card(Some(2), false, None, "tail", true, Some("/tmp/out.log"));
    let text = rendered_bash(&node, DetailLevel::Details, 80, false, None);
    assert!(!text.contains("exit 2"), "{text}");
    assert!(text.contains("/tmp/out.log"));
    assert!(!text.contains("truncated"));
}

#[test]
fn ac14_unknown_status_is_rendered_not_written() {
    let node = tool_card(ToolStatus::Unknown, None, "", "", false, None);
    assert!(rendered_at(&node, DetailLevel::Details, 80, false).contains("? bash"));
    // Source review: `rg -n "status\s*=" clients/rsia-tui/src` must not assign
    // a node status. The renderer only reads it.
}

#[test]
fn ac15_titles_and_elapsed() {
    let fast = tool_card(ToolStatus::Ok, Some(850), "", "", false, None);
    assert!(rendered_at(&fast, DetailLevel::Details, 80, false).contains("850ms"));
    let slow = tool_card(ToolStatus::Ok, Some(1_234), "", "", false, None);
    assert!(rendered_at(&slow, DetailLevel::Details, 80, false).contains("1.2s"));
    let none = tool_card(ToolStatus::Ok, None, "", "", false, None);
    assert_eq!(
        rendered_at(&none, DetailLevel::Details, 80, false),
        "✓ bash"
    );
    assert!(!rendered_at(&fast, DetailLevel::Details, 59, false).contains("850ms"));
    assert!(rendered_at(&fast, DetailLevel::Details, 60, false).contains("850ms"));

    let bash = bash_card(Some(0), false, None, "", false, None);
    let bash_text = rendered_bash(&bash, DetailLevel::Details, 80, false, None);
    assert_eq!(bash_text.lines().next().unwrap(), "✓ bash · echo fixture");
    assert!(!bash_text.contains("ms"));
}

#[test]
fn ac16_second_row_bands() {
    let full = status_rows(&facts(), "a", "w", "s", 100);
    for expected in ["w(s)", "50.00%/10K", "model[high]"] {
        assert!(full[0].to_string().contains(expected), "missing {expected}");
    }
    assert!(!full[0].to_string().contains('$'));
    assert_eq!(full.len(), 1);

    // Context and model stay on the right.
    let narrow = status_rows(&facts(), "a", "w", "s", 30);
    assert_eq!(narrow.len(), 1);
    assert!(narrow[0].to_string().contains("model[high]"));
    assert!(narrow[0].to_string().contains("50.00%/10K"));

    let no_effort = UiFacts {
        model: Some(UiModel {
            provider: "t".into(),
            id: "model".into(),
            effort: None,
        }),
        ..UiFacts::default()
    };
    assert!(
        !status_rows(&no_effort, "a", "w", "s", 100)[0]
            .to_string()
            .contains('[')
    );

    let short_window = UiFacts {
        usage: Some(UsageView {
            context_tokens: Some(1),
            context_window: Some(3),
            output_tokens: None,
            cached_tokens: None,
            cost_micros: None,
            cache: None,
            step_output_tokens: None,
            step_wall_time_ms: None,
        }),
        ..UiFacts::default()
    };
    assert!(
        status_rows(&short_window, "a", "w", "s", 100)[0]
            .to_string()
            .contains("33.33%/3")
    );
}
