#![allow(dead_code, unused_imports)]
//! Acceptance for 61.3: order, status authority, display name, static glyphs.

use crate::support;

use ratatui::style::Color;
use rsia_protocol::TurnId;
use rsia_tui::{DetailLevel, ToolStatus, status_glyph, tool_lines};
use rsia_ui_model::{UiDelta, UiNode, UiNodeId, UiNodeKind};
use support::{bash_card, bash_title, child_call, headless_text, rendered_at, tool_card, view};

fn title(node: &UiNode) -> String {
    rendered_at(node, DetailLevel::Details, 80, false)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn ac1_the_same_page_renders_identical_bytes_at_every_width() {
    let mut later = tool_card(ToolStatus::Running, Some(49), "second", "", false, None);
    later.id = UiNodeId("call:b".into());
    later.seq = 5;
    let mut earlier = tool_card(ToolStatus::Ok, None, "first", "", false, None);
    earlier.id = UiNodeId("call:a".into());
    earlier.seq = 3;

    let mut page = view().page;
    page = rsia_ui_model::apply(page, UiDelta::NodeUpsert { node: later });
    page = rsia_ui_model::apply(page, UiDelta::NodeUpsert { node: earlier });
    let ids: Vec<String> = page.nodes.iter().map(|node| node.id.0.clone()).collect();
    assert_eq!(ids, vec!["call:a".to_string(), "call:b".to_string()]);

    let mut view = view();
    view.page = page;
    for width in [40, 80, 120] {
        let first = headless_text(&view, width, 24);
        assert_eq!(first, headless_text(&view, width, 24));
        let earlier_at = first.find("first").expect("earlier card rendered");
        let later_at = first.find("second").expect("later card rendered");
        assert!(earlier_at < later_at);
    }
}

#[test]
fn ac5_a_failure_word_in_an_ok_body_does_not_change_the_glyph_or_colour() {
    let node = tool_card(
        ToolStatus::Ok,
        None,
        "false",
        "Error: boom\nExit code: 1",
        false,
        None,
    );
    let line = tool_lines(&node, DetailLevel::Details, 80, false);
    assert_eq!(line[0].spans[0].content, "✓");
    assert_eq!(line[0].spans[0].style.fg, Some(Color::Green));
}

#[test]
fn ac7_a_success_word_in_a_failed_body_does_not_change_the_glyph() {
    let node = tool_card(
        ToolStatus::Failed,
        None,
        "",
        "status: ok\nall good",
        false,
        None,
    );
    let line = tool_lines(&node, DetailLevel::Details, 80, false);
    assert_eq!(line[0].spans[0].content, "✗");
    assert_eq!(line[0].spans[0].style.fg, Some(Color::Red));
}

#[test]
fn ac6_bash_status_is_derived_from_its_fields() {
    let turn = TurnId::parse("01JCE7Y8Z6QK4M2N8V3T5B9Y1A").expect("fixture turn");
    let cancelled = bash_card(Some(0), true, Some(turn), "", false, None);
    assert!(bash_title(&cancelled, Some(&turn)).starts_with('■'));
    let ok = bash_card(Some(0), false, Some(turn), "", false, None);
    assert!(bash_title(&ok, Some(&turn)).starts_with('✓'));
    let failed = bash_card(Some(2), false, Some(turn), "", false, None);
    assert!(bash_title(&failed, Some(&turn)).starts_with('✗'));
    let ended = bash_card(None, false, Some(turn), "", false, None);
    assert!(bash_title(&ended, None).starts_with('?'));
}

#[test]
fn ac9_nine_states_render_their_frozen_glyphs_and_colours() {
    for (status, glyph, colour) in [
        (ToolStatus::Queued, "…", None),
        (ToolStatus::Preparing, "…", None),
        (ToolStatus::Running, "▶", Some(Color::Cyan)),
        (ToolStatus::Ok, "✓", Some(Color::Green)),
        (ToolStatus::Failed, "✗", Some(Color::Red)),
        (ToolStatus::Denied, "⊘", Some(Color::Yellow)),
        (ToolStatus::Timeout, "⏱", Some(Color::Red)),
        (ToolStatus::Cancelled, "■", Some(Color::Yellow)),
        (ToolStatus::Unknown, "?", None),
    ] {
        assert_eq!(status_glyph(status), glyph);
        let node = tool_card(status, None, "", "", false, None);
        let line = tool_lines(&node, DetailLevel::Details, 80, false);
        assert_eq!(line[0].spans[0].content, glyph);
        assert_eq!(line[0].spans[0].style.fg, colour);
    }
}

#[test]
fn ac9_muted_states_use_the_dim_modifier() {
    use ratatui::style::Modifier;
    for status in [
        ToolStatus::Queued,
        ToolStatus::Preparing,
        ToolStatus::Unknown,
    ] {
        let node = tool_card(status, None, "", "", false, None);
        let line = tool_lines(&node, DetailLevel::Details, 80, false);
        assert!(
            line[0].spans[0].style.add_modifier.contains(Modifier::DIM),
            "{status:?} must be dim"
        );
    }
}

#[test]
fn ac10_a_failed_child_does_not_change_its_parent() {
    let parent = tool_card(ToolStatus::Ok, None, "parent", "", false, None);
    let mut child = child_call();
    if let UiNodeKind::ToolCall {
        status,
        args_summary,
        ..
    } = &mut child.kind
    {
        *status = ToolStatus::Failed;
        args_summary.clear();
    }
    assert!(title(&parent).starts_with("✓ bash"));
    assert!(title(&child).starts_with("  ↳ ✗"));
}

#[test]
fn ac12_the_row_shows_the_display_name_not_the_wire_name() {
    let mut node = tool_card(ToolStatus::Ok, None, "src/main.rs:10-20", "", false, None);
    if let UiNodeKind::ToolCall { tool, .. } = &mut node.kind {
        *tool = "fs_read".to_string();
    }
    assert_eq!(title(&node), "✓ read · src/main.rs:10-20");
}

#[test]
fn ac13_a_summary_renders_without_json_punctuation() {
    let mut node = tool_card(ToolStatus::Ok, None, "git diff --stat", "", false, None);
    if let UiNodeKind::ToolCall { tool, .. } = &mut node.kind {
        *tool = "shell.exec".to_string();
    }
    let title = title(&node);
    assert_eq!(title, "✓ bash · git diff --stat");
    assert!(!title.contains('{'));
    assert!(!title.contains('"'));
    assert!(!title.contains("command"));
}

#[test]
fn ac13_empty_arguments_render_only_the_glyph_and_tool() {
    let mut node = tool_card(ToolStatus::Ok, None, "", "", false, None);
    if let UiNodeKind::ToolCall { tool, .. } = &mut node.kind {
        *tool = "fs_read".to_string();
    }
    assert_eq!(title(&node), "✓ read");
}
