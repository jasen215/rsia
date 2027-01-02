#![allow(dead_code, unused_imports)]
//! Transcript node rendering: semantic nodes become ratatui lines.

use crate::support;

use rsia_protocol::{
    ContentBlock, EventId, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp, TurnId,
};
use rsia_tui::{DetailLevel, ToolStatus, node_lines, status_glyph, tool_lines};
use rsia_ui_model::project::{MessageView, NodeStamp, project_assistant};
use rsia_ui_model::{NoticeLevel, UiBlock, UiError, UiNode, UiNodeId, UiNodeKind};
use support::{
    assistant_with_reasoning_and_tool_result, bash_card, bash_title, card, child_call,
    failed_call_with_receipt, headless_text, notice, notice_with_level, rendered, rendered_at,
    rendered_bash, result_rows, result_rows_at, tool_card, unsupported, view_with_nodes,
};

fn text_of(lines: &[ratatui::text::Line<'static>]) -> String {
    lines
        .iter()
        .map(|line| {
            line.spans
                .iter()
                .map(|span| span.content.as_ref())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn all_nine_tool_states_have_their_glyph() {
    assert_eq!(status_glyph(ToolStatus::Queued), "…");
    assert_eq!(status_glyph(ToolStatus::Preparing), "…");
    assert_eq!(status_glyph(ToolStatus::Running), "▶");
    assert_eq!(status_glyph(ToolStatus::Ok), "✓");
    assert_eq!(status_glyph(ToolStatus::Failed), "✗");
    assert_eq!(status_glyph(ToolStatus::Denied), "⊘");
    assert_eq!(status_glyph(ToolStatus::Timeout), "⏱");
    assert_eq!(status_glyph(ToolStatus::Cancelled), "■");
    assert_eq!(status_glyph(ToolStatus::Unknown), "?");
}

#[test]
fn a_running_tool_row_is_static_across_frames() {
    let mut view = support::view_with_three_calls();
    view.spinner_frame = 0;
    let first = headless_text(&view, 80, 24);
    view.spinner_frame = 1;
    let second = headless_text(&view, 80, 24);
    assert_eq!(first, second);
    assert!(first.contains("▶"), "running glyph missing: {first}");
}

#[test]
fn an_unknown_node_renders_a_placeholder_and_keeps_neighbours() {
    let view = view_with_nodes(vec![
        notice("before"),
        unsupported("hologram"),
        notice("after"),
    ]);
    let text = headless_text(&view, 80, 24);
    assert!(text.contains("before"));
    assert!(text.contains("[unsupported node]"));
    assert!(text.contains("after"));
}

#[test]
fn detail_levels_control_reasoning_and_result_rows() {
    let node = assistant_with_reasoning_and_tool_result(30);
    assert!(!rendered(&node, DetailLevel::Overview).contains("reasoning"));
    assert!(rendered(&node, DetailLevel::Details).contains("reasoning"));
    assert_eq!(result_rows(&node, DetailLevel::Details), 3);
    assert_eq!(result_rows(&node, DetailLevel::All), 20);
    assert!(rendered(&node, DetailLevel::All).contains("… +10 lines"));
}

#[test]
fn assistant_reasoning_is_hidden_until_all_detail() {
    let node = assistant(UiNodeKind::AssistantMessage {
        blocks: vec![
            UiBlock::Reasoning("reasoning about the task".to_string()),
            UiBlock::Text("the final answer".to_string()),
        ],
        streaming: false,
        error: None,
    });
    let overview = text_of(&node_lines(&node, DetailLevel::Overview, 80, false, None));
    let details = text_of(&node_lines(&node, DetailLevel::Details, 80, false, None));
    let all = text_of(&node_lines(&node, DetailLevel::All, 80, false, None));
    assert!(!overview.contains("reasoning about the task"));
    assert!(!overview.contains("Thinking"));
    assert!(overview.contains("the final answer"));
    assert!(!details.contains("reasoning about the task"));
    assert!(!details.contains("Thinking"));
    assert!(details.contains("the final answer"));
    assert!(all.contains("reasoning about the task"));
}

#[test]
fn a_streaming_assistant_message_has_no_inline_cursor() {
    let node = assistant(UiNodeKind::AssistantMessage {
        blocks: vec![UiBlock::Text("partial".to_string())],
        streaming: true,
        error: None,
    });
    let lines = node_lines(&node, DetailLevel::Details, 80, false, None);
    assert!(text_of(&lines).contains("partial"));
    assert!(!text_of(&lines).contains('▌'));
}

#[test]
fn an_assistant_error_gets_its_own_line() {
    let node = assistant(UiNodeKind::AssistantMessage {
        blocks: vec![UiBlock::Text("partial".to_string())],
        streaming: false,
        error: Some(rsia_ui_model::UiError {
            code: "provider_error".to_string(),
            message: "the provider failed".to_string(),
            retryable: true,
        }),
    });
    let lines = node_lines(&node, DetailLevel::Details, 80, false, None);
    assert_eq!(lines.len(), 2);
    assert!(lines[1].to_string().contains("the provider failed"));
}

#[test]
fn a_user_message_renders_attachments_and_keeps_the_kernel_producer() {
    let node = assistant(UiNodeKind::UserMessage {
        text: "continue the todo".to_string(),
        producer: "kernel:todo".to_string(),
        attachments: vec![
            rsia_ui_model::UiAttachment {
                attachment_id: rsia_protocol::AttachmentId::new(),
                name: "notes.md".to_string(),
                mime: "text/markdown".to_string(),
                size_bytes: 10,
            },
            rsia_ui_model::UiAttachment {
                attachment_id: rsia_protocol::AttachmentId::new(),
                name: "shot.png".to_string(),
                mime: "image/png".to_string(),
                size_bytes: 20,
            },
        ],
    });
    let text = text_of(&node_lines(&node, DetailLevel::Details, 80, false, None));
    assert!(text.contains("continue the todo"));
    assert!(text.contains("[file notes.md]"));
    assert!(text.contains("[image #1]"));
}

#[test]
fn a_child_tool_call_is_indented_and_marked() {
    let lines = tool_lines(&child_call(), DetailLevel::Details, 80, false);
    assert!(lines[0].spans[0].content.starts_with("  ↳"));
}

#[test]
fn failed_tool_result_rows_are_dim_and_the_status_glyph_stays_red() {
    use ratatui::style::{Color, Modifier};

    let node = tool_card(
        ToolStatus::Failed,
        None,
        "",
        "first error\nsecond error",
        false,
        None,
    );
    for (detail, expanded, expected_rows) in [
        (DetailLevel::Overview, false, vec!["first error"]),
        (
            DetailLevel::Details,
            false,
            vec!["first error", "second error"],
        ),
        (
            DetailLevel::Overview,
            true,
            vec!["first error", "second error"],
        ),
    ] {
        let lines = tool_lines(&node, detail, 80, expanded);
        assert_eq!(lines.len(), expected_rows.len() + 1);
        for (line, expected) in lines[1..].iter().zip(expected_rows) {
            assert!(line.to_string().contains(expected));
        }
        assert_eq!(lines[0].spans[0].style.fg, Some(Color::Red));
        assert!(!lines[0].spans[0].style.add_modifier.contains(Modifier::DIM));
        for line in &lines[1..] {
            for span in &line.spans {
                assert!(span.style.add_modifier.contains(Modifier::DIM));
            }
        }
    }
}

#[test]
fn a_failed_call_never_shows_signed_even_with_a_receipt() {
    let node = failed_call_with_receipt();
    let text = rendered(&node, DetailLevel::Details);
    assert!(!text.contains("signed"));
    assert!(text.contains("✗ bash"));
}

#[test]
fn a_successful_call_with_a_receipt_shows_signed() {
    let node = assistant_with_receipt();
    let text = rendered(&node, DetailLevel::Details);
    assert!(text.contains("✓ signed"));
    assert!(text.contains("✓ bash"));
}

#[test]
fn a_truncated_result_still_renders_the_body_without_a_marker_row() {
    let node = assistant(UiNodeKind::ToolCall {
        call_id: rsia_protocol::ToolCallId::new(),
        parent_call_id: None,
        tool: "bash".to_string(),
        args_summary: String::new(),
        status: ToolStatus::Ok,
        elapsed_ms: None,
        result_summary: "one line".to_string(),
        truncated: true,
        receipt: None,
    });
    assert!(rendered(&node, DetailLevel::Details).contains("one line"));
    assert!(!rendered(&node, DetailLevel::Details).contains("truncated"));
}

#[test]
fn a_bash_card_shows_the_tail_and_output_path() {
    let node = assistant(UiNodeKind::BashExecution {
        command: "cargo test".to_string(),
        output_tail: "one\ntwo\nthree\nfour".to_string(),
        exit_code: Some(2),
        cancelled: false,
        truncated: false,
        full_output_path: Some("/tmp/out.log".to_string()),
    });
    let text = text_of(&node_lines(&node, DetailLevel::Details, 80, false, None));
    assert!(text.starts_with("✗ bash"), "{text}");
    assert!(text.contains("cargo test"));
    assert!(!text.contains("exit 2"), "{text}");
    assert!(text.contains("/tmp/out.log"));
    assert!(text.contains("four"));
    assert!(!text.contains("one"));
}

#[test]
fn at_most_the_newest_two_hundred_tool_cards_are_rendered() {
    let nodes = (0..201).map(numbered_card).collect();
    let view = view_with_nodes(nodes);
    let text = headless_text(&view, 80, 800);
    assert!(text.contains("… 1 earlier tool calls"));
    let cards = text.matches("✗ bash").count();
    assert_eq!(cards, 200);
    assert!(text.contains("card 200"));
    assert!(!text.contains("card 0"));
}

#[test]
fn a_long_answer_wraps_instead_of_losing_its_tail() {
    let text = format!("{} TAILEND", "x".repeat(100));
    let node = assistant(UiNodeKind::AssistantMessage {
        blocks: vec![UiBlock::Text(text)],
        streaming: false,
        error: None,
    });
    let view = view_with_nodes(vec![node]);
    let frame = headless_text(&view, 40, 12);
    assert!(frame.contains("TAILEND"));
}

#[test]
fn a_tool_title_has_glyph_status_and_elapsed() {
    let node = tool_card(ToolStatus::Ok, Some(850), "", "", false, None);
    assert!(rendered_at(&node, DetailLevel::Details, 80, false).starts_with("✓ bash · 850ms"));
    let slow = tool_card(ToolStatus::Ok, Some(1_234), "", "", false, None);
    assert!(rendered_at(&slow, DetailLevel::Details, 80, false).starts_with("✓ bash · 1.2s"));
    let none = tool_card(ToolStatus::Ok, None, "", "", false, None);
    assert_eq!(
        rendered_at(&none, DetailLevel::Details, 80, false),
        "✓ bash"
    );
}

#[test]
fn tool_title_text_is_dim_and_the_glyph_keeps_its_status_style() {
    use ratatui::style::{Color, Modifier};

    let states = [
        (ToolStatus::Queued, "…", None, true),
        (ToolStatus::Preparing, "…", None, true),
        (ToolStatus::Running, "▶", Some(Color::Cyan), false),
        (ToolStatus::Ok, "✓", Some(Color::Green), false),
        (ToolStatus::Failed, "✗", Some(Color::Red), false),
        (ToolStatus::Denied, "⊘", Some(Color::Yellow), false),
        (ToolStatus::Timeout, "⏱", Some(Color::Red), false),
        (ToolStatus::Cancelled, "■", Some(Color::Yellow), false),
        (ToolStatus::Unknown, "?", None, true),
    ];
    for (status, glyph, fg, dim_glyph) in states {
        let node = tool_card(status, Some(850), "git diff --stat", "", false, None);
        let lines = tool_lines(&node, DetailLevel::Details, 80, false);
        let title = &lines[0];
        assert_eq!(title.spans[0].content, glyph, "{status:?}");
        assert_eq!(title.spans[0].style.fg, fg, "{status:?}");
        assert_eq!(
            title.spans[0].style.add_modifier.contains(Modifier::DIM),
            dim_glyph,
            "{status:?}"
        );
        for span in &title.spans[1..] {
            assert_eq!(span.style.fg, None, "{status:?} {:?}", span.content);
            assert!(
                span.style.add_modifier.contains(Modifier::DIM),
                "{status:?} {:?}",
                span.content
            );
        }
        assert_eq!(
            title.to_string(),
            format!("{glyph} bash · git diff --stat · 850ms")
        );
    }

    // AC-4: the nested marker is dim; the glyph keeps the Running colour.
    let nested = tool_lines(&support::child_call(), DetailLevel::Details, 80, false);
    let nested = &nested[0];
    assert_eq!(nested.spans[0].content, "  ↳ ");
    assert!(nested.spans[0].style.add_modifier.contains(Modifier::DIM));
    assert_eq!(nested.spans[1].content, "▶");
    assert_eq!(nested.spans[1].style.fg, Some(Color::Cyan));
    assert!(!nested.spans[1].style.add_modifier.contains(Modifier::DIM));
    for span in &nested.spans[2..] {
        assert!(span.style.add_modifier.contains(Modifier::DIM));
        assert_eq!(span.style.fg, None);
    }

    // §5: empty arguments add no separator and no argument span.
    let empty = tool_card(ToolStatus::Ok, None, "", "", false, None);
    let empty = tool_lines(&empty, DetailLevel::Details, 80, false);
    assert_eq!(empty[0].spans.len(), 2);
    assert_eq!(empty[0].spans[1].content, " bash");
    assert!(empty[0].spans[1].style.add_modifier.contains(Modifier::DIM));

    // §5 and AC-6: a span cut by the width keeps its dim style.
    let long = tool_card(
        ToolStatus::Ok,
        Some(850),
        "a-very-long-argument",
        "",
        false,
        None,
    );
    let long = tool_lines(&long, DetailLevel::Details, 20, false);
    let title = &long[0];
    assert!(title.width() <= 20);
    assert_eq!(title.spans[0].content, "✓");
    assert_eq!(title.spans[0].style.fg, Some(Color::Green));
    assert!(!title.spans[0].style.add_modifier.contains(Modifier::DIM));
    for span in &title.spans[1..] {
        assert!(
            span.style.add_modifier.contains(Modifier::DIM),
            "{:?}",
            span.content
        );
        assert_eq!(span.style.fg, None);
    }

    // §4.3: the bash title uses the same rule; the glyph keeps Failed red.
    let bash = bash_card(Some(2), false, None, "", false, None);
    let lines = rsia_tui::bash_lines(&bash, DetailLevel::Details, 80, false, None);
    let title = &lines[0];
    assert_eq!(title.spans[0].content, "✗");
    assert_eq!(title.spans[0].style.fg, Some(Color::Red));
    for span in &title.spans[1..] {
        assert_eq!(span.style.fg, None);
        assert!(span.style.add_modifier.contains(Modifier::DIM));
    }
}

#[test]
fn tool_title_stays_dim_under_the_plain_theme() {
    use ratatui::style::{Color, Modifier};

    let _guard = rsia_tui::theme::install_for_test(
        rsia_tui::theme::Theme::plain(),
        None,
        rsia_tui::theme::ThemeSource::Fallback,
    );
    let node = tool_card(
        ToolStatus::Ok,
        Some(850),
        "git diff --stat",
        "",
        false,
        None,
    );
    let lines = tool_lines(&node, DetailLevel::Details, 80, false);
    let title = &lines[0];
    assert_eq!(title.spans[0].content, "✓");
    assert_eq!(title.spans[0].style.fg, Some(Color::Reset));
    assert!(!title.spans[0].style.add_modifier.contains(Modifier::DIM));
    for span in &title.spans[1..] {
        assert_eq!(span.style.fg, None);
        assert!(span.style.add_modifier.contains(Modifier::DIM));
    }
}

#[test]
fn a_bash_multiline_title_is_dim_and_later_lines_are_not() {
    use ratatui::style::Modifier;

    let node = assistant(UiNodeKind::BashExecution {
        command: "cargo test\ncargo fmt".to_string(),
        output_tail: "tail line".to_string(),
        exit_code: Some(0),
        cancelled: false,
        truncated: false,
        full_output_path: None,
    });
    let lines = node_lines(&node, DetailLevel::All, 80, false, None);
    assert_eq!(lines[0].to_string(), "✓ bash · cargo test");
    for span in &lines[0].spans[1..] {
        assert!(span.style.add_modifier.contains(Modifier::DIM));
    }
    for line in &lines[1..] {
        for span in &line.spans {
            assert!(!span.style.add_modifier.contains(Modifier::DIM), "{line:?}");
        }
    }
}

#[test]
fn narrow_cards_drop_elapsed_below_sixty_columns() {
    let node = tool_card(ToolStatus::Ok, Some(850), "", "", false, None);
    assert!(!rendered_at(&node, DetailLevel::Details, 59, false).contains("850ms"));
    assert!(rendered_at(&node, DetailLevel::Details, 60, false).contains("850ms"));
}

#[test]
fn the_first_argument_line_renders_inline() {
    let node = tool_card(ToolStatus::Ok, None, "a\nb\nc", "", false, None);
    let text = rendered_at(&node, DetailLevel::Details, 80, false);
    assert_eq!(text, "✓ bash · a");
}

#[test]
fn overview_hides_success_but_keeps_the_first_failed_line() {
    let ok = tool_card(ToolStatus::Ok, None, "", "one\ntwo", false, None);
    assert!(!rendered_at(&ok, DetailLevel::Overview, 80, false).contains("one"));
    let failed = tool_card(ToolStatus::Failed, None, "", "boom\ntwo", false, None);
    assert!(rendered_at(&failed, DetailLevel::Overview, 80, false).contains("boom"));
    assert!(!rendered_at(&failed, DetailLevel::Overview, 80, false).contains("two"));
}

#[test]
fn details_show_three_rows_and_all_shows_twenty_with_the_marker() {
    let body = (1..=30)
        .map(|n| format!("result line {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let node = tool_card(ToolStatus::Ok, None, "", &body, false, None);
    assert_eq!(result_rows(&node, DetailLevel::Details), 3);
    assert_eq!(result_rows(&node, DetailLevel::All), 20);
    assert!(rendered_at(&node, DetailLevel::All, 80, false).contains("… +10 lines"));
}

#[test]
fn ten_thousand_result_lines_stay_bounded() {
    let body = (1..=10_000)
        .map(|n| format!("result line {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let node = tool_card(ToolStatus::Ok, None, "", &body, false, None);
    let text = rendered_at(&node, DetailLevel::All, 80, false);
    assert!(text.contains("result line 20"));
    assert!(!text.contains("result line 21"));
    assert!(text.contains("… +9980 lines"));
}

#[test]
fn an_expanded_card_uses_the_all_cap_at_any_detail() {
    let body = (1..=30)
        .map(|n| format!("result line {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let node = tool_card(ToolStatus::Ok, None, "", &body, false, None);
    assert_eq!(result_rows_at(&node, DetailLevel::Overview, 80, true), 20);
    assert!(rendered_at(&node, DetailLevel::Overview, 80, true).contains("… +10 lines"));
}

#[test]
fn below_forty_columns_a_card_is_an_outline() {
    let body = (1..=30)
        .map(|n| format!("result line {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let node = tool_card(
        ToolStatus::Ok,
        None,
        "a\nb",
        &body,
        true,
        Some(rsia_protocol::ReceiptId::new()),
    );
    let text = rendered_at(&node, DetailLevel::All, 39, true);
    assert!(text.contains("result line 1"));
    assert!(!text.contains("result line 2"));
    assert!(!text.contains("signed"));
    assert!(!text.contains("truncated"));
    assert!(text.contains("… +29 lines"));
}

#[test]
fn every_card_line_stays_inside_the_width() {
    let node = tool_card(
        ToolStatus::Ok,
        None,
        "argument-that-is-far-too-long",
        "result-that-is-also-far-too-long",
        false,
        None,
    );
    for line in rendered_at(&node, DetailLevel::Details, 24, false).lines() {
        assert!(line.chars().count() <= 24, "line too wide: {line}");
    }
}

#[test]
fn bash_status_is_derived_from_the_fields_and_the_active_turn() {
    assert!(bash_title(&bash_card(Some(0), false, None, "", false, None), None).contains("✓ bash"));
    assert!(bash_title(&bash_card(Some(2), false, None, "", false, None), None).contains("✗ bash"));
    assert!(bash_title(&bash_card(None, true, None, "", false, None), None).contains("■ bash"));
    assert!(bash_title(&bash_card(None, false, None, "", false, None), None).contains("▶ bash"));
    let old = TurnId::new();
    let current = TurnId::new();
    assert!(
        bash_title(&bash_card(None, false, Some(old), "", false, None), None).contains("? bash")
    );
    assert!(
        bash_title(
            &bash_card(None, false, Some(old), "", false, None),
            Some(&current)
        )
        .contains("? bash")
    );
    assert!(
        bash_title(
            &bash_card(None, false, Some(current), "", false, None),
            Some(&current)
        )
        .contains("▶ bash")
    );
}

#[test]
fn a_bash_title_has_the_derived_glyph_and_no_elapsed() {
    let node = bash_card(Some(2), false, None, "", false, None);
    let text = rendered_bash(&node, DetailLevel::Details, 80, false, None);
    assert!(text.starts_with("✗ bash"));
    let unknown = bash_card(None, false, Some(TurnId::new()), "", false, None);
    assert!(rendered_bash(&unknown, DetailLevel::Details, 80, false, None).starts_with("? bash"));
}

#[test]
fn a_bash_tail_is_the_last_n_lines() {
    let node = bash_card(Some(0), false, None, "one\ntwo\nthree\nfour", false, None);
    let text = rendered_bash(&node, DetailLevel::Details, 80, false, None);
    assert!(text.contains("  four"));
    assert!(!text.contains("  one"));
    let all = rendered_bash(&node, DetailLevel::All, 80, false, None);
    assert!(all.contains("  one"));
}

#[test]
fn bash_auxiliary_lines_show_at_full_width() {
    let node = bash_card(Some(2), false, None, "tail", true, Some("/tmp/out.log"));
    let text = rendered_bash(&node, DetailLevel::Details, 80, false, None);
    assert!(!text.contains("exit 2"));
    assert!(!text.contains("truncated"));
    assert!(text.contains("/tmp/out.log"));
    let cancelled = bash_card(None, true, None, "tail", false, None);
    let text = rendered_bash(&cancelled, DetailLevel::Details, 80, false, None);
    assert_eq!(text.matches("cancelled").count(), 1);
}

#[test]
fn bash_auxiliary_lines_are_suppressed_below_forty_columns() {
    let node = bash_card(Some(2), false, None, "tail", true, Some("/tmp/out.log"));
    let text = rendered_bash(&node, DetailLevel::Details, 39, false, None);
    assert!(text.contains("tail"));
    assert!(!text.contains("truncated"));
    assert!(!text.contains("/tmp/out.log"));
}

#[test]
fn a_bash_card_keeps_the_plain_text_tail_with_its_status_line() {
    let node = bash_card(Some(1), false, None, "boom\nExit code: 3", false, None);
    let text = rendered_bash(&node, DetailLevel::Details, 80, false, None);
    assert!(text.contains("Exit code: 3"), "{text}");
    assert!(!text.contains("exit 1"), "{text}");
}

#[test]
fn bash_never_renders_more_than_twenty_tail_lines() {
    let body = (1..=10_000)
        .map(|n| format!("line {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let node = bash_card(Some(0), false, None, &body, false, None);
    let text = rendered_bash(&node, DetailLevel::All, 80, true, None);
    assert!(text.contains("line 9999"));
    assert!(!text.contains("line 9000"));
}

#[test]
fn bash_failed_overview_shows_the_last_output_line() {
    let node = bash_card(Some(2), false, None, "one\ntwo\nthree", false, None);
    let text = rendered_bash(&node, DetailLevel::Overview, 80, false, None);
    assert!(text.contains("  three"));
    assert!(!text.contains("  two"));
}

#[test]
fn turn_ids_do_not_reorder_cards() {
    let t1 = TurnId::new();
    let t2 = TurnId::new();
    let t3 = TurnId::new();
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
}

#[test]
fn turn_spacing_only_separates_distinct_some_turn_ids() {
    use rsia_tui::view::transcript_lines;

    let t1 = TurnId::new();
    let t2 = TurnId::new();
    let turns = [None, None, Some(t1), Some(t1), Some(t2), Some(t2)];
    let mut nodes = (1..=6)
        .map(|index| card(&format!("node-{index}"), &format!("card{index}")))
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

    // One turn separator plus the trailing blank before the composer.
    assert_eq!(text.iter().filter(|line| line.trim().is_empty()).count(), 2);
    assert_eq!(pos("card3") - pos("card2"), 2);
    assert_eq!(pos("card5") - pos("card4"), 3);
}

fn user_node(text: &str, turn: TurnId) -> UiNode {
    UiNode {
        id: UiNodeId(format!("user:{text}")),
        seq: 0,
        turn_id: Some(turn),
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::UserMessage {
            text: text.to_string(),
            producer: "rsia-tui".to_string(),
            attachments: Vec::new(),
        },
    }
}

fn assistant_node(text: &str, turn: TurnId) -> UiNode {
    UiNode {
        id: UiNodeId(format!("assistant:{text}")),
        seq: 0,
        turn_id: Some(turn),
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::AssistantMessage {
            blocks: vec![UiBlock::Text(text.to_string())],
            streaming: false,
            error: None,
        },
    }
}

fn projected_assistant_node(turn: TurnId, content: Vec<ContentBlock>, is_error: bool) -> UiNode {
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::Assistant,
        content,
        MessageSource {
            producer: "kernel:interrupted".into(),
            form: None,
        },
        None,
        is_error,
        Timestamp::from_millis(1),
    )
    .expect("valid assistant message");
    let mut nodes = Vec::new();
    project_assistant(
        &mut nodes,
        &MessageView::from(&message),
        NodeStamp {
            seq: 2,
            event_id: EventId::new(),
            turn_id: Some(turn),
            created_at: Timestamp::from_millis(1),
        },
    );
    nodes.pop().expect("the message projects one bubble")
}

#[test]
fn a_projected_failed_message_renders_its_body_once_without_an_error_line() {
    let turn = TurnId::new();
    let body = "Evidence is complete; writing the spec now.";
    let node = projected_assistant_node(turn, vec![ContentBlock::Text { text: body.into() }], true);
    let text = text_of(&node_lines(&node, DetailLevel::Details, 80, false, None));

    assert_eq!(text.matches(body).count(), 1, "the body renders once");
    assert!(
        !text
            .lines()
            .any(|line| line.trim_start().starts_with("error:")),
        "no assistant body is rendered as an error line"
    );
}

#[test]
fn a_projected_reasoning_only_failure_occupies_no_rows() {
    use rsia_tui::view::transcript_lines;

    let turn = TurnId::new();
    let reasoning = || {
        vec![ContentBlock::Reasoning {
            text: "secret".into(),
            signature: None,
        }]
    };
    let failed = projected_assistant_node(turn, reasoning(), true);
    let completed = projected_assistant_node(turn, reasoning(), false);
    let rows = |node: &UiNode, detail: DetailLevel| {
        let mut view = view_with_nodes(vec![user_node("question", turn), node.clone()]);
        view.detail = detail;
        transcript_lines(&view, 80)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };

    for detail in [DetailLevel::Overview, DetailLevel::Details] {
        let failed_rows = rows(&failed, detail);
        assert_eq!(
            failed_rows,
            rows(&completed, detail),
            "{detail:?}: a failed reasoning-only node takes exactly the rows of a completed one"
        );
        assert!(!failed_rows.iter().any(|line| line.contains("secret")));
    }
    assert!(
        rows(&failed, DetailLevel::All)
            .iter()
            .any(|line| line.contains("secret"))
    );
}

#[test]
fn an_assistant_body_has_a_blank_above_and_before_its_tool_cards() {
    use rsia_tui::view::transcript_lines;

    let turn = TurnId::new();
    let mut tool = card("c1", "result");
    tool.turn_id = Some(turn);
    let view = view_with_nodes(vec![
        user_node("question", turn),
        assistant_node("answer", turn),
        tool,
    ]);
    let text = transcript_lines(&view, 80)
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let pos = |needle: &str| text.iter().position(|line| line.contains(needle)).unwrap();

    // The user block's bottom padding and the assistant leading blank stack:
    // user text -> 2 blanks -> assistant text.
    assert_eq!(pos("answer") - pos("question"), 3);
    // The assistant body keeps one blank before its tool card.
    assert_eq!(pos("✓") - pos("answer"), 2);
}

#[test]
fn an_invisible_assistant_body_adds_no_spacing() {
    use rsia_tui::view::transcript_lines;

    let turn = TurnId::new();
    let mut hidden = assistant_node("", turn);
    hidden.kind = UiNodeKind::AssistantMessage {
        blocks: vec![UiBlock::Reasoning("secret".to_string())],
        streaming: false,
        error: None,
    };
    let mut tool = card("c1", "result");
    tool.turn_id = Some(turn);
    let mut view = view_with_nodes(vec![user_node("question", turn), hidden, tool]);
    view.detail = DetailLevel::Overview;
    let text = transcript_lines(&view, 80)
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let pos = |needle: &str| text.iter().position(|line| line.contains(needle)).unwrap();

    // Only the user block's own bottom padding separates it from the card.
    assert_eq!(pos("✓") - pos("question"), 2);
}

#[test]
fn a_turn_break_and_an_assistant_leading_blank_do_not_stack() {
    use rsia_tui::view::transcript_lines;

    let first = TurnId::new();
    let second = TurnId::new();
    let mut tool = card("c1", "result");
    tool.turn_id = Some(first);
    let view = view_with_nodes(vec![tool, assistant_node("done", second)]);
    let text = transcript_lines(&view, 80)
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let pos = |needle: &str| text.iter().position(|line| line.contains(needle)).unwrap();

    assert_eq!(pos("done") - pos("✓"), 2);
}

#[test]
fn a_collapsed_marker_keeps_the_assistant_gap_before_it() {
    use rsia_tui::view::transcript_lines;

    let turn = TurnId::new();
    let mut nodes = vec![assistant_node("answer", turn)];
    for index in 0..201 {
        let mut card = card(&format!("c{index}"), "result");
        card.turn_id = Some(turn);
        nodes.push(card);
    }
    let view = view_with_nodes(nodes);
    let text = transcript_lines(&view, 80)
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let pos = |needle: &str| text.iter().position(|line| line.contains(needle)).unwrap();

    let marker = pos("earlier tool calls");
    assert_eq!(marker - pos("answer"), 2, "assistant, blank, marker");
    assert!(
        text[marker + 1].contains('✓'),
        "the first full card follows the marker without another blank"
    );
}

#[test]
fn reasoning_counts_as_visible_body_at_all_detail() {
    use rsia_tui::view::transcript_lines;

    let turn = TurnId::new();
    let mut reasoning = assistant_node("", turn);
    reasoning.kind = UiNodeKind::AssistantMessage {
        blocks: vec![UiBlock::Reasoning("secret".to_string())],
        streaming: false,
        error: None,
    };
    let mut view = view_with_nodes(vec![user_node("question", turn), reasoning]);
    view.detail = DetailLevel::All;
    let text = transcript_lines(&view, 80)
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let pos = |needle: &str| text.iter().position(|line| line.contains(needle)).unwrap();

    assert_eq!(pos("secret") - pos("question"), 3);
}

#[test]
fn an_error_only_assistant_gets_a_leading_blank() {
    use rsia_tui::view::transcript_lines;

    let turn = TurnId::new();
    let mut failed = assistant_node("", turn);
    failed.kind = UiNodeKind::AssistantMessage {
        blocks: Vec::new(),
        streaming: false,
        error: Some(UiError {
            code: "provider_error".to_string(),
            message: "boom".to_string(),
            retryable: false,
        }),
    };
    let view = view_with_nodes(vec![user_node("question", turn), failed]);
    let text = transcript_lines(&view, 80)
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let pos = |needle: &str| text.iter().position(|line| line.contains(needle)).unwrap();

    assert_eq!(pos("error: boom") - pos("question"), 3);
}

#[test]
fn a_non_first_user_message_has_one_blank_above_it() {
    use rsia_tui::view::transcript_lines;

    let turn = TurnId::new();
    let view = view_with_nodes(vec![
        user_node("first", turn),
        assistant_node("answer", turn),
        user_node("second", turn),
    ]);
    let text = transcript_lines(&view, 80)
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let pos = |needle: &str| text.iter().position(|line| line.contains(needle)).unwrap();

    // Assistant trailing blank, then the user entry's leading blank, then the
    // user block's own top padding: one white row plus one padded row.
    assert_eq!(pos("second") - pos("answer"), 3);
}

#[test]
fn an_assistant_at_the_top_of_the_transcript_keeps_a_leading_blank() {
    use rsia_tui::view::transcript_lines;

    let view = view_with_nodes(vec![assistant_node("answer", TurnId::new())]);
    let lines = transcript_lines(&view, 80);
    assert!(lines[0].to_string().trim().is_empty());
    assert!(lines[1].to_string().contains("answer"));
}

#[test]
fn a_final_assistant_keeps_a_blank_before_the_dock() {
    use rsia_tui::view::transcript_lines;

    let view = view_with_nodes(vec![assistant_node("answer", TurnId::new())]);
    let lines = transcript_lines(&view, 80);
    assert!(lines[0].to_string().trim().is_empty());
    assert!(lines[1].to_string().contains("answer"));
    assert!(lines.last().unwrap().to_string().trim().is_empty());
}

#[test]
fn a_final_tool_card_keeps_a_blank_before_the_dock() {
    use rsia_tui::view::transcript_lines;

    let view = view_with_nodes(vec![card("c1", "result")]);
    let lines = transcript_lines(&view, 80);
    assert!(lines.last().unwrap().to_string().trim().is_empty());
}

#[test]
fn the_fold_marker_appears_once_and_keeps_non_card_nodes() {
    let mut nodes = Vec::new();
    for index in 0..201 {
        nodes.push(card(&format!("node-{index}"), &format!("card {index}")));
    }
    nodes.insert(2, notice("between"));
    let mut view = view_with_nodes(nodes);
    view.detail = DetailLevel::Details;
    let text = headless_text(&view, 100, 800);
    assert_eq!(text.matches("earlier tool calls").count(), 1);
    assert!(text.contains("… 1 earlier tool calls"));
    assert!(text.contains("between"));
    assert!(text.contains("card 200"));
    assert!(!text.contains("card 0"));
}

#[test]
fn an_expanded_folded_card_does_not_reappear() {
    let mut view = view_with_nodes(
        (0..201)
            .map(|index| card(&format!("node-{index}"), &format!("card {index}")))
            .collect(),
    );
    view.expanded_tool = Some(UiNodeId("node-0".into()));
    let text = headless_text(&view, 100, 800);
    assert!(!text.contains("card 0"));
}

fn assistant(kind: UiNodeKind) -> UiNode {
    UiNode {
        id: UiNodeId::default(),
        seq: 0,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind,
    }
}

fn assistant_with_receipt() -> UiNode {
    assistant(UiNodeKind::ToolCall {
        call_id: rsia_protocol::ToolCallId::new(),
        parent_call_id: None,
        tool: "bash".to_string(),
        args_summary: String::new(),
        status: ToolStatus::Ok,
        elapsed_ms: None,
        result_summary: "done".to_string(),
        truncated: false,
        receipt: Some(rsia_protocol::ReceiptId::new()),
    })
}

fn numbered_card(index: usize) -> UiNode {
    assistant(UiNodeKind::ToolCall {
        call_id: rsia_protocol::ToolCallId::new(),
        parent_call_id: None,
        tool: "bash".to_string(),
        args_summary: String::new(),
        status: ToolStatus::Failed,
        elapsed_ms: None,
        result_summary: format!("card {index}"),
        truncated: false,
        receipt: None,
    })
}

#[test]
fn the_tool_status_glyph_carries_success_or_failure_color() {
    use ratatui::style::Color;
    let ok = tool_card(ToolStatus::Ok, None, "", "", false, None);
    let line = tool_lines(&ok, DetailLevel::Details, 80, false);
    assert_eq!(line[0].spans[0].style.fg, Some(Color::Green));
    let failed = tool_card(ToolStatus::Failed, None, "", "", false, None);
    let line = tool_lines(&failed, DetailLevel::Details, 80, false);
    assert_eq!(line[0].spans[0].style.fg, Some(Color::Red));
}

#[test]
fn the_transcript_follows_the_newest_rows() {
    let nodes = (0..40)
        .map(|index| notice(&format!("row {index}")))
        .collect();
    let view = view_with_nodes(nodes);
    let text = headless_text(&view, 40, 12);
    assert!(text.contains("row 39"), "newest row missing: {text}");
    assert!(
        !text.contains("row 0"),
        "oldest row must scroll out: {text}"
    );
}

#[test]
fn short_transcripts_stay_top_aligned() {
    let view = view_with_nodes(vec![notice("first"), notice("second")]);
    let text = headless_text(&view, 40, 12);
    assert!(text.contains("first"));
    assert!(text.contains("second"));
}

#[test]
fn a_scroll_offset_moves_the_window_above_the_bottom() {
    let nodes = (0..40)
        .map(|index| notice(&format!("row {index}")))
        .collect();
    let mut view = view_with_nodes(nodes);
    view.transcript_scroll = 3;
    let text = headless_text(&view, 40, 12);
    assert!(text.contains("row 36"), "window: {text}");
    assert!(
        !text.contains("row 39"),
        "newest row must scroll out: {text}"
    );
}

#[test]
fn a_tool_card_uses_the_full_message_width_and_marks_truncation() {
    let call = tool_card(
        ToolStatus::Ok,
        None,
        &format!("pwd {}", "x".repeat(200)),
        "",
        false,
        None,
    );
    let title_id = call.id.clone();
    let view = view_with_nodes(vec![call]);

    for width in [40_u16, 80, 100, 120] {
        let frame = rsia_tui::transcript_frame(&view, width);
        let title = frame
            .rows
            .iter()
            .find(|row| row.node_id == title_id)
            .expect("tool title row")
            .line
            .to_string();
        let body = title.trim_start().trim_end();
        let content_width = usize::from(width.saturating_sub(4));

        // The suffix ends with a space, which merges into the frame padding,
        // so the visible body is one column shorter than the message column.
        assert_eq!(
            unicode_width::UnicodeWidthStr::width(body),
            content_width - 1,
            "tool title should fill the message column at {width}: {title:?}"
        );
        assert!(
            body.ends_with(" ..."),
            "truncated tool title should end with ` ... ` at {width}: {title:?}"
        );
    }
}

#[test]
fn a_short_tool_card_title_is_not_given_a_truncation_marker() {
    let call = tool_card(ToolStatus::Ok, None, "pwd", "", false, None);
    let title_id = call.id.clone();
    let view = view_with_nodes(vec![call]);
    let frame = rsia_tui::transcript_frame(&view, 80);
    let tool_row = frame
        .rows
        .iter()
        .find(|row| row.node_id == title_id)
        .expect("tool title row");
    let visible = tool_row
        .line
        .spans
        .iter()
        .map(|span| span.content.as_ref())
        .collect::<String>();

    assert!(
        !visible.trim_end().ends_with(" ..."),
        "short title: {visible:?}"
    );
}

#[test]
fn tool_result_rows_and_bash_rows_show_the_spaced_truncation_suffix() {
    let long = "x".repeat(200);
    let tool = tool_card(ToolStatus::Ok, None, "pwd", &long, false, None);
    let narrow_width = 24;
    let tool_lines = tool_lines(&tool, DetailLevel::All, narrow_width, false);
    let result = tool_lines
        .iter()
        .find(|line| line.to_string().contains("xxxxxxxx"))
        .expect("tool result row");
    assert!(result.to_string().trim_end().ends_with(" ..."));

    let mut bash = bash_card(Some(0), false, None, &long, false, None);
    if let UiNodeKind::BashExecution { command, .. } = &mut bash.kind {
        *command = format!("echo ok\n{}", "y".repeat(200));
    }
    let bash_lines = rsia_tui::bash_lines(&bash, DetailLevel::All, 40, false, None);
    let command_row = bash_lines
        .iter()
        .find(|line| line.to_string().contains("yyyyyyyy"))
        .expect("bash continuation row");
    assert!(command_row.to_string().trim_end().ends_with(" ..."));
}

#[test]
fn a_provider_retry_warning_renders_the_bang_glyph() {
    let node = notice_with_level(
        NoticeLevel::Warning,
        "provider scheduled 1 retry; last failure: provider_unavailable (HTTP 429) from p/m",
    );
    // `rendered`/`tool_lines` only draw tool cards, so this test uses the
    // general node renderer the transcript itself uses.
    let lines = rsia_tui::node_lines(&node, DetailLevel::Overview, 80, false, None);
    let text = text_of(&lines);
    assert!(
        text.starts_with("! provider scheduled 1 retry"),
        "warning glyph missing: {text}"
    );
}

fn compaction_node(summary: &str, tokens_before: u64) -> UiNode {
    UiNode {
        id: UiNodeId("compaction:fixture".to_string()),
        seq: 0,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::Compaction {
            summary: summary.to_string(),
            tokens_before,
            custom_instructions: None,
        },
    }
}

fn flat(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn a_compaction_row_is_one_line_below_all_detail() {
    let expected = "◆ Context compacted · 123456 tokens before";
    let node = compaction_node("Goal: keep the reply short", 123_456);
    for detail in [DetailLevel::Overview, DetailLevel::Details] {
        let lines = node_lines(&node, detail, 80, false, None);
        assert_eq!(lines.len(), 1, "{detail:?}");
        assert_eq!(text_of(&lines), expected, "{detail:?}");
    }

    let zero = compaction_node("", 0);
    assert_eq!(
        text_of(&node_lines(&zero, DetailLevel::Overview, 80, false, None)),
        "◆ Context compacted · 0 tokens before"
    );
    let huge = compaction_node("", u64::MAX);
    assert_eq!(
        text_of(&node_lines(&huge, DetailLevel::Overview, 80, false, None)),
        "◆ Context compacted · 18446744073709551615 tokens before"
    );

    let mut custom = compaction_node("Goal: hidden", 12);
    if let UiNodeKind::Compaction {
        custom_instructions,
        ..
    } = &mut custom.kind
    {
        *custom_instructions = Some("do not show me".to_string());
    }
    let text = text_of(&node_lines(&custom, DetailLevel::All, 80, false, None));
    assert_eq!(text, "◆ Context compacted · 12 tokens before\nGoal: hidden");
}

#[test]
fn all_detail_shows_the_compaction_summary_as_plain_text() {
    let summary = "Goal: keep the reply short\n# Next\n- run the tests";
    let node = compaction_node(summary, 123_456);
    let lines = node_lines(&node, DetailLevel::All, 80, false, None);
    assert_eq!(lines.len(), 4);
    assert_eq!(
        text_of(&lines),
        format!("◆ Context compacted · 123456 tokens before\n{summary}")
    );
    // Plain text: the Markdown heading marker is preserved literally.
    assert!(text_of(&lines).contains("# Next"));
}

#[test]
fn an_empty_compaction_summary_adds_no_rows() {
    for summary in ["", "   ", "\n\t\n"] {
        let node = compaction_node(summary, 7);
        let lines = node_lines(&node, DetailLevel::All, 80, false, None);
        assert_eq!(lines.len(), 1, "{summary:?}");
        assert_eq!(
            text_of(&lines),
            "◆ Context compacted · 7 tokens before",
            "{summary:?}"
        );
    }

    let trailing = compaction_node("Goal: only\n", 7);
    let lines = node_lines(&trailing, DetailLevel::All, 80, false, None);
    assert_eq!(lines.len(), 2);
    assert_eq!(
        text_of(&lines),
        "◆ Context compacted · 7 tokens before\nGoal: only"
    );

    let interior = compaction_node("a\n\nb", 7);
    let lines = node_lines(&interior, DetailLevel::All, 80, false, None);
    assert_eq!(lines.len(), 4);
    assert_eq!(
        text_of(&lines),
        "◆ Context compacted · 7 tokens before\na\n\nb"
    );
}

#[test]
fn a_narrow_width_keeps_one_logical_compaction_row() {
    let node = compaction_node("Goal: hidden", 123_456);
    for detail in [DetailLevel::Overview, DetailLevel::Details] {
        let lines = node_lines(&node, detail, 20, false, None);
        assert_eq!(lines.len(), 1, "{detail:?}");
    }

    let mut view = view_with_nodes(vec![node]);
    let text = headless_text(&view, 20, 24);
    // Soft wrapping splits the title mid-word at this width; drop all
    // whitespace (including the inserted left padding) to see it whole.
    assert!(
        flat(&text).contains("Contextcompacted"),
        "title missing: {text}"
    );
    assert!(
        flat(&text).contains("tokensbefore"),
        "title missing: {text}"
    );

    view.detail = DetailLevel::All;
    let text = headless_text(&view, 20, 24);
    assert!(
        flat(&text).contains("Goal:hidden"),
        "summary missing: {text}"
    );
}

#[test]
fn all_detail_keeps_a_long_summary_without_panicking() {
    let summary = format!("Goal: keep the reply short\n{}", "x".repeat(400));
    let node = compaction_node(&summary, 123_456);
    let mut view = view_with_nodes(vec![node]);
    view.detail = DetailLevel::All;
    let text = headless_text(&view, 40, 100);
    let squashed = flat(&text);
    assert!(
        squashed.contains("Contextcompacted"),
        "title missing: {text}"
    );
    assert!(
        squashed.contains("Goal:keepthereplyshort"),
        "summary missing: {text}"
    );
    assert!(
        squashed.contains(&"x".repeat(400)),
        "long line truncated: {text}"
    );
}
