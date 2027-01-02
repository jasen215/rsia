#![allow(dead_code, unused_imports)]
//! Bottom bar, the activity strip, the todos panel, and the approval modal.

use crate::support;

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier};
use ratatui::text::Line;
use rsia_tui::approval::ApprovalFocus;
use rsia_tui::view::activity::strip_visible;
use rsia_tui::{
    ResumeStatus, TuiView, interaction_modal, layout, render_buffer, render_strip, status_rows,
};
use rsia_ui_model::{TodoItemView, TodoStatus, TodoView, ToolStatus, UiFacts, UiModel, UsageView};
use support::{
    activity_card, facts, headless_text, interaction, notice, todo, view, view_with_interaction,
    view_with_nodes, view_with_todo,
};
use unicode_width::UnicodeWidthStr;

fn activity_view() -> TuiView {
    let mut view = view();
    view.page.facts.todo = Some(todo(
        1,
        &[
            ("a", TodoStatus::Completed),
            ("b", TodoStatus::Completed),
            ("c", TodoStatus::Completed),
            ("d", TodoStatus::Completed),
            ("hidden current", TodoStatus::Pending),
            ("f", TodoStatus::InProgress),
        ],
    ));
    view.page.nodes = (0..5)
        .map(|index| {
            activity_card(
                &format!("call:delegate:{index}"),
                "task_delegate",
                ToolStatus::Running,
            )
        })
        .chain((0..3).map(|index| {
            activity_card(
                &format!("call:shell:{index}"),
                "shell_exec",
                ToolStatus::Running,
            )
        }))
        .collect();
    view
}

#[test]
fn ac1_the_strip_shows_todo_progress_and_both_running_counts() {
    let view = activity_view();
    assert_eq!(
        render_strip(&view.page, 80).unwrap().to_string(),
        "[todo] 4/6 · [subagent] 5 · [shell] 3"
    );
}

#[test]
fn ac2_the_strip_never_prints_a_todo_item() {
    let view = activity_view();
    let line = render_strip(&view.page, 200).unwrap().to_string();
    assert_eq!(line, "[todo] 4/6 · [subagent] 5 · [shell] 3");
    assert!(!line.contains("hidden current"), "line: {line}");
    assert_eq!(line.matches(" · ").count(), 2, "line: {line}");
}

#[test]
fn ac3_a_todo_without_an_open_item_yields_no_segment() {
    for list in [
        todo(
            1,
            &[("a", TodoStatus::Completed), ("b", TodoStatus::Completed)],
        ),
        todo(1, &[("a", TodoStatus::Cancelled)]),
        todo(1, &[]),
    ] {
        let mut view = view();
        view.page.facts.todo = Some(list);
        assert!(render_strip(&view.page, 80).is_none());
        assert!(
            layout::plan(Rect::new(0, 0, 80, 24), &view)
                .activity_strip
                .is_none()
        );
    }
}

#[test]
fn a_finished_todo_keeps_the_row_when_another_segment_has_content() {
    let mut view = view();
    view.page.facts.todo = Some(todo(
        1,
        &[("a", TodoStatus::Completed), ("b", TodoStatus::Completed)],
    ));
    view.page.nodes = vec![activity_card(
        "call:1",
        "task.delegate",
        ToolStatus::Running,
    )];
    assert_eq!(
        render_strip(&view.page, 80).unwrap().to_string(),
        "[subagent] 1"
    );
    assert!(
        layout::plan(Rect::new(0, 0, 80, 24), &view)
            .activity_strip
            .is_some()
    );
}

#[test]
fn ac4_zero_segments_do_not_print() {
    let mut view = view();
    view.page.nodes = vec![
        activity_card("call:1", "task_delegate", ToolStatus::Ok),
        activity_card("call:2", "shell_exec", ToolStatus::Cancelled),
    ];
    assert!(render_strip(&view.page, 80).is_none());

    let mut with_todo = view_with_todo();
    with_todo.page.nodes = view.page.nodes.clone();
    assert_eq!(
        render_strip(&with_todo.page, 80).unwrap().to_string(),
        "[todo] 0/1"
    );
}

#[test]
fn ac5_visibility_and_layout_agree() {
    let empty = view();
    assert!(!strip_visible(&empty.page, 80));
    assert!(
        layout::plan(Rect::new(0, 0, 80, 24), &empty)
            .activity_strip
            .is_none()
    );

    let todo = view_with_todo();
    assert!(strip_visible(&todo.page, 80));
    assert_eq!(
        layout::plan(Rect::new(0, 0, 80, 24), &todo)
            .activity_strip
            .map(|rect| rect.height),
        Some(1)
    );
}

#[test]
fn queued_and_preparing_calls_count_as_activity() {
    for status in [
        ToolStatus::Queued,
        ToolStatus::Preparing,
        ToolStatus::Running,
    ] {
        let mut view = view();
        view.page.nodes = vec![activity_card("call:1", "task.delegate", status)];
        assert_eq!(
            render_strip(&view.page, 80).unwrap().to_string(),
            "[subagent] 1",
            "status: {status:?}"
        );
    }
}

#[test]
fn ac7_both_tool_name_spellings_count() {
    for (tool, expected) in [
        ("task_delegate", "[subagent] 1"),
        ("task.delegate", "[subagent] 1"),
        ("shell_exec", "[shell] 1"),
        ("shell.exec", "[shell] 1"),
    ] {
        let mut view = view();
        view.page.nodes = vec![activity_card("call:1", tool, ToolStatus::Running)];
        assert_eq!(
            render_strip(&view.page, 80).unwrap().to_string(),
            expected,
            "tool: {tool}"
        );
    }

    let mut mixed = view();
    mixed.page.nodes = vec![
        activity_card("call:1", "task.delegate", ToolStatus::Running),
        activity_card("call:2", "shell_exec", ToolStatus::Running),
    ];
    assert_eq!(
        render_strip(&mixed.page, 80).unwrap().to_string(),
        "[subagent] 1 · [shell] 1"
    );
}

#[test]
fn ac8_terminal_and_unknown_cards_do_not_count() {
    for status in [
        ToolStatus::Ok,
        ToolStatus::Failed,
        ToolStatus::Denied,
        ToolStatus::Timeout,
        ToolStatus::Cancelled,
        ToolStatus::Unknown,
    ] {
        let mut view = view();
        view.page.nodes = vec![
            activity_card("call:1", "task_delegate", status),
            activity_card("call:2", "shell_exec", status),
        ];
        assert!(render_strip(&view.page, 80).is_none(), "status: {status:?}");
    }
}

#[test]
fn ac9_the_strip_uses_the_hint_style() {
    let mut view = view_with_nodes(vec![notice("body")]);
    view.page.facts.todo = Some(todo(1, &[("open", TodoStatus::Pending)]));
    let line = render_strip(&view.page, 80).unwrap();
    assert_eq!(line.style.fg, None);
    assert!(line.style.add_modifier.contains(Modifier::DIM));

    let frame = render_buffer(&view, 80, 24);
    let rect = layout::plan(Rect::new(0, 0, 80, 24), &view)
        .activity_strip
        .expect("the strip reserves a row");
    let expected = "[todo] 0/1";
    let text_width = u16::try_from(expected.width()).expect("the text fits in u16");
    let rendered: String = (rect.x..rect.x + text_width)
        .map(|x| frame[(x, rect.y)].symbol().to_string())
        .collect();
    assert_eq!(rendered, expected);
    for x in rect.x..rect.x + text_width {
        let cell = &frame[(x, rect.y)];
        assert!(
            cell.style().add_modifier.contains(Modifier::DIM),
            "cell at ({x}, {}) is not dim",
            rect.y
        );
        assert_eq!(
            cell.style().fg,
            Some(Color::Reset),
            "cell at ({x}, {}) is not default coloured",
            rect.y
        );
    }
}

#[test]
fn the_strip_drops_segments_from_the_tail() {
    let view = activity_view();
    for (width, expected) in [
        (80_u16, "[todo] 4/6 · [subagent] 5 · [shell] 3"),
        (37, "[todo] 4/6 · [subagent] 5 · [shell] 3"),
        (25, "[todo] 4/6 · [subagent] 5"),
        (20, "[todo] 4/6"),
        (12, "[todo] 4/6"),
    ] {
        assert_eq!(
            render_strip(&view.page, width).unwrap().to_string(),
            expected,
            "width: {width}"
        );
    }
    assert!(render_strip(&view.page, 11).is_none());
}

#[test]
fn a_lone_wide_segment_is_truncated_to_the_width() {
    let mut view = view();
    view.page.nodes = (0..12)
        .map(|index| {
            activity_card(
                &format!("call:{index}"),
                "task_delegate",
                ToolStatus::Running,
            )
        })
        .collect();
    assert_eq!(
        render_strip(&view.page, 12).unwrap().to_string(),
        "[subagent] …"
    );
    assert_eq!(
        render_strip(&view.page, 13).unwrap().to_string(),
        "[subagent] 12"
    );
}

#[test]
fn a_three_digit_todo_count_truncates_at_the_minimum_width() {
    let items = (0..200)
        .map(|index| TodoItemView {
            content: format!("item {index}"),
            status: if index < 100 {
                TodoStatus::Completed
            } else {
                TodoStatus::Pending
            },
        })
        .collect();
    let mut view = view();
    view.page.facts.todo = Some(TodoView {
        version: 1,
        items,
        fingerprint: "fixture".to_string(),
    });
    assert_eq!(
        render_strip(&view.page, 12).unwrap().to_string(),
        "[todo] 100/…"
    );
}

fn activity_pages() -> Vec<TuiView> {
    let mut subagent = view();
    subagent.page.nodes = vec![activity_card(
        "call:1",
        "task.delegate",
        ToolStatus::Running,
    )];
    let mut shell = view();
    shell.page.nodes = vec![activity_card("call:1", "shell.exec", ToolStatus::Running)];
    vec![view(), view_with_todo(), subagent, shell, activity_view()]
}

#[test]
fn ac6_visibility_and_width_hold_at_every_width() {
    for view in activity_pages() {
        for width in 0..=200 {
            let visible = strip_visible(&view.page, width);
            let rendered = render_strip(&view.page, width);
            assert_eq!(visible, rendered.is_some(), "width: {width}");
            if let Some(line) = rendered {
                assert!(
                    line.to_string().width() <= usize::from(width),
                    "width: {width}, line: {line}"
                );
            }
        }
    }
}

#[test]
fn status_rows_degrade_by_width() {
    let wide = status_rows(&facts(), "a", "w", "s", 100);
    assert_eq!(wide.len(), 1);
    assert!(wide[0].to_string().contains("model[high]"));
    let narrow = status_rows(&facts(), "a", "w", "s", 39);
    assert_eq!(narrow.len(), 1);
    assert!(narrow[0].to_string().contains("model[high]"));
}

#[test]
fn an_idle_note_is_not_repeated_in_the_status_row() {
    let mut view = view();
    view.draft = "x".to_string();
    view.show_note(rsia_tui::NoteKind::Info, "same note");

    let text = headless_text(&view, 80, 24);
    assert_eq!(text.matches("same note").count(), 1, "text: {text}");
}

#[test]
fn a_note_keeps_the_composer_row_visible() {
    let mut view = view();
    view.show_note(rsia_tui::NoteKind::Info, "hidden composer note");

    let plan = layout::plan(Rect::new(0, 0, 80, 24), &view);
    assert!(plan.composer_status.is_some());
    let text = headless_text(&view, 80, 24);
    assert_eq!(
        text.matches("hidden composer note").count(),
        1,
        "text: {text}"
    );
}

fn with_rate(facts: &mut UiFacts, tokens: Option<u64>, wall: Option<u64>) {
    let usage = facts.usage.as_mut().expect("usage");
    usage.step_output_tokens = tokens;
    usage.step_wall_time_ms = wall;
}

#[test]
fn the_status_row_shows_the_step_rate_before_context() {
    let mut facts = facts();
    with_rate(&mut facts, Some(1_234), Some(100_000));
    let row = status_rows(&facts, "a", "w", "s", 100)[0].to_string();
    assert!(row.contains("12.3 tok/s"), "row: {row}");
    let rate = row.find("12.3 tok/s").unwrap();
    let context = row.find("50.00%/10K").unwrap();
    let model = row.find("model[high]").unwrap();
    assert!(rate < context && context < model, "row: {row}");
    assert_eq!(
        status_rows(&facts, "a", "w", "s", 100)[0].to_string(),
        row,
        "the same facts must render the same string while a step is unchanged"
    );
}

#[test]
fn a_rate_at_or_above_one_hundred_is_a_whole_number() {
    let mut facts = facts();
    with_rate(&mut facts, Some(12_060), Some(100_000));
    let row = status_rows(&facts, "a", "w", "s", 100)[0].to_string();
    assert!(row.contains("121 tok/s"), "row: {row}");
    assert!(!row.contains("120.6"), "row: {row}");
}

#[test]
fn a_rate_that_rounds_to_one_hundred_is_a_whole_number() {
    let mut facts = facts();
    with_rate(&mut facts, Some(9_996), Some(100_000));
    let row = status_rows(&facts, "a", "w", "s", 100)[0].to_string();
    assert!(row.contains("100 tok/s"), "row: {row}");
    assert!(!row.contains("100.0"), "row: {row}");
}

#[test]
fn a_missing_or_zero_rate_segment_is_omitted() {
    for (tokens, wall) in [
        (None, Some(100_000)),
        (Some(1_234), Some(0)),
        (Some(0), Some(100_000)),
    ] {
        let mut facts = facts();
        with_rate(&mut facts, tokens, wall);
        let row = status_rows(&facts, "a", "w", "s", 100)[0].to_string();
        assert!(
            !row.contains("tok/s"),
            "tokens={tokens:?} wall={wall:?} row: {row}"
        );
    }
}

#[test]
fn the_rate_segment_is_dropped_before_context_and_model() {
    let mut facts = facts();
    with_rate(&mut facts, Some(1_234), Some(100_000));
    facts.model = Some(UiModel {
        provider: "t".into(),
        id: "m".repeat(30),
        effort: None,
    });
    let row = status_rows(&facts, "a", "w", "s", 50)[0].to_string();
    assert!(!row.contains("tok/s"), "row: {row}");
    assert!(row.contains("mmm"), "row: {row}");
}

#[test]
fn a_rate_bearing_row_never_exceeds_the_width_bands() {
    let mut facts = facts();
    with_rate(&mut facts, Some(1_234), Some(100_000));
    for width in [39, 40, 80] {
        let row = status_rows(&facts, "a", "w", "s", width)[0].to_string();
        assert!(
            row.width() <= usize::from(width),
            "width {width} row overflows: {row}"
        );
        assert!(row.contains("model[high]"), "width {width} row: {row}");
    }
}

#[test]
fn a_zero_or_one_column_status_row_with_a_rate_does_not_panic() {
    let mut facts = facts();
    with_rate(&mut facts, Some(1_234), Some(100_000));
    for width in [0, 1] {
        assert_eq!(status_rows(&facts, "a", "w", "s", width).len(), 1);
    }
}

#[test]
fn the_modal_lists_the_three_choices_and_blocks_the_editor() {
    let lines = interaction_modal(&interaction(), ApprovalFocus::AllowOnce, 80);
    assert!(
        lines
            .iter()
            .any(|line| line.to_string().contains("[o] allow once"))
    );
    assert!(
        lines
            .iter()
            .any(|line| line.to_string().contains("[a] always allow"))
    );
    assert!(
        lines
            .iter()
            .any(|line| line.to_string().contains("[d] deny"))
    );
    let view = view_with_interaction();
    assert!(!headless_text(&view, 80, 24).contains("> draft"));
}

fn choice<'a>(lines: &'a [Line<'static>], needle: &str) -> &'a Line<'static> {
    lines
        .iter()
        .find(|line| line.to_string().contains(needle))
        .unwrap_or_else(|| panic!("missing {needle}"))
}

#[test]
fn the_first_choice_is_focused_by_default() {
    let lines = interaction_modal(&interaction(), ApprovalFocus::AllowOnce, 80);
    let first = choice(&lines, "[o] allow once");
    assert!(first.to_string().starts_with("› [o] allow once"));
    assert_eq!(first.style.fg, Some(Color::Cyan));
    assert!(first.style.add_modifier.contains(Modifier::BOLD));
    assert!(!first.style.add_modifier.contains(Modifier::REVERSED));
    assert!(
        choice(&lines, "[a] always allow")
            .to_string()
            .starts_with("  [a] always allow")
    );
    assert!(
        choice(&lines, "[d] deny")
            .to_string()
            .starts_with("  [d] deny")
    );
}

#[test]
fn the_focused_deny_line_takes_the_selection_style() {
    let lines = interaction_modal(&interaction(), ApprovalFocus::Deny, 80);
    let deny = choice(&lines, "[d] deny");
    assert!(deny.to_string().starts_with("› [d] deny"));
    assert_eq!(deny.style.fg, Some(Color::Cyan));
    assert!(deny.style.add_modifier.contains(Modifier::BOLD));
    // An unfocused row keeps the tone color it was built with.
    let allow = choice(&lines, "[o] allow once");
    assert_eq!(allow.style.fg, None);
    assert!(!allow.style.add_modifier.contains(Modifier::BOLD));
}

#[test]
fn an_unfocused_deny_line_keeps_its_danger_color() {
    let lines = interaction_modal(&interaction(), ApprovalFocus::AllowOnce, 80);
    assert_eq!(choice(&lines, "[d] deny").style.fg, Some(Color::Red));
}

#[test]
fn the_a_row_carries_the_server_rule_summary() {
    let mut view = interaction();
    view.options[1].label = "always allow cargo test (this project)".to_string();
    let lines = interaction_modal(&view, ApprovalFocus::AllowProject, 80);
    let row = choice(&lines, "[a] always allow cargo test (this project)");
    assert!(row.to_string().starts_with("› [a] always allow cargo test"));
}

#[test]
fn the_a_row_is_absent_when_the_daemon_offers_no_project_rule() {
    let mut view = interaction();
    view.options.retain(|option| option.id != "always_allow");
    let lines = interaction_modal(&view, ApprovalFocus::AllowOnce, 80);
    assert!(!lines.iter().any(|line| line.to_string().contains("[a]")));
    assert!(
        lines
            .iter()
            .any(|line| line.to_string().contains("[d] deny"))
    );
}

#[test]
fn the_modal_still_never_exceeds_fifteen_rows() {
    let lines = interaction_modal(&interaction(), ApprovalFocus::AllowProject, 80);
    assert!(lines.len() <= rsia_tui::view::MODAL_MAX_ROWS);
}

fn suggestion(summary: &str, path: &str) -> rsia_protocol::ApprovalSuggestionView {
    rsia_protocol::ApprovalSuggestionView {
        summary: summary.to_string(),
        matcher: rsia_protocol::PermissionMatcherView::Path {
            path: path.to_string(),
            access: rsia_protocol::PathAccess::Read,
        },
        scope: rsia_protocol::PermissionScope::Project,
    }
}

fn batch_interaction() -> rsia_ui_model::InteractionView {
    let mut view = interaction();
    view.title = "permission.request".into();
    view.detail = "2 path(s): read /ext/a; read /ext/b".into();
    view.can_remember = Some(false);
    view.can_remember_session = Some(true);
    view.options = vec![
        rsia_ui_model::InteractionOption {
            id: "allow_once".into(),
            label: "allow once".into(),
            tone: None,
        },
        rsia_ui_model::InteractionOption {
            id: "allow_session".into(),
            label: "allow this session".into(),
            tone: None,
        },
        rsia_ui_model::InteractionOption {
            id: "deny".into(),
            label: "deny".into(),
            tone: Some(rsia_ui_model::InteractionTone::Danger),
        },
    ];
    view.suggestions = vec![
        suggestion("read /ext/a", "/ext/a"),
        suggestion("read /ext/b", "/ext/b"),
    ];
    view
}

#[test]
fn a_batched_modal_lists_every_suggestion_row() {
    let lines = interaction_modal(&batch_interaction(), ApprovalFocus::AllowOnce, 80);
    let texts: Vec<String> = lines.iter().map(|line| line.to_string()).collect();
    assert!(
        texts.iter().any(|line| line.contains("read /ext/a")),
        "{texts:?}"
    );
    assert!(
        texts.iter().any(|line| line.contains("read /ext/b")),
        "{texts:?}"
    );
    assert!(texts.iter().any(|line| line.contains("[o] allow once")));
    assert!(
        texts
            .iter()
            .any(|line| line.contains("[s] allow this session"))
    );
    assert!(texts.iter().any(|line| line.contains("[d] deny")));
    assert!(!texts.iter().any(|line| line.contains("[a]")));
}

#[test]
fn a_batched_modal_truncates_suggestion_rows_to_width() {
    let mut view = batch_interaction();
    view.suggestions[0].summary = format!("read /{}", "x".repeat(120));
    let lines = interaction_modal(&view, ApprovalFocus::AllowOnce, 20);
    let row = lines
        .iter()
        .map(|line| line.to_string())
        .find(|line| line.starts_with("read /"))
        .expect("the suggestion row");
    assert!(UnicodeWidthStr::width(row.as_str()) <= 20, "row: {row}");
    assert!(row.ends_with('…'), "row: {row}");
}

#[test]
fn a_single_suggestion_adds_no_suggestion_row() {
    let mut view = batch_interaction();
    view.detail = "summary".into();
    view.suggestions.truncate(1);
    view.can_remember_session = Some(false);
    view.options.retain(|option| option.id != "allow_session");
    let lines = interaction_modal(&view, ApprovalFocus::AllowOnce, 80);
    assert!(
        !lines
            .iter()
            .any(|line| line.to_string().contains("read /ext/a"))
    );
}

#[test]
fn a_short_modal_keeps_every_choice_and_drops_entry_rows() {
    let view = batch_interaction();
    // Title, three choices, and one entry row.
    let lines = rsia_tui::view::modal_lines(&view, ApprovalFocus::AllowOnce, 80, 5);
    let texts: Vec<String> = lines.iter().map(|line| line.to_string()).collect();
    assert_eq!(texts.len(), 5, "{texts:?}");
    assert!(texts.iter().any(|line| line.contains("[o] allow once")));
    assert!(
        texts
            .iter()
            .any(|line| line.contains("[s] allow this session"))
    );
    assert!(texts.iter().any(|line| line.contains("[d] deny")));
    assert!(
        texts.iter().any(|line| line.contains("2 path(s)")),
        "{texts:?}"
    );
    // The detail row lists both entries, so the summary appears once: no
    // suggestion row fit at five rows.
    assert_eq!(
        texts
            .iter()
            .filter(|line| line.contains("read /ext/a"))
            .count(),
        1,
        "{texts:?}"
    );
    // One more row brings the first suggestion back.
    let wider = rsia_tui::view::modal_lines(&view, ApprovalFocus::AllowOnce, 80, 6);
    let wider: Vec<String> = wider.iter().map(|line| line.to_string()).collect();
    assert_eq!(
        wider
            .iter()
            .filter(|line| line.contains("read /ext/a"))
            .count(),
        2,
        "{wider:?}"
    );
}

#[test]
fn a_batched_modal_fits_eight_suggestions_in_fifteen_rows() {
    let mut view = batch_interaction();
    view.suggestions = (0..8)
        .map(|index| suggestion(&format!("read /ext/{index}"), &format!("/ext/{index}")))
        .collect();
    let lines = rsia_tui::view::modal_lines(&view, ApprovalFocus::AllowOnce, 80, 15);
    assert!(
        lines.len() <= rsia_tui::view::MODAL_MAX_ROWS,
        "{}",
        lines.len()
    );
    for index in 0..8 {
        assert!(
            lines
                .iter()
                .any(|line| line.to_string().contains(&format!("read /ext/{index}"))),
            "suggestion {index} is missing"
        );
    }
    assert!(
        lines
            .iter()
            .any(|line| line.to_string().contains("[d] deny"))
    );
}

#[test]
fn the_modal_orders_title_detail_display_suggestions_then_choices() {
    let mut view = batch_interaction();
    view.display = Some(rsia_protocol::ApprovalDisplayView {
        action: rsia_protocol::ApprovalAction::WriteFile,
        target: "2 paths (first: /ext/a)".into(),
    });
    let lines = interaction_modal(&view, ApprovalFocus::AllowSession, 80);
    let texts: Vec<String> = lines.iter().map(|line| line.to_string()).collect();
    let position = |needle: &str| {
        texts
            .iter()
            .position(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle}: {texts:?}"))
    };
    assert!(position("permission.request") < position("2 path(s)"));
    let exact = |needle: &str| {
        texts
            .iter()
            .position(|line| line == needle)
            .unwrap_or_else(|| panic!("missing row {needle}: {texts:?}"))
    };
    assert!(position("2 path(s)") < position("write_file 2 paths"));
    assert!(position("write_file 2 paths") < exact("read /ext/a"));
    assert!(exact("read /ext/a") < exact("read /ext/b"));
    assert!(exact("read /ext/b") < position("[o] allow once"));
    assert!(position("[o] allow once") < position("[d] deny"));
    for line in &lines {
        if line.to_string().starts_with("› ") {
            let text = line.to_string();
            assert!(
                text.contains("[o]")
                    || text.contains("[s]")
                    || text.contains("[a]")
                    || text.contains("[d]"),
                "focus landed on {text}"
            );
        }
    }
}

#[test]
fn a_batched_modal_draws_every_choice_on_a_short_terminal() {
    let mut view = view_with_interaction();
    view.page.facts.pending_interaction = Some(batch_interaction());
    let text = headless_text(&view, 40, 10);
    assert!(text.contains("[o] allow once"), "{text}");
    assert!(text.contains("[s] allow this session"), "{text}");
    assert!(text.contains("[d] deny"), "{text}");
}

#[test]
fn the_modal_shows_the_display_row_under_the_summary() {
    let mut view = interaction();
    view.display = Some(rsia_protocol::ApprovalDisplayView {
        action: rsia_protocol::ApprovalAction::WriteFile,
        target: "/work/a.txt".into(),
    });
    let lines = interaction_modal(&view, ApprovalFocus::AllowOnce, 80);
    let summary = lines
        .iter()
        .position(|l| l.to_string() == view.detail)
        .unwrap();
    let display = lines
        .iter()
        .position(|l| l.to_string() == "write_file /work/a.txt")
        .unwrap();
    assert!(display > summary, "display follows summary");
    assert!(
        display
            < lines
                .iter()
                .position(|l| l.to_string().contains("[o] allow once"))
                .unwrap()
    );
}

#[test]
fn the_display_row_is_truncated_to_the_terminal_width() {
    let mut view = interaction();
    view.display = Some(rsia_protocol::ApprovalDisplayView {
        action: rsia_protocol::ApprovalAction::RunCommand,
        target: "你".repeat(100),
    });
    let lines = interaction_modal(&view, ApprovalFocus::AllowOnce, 20);
    let row = lines
        .iter()
        .find(|l| l.to_string().starts_with("run_command"))
        .unwrap()
        .to_string();
    assert!(UnicodeWidthStr::width(row.as_str()) <= 20, "row: {row}");
    assert!(row.ends_with('…'), "row: {row}");
}

#[test]
fn a_shell_escalation_detail_prefix_is_visible_in_an_eighty_column_modal() {
    let mut card = interaction();
    card.detail = "cwd=/w root=/ext access=read shell command level=confirm ruleset=rsia.shell.risk.v4 rule_ids=shell.risk.destructive fingerprint=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    card.display = Some(rsia_protocol::ApprovalDisplayView {
        action: rsia_protocol::ApprovalAction::RunCommand,
        target: "rm -rf src".to_string(),
    });
    let mut view = view_with_interaction();
    view.page.facts.pending_interaction = Some(card);
    let text = headless_text(&view, 80, 24);
    assert!(text.contains("[o] allow once"), "{text}");
    assert!(text.contains("cwd=/w root=/ext access=read"), "{text}");
    assert!(!text.contains("fingerprint="), "{text}");
    assert!(text.contains("run_command rm -rf src"), "{text}");
}

#[test]
fn a_missing_display_keeps_the_old_rows() {
    let lines = interaction_modal(&interaction(), ApprovalFocus::AllowOnce, 80);
    assert!(
        !lines
            .iter()
            .any(|l| l.to_string().starts_with("run_command "))
    );
}

#[test]
fn the_modal_opens_with_the_editor_rule() {
    let width = 80_usize;
    let columns = u16::try_from(width).expect("fits");
    let rows = |view: &rsia_tui::TuiView| rsia_tui::render_buffer(view, columns, 24);
    let text =
        |row: &[ratatui::buffer::Cell]| row.iter().map(|cell| cell.symbol()).collect::<String>();
    let is_rule = |row: &[ratatui::buffer::Cell]| text(row) == "─".repeat(width);

    let modal_frame = rows(&view_with_interaction());
    let modal_rows: Vec<&[ratatui::buffer::Cell]> = modal_frame.content().chunks(width).collect();
    let title = modal_rows
        .iter()
        .position(|row| text(row).contains("Approve bash"))
        .expect("the modal title");
    assert!(title > 0, "the rule sits above the title");
    assert!(
        is_rule(modal_rows[title - 1]),
        "the modal opens with a rule"
    );

    // The rule uses the editor box's own rule style.
    let editor_frame = rows(&view());
    let editor_rule = editor_frame
        .content()
        .chunks(width)
        .find(|row| is_rule(row))
        .expect("the editor box top rule");
    assert_eq!(modal_rows[title - 1][0].style(), editor_rule[0].style());
    assert_eq!(modal_rows[title - 1][0].style().fg, Some(Color::DarkGray));
    assert!(
        modal_rows[title - 1][0]
            .style()
            .add_modifier
            .contains(Modifier::DIM)
    );

    // The modal masks the composer status row instead of leaving fragments of
    // it beside a short line (spec 61.5's overlay clears its rect first too).
    assert_eq!(text(modal_rows[title + 1]).trim(), "rm -rf build");
    assert!(
        !modal_rows
            .iter()
            .any(|row| text(row).contains("awaiting approval")),
        "the composer status row is covered while the modal is open"
    );
}

#[test]
fn status_rows_follow_the_width_bands() {
    let full = status_rows(&facts(), "a", "w", "s", 100);
    assert!(full[0].to_string().contains("model[high]"));
    assert!(full[0].to_string().contains("50.00%/10K"));
    assert!(!full[0].to_string().contains('$'));
    let model_note = status_rows(&facts(), "a", "w", "s", 40);
    assert_eq!(model_note.len(), 1);
    assert!(model_note[0].to_string().contains("model[high]"));

    let identity_only = status_rows(&facts(), "a", "w", "s", 39);
    assert_eq!(identity_only.len(), 1);
}

#[test]
fn identity_segments_are_cleaned_and_empty_becomes_dash() {
    let rows = status_rows(&facts(), "a|b", "", "  ", 80);
    let row = rows[0].to_string();
    assert!(row.starts_with('-'), "empty identity: {row}");
    assert!(!row.contains('|'));
    let control = status_rows(&facts(), "a\nb", "w", "s", 80);
    assert!(control[0].to_string().starts_with("w(s)"));
}

#[test]
fn identity_keeps_three_segments_below_twenty_four_columns() {
    for width in [24_u16, 23, 20] {
        let rows = status_rows(
            &facts(),
            "agent-is-long",
            "workspace-is-long",
            "session-is-long",
            width,
        );
        let row = rows[0].to_string();
        assert!(
            row.chars().count() <= usize::from(width),
            "width {width}: {row}"
        );
        assert!(!row.is_empty(), "width {width}");
    }
}

#[test]
fn second_row_drops_cost_then_ctx_but_never_the_model() {
    let long_model = "m".repeat(85);
    let facts = UiFacts {
        model: Some(UiModel {
            provider: "t".into(),
            id: long_model.clone(),
            effort: None,
        }),
        usage: Some(UsageView {
            context_tokens: Some(1),
            context_window: Some(2),
            output_tokens: None,
            cached_tokens: None,
            cost_micros: Some(9_990_000),
            cache: None,
            step_output_tokens: None,
            step_wall_time_ms: None,
        }),
        ..UiFacts::default()
    };
    let row = status_rows(&facts, "a", "w", "s", 100)[0].to_string();
    assert!(!row.contains('$'));
    assert!(!row.contains("50%"));

    let overflowing = "m".repeat(120);
    let facts = UiFacts {
        model: Some(UiModel {
            provider: "t".into(),
            id: overflowing,
            effort: None,
        }),
        ..UiFacts::default()
    };
    let row = status_rows(&facts, "a", "w", "s", 100)[0].to_string();
    assert_eq!(row.chars().count(), 100);
    assert!(row.trim_end().ends_with('…'));
}

#[test]
fn the_session_segment_uses_the_title_then_eight_id_chars() {
    let mut view = view();
    view.page.title = "  named session  ".into();
    view.directory = "child".into();
    view.branch = None;
    let text = headless_text(&view, 80, 24);
    assert!(text.contains("child"));
    assert!(text.contains("named session"));

    view.page.title = "   ".into();
    let id = view.page.session_id.to_string();
    let short: String = id.chars().take(8).collect();
    let view2 = view.clone();
    let text = headless_text(&view2, 80, 24);
    assert!(text.contains(&short));
    assert!(!text.contains(&id));
}

#[test]
fn every_resume_status_has_its_top_bar_glyph_and_none_reaches_the_status_rows() {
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
        let top = frame.lines().next().unwrap();
        assert!(top.ends_with(glyph), "top row: {top}");
        let bottom: String = frame.lines().rev().take(2).collect();
        for connection in ['●', '◌', '○'] {
            assert!(
                !bottom.contains(connection),
                "status row repeated a glyph: {bottom}"
            );
        }
    }
}

#[test]
fn the_identity_row_keeps_all_three_segments_at_width_40() {
    let rows = status_rows(
        &facts(),
        "agent-agent-agent",
        "workspace-x",
        "session-xx",
        40,
    );
    let row = rows[0].to_string();
    assert!(row.contains("workspace"), "missing workspace: {row}");
    assert!(row.chars().count() <= 40, "row too wide: {row}");
}

#[test]
fn hints_follow_the_width_bands() {
    // The two fixed cancel keys share one segment: the new spelling is there
    // and the old join between the two segments is gone.
    let assert_one_cancel_segment = |frame: &str| {
        assert!(frame.contains("esc/ctrl-c cancel"), "cancel hint: {frame}");
        assert!(
            !frame.contains("cancel · ctrl-c"),
            "the two cancel keys share one segment: {frame}"
        );
    };

    let wide = headless_text(&view(), 100, 24);
    assert_one_cancel_segment(&wide);
    assert!(!wide.contains("enter send"), "enter send is gone: {wide}");
    assert!(wide.contains("ctrl-o detail"));
    assert!(wide.contains("ctrl-t todo"));
    assert!(wide.contains("F1 help"));

    let medium = headless_text(&view(), 60, 24);
    assert_one_cancel_segment(&medium);
    assert!(
        !medium.contains("enter send"),
        "enter send is gone: {medium}"
    );
    assert!(!medium.contains("F1 help"));
    assert!(medium.contains("ctrl-t todo"));

    let narrow = headless_text(&view(), 40, 24);
    assert_one_cancel_segment(&narrow);
    // The merged segment runs to 33 columns, so the whole 40-column band keeps
    // the trailing `detail` segment. The old two-segment spelling ran to 42 and
    // lost it to truncation, so asserting only the head would have passed then.
    assert!(
        narrow.contains("ctrl-o detail"),
        "the narrow band truncated the hint: {narrow}"
    );
    assert!(
        !narrow.contains("enter send"),
        "enter send is gone: {narrow}"
    );
    assert!(!narrow.contains("ctrl-t todo"));
}

#[test]
fn the_bottom_rows_share_the_composer_hint_style() {
    let mut view = view();
    view.show_note(rsia_tui::NoteKind::Info, "hint style");
    let plan = layout::plan(Rect::new(0, 0, 100, 24), &view);
    let buffer = rsia_tui::render_buffer(&view, 100, 24);
    let assert_dim = |rect: Rect, label: &str| {
        let mut seen = 0;
        for y in rect.y..rect.y + rect.height {
            for x in rect.x..rect.x + rect.width {
                let cell = &buffer[(x, y)];
                if cell.symbol().trim().is_empty() {
                    continue;
                }
                seen += 1;
                assert!(
                    cell.style().add_modifier.contains(Modifier::DIM),
                    "{label} cell at ({x}, {y}) is not dim: {:?}",
                    cell.symbol()
                );
            }
        }
        assert!(
            seen > 0,
            "{label} row is empty, so the check would be vacuous"
        );
    };
    assert_dim(plan.status, "status");
    assert_dim(plan.hints.expect("hints"), "hints");
    assert_dim(
        plan.composer_status.expect("composer status"),
        "composer status",
    );
}

#[test]
fn the_status_row_right_aligns_the_model_and_uses_uppercase_units() {
    let facts = UiFacts {
        model: Some(UiModel {
            provider: "t".into(),
            id: "deepseek/deepseek-flash".into(),
            effort: Some("low".into()),
        }),
        usage: Some(UsageView {
            context_tokens: Some(100_000),
            context_window: Some(1_000_000),
            output_tokens: None,
            cached_tokens: None,
            cost_micros: None,
            cache: None,
            step_output_tokens: None,
            step_wall_time_ms: None,
        }),
        ..UiFacts::default()
    };
    let row = status_rows(&facts, "a", "rsia", "main", 80)[0].to_string();
    assert!(row.contains("10.00%/1M"), "row: {row}");
    assert!(row.ends_with("deepseek/deepseek-flash[low]"), "row: {row}");
    assert_eq!(row.chars().count(), 80);
}

#[test]
fn the_status_row_measures_wide_characters_in_columns() {
    let mut view = view();
    view.directory = "项目目录".into();
    view.branch = Some("功能分支".into());
    let text = headless_text(&view, 40, 24);
    let row = text.lines().last().expect("status row");
    assert!(
        row.width() <= 40,
        "status row overflowed: {row:?} is {} columns",
        row.width()
    );

    let rows = status_rows(&facts(), "a", "项目目录", "功能分支", 40);
    let row = rows[0].to_string();
    assert!(row.width() <= 40, "status row overflowed: {row:?}");
}

#[test]
fn context_without_a_token_count_is_unknown_not_zero() {
    let facts = UiFacts {
        usage: Some(UsageView {
            context_tokens: None,
            context_window: Some(1_000_000),
            output_tokens: None,
            cached_tokens: None,
            cost_micros: None,
            cache: None,
            step_output_tokens: None,
            step_wall_time_ms: None,
        }),
        ..UiFacts::default()
    };
    let row = status_rows(&facts, "a", "w", "s", 80)[0].to_string();
    assert!(row.contains("--/1M"), "row: {row}");
    assert!(!row.contains("0.00%"), "row: {row}");
}

#[test]
fn context_usage_is_capped_at_one_hundred_percent() {
    let facts = UiFacts {
        usage: Some(UsageView {
            context_tokens: Some(1_500),
            context_window: Some(1_000),
            output_tokens: None,
            cached_tokens: None,
            cost_micros: None,
            cache: None,
            step_output_tokens: None,
            step_wall_time_ms: None,
        }),
        ..UiFacts::default()
    };
    let row = status_rows(&facts, "a", "w", "s", 80)[0].to_string();
    assert!(row.contains("100.00%/1K"), "row: {row}");
}

#[test]
fn the_status_row_shows_off_as_an_effort_level() {
    let facts = UiFacts {
        model: Some(UiModel {
            provider: "t".into(),
            id: "deepseek/deepseek-flash".into(),
            effort: Some("off".into()),
        }),
        ..UiFacts::default()
    };
    let wide = status_rows(&facts, "a", "rsia", "main", 80)[0].to_string();
    assert!(
        wide.ends_with("deepseek/deepseek-flash[off]"),
        "row: {wide}"
    );
    let narrow = status_rows(&facts, "a", "rsia", "main", 40)[0].to_string();
    assert!(narrow.contains("[off]"), "row: {narrow}");
}

#[test]
fn the_status_row_omits_the_effort_brackets_when_unconfigured() {
    let facts = UiFacts {
        model: Some(UiModel {
            provider: "t".into(),
            id: "deepseek/deepseek-flash".into(),
            effort: None,
        }),
        ..UiFacts::default()
    };
    let wide = status_rows(&facts, "a", "rsia", "main", 80)[0].to_string();
    assert!(!wide.contains('['), "row: {wide}");
    assert!(wide.ends_with("deepseek/deepseek-flash"), "row: {wide}");
}

#[test]
fn hints_follow_the_effective_chords() {
    let mut state = view();
    state.keybindings = rsia_keymap::overlay(
        rsia_keymap::DEFAULT_BINDINGS,
        &std::collections::BTreeMap::from([
            (
                rsia_keymap::ActionId::TranscriptDetailCycle,
                vec![rsia_keymap::KeyChord::ctrl(rsia_keymap::KeyName::Char('d'))],
            ),
            (
                rsia_keymap::ActionId::TodoPanelToggle,
                vec![rsia_keymap::KeyChord::ctrl(rsia_keymap::KeyName::Char('y'))],
            ),
            (
                rsia_keymap::ActionId::HelpOpen,
                vec![rsia_keymap::KeyChord::ctrl(rsia_keymap::KeyName::Char('h'))],
            ),
        ]),
    );
    let wide = headless_text(&state, 100, 24);
    assert!(wide.contains("ctrl-d detail"), "{wide}");
    assert!(wide.contains("ctrl-y todo"), "{wide}");
    assert!(wide.contains("ctrl-h help"), "{wide}");
    assert!(!wide.contains("ctrl-o detail"), "{wide}");
    assert!(!wide.contains("F1 help"), "{wide}");
}

fn with_turn_cache(facts: &mut UiFacts, read: Option<u64>, prompt: u64) {
    let usage = facts.usage.as_mut().expect("usage");
    usage.cache = Some(rsia_ui_model::CacheUsageView {
        session: None,
        turn: rsia_ui_model::CacheCountsView::new(read, None, prompt),
    });
}

#[test]
fn the_status_row_shows_the_turn_cache_percent() {
    let mut facts = facts();
    with_turn_cache(&mut facts, Some(940), 1_000);
    let row = status_rows(&facts, "a", "w", "s", 100)[0].to_string();
    assert!(row.contains("cache 94%"), "row: {row}");
    assert!(row.find("cache 94%").unwrap() < row.find("50.00%/10K").unwrap());
}

#[test]
fn the_status_row_omits_the_cache_segment_without_turn_data() {
    let facts = facts();
    let row = status_rows(&facts, "a", "w", "s", 100)[0].to_string();
    assert!(!row.contains("cache"), "row: {row}");
}

#[test]
fn the_status_row_never_falls_back_to_the_session_cache() {
    let mut facts = facts();
    facts.usage.as_mut().unwrap().cache = Some(rsia_ui_model::CacheUsageView {
        session: rsia_ui_model::CacheCountsView::new(Some(900), None, 1_000),
        turn: None,
    });
    let row = status_rows(&facts, "a", "w", "s", 100)[0].to_string();
    assert!(!row.contains("cache"), "row: {row}");
}

#[test]
fn the_cache_segment_is_dropped_before_context() {
    let mut facts = facts();
    with_turn_cache(&mut facts, Some(940), 1_000);
    with_rate(&mut facts, Some(1_234), Some(100_000));

    let with_rate = status_rows(&facts, "a", "w", "s", 60)[0].to_string();
    assert!(with_rate.contains("12.3 tok/s"), "row: {with_rate}");
    assert!(with_rate.contains("cache 94%"), "row: {with_rate}");

    let no_rate = status_rows(&facts, "a", "w", "s", 40)[0].to_string();
    assert!(!no_rate.contains("tok/s"), "row: {no_rate}");
    assert!(no_rate.contains("cache 94%"), "row: {no_rate}");

    let no_cache = status_rows(&facts, "a", "w", "s", 34)[0].to_string();
    assert!(!no_cache.contains("cache"), "row: {no_cache}");
    assert!(no_cache.contains("50.00%/10K"), "row: {no_cache}");
    assert!(no_cache.contains("model[high]"), "row: {no_cache}");
}

#[test]
fn a_cache_row_never_exceeds_the_width_bands() {
    let mut facts = facts();
    with_turn_cache(&mut facts, Some(940), 1_000);
    with_rate(&mut facts, Some(1_234), Some(100_000));
    for width in [39, 40, 60, 80] {
        let row = status_rows(&facts, "a", "w", "s", width)[0].to_string();
        assert!(row.width() <= usize::from(width), "width {width}: {row}");
        assert!(row.contains("model[high]"), "width {width}: {row}");
    }
}
