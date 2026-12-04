//! The render seam: `render_buffer` is the one entry point, and
//! `render_frame` copies its result into the frame unchanged.

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use rsia_protocol::{AgentId, SessionId, WorkspaceId};
use rsia_tui::layout;
use rsia_tui::view::top_bar::fitted;
use rsia_tui::{TuiView, render_buffer, render_frame};
use rsia_ui_model::{UiFacts, UiPage};
use unicode_width::UnicodeWidthStr;

fn view() -> TuiView {
    let page = UiPage {
        session_id: SessionId::new(),
        agent_id: AgentId::parse("agent-a").unwrap(),
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        title: "layout seam".to_string(),
        last_seq: 0,
        nodes: Vec::new(),
        facts: UiFacts::default(),
        has_more: false,
        next_before_seq: None,
    };
    TuiView {
        session: rsia_tui::SessionRef::from_page(&page),
        notes: Vec::new(),
        picker: rsia_tui::SessionPickerState::default(),
        model_picker: rsia_tui::ModelPickerState::default(),
        effort_picker: rsia_tui::EffortPickerState::default(),
        session_model: Default::default(),
        session_effort: Default::default(),
        page,
        connection: rsia_tui::ResumeStatus::Attached,
        draft: String::new(),
        draft_cursor: 0,
        draft_selection: None,
        shell_run: None,
        transcript_scroll: 0,
        detail: rsia_tui::DetailLevel::default(),
        spinner_frame: 0,
        panel: rsia_tui::PanelState::default(),
        expanded_tool: None,
        pending_load_older: false,
        approval: Default::default(),
        note: None,
        pending_submit: false,
        queued_inputs: Vec::new(),
        step_output_tokens: None,
        step_elapsed: None,
        copy: rsia_tui::CopyState::default(),
        completion: rsia_tui::CompletionState::default(),
        skills: Vec::new(),
        skills_available: false,
        mcp_configured: None,
        replay_active: false,
        replay: None,
        catching_up: false,
        keybindings: rsia_keymap::DEFAULT_BINDINGS.to_vec(),
        agent: "agent".to_string(),
        workspace: "workspace".to_string(),
        directory: "workspace".to_string(),
        branch: None,
    }
}

#[test]
fn render_buffer_covers_exactly_the_requested_area() {
    let buffer = render_buffer(&view(), 20, 3);
    assert_eq!(buffer.area.width, 20);
    assert_eq!(buffer.area.height, 3);
    assert_eq!(buffer.content().len(), 60);
}

#[test]
fn detail_level_defaults_to_overview() {
    assert_eq!(
        rsia_tui::DetailLevel::default(),
        rsia_tui::DetailLevel::Overview
    );
}

#[test]
fn render_frame_copies_the_shared_buffer_into_the_frame() {
    let mut terminal = Terminal::new(TestBackend::new(20, 3)).unwrap();
    terminal.draw(|frame| render_frame(&view(), frame)).unwrap();
    let screen = terminal.backend().buffer().clone();
    let expected = render_buffer(&view(), 20, 3);
    assert_eq!(screen.content(), expected.content());
}

#[test]
fn the_top_bar_shows_the_session_title() {
    let buffer = render_buffer(&view(), 80, 24);
    let text: String = buffer
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(text.contains("layout seam"));
}

#[test]
fn the_top_bar_shows_the_product_name_before_the_title() {
    let buffer = render_buffer(&view(), 80, 24);
    let text: String = buffer
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(text.contains("RSIA · layout seam"));
}

#[test]
fn a_terminal_below_the_minimum_height_shows_the_floor_message() {
    let buffer = render_buffer(&view(), 20, 3);
    let text: String = buffer
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(text.contains("terminal too small"));
}

/// A top-bar view with the given title and counts.
fn top_bar_view(title: &str, mcp: Option<usize>, skills: Option<usize>) -> TuiView {
    let mut view = view();
    view.page.title = title.to_string();
    view.mcp_configured = mcp;
    view.skills_available = skills.is_some();
    view.skills = (0..skills.unwrap_or(0))
        .map(|index| format!("skill-{index}"))
        .collect();
    view
}

/// The first rendered row as text, padding and connection glyph included.
fn top_row(view: &TuiView, width: u16) -> String {
    let buffer = render_buffer(view, width, 24);
    (0..width).map(|x| buffer[(x, 0)].symbol()).collect()
}

#[test]
fn ac1_the_top_bar_shows_both_counts_after_the_title() {
    let line = top_row(&top_bar_view("demo", Some(2), Some(14)), 120);
    assert!(
        line.contains("RSIA · demo · [MCP] 2 · [Skill] 14"),
        "line: {line:?}"
    );
    assert_eq!(line.matches(" · ").count(), 3, "line: {line:?}");
}

#[test]
fn ac2_known_zero_counts_are_shown() {
    let line = top_row(&top_bar_view("demo", Some(0), Some(0)), 80);
    assert!(
        line.contains("RSIA · demo · [MCP] 0 · [Skill] 0"),
        "line: {line:?}"
    );
}

#[test]
fn ac3_an_unknown_count_hides_only_its_own_segment() {
    let no_mcp = top_row(&top_bar_view("demo", None, Some(3)), 80);
    assert!(!no_mcp.contains("[MCP]"), "line: {no_mcp:?}");
    assert!(no_mcp.contains("[Skill] 3"), "line: {no_mcp:?}");

    let no_skills = top_row(&top_bar_view("demo", Some(5), None), 80);
    assert!(!no_skills.contains("[Skill]"), "line: {no_skills:?}");
    assert!(no_skills.contains("[MCP] 5"), "line: {no_skills:?}");

    let neither = top_row(&top_bar_view("demo", None, None), 80);
    assert!(neither.contains("RSIA · demo"), "line: {neither:?}");
    assert!(!neither.contains("[MCP]"), "line: {neither:?}");
    assert!(!neither.contains("[Skill]"), "line: {neither:?}");

    let untitled = top_row(&top_bar_view("", Some(2), Some(1)), 80);
    assert!(
        untitled.contains("RSIA · [MCP] 2 · [Skill] 1"),
        "line: {untitled:?}"
    );
    assert!(!untitled.contains("RSIA ·  ·"), "line: {untitled:?}");
}

#[test]
fn ac4_the_top_bar_yields_the_title_then_the_skill_count() {
    for (reserve, expected) in [
        (119_usize, "RSIA · demo-session · [MCP] 2 · [Skill] 14"),
        (49, "RSIA · demo-session · [MCP] 2 · [Skill] 14"),
        (39, "RSIA · demo-ses… · [MCP] 2 · [Skill] 14"),
        (30, "RSIA · demo-session · [MCP] 2"),
        (24, "RSIA · demo-s… · [MCP] 2"),
        (19, "RSIA · d… · [MCP] 2"),
    ] {
        assert_eq!(
            fitted("demo-session", Some(2), Some(14), reserve),
            expected,
            "reserve: {reserve}"
        );
    }

    let line = top_row(&top_bar_view("demo-session", Some(2), Some(14)), 20);
    assert!(line.contains("[MCP] 2"), "line: {line:?}");
    assert!(!line.contains("[Skill]"), "line: {line:?}");
    assert_eq!(line.chars().last(), Some('●'), "line: {line:?}");
}

#[test]
fn ac4_every_width_fits_and_the_bar_stays_one_row() {
    for (mcp, skills) in [
        (None, None),
        (Some(2), None),
        (None, Some(14)),
        (Some(2), Some(14)),
    ] {
        for width in 20..=200_u16 {
            let text = fitted("会话 demo-session", mcp, skills, usize::from(width - 1));
            assert!(
                text.width() <= usize::from(width - 1),
                "width {width}, mcp {mcp:?}, skills {skills:?}: {text:?}"
            );
            let plan = layout::plan(
                ratatui::layout::Rect::new(0, 0, width, 24),
                &top_bar_view("会话 demo-session", mcp, skills),
            );
            assert_eq!(plan.top_bar.height, 1, "width {width}");
        }
    }
}

#[test]
fn a_multiline_title_stays_on_one_row_and_keeps_the_glyph_last() {
    let line = top_row(&top_bar_view("demo\nsession", Some(2), Some(1)), 80);
    assert!(
        line.contains("RSIA · demo session · [MCP] 2 · [Skill] 1"),
        "line: {line:?}"
    );
    assert!(!line.contains('\n'), "line: {line:?}");
    assert_eq!(line.chars().last(), Some('●'), "line: {line:?}");
}

#[test]
fn a_wide_title_truncates_by_display_columns() {
    let line = top_row(&top_bar_view("会话会话会话会话", Some(2), Some(1)), 40);
    assert!(line.contains("[MCP] 2 · [Skill] 1"), "line: {line:?}");
    assert!(line.contains('…'), "line: {line:?}");
    assert_eq!(line.chars().last(), Some('●'), "line: {line:?}");
}
