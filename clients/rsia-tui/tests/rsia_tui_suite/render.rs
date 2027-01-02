#![allow(dead_code, unused_imports)]
//! The render seam: `render_buffer` is the one entry point, and
//! `render_frame` copies its result into the frame unchanged.

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::{Color, Modifier};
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
        security_profile: None,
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
        mcp_loaded: None,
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
    view.mcp_loaded = mcp;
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

/// Asserts the three-band contract of spec 229 §3.1 on the first row.
///
/// Band one is the product name in the default style, band two is the title
/// and the counts under `hint_style()`, band three is the padding and the
/// connection glyph in the default style.
fn assert_three_bands(title: &str, mcp: Option<usize>, skills: Option<usize>, width: u16) {
    let view = top_bar_view(title, mcp, skills);
    let buffer = render_buffer(&view, width, 24);
    let left = fitted(title, mcp, skills, usize::from(width - 1));
    let left_columns = u16::try_from(left.width()).expect("the left text fits in u16");
    let brand_columns = u16::try_from("RSIA".width()).expect("the brand width fits in u16");

    let brand: String = (0..brand_columns)
        .map(|x| buffer[(x, 0)].symbol())
        .collect();
    assert_eq!(brand, "RSIA", "width {width}");
    for x in 0..brand_columns {
        let style = buffer[(x, 0)].style();
        assert!(
            !style.add_modifier.contains(Modifier::DIM),
            "brand column {x} is dim at width {width}: {style:?}"
        );
        assert_eq!(
            style.fg,
            Some(Color::Reset),
            "brand column {x} is coloured at width {width}: {style:?}"
        );
    }

    let mut dimmed = 0_u16;
    for x in brand_columns..left_columns {
        let cell = &buffer[(x, 0)];
        if cell.symbol().trim().is_empty() {
            continue;
        }
        dimmed += 1;
        let style = cell.style();
        assert!(
            style.add_modifier.contains(Modifier::DIM),
            "column {x} ({:?}) is not dim at width {width}",
            cell.symbol()
        );
        assert_eq!(
            style.fg,
            Some(Color::Reset),
            "column {x} is coloured at width {width}: {style:?}"
        );
    }
    assert!(
        left_columns == brand_columns || dimmed > 0,
        "the low-emphasis band is empty at width {width}, so the check would be vacuous"
    );

    for x in left_columns..width - 1 {
        let cell = &buffer[(x, 0)];
        assert!(
            cell.symbol().trim().is_empty(),
            "unexpected text at padding column {x}: {:?}",
            cell.symbol()
        );
        assert!(
            !cell.style().add_modifier.contains(Modifier::DIM),
            "padding column {x} inherited the dim modifier"
        );
    }

    let glyph = &buffer[(width - 1, 0)];
    assert!(
        matches!(glyph.symbol(), "●" | "◌" | "○"),
        "the last column is not a connection glyph: {:?}",
        glyph.symbol()
    );
    assert!(
        !glyph.style().add_modifier.contains(Modifier::DIM),
        "the connection glyph is dim"
    );
    assert_eq!(
        glyph.style().fg,
        Some(Color::Reset),
        "the connection glyph is coloured"
    );
}

#[test]
fn the_title_and_counts_use_the_hint_style() {
    assert_three_bands("demo", Some(2), Some(14), 120);
}

#[test]
fn a_narrow_top_bar_keeps_the_same_three_bands() {
    assert_three_bands("demo-session", Some(2), Some(14), 20);
}

#[test]
fn an_untitled_bar_with_no_counts_is_brand_padding_and_glyph() {
    assert_three_bands("", None, None, 80);
}

#[test]
fn the_top_bar_stays_low_emphasis_without_colour() {
    let _guard = rsia_tui::theme::install_for_test(
        rsia_tui::theme::Theme::plain(),
        None,
        rsia_tui::theme::ThemeSource::Fallback,
    );
    assert_three_bands("demo", Some(2), Some(14), 120);
}

#[test]
fn a_title_that_starts_with_the_brand_keeps_only_the_leading_prefix_default() {
    // Only the leading product name is default-styled; a title that opens with
    // the same letters is ordinary low-emphasis text (spec 229 §3.2).
    let title = "RSIA corp";
    let view = top_bar_view(title, Some(2), Some(1));
    let buffer = render_buffer(&view, 80, 24);
    let row: String = (0..80).map(|x| buffer[(x, 0)].symbol()).collect();
    assert!(row.starts_with(&format!("RSIA · {title}")), "row: {row:?}");
    let title_start = u16::try_from("RSIA · ".width()).expect("the prefix width fits in u16");
    let title_end = title_start + u16::try_from(title.width()).expect("the title fits in u16");
    for x in title_start..title_end {
        assert!(
            buffer[(x, 0)].style().add_modifier.contains(Modifier::DIM),
            "the title copy at column {x} is not dim"
        );
    }
}
