//! The render seam: `render_buffer` is the one entry point, and
//! `render_frame` copies its result into the frame unchanged.

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use rsia_protocol::{AgentId, SessionId, WorkspaceId};
use rsia_tui::{TuiView, render_buffer, render_frame};
use rsia_ui_model::{UiFacts, UiPage};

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
