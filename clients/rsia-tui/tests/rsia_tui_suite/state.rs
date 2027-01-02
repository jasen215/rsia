#![allow(dead_code, unused_imports)]
//! `TuiState` owns the render input, and the connection field is the client's
//! own resume status rather than a TUI mirror of it.

use crate::support;

use std::time::Duration;

use rsia_client::ResumeStatus;
use rsia_protocol::{AgentId, Cursor, MessageId, Page, SessionId, SessionSummary, Timestamp};
use rsia_tui::{QueuedSubmit, SessionPickerState, TuiState, UiMode};

fn summary() -> SessionSummary {
    SessionSummary {
        session_id: SessionId::new(),
        agent_id: AgentId::parse("agent-a").unwrap(),
        workspace_id: "ws_fixture".to_string(),
        created_at: Timestamp::from_millis(0),
        last_seq: 0,
        turn_count: 0,
        archived: false,
        origin: None,
        security_profile: None,
    }
}

/// A fully spelled view, so every new `TuiState` field must be added here.
fn literal_state() -> TuiState {
    let page = support::view().page;
    TuiState {
        agent: "agent".into(),
        workspace: "ws".into(),
        directory: "ws".into(),
        branch: None,
        session: rsia_tui::SessionRef::from_page(&page),
        notes: Vec::new(),
        picker: rsia_tui::SessionPickerState::default(),
        model_picker: rsia_tui::ModelPickerState::default(),
        effort_picker: rsia_tui::EffortPickerState::default(),
        session_model: Default::default(),
        session_effort: Default::default(),
        page,
        connection: ResumeStatus::Attached,
        draft: String::new(),
        draft_cursor: 0,
        draft_selection: None,
        shell_run: None,
        transcript_scroll: 0,
        detail: Default::default(),
        spinner_frame: 0,
        panel: rsia_tui::PanelState::default(),
        expanded_tool: None,
        pending_load_older: false,
        approval: Default::default(),
        note: None,
        pending_submit: false,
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
        queued_inputs: Vec::new(),
    }
}

#[test]
fn connection_is_the_resume_status_itself() {
    let mut state = literal_state();
    state.connection = ResumeStatus::Reconnecting {
        attempt: 2,
        next_delay: Duration::from_millis(250),
    };
    assert!(matches!(
        state.connection,
        ResumeStatus::Reconnecting { attempt: 2, .. }
    ));
}

#[test]
fn queued_depth_reports_the_latest_submission() {
    let mut state = literal_state();
    assert_eq!(state.queued_depth(), None);
    state.queued_inputs.push(QueuedSubmit {
        message_id: MessageId::new(),
        depth: 1,
        recall: "a".into(),
    });
    state.queued_inputs.push(QueuedSubmit {
        message_id: MessageId::new(),
        depth: 2,
        recall: "b".into(),
    });
    assert_eq!(state.queued_depth(), Some(2));
}

#[test]
fn headless_mode_round_trips_its_dimensions() {
    let mode = UiMode::Headless {
        width: 80,
        height: 24,
    };
    assert!(matches!(
        mode,
        UiMode::Headless {
            width: 80,
            height: 24
        }
    ));
}

#[test]
fn the_unified_panel_starts_closed() {
    let state = support::view();
    assert!(!state.panel.open);
}

#[test]
fn a_fresh_view_carries_the_page_session_and_empty_local_state() {
    let state = support::view();
    assert_eq!(state.session.session_id, state.page.session_id);
    assert_eq!(state.session.agent_id, state.page.agent_id);
    assert_eq!(state.session.workspace_id, state.page.workspace_id);
    assert!(state.notes.is_empty());
    assert!(!state.picker.open);
}

#[test]
fn a_fresh_view_has_no_pending_submit() {
    let state = support::view();
    assert!(!state.pending_submit);
}

#[test]
fn a_fresh_view_has_no_step_data() {
    let state = support::view();
    assert_eq!(state.step_output_tokens, None);
    assert_eq!(state.step_elapsed, None);
}

#[test]
fn opening_a_picker_page_resets_selection_and_load_flags() {
    let mut picker = SessionPickerState {
        open: true,
        selected: 3,
        loading_more: true,
        load_more_failed: true,
        ..SessionPickerState::default()
    };
    let items = vec![summary(), summary()];
    picker.open_page(
        Page {
            items: items.clone(),
            next_cursor: Some(Cursor::new("next")),
            has_more: true,
        },
        42,
    );

    assert!(picker.open);
    assert_eq!(picker.items, items);
    assert_eq!(picker.selected, 0);
    assert_eq!(picker.next_cursor, Some(Cursor::new("next")));
    assert!(picker.has_more);
    assert!(!picker.loading_more);
    assert!(!picker.load_more_failed);
    assert_eq!(picker.now_ms, 42);
}

#[test]
fn the_picker_selection_clamps_and_next_reports_load_more() {
    let mut picker = SessionPickerState::default();
    assert!(picker.accept().is_none());
    assert!(!picker.next());

    let items = vec![summary(), summary()];
    picker.open_page(
        Page {
            items: items.clone(),
            next_cursor: None,
            has_more: true,
        },
        0,
    );

    assert!(!picker.next());
    assert_eq!(picker.selected, 1);
    assert!(picker.next(), "the last item asks for the next page");
    assert_eq!(picker.selected, 1, "next never runs past the last item");
    assert_eq!(picker.accept(), Some(items[1].clone()));

    picker.previous();
    picker.previous();
    assert_eq!(picker.selected, 0, "previous never runs before the first");

    picker.close();
    assert_eq!(picker, SessionPickerState::default());
}

#[test]
fn a_fresh_view_has_no_completion_and_no_replay() {
    let state = support::view();
    assert_eq!(state.completion, rsia_tui::CompletionState::default());
    assert!(!state.replay_active);
}

#[test]
fn the_model_picker_is_a_modal_layer() {
    let mut view = support::view();
    view.model_picker.open = true;
    assert!(view.modal_open());
}
