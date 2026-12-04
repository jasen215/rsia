//! A driver for consumers that need frames without a terminal.
//!
//! The headless driver owns the same [`TuiState`] and [`Projection`] the
//! interactive loop uses. Every frame goes through [`render_buffer`], the
//! single rendering entry point, so a headless consumer observes exactly the
//! cells the terminal draws (spec 60.0 AC-20).

use ratatui::buffer::Buffer;
use rsia_client::ResumeStatus;
use rsia_protocol::NotificationEnvelope;
use rsia_ui_model::UiPage;

use crate::projection::{Projection, Step};
use crate::render_buffer;
use crate::state::{DetailLevel, SessionRef, TuiState};
use crate::view::{ModelPickerState, SessionPickerState};

/// Drives one session projection and renders frames with caller-supplied
/// dimensions.
///
/// Rendering never advances the projection and applying never renders: a
/// caller decides when to read [`Self::buffer`] or [`Self::text`].
#[derive(Debug)]
pub struct HeadlessDriver {
    /// The render input, shared with the interactive terminal.
    pub state: TuiState,
    projection: Projection,
}

impl HeadlessDriver {
    /// A driver over `page`, waiting for its first attachment.
    ///
    /// Identity fields start empty because they are display labels the caller
    /// fills from the session; the transcript and facts come from `page`.
    #[must_use]
    pub fn new(page: UiPage) -> Self {
        Self {
            state: TuiState {
                agent: String::new(),
                workspace: String::new(),
                directory: String::new(),
                branch: None,
                session: SessionRef::from_page(&page),
                notes: Vec::new(),
                picker: SessionPickerState::default(),
                model_picker: ModelPickerState::default(),
                effort_picker: crate::view::EffortPickerState::default(),
                session_effort: crate::session_effort::SessionEffortState::default(),
                session_model: Default::default(),
                page,
                connection: ResumeStatus::Connecting,
                draft: String::new(),
                draft_cursor: 0,
                draft_selection: None,
                shell_run: None,
                transcript_scroll: 0,
                detail: DetailLevel::default(),
                spinner_frame: 0,
                panel: crate::PanelState::default(),
                expanded_tool: None,
                pending_load_older: false,
                approval: Default::default(),
                note: None,
                pending_submit: false,
                queued_inputs: Vec::new(),
                step_output_tokens: None,
                step_elapsed: None,
                copy: crate::copy::CopyState::default(),
                completion: crate::state::CompletionState::default(),
                skills: Vec::new(),
                skills_available: false,
                mcp_configured: None,
                replay_active: false,
                replay: None,
                catching_up: false,
                keybindings: rsia_keymap::DEFAULT_BINDINGS.to_vec(),
            },
            projection: Projection::new(),
        }
    }

    /// Projects one notification onto the state.
    ///
    /// This is [`Projection::apply`] unchanged, so a headless caller sees the
    /// same steps as the interactive loop.
    pub fn apply(&mut self, envelope: &NotificationEnvelope) -> Step {
        let step = self.projection.apply(&mut self.state, envelope);
        self.state.replay_active = self.projection.replay_active();
        self.state.replay = self.projection.replay_mirror();
        step
    }

    /// Renders one whole frame through the shared buffer.
    #[must_use]
    pub fn buffer(&self, width: u16, height: u16) -> Buffer {
        render_buffer(&self.state, width, height)
    }

    /// The frame as text, one row per line.
    ///
    /// This reads the [`Self::buffer`] cells; it is not a second renderer.
    #[must_use]
    pub fn text(&self, width: u16, height: u16) -> String {
        buffer_text(&self.buffer(width, height))
    }
}

/// Joins a buffer's cells row by row, one line per row.
fn buffer_text(buffer: &Buffer) -> String {
    let width = usize::from(buffer.area.width);
    if width == 0 {
        return String::new();
    }
    buffer
        .content()
        .chunks(width)
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}
