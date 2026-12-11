//! The terminal projection of a session.
//!
//! This crate owns every terminal concern: the view state the renderer reads,
//! the single `render_buffer` rendering entry point, and the [`RestoreGuard`]
//! that returns the terminal to a usable state on every exit path. The semantic
//! model comes from `rsia-ui-model`, which stays free of terminal types.
//!
//! Renderers never diff cells themselves: they fill a ratatui [`Buffer`] and
//! let the terminal backend apply the diff (spec 60.0 AC-20).

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span as TextSpan};
use ratatui::widgets::{Clear, Paragraph, Widget};
use rsia_keymap::{ActionId, Binding, DEFAULT_BINDINGS, primary_chord};
use rsia_ui_model::UiPage;
use unicode_width::UnicodeWidthStr;

pub mod activation;
pub mod approval;
pub mod command;
pub mod completion;
mod composer;
pub mod copy;
pub mod headless;
pub mod history;
pub mod input;
pub mod interactive;
pub mod keybindings;
pub mod keymap;
pub mod layout;
pub mod model_switch;
pub mod newline;
pub mod notification;
pub mod paste;
pub mod projection;
pub mod redraw;
pub mod session;
pub mod session_command;
pub mod session_effort;
pub mod session_model;
mod shell;
pub mod state;
pub mod stream;
pub mod terminal;
pub mod theme;
pub mod view;

mod workspace_label;

pub use copy::{
    Autoscroll, ClickTracker, Clipboard, CopyFormat, CopyMode, CopyOutcome, CopyState,
    RequestedVia, ScrollDirection, SelectionPoint, Span, SpanKind, extract_text, line_span,
    note_for, point_at, relocate, word_span,
};
pub use headless::HeadlessDriver;
pub use input::{
    Editor, EditorOutcome, InputEvent, apply_editor_completion, handle_editor_key,
    handle_editor_key_with_layout, translate,
};
pub use interactive::{Frontend, RunOptions, TuiError, draw_mode, run, run_with, run_with_queue};
pub use keymap::{ViewEffect, apply_view_action, chord_for, context, ends_a_layer, leaves_a_layer};
pub use layout::{LayoutPlan, MIN_HEIGHT, MIN_WIDTH, plan};
pub use model_switch::DefaultModelWriter;
pub use newline::NewlineSupport;
pub use paste::{ClipboardReader, OsClipboardReader, PasteOutcome, PasteResult};
pub use projection::{Projection, ReplayProgress, Step, reload_page};
pub use ratatui::style;
pub use redraw::{
    ANIMATION_DEADLINE, FRAME_GATE, IDLE_DEADLINE, ReconnectEpisode, RedrawState,
    SLOW_RECONNECT_AFTER, SLOW_RECONNECT_FRAME, render_status_only, spinner_frame,
};
pub use rsia_client::ResumeStatus;
pub use rsia_ui_model::ToolStatus;
pub use session::{OpenedSession, PageFetch, SessionError, SessionFactory, Startup, StartupEvent};
pub use session_command::{
    SessionCommandSender, SessionNotice, SubmitDecision, Submitted, spawn_session, submit_decision,
};
pub use session_effort::SessionEffortState;
pub use session_model::SessionModelState;
pub use state::{
    CompletionState, DetailLevel, NoteKind, QueuedSubmit, SessionRef, ShellRun, StatusNote,
    TuiState, TuiView, UiMode,
};
pub use terminal::{
    DrawMode, ExitWatchdog, RestoreGuard, TerminalSession, install_panic_hook,
    restore_process_terminal, restore_terminal,
};
pub use view::{
    EffortPickerData, EffortPickerState, FrameGeometry, FrameRow, LocalCard, ModelPickerState,
    PanelContent, PanelKind, PanelMode, PanelState, RowBreak, SessionPickerState, TranscriptFrame,
    WriteAuthChoice, bash_lines, effort_picker_lines, interaction_modal, last_editor_rect,
    last_frame_geometry, modal_rule, node_lines, render_strip, status_glyph, status_rows,
    tool_lines, transcript_frame, transcript_lines, truncate_display,
};

/// The status rows shared by full and status-only frames.
pub(crate) fn status_lines(view: &TuiState, width: u16) -> Vec<Line<'static>> {
    let session = view
        .branch
        .as_deref()
        .map(str::to_string)
        .unwrap_or_else(|| session_segment(&view.page));
    view::status_rows_with_session(
        &view.page.facts,
        view.session_model.pair(),
        view.session_model
            .display_effort(view.session_effort.level()),
        view.session_effort.level(),
        &view.agent,
        &view.directory,
        &session,
        width,
    )
}

/// Draws the composer status row into `area`.
pub(crate) fn draw_composer_status(view: &TuiState, area: Rect, buffer: &mut Buffer) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let runtime = composer::runtime_state(view);
    let elapsed = composer::step_time(&runtime, view.step_elapsed);
    Paragraph::new(composer::composer_status_line(
        runtime,
        view.spinner_frame,
        elapsed,
        composer::step_token_suffix(view),
        composer::NoteInput::of(view),
        view.detail,
        area.width,
    ))
    .render(area, buffer);
}

/// The session identity segment: the trimmed page title, or eight id chars.
pub(crate) fn session_segment(page: &UiPage) -> String {
    let title = page.title.trim();
    if title.is_empty() {
        short_id(&page.session_id.to_string())
    } else {
        title.to_string()
    }
}

/// The first eight characters of an id, for compact display.
pub(crate) fn short_id(id: &str) -> String {
    id.chars().take(SHORT_ID_CHARS).collect()
}

/// The number of characters shown for a compact id.
pub(crate) const SHORT_ID_CHARS: usize = 8;

/// Renders the whole view into a fresh [`Buffer`].
///
/// This is the single rendering entry point: the interactive terminal and the
/// headless frame path both call it, so they see exactly the same cells.
#[must_use]
pub fn render_buffer(view: &TuiView, width: u16, height: u16) -> Buffer {
    let area = Rect::new(0, 0, width, height);
    let mut buffer = Buffer::empty(area);
    completion::record_frame(area);
    let plan = layout::plan(area, view);
    if plan.too_small {
        view::geometry::invalidate();
        view::geometry::clear_editor();
        view::panel::record_content_height(0);
        view::panel::record_terminal_height(height);
        // No panel row was drawn, so a pre-shrink viewport must not survive
        // into the key path's scroll math.
        view::panel::record_viewport(None);
        Paragraph::new("terminal too small: need 40x10").render(area, &mut buffer);
        return buffer;
    }
    view::geometry::record_editor(plan.editor);
    let content_top = plan.top_bar.y.saturating_add(plan.top_bar.height);
    view::panel::record_content_height(plan.status.y.saturating_sub(content_top));
    view::panel::record_terminal_height(height);
    // Any modal overlay (unified panel, session picker, or model picker) owns
    // the content area while open, replacing the strip, the composer status
    // row, and the editor (spec 60.18 §3.5).
    let overlay_open =
        view.panel.open || view.picker.open || view.model_picker.open || view.effort_picker.open;

    draw_top_bar(view, plan.top_bar, &mut buffer);
    view::draw_transcript(view, plan.transcript, &mut buffer);

    // The unified panel owns the content area when open, so the activity strip
    // yields along with the composer status row and returns on close
    // (spec 60.18 §3.5).
    if !overlay_open
        && let Some(rect) = plan.activity_strip
        && let Some(strip) = render_strip(&view.page, rect.width)
    {
        Paragraph::new(strip).render(rect, &mut buffer);
    }
    completion::render(view, &plan, area, &mut buffer);
    // While a panel owns the content area, its hint row replaces the composer
    // status row (spec 60.18).
    if !overlay_open && let Some(rect) = plan.composer_status {
        draw_composer_status(view, rect, &mut buffer);
    }
    let interaction = view.page.facts.pending_interaction.as_ref();
    if interaction.is_none() && !overlay_open {
        draw_editor(view, plan.editor, &mut buffer);
    }

    if view.model_picker.open {
        // The model picker keeps its p60.17 overlay shape (no title rule, no
        // hint row, no scroll window) but anchors to the status line like
        // every other overlay (spec 60.18 v1.7); the unified panel and the
        // session picker never draw under it. Clear keeps the transcript
        // from showing through.
        let lines = view::model_picker_lines_with_override(
            &view.model_picker,
            width,
            view.session_model.pair(),
        );
        let height = u16::try_from(lines.len())
            .unwrap_or(u16::MAX)
            .min(plan.status.y.saturating_sub(content_top));
        let area = Rect::new(0, plan.status.y.saturating_sub(height), width, height);
        Clear.render(area, &mut buffer);
        buffer.set_style(area, view::overlay_bg());
        Paragraph::new(lines).render(area, &mut buffer);
    } else if view.effort_picker.open {
        let lines = view::effort_picker_lines(&view.effort_picker, width);
        let height = u16::try_from(lines.len())
            .unwrap_or(u16::MAX)
            .min(plan.status.y.saturating_sub(content_top));
        let area = Rect::new(0, plan.status.y.saturating_sub(height), width, height);
        Clear.render(area, &mut buffer);
        buffer.set_style(area, view::overlay_bg());
        Paragraph::new(lines).render(area, &mut buffer);
    } else {
        draw_panel(
            view,
            plan.top_bar,
            plan.status.y,
            width,
            height,
            &mut buffer,
        );

        draw_picker(
            view,
            plan.top_bar,
            plan.status.y,
            width,
            height,
            &mut buffer,
        );
    }

    Paragraph::new(status_lines(view, width))
        .style(theme::hint_style())
        .render(plan.status, &mut buffer);

    if let Some(rect) = plan.hints {
        Paragraph::new(hint_line(&view.keybindings, width))
            .style(theme::hint_style())
            .render(rect, &mut buffer);
    }
    if let Some(interaction) = interaction {
        draw_modal(
            interaction,
            view.approval.focus,
            plan.status.y,
            plan.top_bar,
            width,
            &mut buffer,
        );
    }
    buffer
}

/// The terminal cell of the hardware cursor for the composer.
///
/// The tracked terminal cursor is the composer's visible caret: ratatui shows
/// it at this cell after flushing the frame, and input methods anchor their
/// candidate window here. `None` means the current frame keeps it hidden
/// (spec 60.23, formerly 60.9).
#[must_use]
pub fn editor_cursor_position(view: &TuiView, area: Rect) -> Option<(u16, u16)> {
    let plan = layout::plan(area, view);
    if plan.too_small
        || plan.editor.width == 0
        || plan.editor.height == 0
        || view.page.facts.pending_interaction.is_some()
        || view.picker.open
        || view.model_picker.open
        || view.effort_picker.open
        || view.panel.open
    {
        return None;
    }
    let display = shell::display(&view.draft, view.draft_cursor, view.draft_selection);
    let (column, row) = crate::view::cursor_cell(
        display.draft,
        display.cursor,
        usize::from(plan.editor.width),
        usize::from(plan.editor.height),
    )?;
    Some((
        plan.editor.x.saturating_add(column),
        plan.editor.y.saturating_add(row),
    ))
}

/// Draws the product name, session title, deployment counts, and connection
/// glyph on one row.
///
/// The product name and the glyph keep the default style; the title and the
/// counts use the shared low-emphasis hint style, so the row reads as
/// background information (spec 229 §3.1).
fn draw_top_bar(view: &TuiView, area: Rect, buffer: &mut Buffer) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let glyph = connection_glyph(&view.connection);
    let reserve = usize::from(area.width).saturating_sub(1);
    let left = view::top_bar::render(view, reserve);
    // Every drawn top bar is at least 20 columns wide, so `render` always
    // returns the full brand prefix; its brand-truncating fallback is
    // unreachable from here. `strip_prefix` still degrades quietly instead of
    // panicking if that ever changes.
    let rest = left.strip_prefix(view::top_bar::BRAND).unwrap_or_default();
    let brand = &left[..left.len() - rest.len()];
    let padding = reserve.saturating_sub(left.width());

    let line = Line::from(vec![
        TextSpan::raw(brand),
        TextSpan::styled(rest, theme::hint_style()),
        TextSpan::raw(format!("{}{glyph}", " ".repeat(padding))),
    ]);
    Paragraph::new(line).render(area, buffer);
}

const fn connection_glyph(state: &ResumeStatus) -> &'static str {
    match state {
        ResumeStatus::Attached => "●",
        ResumeStatus::Connecting | ResumeStatus::Reconnecting { .. } => "◌",
        ResumeStatus::Failed { .. } | ResumeStatus::Closed => "○",
    }
}

fn draw_editor(view: &TuiView, area: Rect, buffer: &mut Buffer) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let display = shell::display(&view.draft, view.draft_cursor, view.draft_selection);
    let lines = view::editor_lines(
        display.draft,
        display.cursor,
        display.selection,
        usize::from(area.width),
        usize::from(area.height),
        display.prompt,
        display.placeholder,
    );
    Paragraph::new(lines).render(area, buffer);
}

/// The bottom hint line, built from the effective table's primary chords.
///
/// One fixed segment spells both cancel keys as `esc/ctrl-c cancel`: `esc` is
/// the escape ladder and `ctrl-c` the daemon-level interrupt, and neither is a
/// rebindable view action, so they share one segment rather than two.
/// The view chords come from the rows dispatch resolves through, falling back
/// to the built-in defaults only for a table that somehow lacks a primary row.
pub(crate) fn hint_line(bindings: &[Binding], width: u16) -> String {
    let detail = hint_chord(bindings, ActionId::TranscriptDetailCycle);
    let todo = hint_chord(bindings, ActionId::TodoPanelToggle);
    let paste = hint_chord(bindings, ActionId::InputPasteClipboard);
    if width >= 100 {
        let help = hint_chord(bindings, ActionId::HelpOpen);
        format!("esc/ctrl-c cancel · {paste} paste · {detail} detail · {todo} todo · {help} help")
    } else if width >= 80 {
        format!("esc/ctrl-c cancel · {paste} paste · {detail} detail · {todo} todo")
    } else if width >= 60 {
        format!("esc/ctrl-c cancel · {detail} detail · {todo} todo")
    } else {
        format!("esc/ctrl-c cancel · {detail} detail")
    }
}

/// The hint-line spelling of `action`'s primary chord.
///
/// The bottom bar keeps the historical hyphenated modifier notation
/// (`ctrl-o`, not `ctrl+o`), and every segment uses it so one line never mixes
/// spellings. A table without a primary row falls back to the built-in default.
fn hint_chord(bindings: &[Binding], action: ActionId) -> String {
    let chord = primary_chord(bindings, action)
        .or_else(|| primary_chord(DEFAULT_BINDINGS, action))
        .expect("every hint action keeps a primary row in DEFAULT_BINDINGS");
    chord.canonical().replace('+', "-")
}

/// Draws the approval modal above the status bar, never over the top bar.
///
/// The modal opens with a full-width rule in the editor box's rule style and
/// masks the composer block underneath it, the way the completion overlay
/// clears its own rect. The composer status row comes back as soon as the modal
/// closes, because the next frame draws it again from the same state.
fn draw_modal(
    interaction: &rsia_ui_model::InteractionView,
    focus: crate::approval::ApprovalFocus,
    status_top: u16,
    top_bar: Rect,
    width: u16,
    buffer: &mut Buffer,
) {
    // The rule is a frame row, so it does not count against the content rows.
    let mut lines = vec![view::modal_rule(usize::from(width))];
    lines.extend(interaction_modal(interaction, focus, usize::from(width)));
    let floor = top_bar.y.saturating_add(top_bar.height);
    let height = u16::try_from(lines.len())
        .unwrap_or(u16::MAX)
        .min(status_top.saturating_sub(floor));
    if height == 0 {
        return;
    }
    let top = status_top.saturating_sub(height);
    let area = Rect::new(0, top, width, height);
    Clear.render(area, buffer);
    Paragraph::new(lines).render(area, buffer);
}

/// Draws the unified info panel (spec 60.18).
///
/// The panel is sized to its content or the 60% cap, whichever is smaller;
/// `paint_panel` anchors it to the status line. Its rect is cleared first so
/// the transcript never shows through the title or hint rows.
fn draw_panel(
    view: &TuiView,
    top_bar: Rect,
    status_top: u16,
    width: u16,
    terminal_height: u16,
    buffer: &mut Buffer,
) {
    view::panel::record_viewport(None);
    if !view.panel.open {
        return;
    }
    let content_top = top_bar.y.saturating_add(top_bar.height);
    let available_height = status_top.saturating_sub(content_top);
    let body = view::panel::body(view, width);
    let mut notes: Vec<String> = Vec::new();
    let (mode, hint) = if view.panel.is_trust() {
        (
            PanelMode::Picker,
            format!(
                "automatic context · not file access · {}",
                view::panel::hint(&view.keybindings, PanelMode::Picker)
            ),
        )
    } else if view.panel.is_write_auth() {
        if let Some(reason) = view
            .panel
            .write_auth_status
            .as_ref()
            .and_then(|status| status.reason.as_ref())
        {
            notes.push(format!("reason: {reason}"));
        }
        notes.extend(
            view::panel::WRITE_AUTH_DISCLAIMERS
                .iter()
                .map(|note| (*note).to_string()),
        );
        (
            PanelMode::Picker,
            view::panel::hint(&view.keybindings, PanelMode::Picker),
        )
    } else {
        (
            PanelMode::Info,
            view::panel::hint(&view.keybindings, PanelMode::Info),
        )
    };
    view::panel::record_viewport(paint_panel(
        buffer,
        status_top,
        view::panel::PanelSpec {
            title: &body.title,
            rows: &body.rows,
            mode,
            anchor: view.panel.scroll,
            window_start: 0,
            counter_total: body.counter_total,
            width,
            terminal_height,
            available_height,
            hint: &hint,
            trailing: None,
            notes: &notes,
        },
    ));
}

/// Draws the session picker as a picker-mode panel (spec 60.18).
///
/// The picker is modal: it owns the content area and is the only panel drawn.
/// The approval modal draws later and stays on top.
fn draw_picker(
    view: &TuiView,
    top_bar: Rect,
    status_top: u16,
    width: u16,
    terminal_height: u16,
    buffer: &mut Buffer,
) {
    if !view.picker.open {
        return;
    }
    let content_top = top_bar.y.saturating_add(top_bar.height);
    let available_height = status_top.saturating_sub(content_top);
    let mut rows = view::picker_lines(&view.picker, view.session.session_id, width);
    // The load-more marker is pinned below the window, so an overflowing list
    // can never scroll it out of view.
    let trailing = view::picker_trailing(&view.picker, width);
    if trailing.is_some() {
        rows.pop();
    }
    let hint = view::panel::hint(&view.keybindings, PanelMode::Picker);
    view::panel::record_viewport(paint_panel(
        buffer,
        status_top,
        view::panel::PanelSpec {
            title: "sessions",
            rows: &rows,
            mode: PanelMode::Picker,
            anchor: view.picker.selected,
            window_start: view.picker.window_start,
            counter_total: view.picker.items.len(),
            width,
            terminal_height,
            available_height,
            hint: &hint,
            trailing,
            notes: &[],
        },
    ));
}

/// Paints one rendered panel and returns the content rows it exposed.
///
/// The panel is bottom-anchored: its last row sits just above the status line
/// and it grows upward from there, so transcript rows above the panel stay
/// visible (spec 60.18 §3.1). The rect spans the terminal width and is only
/// as tall as the rendered lines or the available content area, whichever is
/// smaller. `Clear` runs first so no transcript cell shows through.
fn paint_panel(
    buffer: &mut Buffer,
    status_top: u16,
    spec: view::panel::PanelSpec<'_>,
) -> Option<usize> {
    let width = spec.width;
    let available_height = spec.available_height;
    let rendered = view::panel::render(spec)?;
    let visible_rows = rendered.visible_rows;
    let height = u16::try_from(rendered.lines.len())
        .unwrap_or(u16::MAX)
        .min(available_height);
    if width == 0 || height == 0 {
        return None;
    }
    let top = status_top.saturating_sub(height);
    let area = Rect::new(0, top, width, height);
    Clear.render(area, buffer);
    buffer.set_style(area, view::overlay_bg());
    Paragraph::new(rendered.lines).render(area, buffer);
    Some(visible_rows)
}

/// Truncates to `width` characters, appending `…` when anything was dropped.
pub(crate) fn truncate_chars(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut truncated = text.chars().take(width - 1).collect::<String>();
    truncated.push('…');
    truncated
}

/// Copies [`render_buffer`] into an existing frame.
pub fn render_frame(view: &TuiView, frame: &mut ratatui::Frame<'_>) {
    let area = frame.area();
    *frame.buffer_mut() = render_buffer(view, area.width, area.height);
}
