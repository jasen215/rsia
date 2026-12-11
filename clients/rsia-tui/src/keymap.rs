//! The TUI boundary for `rsia-keymap` (spec 60.2 §5).
//!
//! This module translates crossterm key events into keymap chords, builds the
//! dispatcher context from view state, and applies the actions that only change
//! view state. Actions with side effects (submit, cancel, approval, replay) are
//! handed back to the event loop as [`ViewEffect::LoopOwned`].

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rsia_keymap::{Action, ApprovalKey, CopyKey, EscapeStep, KeyChord, KeyContext, KeyName};
use rsia_ui_model::UiNodeId;

use crate::copy::CopyMode;
use crate::state::{DetailLevel, TuiState};
use crate::view::is_tool_card;

/// What applying a view action did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewEffect {
    /// View state changed; draw a full frame.
    Redraw,
    /// Nothing the screen shows changed.
    Unchanged,
    /// The event loop owns this action.
    LoopOwned,
}

impl DetailLevel {
    /// Cycles `Overview -> Details -> All -> Overview`.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Overview => Self::Details,
            Self::Details => Self::All,
            Self::All => Self::Overview,
        }
    }
}

/// Maps a crossterm key event to a keymap chord.
///
/// Alphabetic characters are lowercased and `Shift` is kept separately, so a
/// terminal that reports `Char('E') + SHIFT` and one that reports
/// `Char('e') + SHIFT` resolve the same way. Key codes the table never uses
/// return `None`.
#[must_use]
pub fn chord_for(key: KeyEvent) -> Option<KeyChord> {
    let mut shift = key.modifiers.contains(KeyModifiers::SHIFT);
    let key_name = match key.code {
        KeyCode::Char(' ') => KeyName::Space,
        KeyCode::Char(character) => {
            // Some terminals report an uppercase character without SHIFT.
            // Preserve the case as a modifier so `G` and `Shift+G` dispatch
            // through the same chord.
            shift |= character.is_ascii_uppercase();
            KeyName::Char(character.to_ascii_lowercase())
        }
        KeyCode::Enter => KeyName::Enter,
        KeyCode::Esc => KeyName::Esc,
        KeyCode::Tab => KeyName::Tab,
        KeyCode::Backspace => KeyName::Backspace,
        KeyCode::Delete => KeyName::Delete,
        KeyCode::Up => KeyName::Up,
        KeyCode::Down => KeyName::Down,
        KeyCode::Left => KeyName::Left,
        KeyCode::Right => KeyName::Right,
        KeyCode::Home => KeyName::Home,
        KeyCode::End => KeyName::End,
        KeyCode::PageUp => KeyName::PageUp,
        KeyCode::PageDown => KeyName::PageDown,
        KeyCode::F(number) => KeyName::Function(number),
        _ => return None,
    };
    Some(KeyChord {
        key: key_name,
        ctrl: key.modifiers.contains(KeyModifiers::CONTROL),
        alt: key.modifiers.contains(KeyModifiers::ALT),
        shift,
    })
}

/// Builds the dispatcher context from the current view and loop state.
#[must_use]
pub fn context(view: &TuiState, replay_active: bool) -> KeyContext {
    KeyContext {
        approval_open: view.page.facts.pending_interaction.is_some(),
        // A panel owns input through the picker layer; `panel_info` narrows it
        // to the read-only variant. The trust panel stays a picker so Enter
        // resolves to `PickerAccept`. The Todo and Help toggles read
        // `panel_info` instead of a legacy layer flag.
        picker_open: view.picker.open || view.panel.open,
        model_picker_open: view.model_picker.open,
        effort_picker_open: view.effort_picker.open,
        panel_info: view.panel.open
            && !view.panel.is_trust()
            && !view.panel.is_write_auth()
            && !view.picker.open,
        replay_active,
        help_open: false,
        todo_open: false,
        copy_open: view.copy.mode == CopyMode::Keyboard,
        active_turn: view.page.facts.active_turn.is_some(),
        shell_run: view.shell_run.is_some(),
        draft_empty: view.draft.is_empty(),
    }
}

/// Whether a repeated event for `action` must be dropped because the action
/// ends or closes a layer (spec 60.15 §3.5). Movement stays repeatable.
///
/// Keep in step with [`leaves_a_layer`]: the two deliberately differ on
/// `Submit` (repeat only), `PasteClipboard` (repeat only, so a held Ctrl+V
/// does not re-read the pasteboard), `CopyToggle` (repeat only, so a held
/// toggle cannot flip back), `Approval(FocusNext | FocusPrev)` (repeat only,
/// so held arrows keep moving), and `EscapeStep` (every step except `Nothing`
/// here; only layer exits arm a guard).
#[must_use]
pub fn ends_a_layer(action: Action, context: &KeyContext) -> bool {
    match action {
        Action::Submit | Action::PickerCancel => true,
        // A held Ctrl+V must not re-read the pasteboard on every repeat.
        Action::PasteClipboard => true,
        // An info panel swallows Enter, so it never leaves the layer.
        Action::PickerAccept | Action::PickerSetDefault => !context.panel_info,
        Action::Approval(ApprovalKey::FocusNext | ApprovalKey::FocusPrev) => false,
        Action::Approval(_) => true,
        Action::CopyToggle => true,
        Action::Copy(CopyKey::Copy | CopyKey::Exit) => true,
        Action::Escape(step) => step != EscapeStep::Nothing,
        Action::HelpToggle => context.help_open || context.panel_info,
        Action::TodoToggle => context.todo_open || context.panel_info,
        _ => false,
    }
}

/// Whether `action` leaves the layer that owns input, so the resolved chord
/// needs an activation guard (spec 60.15 §3.5).
///
/// No approval key is listed: the handler arms its own 300 ms close guard on
/// the branch that really sends, and the focus keys never leave the layer.
///
/// Keep in step with [`ends_a_layer`]; the deliberate differences are `Submit`
/// and `Accept` (repeat only), `PasteClipboard` (repeat only), `CopyToggle`
/// (context-dependent), and `EscapeStep` (only layer exits arm).
#[must_use]
pub fn leaves_a_layer(action: Action, context: &KeyContext) -> bool {
    match action {
        Action::Approval(_) => false,
        // Paste reads do not leave a layer, so they never arm a guard.
        Action::PasteClipboard => false,
        Action::PickerCancel => true,
        // An info panel swallows Enter, so it never leaves the layer.
        Action::PickerAccept | Action::PickerSetDefault => !context.panel_info,
        Action::Copy(CopyKey::Copy | CopyKey::Exit) => true,
        Action::CopyToggle => context.copy_open,
        // Only the steps that leave a layer install a guard. `CancelTurn` and
        // `ClearDraft` stay in the ladder: guarding them would swallow the
        // ladder's own next step (spec 60.15 §3.5 install-point list).
        Action::Escape(
            EscapeStep::DenyApproval
            | EscapeStep::CancelReplay
            | EscapeStep::CloseOverlay
            | EscapeStep::CancelShell,
        ) => true,
        Action::HelpToggle => context.help_open || context.panel_info,
        Action::TodoToggle => context.todo_open || context.panel_info,
        _ => false,
    }
}

/// Applies an action that only mutates view state.
pub fn apply_view_action(view: &mut TuiState, action: Action) -> ViewEffect {
    match action {
        Action::DetailCycle => {
            view.detail = view.detail.next();
            view.expanded_tool = None;
            ViewEffect::Redraw
        }
        Action::CardExpand => {
            let Some(id) = newest_tool_card(view) else {
                return ViewEffect::Unchanged;
            };
            view.expanded_tool = if view.expanded_tool.as_ref() == Some(&id) {
                None
            } else {
                Some(id)
            };
            ViewEffect::Redraw
        }
        Action::PageOlder => {
            view.pending_load_older = true;
            ViewEffect::Redraw
        }
        Action::ScrollBottom => {
            if view.transcript_scroll == 0 {
                return ViewEffect::Unchanged;
            }
            view.transcript_scroll = 0;
            ViewEffect::Redraw
        }
        Action::HelpToggle => {
            view.toggle_help();
            ViewEffect::Redraw
        }
        Action::TodoToggle => {
            view.toggle_todos();
            ViewEffect::Redraw
        }
        Action::ClearView => ViewEffect::Redraw,
        Action::Swallow => ViewEffect::Unchanged,
        Action::Escape(EscapeStep::CloseOverlay) => {
            if view.panel.open {
                view.panel.close();
            }
            ViewEffect::Redraw
        }
        Action::Escape(EscapeStep::Nothing) => ViewEffect::Unchanged,
        Action::PickerCancel => {
            if view.picker.open {
                view.picker.close();
            } else {
                view.panel.close();
            }
            ViewEffect::Redraw
        }
        Action::Submit
        | Action::Newline
        | Action::Complete
        | Action::PasteClipboard
        | Action::CopyToggle
        | Action::Copy(_)
        | Action::PickerNext
        | Action::PickerPrev
        | Action::PickerAccept
        | Action::PickerSetDefault
        | Action::Interrupt
        | Action::Escape(_)
        | Action::Approval(_) => ViewEffect::LoopOwned,
    }
}

/// The id of the newest tool card, whether a `ToolCall` or a `BashExecution`.
fn newest_tool_card(view: &TuiState) -> Option<UiNodeId> {
    view.page
        .nodes
        .iter()
        .filter(|node| is_tool_card(node))
        .max_by_key(|node| node.seq)
        .map(|node| node.id.clone())
}
