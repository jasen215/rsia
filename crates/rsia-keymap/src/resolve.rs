//! The layered dispatcher and the Escape ladder (spec 60.2 §3.4-§3.5).
//!
//! The chord-to-action mapping comes from [`DEFAULT_BINDINGS`], so a table edit
//! changes dispatch by construction rather than by editing a second list.
//! Only the context-dependent branches (Escape ladder, approval activation,
//! overlay suppression) live here.

use crate::{ActionId, Binding, BindingKey, BindingScope, DEFAULT_BINDINGS, KeyChord, KeyName};

/// Everything the dispatcher needs to know about the current screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyContext {
    pub approval_open: bool,
    /// A content panel that is read-only, not a selectable picker.
    ///
    /// Always implies `picker_open`: the panel owns input through the same
    /// layer, but `Enter` never accepts and the help/todo toggles stay live.
    pub panel_info: bool,
    pub picker_open: bool,
    pub model_picker_open: bool,
    pub effort_picker_open: bool,
    pub replay_active: bool,
    pub help_open: bool,
    pub todo_open: bool,
    pub copy_open: bool,
    pub active_turn: bool,
    /// A user shell escape (`!cmd`) is running; Escape cancels it first.
    pub shell_run: bool,
    pub draft_empty: bool,
}

impl Default for KeyContext {
    /// An idle screen: nothing open, no turn, and an empty draft.
    fn default() -> Self {
        Self {
            approval_open: false,
            panel_info: false,
            picker_open: false,
            model_picker_open: false,
            effort_picker_open: false,
            replay_active: false,
            help_open: false,
            todo_open: false,
            copy_open: false,
            active_turn: false,
            shell_run: false,
            draft_empty: true,
        }
    }
}

/// What one key asks the client to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Submit,
    Newline,
    Complete,
    /// Ctrl+V: read the clipboard and paste files or images as attachments,
    /// falling back to text (spec 70.1 §4 rule 1).
    PasteClipboard,
    ClearView,
    Interrupt,
    Escape(EscapeStep),
    HelpToggle,
    TodoToggle,
    DetailCycle,
    CardExpand,
    PageOlder,
    ScrollBottom,
    /// Enter or leave keyboard copy mode.
    CopyToggle,
    /// One key consumed by keyboard copy mode.
    Copy(CopyKey),
    Approval(ApprovalKey),
    PickerNext,
    PickerPrev,
    PickerAccept,
    PickerSetDefault,
    PickerCancel,
    /// The key was consumed with no effect (for example any non-choice key
    /// while an approval modal is open).
    Swallow,
}

/// A key the exclusive CopyMode layer understands (spec 60.13 §3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyKey {
    /// Move the focus one row up.
    Up,
    /// Move the focus one row down.
    Down,
    /// Move the focus one window up.
    PageUp,
    /// Move the focus one window down.
    PageDown,
    /// Move the focus to the start of its row.
    Home,
    /// Move the focus to the end of its row.
    End,
    /// Extend the selection one row up.
    SelectUp,
    /// Extend the selection one row down.
    SelectDown,
    /// Extend the selection one window up.
    SelectPageUp,
    /// Extend the selection one window down.
    SelectPageDown,
    /// Extend the selection to the start of its row.
    SelectHome,
    /// Extend the selection to the end of its row.
    SelectEnd,
    /// Copy the selection and leave the mode on success.
    Copy,
    /// Leave copy mode and clear the selection.
    Exit,
    /// Select the current viewport.
    SelectAll,
    /// Jump to the first document row.
    Top,
    /// Jump to the last document row.
    Bottom,
    /// Consume the key without an effect.
    Swallow,
}

/// One branch of the six-step Escape ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscapeStep {
    DenyApproval,
    CancelReplay,
    CloseOverlay,
    CancelShell,
    CancelTurn,
    ClearDraft,
    Nothing,
}

/// What an approval key asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalKey {
    /// Activate the focused `allow once`.
    AllowOnce,
    /// Activate the focused session rule; the handler sends it immediately.
    AllowSession,
    /// Activate the focused project rule; the handler sends it immediately.
    AllowProject,
    /// Activate the focused `deny`.
    Deny,
    /// Move the focus to the next choice.
    FocusNext,
    /// Move the focus to the previous choice.
    FocusPrev,
    /// Activate the focused choice.
    Accept,
}

/// Resolves one chord, or returns `None` when the editor layer owns the key.
///
/// Layers are consulted in the spec order: approval modal, model picker,
/// session picker, replay, help overlay, todo panel, keyboard copy mode, the
/// Escape ladder, then the editor/global/transcript layer.
#[must_use]
pub fn resolve(chord: &KeyChord, context: &KeyContext) -> Option<Action> {
    resolve_in(DEFAULT_BINDINGS, chord, context)
}

/// Resolves one chord against an effective table, or returns `None` when the
/// editor layer owns the key.
///
/// The table carries the chords; the context-dependent branches (Escape
/// ladder, approval activation, overlay suppression) stay in this module.
#[must_use]
pub fn resolve_in(bindings: &[Binding], chord: &KeyChord, context: &KeyContext) -> Option<Action> {
    if context.approval_open {
        return Some(if *chord == KeyChord::plain(KeyName::Esc) {
            Action::Escape(EscapeStep::DenyApproval)
        } else {
            match lookup(bindings, chord, BindingScope::ApprovalModal) {
                Some(ActionId::ApprovalAllowOnce) => Action::Approval(ApprovalKey::AllowOnce),
                Some(ActionId::ApprovalAllowSession) => Action::Approval(ApprovalKey::AllowSession),
                Some(ActionId::ApprovalAllowProject) => Action::Approval(ApprovalKey::AllowProject),
                Some(ActionId::ApprovalDeny) => Action::Approval(ApprovalKey::Deny),
                Some(ActionId::PickerNext) => Action::Approval(ApprovalKey::FocusNext),
                Some(ActionId::PickerPrev) => Action::Approval(ApprovalKey::FocusPrev),
                Some(ActionId::PickerAccept) => Action::Approval(ApprovalKey::Accept),
                _ => Action::Swallow,
            }
        });
    }

    if context.model_picker_open {
        return Some(resolve_list_scope(
            bindings,
            chord,
            BindingScope::ModelPicker,
        ));
    }

    if context.effort_picker_open {
        return Some(resolve_list_scope(
            bindings,
            chord,
            BindingScope::EffortPicker,
        ));
    }

    if context.picker_open {
        let any = lookup_any(bindings, chord);
        return Some(match lookup(bindings, chord, BindingScope::SessionPicker) {
            Some(ActionId::PickerNext) => Action::PickerNext,
            Some(ActionId::PickerPrev) => Action::PickerPrev,
            Some(ActionId::PickerAccept) if !context.panel_info => Action::PickerAccept,
            Some(ActionId::PickerCancel) => Action::PickerCancel,
            _ if context.panel_info && any == Some(ActionId::HelpOpen) => Action::HelpToggle,
            _ if context.panel_info && any == Some(ActionId::TodoPanelToggle) => Action::TodoToggle,
            _ if any == Some(ActionId::AppInterrupt) => Action::Interrupt,
            _ => Action::Swallow,
        });
    }

    let bound = lookup_any(bindings, chord);

    if context.replay_active
        && matches!(bound, Some(ActionId::HelpOpen | ActionId::TodoPanelToggle))
    {
        return Some(Action::Swallow);
    }

    if context.help_open {
        return Some(match bound {
            Some(ActionId::HelpOpen) => Action::HelpToggle,
            Some(ActionId::AppInterrupt) => Action::Interrupt,
            Some(ActionId::AppEscape) => Action::Escape(escape_step(context)),
            _ if editor_owns(chord) => return None,
            _ => Action::Swallow,
        });
    }

    if context.todo_open {
        return Some(match bound {
            Some(ActionId::TodoPanelToggle) => Action::TodoToggle,
            Some(ActionId::HelpOpen) => Action::HelpToggle,
            Some(ActionId::AppInterrupt) => Action::Interrupt,
            Some(ActionId::ViewClear) => Action::ClearView,
            Some(ActionId::AppEscape) => Action::Escape(escape_step(context)),
            Some(
                ActionId::TranscriptDetailCycle
                | ActionId::TranscriptCardExpand
                | ActionId::TranscriptPageOlder
                | ActionId::TranscriptScrollBottom
                | ActionId::TranscriptCopyToggle,
            ) => Action::Swallow,
            _ if editor_owns(chord) => return None,
            _ => Action::Swallow,
        });
    }

    // Replay sits above the copy layer: Esc must cancel a replay (and close an
    // overlay above it) even while keyboard copy mode is open.
    if *chord == KeyChord::plain(KeyName::Esc) && context.replay_active {
        return Some(Action::Escape(escape_step(context)));
    }

    // Alt+Y toggles the mode from either side, so it is resolved before the
    // copy layer swallows everything else.
    if bound == Some(ActionId::TranscriptCopyToggle) {
        return Some(Action::CopyToggle);
    }

    if context.copy_open
        && let Some(action) = resolve_copy(chord)
    {
        return Some(action);
    }

    // Esc in copy mode was consumed above; the ladder starts strictly below
    // the copy layer, so it can never clear the draft while the mode is open.
    if *chord == KeyChord::plain(KeyName::Esc) {
        return Some(Action::Escape(escape_step(context)));
    }

    let action = bound?;
    Some(match action {
        ActionId::InputSubmit => Action::Submit,
        ActionId::InputNewline => Action::Newline,
        ActionId::InputComplete => Action::Complete,
        ActionId::InputPasteClipboard => Action::PasteClipboard,
        ActionId::ViewClear => Action::ClearView,
        ActionId::AppInterrupt => Action::Interrupt,
        ActionId::HelpOpen => Action::HelpToggle,
        ActionId::TodoPanelToggle => Action::TodoToggle,
        ActionId::TranscriptDetailCycle => Action::DetailCycle,
        ActionId::TranscriptCardExpand => Action::CardExpand,
        ActionId::TranscriptPageOlder => Action::PageOlder,
        ActionId::TranscriptScrollBottom => Action::ScrollBottom,
        ActionId::TranscriptCopyToggle => Action::CopyToggle,
        // `app.escape` is handled above; approval and picker ids never reach
        // this layer; `input.paste` is a terminal event, not a chord.
        ActionId::AppEscape
        | ActionId::InputPaste
        | ActionId::PickerNext
        | ActionId::PickerPrev
        | ActionId::PickerAccept
        | ActionId::PickerSetDefault
        | ActionId::PickerCancel
        | ActionId::ApprovalAllowOnce
        | ActionId::ApprovalAllowSession
        | ActionId::ApprovalAllowProject
        | ActionId::ApprovalDeny => return None,
    })
}

/// One list modal's key policy: its four picker actions, the passthrough
/// interrupt, and a swallow for everything else.
fn resolve_list_scope(bindings: &[Binding], chord: &KeyChord, scope: BindingScope) -> Action {
    match lookup(bindings, chord, scope) {
        Some(ActionId::PickerNext) => Action::PickerNext,
        Some(ActionId::PickerPrev) => Action::PickerPrev,
        Some(ActionId::PickerAccept) => Action::PickerAccept,
        Some(ActionId::PickerSetDefault) => Action::PickerSetDefault,
        Some(ActionId::PickerCancel) => Action::PickerCancel,
        _ if lookup_any(bindings, chord) == Some(ActionId::AppInterrupt) => Action::Interrupt,
        _ => Action::Swallow,
    }
}

/// Resolves one key while keyboard copy mode owns the keyboard.
///
/// `None` means the key falls through to the global layer. Only `Ctrl+C` does:
/// with a selection it copies (60.13 §3.5 rule 4), otherwise it keeps its
/// global interrupt and exit-window meaning (60.2 §3.4 layer 6). Every other
/// key the mode does not use is swallowed, so typing `a` selects the viewport
/// instead of reaching the editor.
fn resolve_copy(chord: &KeyChord) -> Option<Action> {
    if chord.ctrl {
        return (chord.key != KeyName::Char('c')).then_some(Action::Copy(CopyKey::Swallow));
    }
    if chord.alt {
        return Some(Action::Copy(CopyKey::Swallow));
    }
    let select = chord.shift;
    let key = match chord.key {
        KeyName::Up if select => CopyKey::SelectUp,
        KeyName::Up => CopyKey::Up,
        KeyName::Down if select => CopyKey::SelectDown,
        KeyName::Down => CopyKey::Down,
        KeyName::PageUp if select => CopyKey::SelectPageUp,
        KeyName::PageUp => CopyKey::PageUp,
        KeyName::PageDown if select => CopyKey::SelectPageDown,
        KeyName::PageDown => CopyKey::PageDown,
        KeyName::Home if select => CopyKey::SelectHome,
        KeyName::Home => CopyKey::Home,
        KeyName::End if select => CopyKey::SelectEnd,
        KeyName::End => CopyKey::End,
        KeyName::Enter | KeyName::Char('y') => CopyKey::Copy,
        KeyName::Esc | KeyName::Char('q') => CopyKey::Exit,
        KeyName::Char('a') if !select => CopyKey::SelectAll,
        KeyName::Char('g') if select => CopyKey::Bottom,
        KeyName::Char('g') => CopyKey::Top,
        _ => CopyKey::Swallow,
    };
    Some(Action::Copy(key))
}

/// The first matching Escape branch, in the spec order.
const fn escape_step(context: &KeyContext) -> EscapeStep {
    if context.replay_active {
        EscapeStep::CancelReplay
    } else if context.help_open || context.todo_open {
        EscapeStep::CloseOverlay
    } else if context.shell_run {
        EscapeStep::CancelShell
    } else if context.active_turn {
        EscapeStep::CancelTurn
    } else if !context.draft_empty {
        EscapeStep::ClearDraft
    } else {
        EscapeStep::Nothing
    }
}

/// The action one scope binds to `chord`, if any.
fn lookup(bindings: &[Binding], chord: &KeyChord, scope: BindingScope) -> Option<ActionId> {
    bindings.iter().find_map(|row| match row.key {
        BindingKey::Chord(bound) if bound == *chord && row.scope == scope => Some(row.action),
        _ => None,
    })
}

/// The action bound to `chord` in the non-approval layers, in dispatch order.
///
/// The composer is the editor layer, below the transcript/global layer, so it
/// is consulted first: a cross-layer duplicate must not let a global binding
/// steal a key the editor owns.
fn lookup_any(bindings: &[Binding], chord: &KeyChord) -> Option<ActionId> {
    [
        BindingScope::Composer,
        BindingScope::Transcript,
        BindingScope::CopyMode,
        BindingScope::Global,
    ]
    .into_iter()
    .find_map(|scope| lookup(bindings, chord, scope))
}

/// Keys the composer editor handles: printable text and cursor/editing keys.
/// An overlay suppresses actions, not typing.
const fn editor_owns(chord: &KeyChord) -> bool {
    if chord.ctrl || chord.alt {
        return false;
    }
    matches!(
        chord.key,
        KeyName::Char(_)
            | KeyName::Space
            | KeyName::Tab
            | KeyName::Backspace
            | KeyName::Delete
            | KeyName::Up
            | KeyName::Down
            | KeyName::Left
            | KeyName::Right
            | KeyName::Home
            | KeyName::End
    )
}
