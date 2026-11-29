//! Stable action identifiers (spec 60.2 §3.1).

use std::fmt;

/// A stable, user-visible action id.
///
/// The string form is the single key name used by the help overlay, tests, and
/// a future `rsia-config` rebinding file (spec 28.1). Renaming one is a
/// breaking change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionId {
    InputSubmit,
    InputNewline,
    InputPaste,
    InputPasteClipboard,
    ViewClear,
    AppInterrupt,
    AppEscape,
    HelpOpen,
    TodoPanelToggle,
    TranscriptDetailCycle,
    TranscriptCardExpand,
    TranscriptPageOlder,
    TranscriptScrollBottom,
    TranscriptCopyToggle,
    ApprovalAllowOnce,
    ApprovalAllowSession,
    ApprovalAllowProject,
    ApprovalDeny,
    InputComplete,
    PickerNext,
    PickerPrev,
    PickerAccept,
    PickerSetDefault,
    PickerCancel,
}

impl ActionId {
    /// Every action in the default table, in table order.
    pub const ALL: &'static [Self] = &[
        Self::InputSubmit,
        Self::InputNewline,
        Self::InputPaste,
        Self::ViewClear,
        Self::AppInterrupt,
        Self::AppEscape,
        Self::HelpOpen,
        Self::TodoPanelToggle,
        Self::TranscriptDetailCycle,
        Self::TranscriptCardExpand,
        Self::TranscriptPageOlder,
        Self::TranscriptScrollBottom,
        Self::TranscriptCopyToggle,
        Self::ApprovalAllowOnce,
        Self::ApprovalAllowSession,
        Self::ApprovalAllowProject,
        Self::ApprovalDeny,
        Self::InputComplete,
        Self::PickerNext,
        Self::PickerPrev,
        Self::PickerAccept,
        Self::PickerSetDefault,
        Self::PickerCancel,
        Self::InputPasteClipboard,
    ];

    /// The stable string form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InputSubmit => "input.submit",
            Self::InputNewline => "input.newline",
            Self::InputPaste => "input.paste",
            Self::InputPasteClipboard => "input.paste_clipboard",
            Self::ViewClear => "view.clear",
            Self::AppInterrupt => "app.interrupt",
            Self::AppEscape => "app.escape",
            Self::HelpOpen => "help.open",
            Self::TodoPanelToggle => "todo.panel_toggle",
            Self::TranscriptDetailCycle => "transcript.detail_cycle",
            Self::TranscriptCardExpand => "transcript.card_expand",
            Self::TranscriptPageOlder => "transcript.page_older",
            Self::TranscriptScrollBottom => "transcript.scroll_bottom",
            Self::TranscriptCopyToggle => "transcript.copy_toggle",
            Self::ApprovalAllowOnce => "approval.allow_once",
            Self::ApprovalAllowSession => "approval.allow_session",
            Self::ApprovalAllowProject => "approval.allow_project",
            Self::ApprovalDeny => "approval.deny",
            Self::InputComplete => "input.complete",
            Self::PickerNext => "picker.next",
            Self::PickerPrev => "picker.prev",
            Self::PickerAccept => "picker.accept",
            Self::PickerSetDefault => "picker.set_default",
            Self::PickerCancel => "picker.cancel",
        }
    }

    /// One-line English behaviour, shown by the help overlay.
    #[must_use]
    pub const fn behavior(self) -> &'static str {
        match self {
            Self::InputSubmit => "submit the draft",
            Self::InputNewline => "insert a newline",
            Self::InputPaste => "insert a bracketed paste whole",
            Self::InputPasteClipboard => "paste files or images from the clipboard",
            Self::ViewClear => "clear the viewport, keeping state",
            Self::AppInterrupt => "cancel the turn, then exit on a second press",
            Self::AppEscape => "step back: deny, cancel, close, stop, clear, nothing",
            Self::HelpOpen => "toggle the key help overlay",
            Self::TodoPanelToggle => "toggle the todo panel",
            Self::TranscriptDetailCycle => "cycle overview, details, all",
            Self::TranscriptCardExpand => "toggle the newest tool card",
            Self::TranscriptPageOlder => "load one older page",
            Self::TranscriptScrollBottom => "return to the newest output",
            Self::TranscriptCopyToggle => "toggle transcript copy mode",
            Self::ApprovalAllowOnce => "allow this request once",
            Self::ApprovalAllowSession => "allow this rule for this session",
            Self::ApprovalAllowProject => "allow this rule in this project",
            Self::ApprovalDeny => "deny the request",
            Self::InputComplete => "complete the command token",
            Self::PickerNext => "select the next item in the focused list",
            Self::PickerPrev => "select the previous item in the focused list",
            Self::PickerAccept => "activate the focused item",
            Self::PickerSetDefault => "save the focused model as the deployment default",
            Self::PickerCancel => "cancel and close the focused list",
        }
    }
}

impl fmt::Display for ActionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The actions whose dispatch is fully table-driven, in `ALL` order.
pub const REBINDABLE: &[ActionId] = &[
    ActionId::ViewClear,
    ActionId::HelpOpen,
    ActionId::TodoPanelToggle,
    ActionId::TranscriptDetailCycle,
    ActionId::TranscriptCardExpand,
    ActionId::TranscriptPageOlder,
    ActionId::TranscriptScrollBottom,
    ActionId::TranscriptCopyToggle,
];

/// Why a string is not a known action id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseActionError(pub String);

impl fmt::Display for ParseActionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "unknown action id `{}`", self.0)
    }
}

impl std::error::Error for ParseActionError {}

impl std::str::FromStr for ActionId {
    type Err = ParseActionError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|action| action.as_str() == text)
            .ok_or_else(|| ParseActionError(text.to_owned()))
    }
}
