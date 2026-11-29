//! Binding scopes and rows (spec 60.2 §3.2-§3.3).

use crate::{ActionId, KeyChord};

/// Where a binding is consulted in the dispatch order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BindingScope {
    Global,
    Composer,
    Transcript,
    CopyMode,
    ApprovalModal,
    SessionPicker,
    ModelPicker,
    EffortPicker,
}

impl BindingScope {
    /// The lowercase label used by the help overlay.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Composer => "composer",
            Self::Transcript => "transcript",
            Self::CopyMode => "copy",
            Self::ApprovalModal => "approval",
            Self::SessionPicker => "picker",
            Self::ModelPicker => "model",
            Self::EffortPicker => "effort",
        }
    }
}

/// What a row binds: a real chord, or the terminal's bracketed-paste event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BindingKey {
    Chord(KeyChord),
    /// `input.paste` is a terminal behaviour, not a key press. It is listed in
    /// help but never participates in conflict detection.
    Paste,
}

/// One row of the default table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub action: ActionId,
    pub key: BindingKey,
    pub scope: BindingScope,
    /// Whether this row is the action's primary key, as opposed to an alias.
    pub primary: bool,
}
