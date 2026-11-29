//! Shift+Enter degradation (spec 60.2 §3.8).
//!
//! The primary newline key is Shift+Enter. Terminals without the enhanced
//! keyboard protocol do not report it, so v0.1.2 falls back to Alt+Enter and
//! says so once in the status bar. Ctrl+J stays an unconditional alias because
//! it is part of the default table.

/// Which newline key this terminal is expected to deliver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewlineSupport {
    ShiftEnter,
    AltEnter,
    CtrlJ,
}

impl NewlineSupport {
    /// Chooses the fallback from the terminal's keyboard-enhancement probe.
    #[must_use]
    pub const fn from_probe(enhanced: bool) -> Self {
        if enhanced {
            Self::ShiftEnter
        } else {
            Self::AltEnter
        }
    }

    /// The one-time status note, or `None` when the primary key works.
    #[must_use]
    pub const fn notice(self) -> Option<&'static str> {
        match self {
            Self::ShiftEnter => None,
            Self::AltEnter => Some("Shift+Enter unavailable; using Alt+Enter"),
            Self::CtrlJ => Some("Shift+Enter unavailable; using Ctrl+J"),
        }
    }
}
