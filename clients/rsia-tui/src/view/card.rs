//! Client-local transcript cards.
//!
//! A card is a note the TUI owns: command output, a status summary, or an
//! error. It never enters [`rsia_ui_model::UiPage`] or the event stream, so a
//! daemon replay can never resurrect it. [`crate::view::transcript_lines`]
//! renders a card after the last page node at or below its anchor watermark,
//! and leaves a card at the tail when it has no anchor; the transcript wrapper
//! wraps its lines at the draw width.

/// One locally-owned block of transcript lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalCard {
    /// Logical lines, rendered verbatim and wrapped at draw time.
    pub lines: Vec<String>,
    /// The transcript watermark ([`rsia_ui_model::UiPage::last_seq`]) when the
    /// card was added.
    ///
    /// The card renders after the last node whose `seq` is at or below this
    /// value, so every later node renders below it and the card travels up with
    /// the history. A watermark rather than a node id is what keeps that true
    /// when the anchor node itself is folded, evicted, or dropped by a page
    /// reload; `Some(0)` anchors a card that finished against an empty
    /// transcript, ahead of everything that arrives later. `None` keeps the
    /// card at the transcript tail.
    pub anchor_seq: Option<u64>,
}
