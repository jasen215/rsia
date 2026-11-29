//! The shared list-row helper (spec 60.15 §3.4).

use ratatui::style::{Modifier, Style};
use ratatui::text::Line;

use crate::theme::theme;

/// The selection style shared by every list overlay: the theme accent, bold,
/// and the same color the slash-command overlay uses for its selected row.
#[must_use]
pub fn selection_style() -> Style {
    Style::default()
        .fg(theme().accent)
        .add_modifier(Modifier::BOLD)
}

/// The marker a focused row carries: a single arrow and a space.
pub const FOCUS_PREFIX: &str = "› ";

/// The marker an unfocused row carries; the same width as [`FOCUS_PREFIX`].
pub const UNFOCUSED_PREFIX: &str = "  ";

/// The number of columns either marker occupies.
pub const FOCUS_PREFIX_WIDTH: usize = 2;

/// One list row with the shared focus marker.
///
/// A focused row starts with [`FOCUS_PREFIX`] and takes [`selection_style`];
/// the caller's `style` applies to an unfocused row only, which keeps a danger
/// color on an unfocused choice. The arrow is one glyph, so every overlay shows
/// the same focus language (spec 60.18).
pub fn focus_row(text: impl Into<String>, focused: bool, style: Style) -> Line<'static> {
    let (prefix, style) = if focused {
        (FOCUS_PREFIX, selection_style())
    } else {
        (UNFOCUSED_PREFIX, style)
    };
    Line::styled(format!("{prefix}{}", text.into()), style)
}
