//! The approval modal (spec 60.0 §8.3, keys frozen by 60.2 §3.6, selection by
//! 60.16 §3.4).
//!
//! It returns up to fifteen content rows: the title, detail rows, an optional
//! display row, one row per suggestion when a card carries several, and two to
//! four fixed choices. The `[s]` row is present only when the daemon offers a
//! session rule; the `[a]` row carries the server's rule summary and is absent
//! when the daemon did not offer a persistent project rule. The choice rows
//! are always kept: when the height is short the detail and suggestion rows go
//! first. The renderer draws [`modal_rule`] as one extra row above them, and
//! while the modal is visible the editor is not drawn.

use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use rsia_ui_model::InteractionView;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::approval::{ApprovalFocus, can_remember_session, project_label};
use crate::theme::theme;
use crate::view::focus_row;

/// Truncates `text` to at most `width` terminal columns, ending with `…`.
///
/// Unlike char counting this respects wide glyphs (CJK, emoji), so a row of
/// wide characters never overflows the terminal.
fn truncate_to_width(text: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    if text.width() <= width {
        return text.to_string();
    }
    let budget = width - 1;
    let mut out = String::new();
    let mut used = 0;
    for ch in text.chars() {
        let w = UnicodeWidthChar::width(ch).unwrap_or(0);
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

/// The most content rows [`interaction_modal`] returns.
///
/// A batched `permission.request` card lists up to eight paths, so the budget
/// fits title, detail, display, eight suggestion rows, and the choices. The
/// renderer draws one rule row above them, so the modal occupies one more
/// terminal row than this cap.
pub const MAX_ROWS: usize = 15;

/// The fewest content rows [`interaction_modal`] returns.
pub const MIN_ROWS: usize = 3;

/// The full-width rule that opens the modal.
///
/// It matches the editor box's top and bottom rules, so the modal reads as a
/// surface of the same kind as the input box.
#[must_use]
pub fn modal_rule(width: usize) -> Line<'static> {
    crate::view::surface::rule_row(width)
}

/// Builds the modal lines for `view` at the full [`MAX_ROWS`] budget.
///
/// `focus` selects the row that carries the shared `"› "` marker. The `[a]`
/// label comes from the `always_allow` option, so the modal names the exact
/// rule the daemon would persist. When `view.display` is set its single
/// `action target` line sits between the summary rows and the choices,
/// truncated to `width` terminal columns.
#[must_use]
pub fn interaction_modal(
    view: &InteractionView,
    focus: ApprovalFocus,
    width: usize,
) -> Vec<Line<'static>> {
    modal_lines(view, focus, width, MAX_ROWS)
}

/// Builds the modal lines for `view` within `available_rows`.
///
/// Row order is title, `detail`, `display`, one row per suggestion (only when
/// the card carries several, spec 305 §8.8), then the choice rows. The title
/// and every choice row are always kept; the remaining budget goes to the
/// detail, display, and suggestion rows in that order, dropping the tail when
/// it runs out. A short `available_rows` never removes a choice row.
#[must_use]
pub fn modal_lines(
    view: &InteractionView,
    focus: ApprovalFocus,
    width: usize,
    available_rows: usize,
) -> Vec<Line<'static>> {
    let label = project_label(view);
    let session = can_remember_session(view);
    let display = view.display.as_ref().map(|display| display.line());
    let suggestion_rows: Vec<String> = if view.suggestions.len() > 1 {
        view.suggestions
            .iter()
            .map(|suggestion| truncate_to_width(&suggestion.summary, width))
            .collect()
    } else {
        Vec::new()
    };
    let fixed_rows = 1 + 2 + usize::from(session) + usize::from(label.is_some());
    let budget = available_rows.max(fixed_rows).min(MAX_ROWS);
    let mut remaining = budget.saturating_sub(fixed_rows);

    let mut lines = vec![Line::from(Span::styled(
        if view.title.is_empty() {
            "Approval required".to_string()
        } else {
            view.title.clone()
        },
        Style::default().add_modifier(Modifier::BOLD),
    ))];
    for detail in view.detail.lines().filter(|line| !line.trim().is_empty()) {
        if remaining == 0 {
            break;
        }
        lines.push(Line::from(detail.to_string()));
        remaining -= 1;
    }
    if let Some(line) = display
        && remaining > 0
    {
        lines.push(Line::from(truncate_to_width(&line, width)));
        remaining -= 1;
    }
    for row in suggestion_rows {
        if remaining == 0 {
            break;
        }
        lines.push(Line::from(row));
        remaining -= 1;
    }

    lines.push(focus_row(
        "[o] allow once",
        focus == ApprovalFocus::AllowOnce,
        Style::default(),
    ));
    if session {
        lines.push(focus_row(
            "[s] allow this session",
            focus == ApprovalFocus::AllowSession,
            Style::default(),
        ));
    }
    if let Some(label) = label {
        lines.push(focus_row(
            format!("[a] {label}"),
            focus == ApprovalFocus::AllowProject,
            Style::default(),
        ));
    }
    lines.push(focus_row(
        "[d] deny",
        focus == ApprovalFocus::Deny,
        Style::default().fg(theme().error),
    ));
    debug_assert!(lines.len() <= budget && lines.len() <= MAX_ROWS);
    lines
}
