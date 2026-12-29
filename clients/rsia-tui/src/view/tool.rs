//! Tool and bash cards (spec 60.0 §8.2, spec 61 §3).
//!
//! A tool card is a pure projection of one [`UiNodeKind::ToolCall`]. A bash card
//! projects [`UiNodeKind::BashExecution`] and derives its status from the exit
//! code, cancellation, and the active turn; neither renderer writes the node.
//! The TUI never verifies receipts: it only shows `✓ signed` when the daemon
//! reported `status == Ok` and carried a receipt. A failed, denied, timed-out,
//! or cancelled call therefore never shows `signed`, even with a receipt.

use ratatui::style::Style;
use ratatui::text::{Line, Span};
use rsia_protocol::TurnId;
use rsia_ui_model::{ToolStatus, UiNode, UiNodeKind};
use unicode_width::UnicodeWidthStr;

use crate::DetailLevel;
use crate::theme::{hint_style, theme};
use crate::view::surface::{clean_text, fit};

/// The number of tool cards a single frame renders in full.
pub const MAX_TOOL_CARDS: usize = 200;

/// The width below which a card keeps only its outline.
pub const MIN_CARD_WIDTH: u16 = crate::layout::MIN_WIDTH;

/// The width from which a tool title also carries the elapsed segment.
pub const FULL_ELAPSED_WIDTH: u16 = 60;

/// The result rows `All` and an expanded card may show.
const RESULT_ALL_CAP: usize = 20;

/// The result rows `Details` may show.
const RESULT_DETAILS_CAP: usize = 3;

/// The glyph for each tool state.
#[must_use]
pub fn status_glyph(status: ToolStatus) -> &'static str {
    match status {
        ToolStatus::Queued | ToolStatus::Preparing => "…",
        ToolStatus::Running => "▶",
        ToolStatus::Ok => "✓",
        ToolStatus::Failed => "✗",
        ToolStatus::Denied => "⊘",
        ToolStatus::Timeout => "⏱",
        ToolStatus::Cancelled => "■",
        ToolStatus::Unknown => "?",
    }
}

/// Renders one tool card. A non-tool node produces no lines.
///
/// The row is static: no frame affects it, so its bytes depend only on the
/// node (spec 61.3 §3.4). `expanded` renders this card at the `All` result cap
/// without changing the global detail level (spec 61 §3 rule 9).
#[must_use]
pub fn tool_lines(
    node: &UiNode,
    detail: DetailLevel,
    width: u16,
    expanded: bool,
) -> Vec<Line<'static>> {
    let UiNodeKind::ToolCall {
        parent_call_id,
        tool,
        args_summary,
        status,
        elapsed_ms,
        result_summary,
        receipt,
        ..
    } = &node.kind
    else {
        return Vec::new();
    };

    let indent = if parent_call_id.is_some() {
        "  ↳ "
    } else {
        ""
    };
    let tool = clean_text(rsia_ui_model::tool::display_name(tool));
    let arguments = clean_text(args_summary.lines().next().unwrap_or(""));
    let mut lines = vec![compact_title(
        indent,
        &tool,
        *status,
        &arguments,
        elapsed_ms
            .map(elapsed)
            .filter(|_| width >= FULL_ELAPSED_WIDTH),
        width,
    )];

    let total = result_summary.lines().count();
    let cap = body_cap(detail, *status, width, expanded).min(total);
    for row in result_summary.lines().take(cap) {
        let text = format!("  {}", clean_text(row));
        lines.push(if *status == ToolStatus::Failed {
            dim_card_line(text, width)
        } else {
            card_line(text, width)
        });
    }
    let marker_allowed = detail == DetailLevel::All || (expanded && width >= MIN_CARD_WIDTH);
    if cap < total && marker_allowed {
        lines.push(card_line(format!("  … +{} lines", total - cap), width));
    }

    if width >= MIN_CARD_WIDTH && *status == ToolStatus::Ok && receipt.is_some() {
        lines.push(card_line("  ✓ signed".to_string(), width));
    }
    lines
}

/// Renders one bash card. A non-bash node produces no lines.
///
/// The status is derived from the fields and the active turn; the renderer
/// never writes the node (spec 61 §3 rule 6). The real exit code is already
/// in the body's `Exit code: N` status line, so the card adds no structured
/// exit line (spec 46.2 §5).
#[must_use]
pub fn bash_lines(
    node: &UiNode,
    detail: DetailLevel,
    width: u16,
    expanded: bool,
    active_turn: Option<&TurnId>,
) -> Vec<Line<'static>> {
    let UiNodeKind::BashExecution {
        command,
        output_tail,
        exit_code,
        cancelled,
        full_output_path,
        ..
    } = &node.kind
    else {
        return Vec::new();
    };

    let status = bash_status(*exit_code, *cancelled, node.turn_id.as_ref(), active_turn);
    let first = clean_text(command.lines().next().unwrap_or(""));
    let mut lines = vec![compact_title("", "bash", status, &first, None, width)];

    if width >= MIN_CARD_WIDTH {
        for line in command.lines().skip(1) {
            lines.push(card_line(format!("  {}", clean_text(line)), width));
        }
    }

    let cap = body_cap(detail, status, width, expanded);
    let total = output_tail.lines().count();
    let start = total.saturating_sub(cap);
    for row in output_tail.lines().skip(start) {
        lines.push(card_line(format!("  {}", clean_text(row)), width));
    }

    if width >= MIN_CARD_WIDTH {
        if *cancelled {
            lines.push(card_line("  cancelled".to_string(), width));
        }
        if let Some(path) = full_output_path {
            lines.push(card_line(
                format!("  full output: {}", clean_text(path)),
                width,
            ));
        }
    }
    lines
}

/// Derives the rendered bash status from its fields and the active turn.
///
/// A `None` exit code is `Unknown` only when the node belongs to a turn that is
/// no longer active; a missing `turn_id` stays `Running` (spec 61 §3 rule 6).
pub(crate) fn bash_status(
    exit_code: Option<i32>,
    cancelled: bool,
    turn_id: Option<&TurnId>,
    active_turn: Option<&TurnId>,
) -> ToolStatus {
    if cancelled {
        return ToolStatus::Cancelled;
    }
    match exit_code {
        Some(0) => ToolStatus::Ok,
        Some(_) => ToolStatus::Failed,
        None => match (turn_id, active_turn) {
            (Some(call_turn), active) if active != Some(call_turn) => ToolStatus::Unknown,
            _ => ToolStatus::Running,
        },
    }
}

/// How many result body rows a card shows at `detail`, `width`, and expansion.
///
/// The base ladder is shared by tool and bash cards. `Overview` hides every
/// body except a failed tool call's first row (spec 61 §3 rules 4 and 5).
pub(crate) fn body_cap(
    detail: DetailLevel,
    status: ToolStatus,
    width: u16,
    expanded: bool,
) -> usize {
    if !expanded
        && width >= MIN_CARD_WIDTH
        && detail == DetailLevel::Overview
        && status == ToolStatus::Failed
    {
        return 1;
    }
    result_cap(detail, width, expanded)
}

fn result_cap(detail: DetailLevel, width: u16, expanded: bool) -> usize {
    if width < MIN_CARD_WIDTH {
        return 1;
    }
    if expanded {
        return RESULT_ALL_CAP;
    }
    match detail {
        DetailLevel::Overview => 0,
        DetailLevel::Details => RESULT_DETAILS_CAP,
        DetailLevel::All => RESULT_ALL_CAP,
    }
}

/// The one-line tool header: `✓ bash · command` or `▶ tool · args · 49ms`.
fn compact_title(
    indent: &str,
    tool: &str,
    status: ToolStatus,
    arguments: &str,
    elapsed: Option<String>,
    width: u16,
) -> Line<'static> {
    let hint = hint_style();
    let mut spans = Vec::with_capacity(8);
    if !indent.is_empty() {
        spans.push(Span::styled(indent.to_string(), hint));
    }
    spans.push(Span::styled(
        status_glyph(status).to_string(),
        status_style(status),
    ));
    spans.push(Span::styled(format!(" {tool}"), hint));
    if !arguments.is_empty() {
        spans.push(Span::styled(" · ", hint));
        spans.push(Span::styled(arguments.to_string(), hint));
    }
    if let Some(elapsed) = elapsed {
        spans.push(Span::styled(" · ", hint));
        spans.push(Span::styled(elapsed, hint));
    }
    truncate_styled(spans, width)
}

/// The status color: success green, failure red, in-flight cyan, muted dim.
fn status_style(status: ToolStatus) -> Style {
    let palette = theme();
    match status {
        ToolStatus::Ok => Style::default().fg(palette.success),
        ToolStatus::Failed | ToolStatus::Timeout => Style::default().fg(palette.error),
        ToolStatus::Denied | ToolStatus::Cancelled => Style::default().fg(palette.warning),
        ToolStatus::Running => Style::default().fg(palette.accent),
        ToolStatus::Queued | ToolStatus::Preparing | ToolStatus::Unknown => {
            Style::default().add_modifier(ratatui::style::Modifier::DIM)
        }
    }
}

/// Truncates a styled line at `width` display columns, marking the cut with
/// [`TRUNCATION_SUFFIX`] and keeping each span's style.
fn truncate_styled(spans: Vec<Span<'static>>, width: u16) -> Line<'static> {
    let max = usize::from(width);
    let suffix_width = TRUNCATION_SUFFIX.width();
    let mut out = Vec::with_capacity(spans.len() + 1);
    let mut used = 0;
    for span in spans {
        let span_width = span.content.width();
        if used + span_width > max {
            let remaining = max.saturating_sub(used);
            if remaining >= suffix_width {
                let text = fit(&span.content, remaining - suffix_width);
                if !text.is_empty() {
                    out.push(Span::styled(text, span.style));
                }
                out.push(Span::styled(TRUNCATION_SUFFIX, span.style));
            } else {
                let text = fit(&span.content, remaining);
                if !text.is_empty() {
                    out.push(Span::styled(text, span.style));
                }
            }
            return Line::from(out);
        }
        used += span_width;
        out.push(span);
    }
    Line::from(out)
}

/// The visible marker a tool line ends with when its content was cut.
const TRUNCATION_SUFFIX: &str = " ... ";

/// One plain-text tool line, cut at `width` display columns.
fn card_line(text: String, width: u16) -> Line<'static> {
    if text.width() <= usize::from(width) {
        return Line::from(text);
    }
    truncate_styled(vec![Span::raw(text)], width)
}

fn dim_card_line(text: String, width: u16) -> Line<'static> {
    let line = card_line(text, width);
    Line::from(
        line.spans
            .into_iter()
            .map(|span| {
                Span::styled(
                    span.content,
                    span.style.add_modifier(ratatui::style::Modifier::DIM),
                )
            })
            .collect::<Vec<_>>(),
    )
}

fn elapsed(millis: u64) -> String {
    if millis >= 1_000 {
        format!("{:.1}s", millis as f64 / 1_000.0)
    } else {
        format!("{millis}ms")
    }
}
