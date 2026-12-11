//! Semantic nodes to terminal lines.
//!
//! [`node_rows`] is the one mapping from a [`UiNode`] to rendered rows; every
//! consumer (the interactive terminal, the headless frame path, and the tests)
//! goes through it, so there is no second text renderer (spec 60.0 §7.0 rule 4).
//! Detail levels control reasoning, tool result bodies, and the compaction
//! summary; a final answer is always complete (spec 60.0 §8.1). Assistant
//! `Text` blocks are Markdown (spec 60.12); every other block and node kind
//! stays plain text.

use ratatui::text::Line;
use rsia_protocol::TurnId;
use rsia_ui_model::{UiBlock, UiNode, UiNodeKind};

use crate::DetailLevel;
use crate::view::SEPARATOR;
use crate::view::markdown::{
    MarkdownCacheKey, RenderedRow, render_markdown, render_markdown_cached,
};
use crate::view::surface::{RowBreak, blank_row, clean_text, wrap_line_with_breaks};
use crate::view::tool::{bash_lines, tool_lines};

/// Renders one transcript node into lines at `detail` and `width`.
#[must_use]
pub fn node_lines(
    node: &UiNode,
    detail: DetailLevel,
    width: u16,
    expanded: bool,
    active_turn: Option<&TurnId>,
) -> Vec<Line<'static>> {
    node_rows(node, detail, width, expanded, active_turn)
        .into_iter()
        .map(|row| row.line)
        .collect()
}

/// Renders one transcript node into rows with their wrap metadata.
#[must_use]
pub(crate) fn node_rows(
    node: &UiNode,
    detail: DetailLevel,
    width: u16,
    expanded: bool,
    active_turn: Option<&TurnId>,
) -> Vec<RenderedRow> {
    match &node.kind {
        UiNodeKind::AssistantMessage {
            blocks,
            streaming,
            error,
        } => assistant_rows(
            blocks,
            *streaming,
            error.as_ref(),
            detail,
            width,
            &node.id.0,
            node.revision,
        ),
        UiNodeKind::UserMessage {
            text, attachments, ..
        } => user_lines(text, attachments, width),
        UiNodeKind::ToolCall { .. } => hard_lines(tool_lines(node, detail, width, expanded)),
        UiNodeKind::BashExecution { .. } => {
            hard_lines(bash_lines(node, detail, width, expanded, active_turn))
        }
        UiNodeKind::Command { text, status } => {
            let status = match status {
                rsia_ui_model::CommandStatus::Running => "running",
                rsia_ui_model::CommandStatus::Ok => "ok",
                rsia_ui_model::CommandStatus::Failed => "failed",
            };
            let text = clean_text(text);
            hard_lines(vec![Line::from(format!("> {text} · {status}"))])
        }
        UiNodeKind::Compaction {
            summary,
            tokens_before,
            ..
        } => hard_lines(compaction_lines(summary, *tokens_before, detail)),
        UiNodeKind::Notice { level, text } => {
            let glyph = match level {
                rsia_ui_model::NoticeLevel::Info => "ℹ",
                rsia_ui_model::NoticeLevel::Warning => "!",
                rsia_ui_model::NoticeLevel::Error => "✗",
            };
            let text = clean_text(text);
            hard_lines(vec![Line::from(format!("{glyph} {text}"))])
        }
        UiNodeKind::Unsupported { kind } => {
            let kind = clean_text(kind);
            hard_lines(vec![Line::from(format!("[unsupported node] {kind}"))])
        }
    }
}

fn hard_lines(lines: Vec<Line<'static>>) -> Vec<RenderedRow> {
    lines
        .into_iter()
        .map(|line| RenderedRow::new(line, RowBreak::Hard))
        .collect()
}

fn user_lines(
    text: &str,
    attachments: &[rsia_ui_model::UiAttachment],
    width: u16,
) -> Vec<RenderedRow> {
    let width = usize::from(width);
    let content_width = width
        .saturating_sub(crate::view::surface::SURFACE_PAD * 2)
        .max(1);
    let mut content: Vec<String> = clean_text(text).split('\n').map(str::to_string).collect();
    let mut image = 0_u32;
    for attachment in attachments {
        if attachment.mime.starts_with("image/") {
            image += 1;
            content.push(format!("[image #{image}]"));
        } else {
            content.push(format!("[file {}]", clean_text(&attachment.name)));
        }
    }
    let mut rows = vec![RenderedRow::new(blank_row(width), RowBreak::Hard)];
    for logical in content {
        for (chunk, row_break) in wrap_line_with_breaks(&logical, content_width) {
            let line = crate::view::surface::text_row(&chunk, width);
            rows.push(RenderedRow::with_text(line, row_break, chunk));
        }
    }
    rows.push(RenderedRow::new(blank_row(width), RowBreak::Hard));
    rows
}

fn assistant_rows(
    blocks: &[UiBlock],
    streaming: bool,
    error: Option<&rsia_ui_model::UiError>,
    detail: DetailLevel,
    width: u16,
    node_id: &str,
    revision: u32,
) -> Vec<RenderedRow> {
    let mut rows = Vec::new();
    for (block_index, block) in blocks.iter().enumerate() {
        match block {
            UiBlock::Text(text) => {
                let key = MarkdownCacheKey {
                    node_id,
                    revision,
                    block_index,
                    width: usize::from(width),
                    theme_revision: crate::theme::revision(),
                };
                let render = if streaming {
                    std::rc::Rc::new(render_markdown(text, key.width))
                } else {
                    render_markdown_cached(text, key)
                };
                rows.extend(render.rows.iter().cloned());
            }
            UiBlock::Reasoning(text) => {
                // Reasoning stays out of the normal transcript. Only the `All`
                // detail level expands it; `Overview` and `Details` hide it.
                if detail == DetailLevel::All && !text.trim().is_empty() {
                    for line in clean_text(text).lines() {
                        rows.push(RenderedRow::new(
                            Line::from(format!("· {line}")),
                            RowBreak::Hard,
                        ));
                    }
                }
            }
        }
    }
    if let Some(error) = error {
        rows.push(RenderedRow::new(
            Line::from(format!("error: {}", clean_text(&error.message))),
            RowBreak::Hard,
        ));
    }
    rows
}

fn compaction_lines(summary: &str, tokens_before: u64, detail: DetailLevel) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(format!(
        "◆ Context compacted{SEPARATOR}{tokens_before} tokens before"
    ))];
    // The summary is context handoff, not conversation; show it only at All (254).
    if detail == DetailLevel::All && !summary.trim().is_empty() {
        lines.extend(text_lines(summary));
    }
    lines
}

fn text_lines(text: &str) -> Vec<Line<'static>> {
    clean_text(text)
        .lines()
        .map(|line| Line::from(line.to_string()))
        .collect()
}
