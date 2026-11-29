//! Block events to rendered rows.

use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Tag, TagEnd};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use super::RenderedRow;
use super::copy::CopyTarget;
use super::copy::CopyTargetKind;
use super::inline::{self, InlineLines};
use super::table;
use crate::view::surface::{RowBreak, truncate_display, wrap_spans_with_breaks};

/// Renders every block in the event stream until the enclosing `End`.
pub(crate) fn render_blocks(
    events: &[Event<'static>],
    index: &mut usize,
    width: usize,
    targets: &mut Vec<CopyTarget>,
) -> Vec<RenderedRow> {
    render_blocks_inner(events, index, width, targets, false)
}

fn render_blocks_inner(
    events: &[Event<'static>],
    index: &mut usize,
    width: usize,
    targets: &mut Vec<CopyTarget>,
    in_item: bool,
) -> Vec<RenderedRow> {
    let mut rows = Vec::new();
    while *index < events.len() {
        match &events[*index] {
            Event::Start(Tag::Paragraph) => {
                *index += 1;
                let inline = inline::collect_inline(events, index, Style::default(), width);
                *index += 1;
                push_block(&mut rows, wrap_inline(inline, width));
            }
            Event::Start(Tag::Heading { level, .. }) => {
                let level = *level;
                *index += 1;
                let mut style = Style::default().add_modifier(Modifier::BOLD);
                if level == HeadingLevel::H1 {
                    style = style.add_modifier(Modifier::UNDERLINED);
                }
                let inline = inline::collect_inline(events, index, style, width);
                *index += 1;
                push_block(&mut rows, wrap_inline(inline, width));
                rows.push(blank_row());
            }
            Event::Rule => {
                push_block(
                    &mut rows,
                    vec![RenderedRow::new(
                        Line::from(Span::styled(
                            "\u{2500}".repeat(width),
                            Style::default().add_modifier(Modifier::DIM),
                        )),
                        RowBreak::Hard,
                    )],
                );
                *index += 1;
            }
            Event::Start(Tag::List(start)) => {
                let start = *start;
                *index += 1;
                let ordered = start.is_some();
                let marker_width = if ordered {
                    let first = start.unwrap_or(1);
                    let last = first + u64::try_from(item_count(events, *index)).unwrap_or(0) - 1;
                    last.to_string().len() + 2
                } else {
                    2
                }
                .min(width.saturating_sub(1))
                .max(1);
                let mut list = Vec::new();
                let mut number = start.unwrap_or(1);
                while *index < events.len() {
                    if !matches!(&events[*index], Event::Start(Tag::Item)) {
                        break;
                    }
                    *index += 1;
                    let item_width = width.saturating_sub(marker_width).max(1);
                    let mut item = render_blocks_inner(events, index, item_width, targets, true);
                    if *index < events.len() && matches!(&events[*index], Event::End(TagEnd::Item))
                    {
                        *index += 1;
                    }
                    let marker = if ordered {
                        let digits = marker_width.saturating_sub(2).max(1);
                        truncate_display(
                            &format!("{number:>digits$}. "),
                            u16::try_from(marker_width).unwrap_or(u16::MAX),
                        )
                    } else {
                        "- ".to_string()
                    };
                    number += 1;
                    if item.is_empty() {
                        item.push(blank_row());
                    }
                    for (position, row) in item.into_iter().enumerate() {
                        let prefix = if position == 0 {
                            marker.clone()
                        } else {
                            " ".repeat(marker_width)
                        };
                        let mut spans = vec![Span::raw(prefix)];
                        spans.extend(row.line.spans);
                        list.push(RenderedRow::new(Line::from(spans), row.row_break));
                    }
                }
                if *index < events.len() && matches!(&events[*index], Event::End(TagEnd::List(_))) {
                    *index += 1;
                }
                if !in_item {
                    ensure_blank(&mut rows);
                }
                rows.extend(list);
            }
            Event::Start(Tag::CodeBlock(kind)) => {
                let language = match kind {
                    CodeBlockKind::Fenced(language) if !language.is_empty() => {
                        Some(language.to_string())
                    }
                    _ => None,
                };
                *index += 1;
                let mut text = String::new();
                while *index < events.len() {
                    match &events[*index] {
                        Event::End(TagEnd::CodeBlock) => {
                            *index += 1;
                            break;
                        }
                        Event::Text(part) => text.push_str(part),
                        _ => {}
                    }
                    *index += 1;
                }
                let content = text.strip_suffix('\n').unwrap_or(&text).to_string();
                let mut block = Vec::new();
                if let Some(language) = &language {
                    block.push(RenderedRow::new(
                        Line::from(Span::styled(
                            truncate_display(
                                &format!("  {language}"),
                                u16::try_from(width).unwrap_or(u16::MAX),
                            ),
                            Style::default().add_modifier(Modifier::DIM),
                        )),
                        RowBreak::Hard,
                    ));
                }
                let budget = width.saturating_sub(2);
                for line in content.split('\n') {
                    let shown = truncate_display(line, u16::try_from(budget).unwrap_or(u16::MAX));
                    block.push(RenderedRow::new(
                        Line::from(vec![Span::raw("  "), Span::raw(shown)]),
                        RowBreak::Hard,
                    ));
                }
                targets.push(CopyTarget {
                    kind: CopyTargetKind::CodeBlock { language },
                    content,
                });
                push_block(&mut rows, block);
            }
            Event::Start(Tag::BlockQuote(_)) => {
                let target_index = targets.len();
                *index += 1;
                let content_start = *index;
                let inner_width = width.saturating_sub(2).max(1);
                let inner = render_blocks_inner(events, index, inner_width, targets, false);
                let content_end = *index;
                if *index < events.len()
                    && matches!(&events[*index], Event::End(TagEnd::BlockQuote(_)))
                {
                    *index += 1;
                }
                let content = super::copy::plain_text(&events[content_start..content_end]);
                let mut quoted = Vec::new();
                for row in inner {
                    let mut spans = vec![Span::styled(
                        "\u{2502} ",
                        Style::default().add_modifier(Modifier::DIM),
                    )];
                    spans.extend(row.line.spans);
                    quoted.push(RenderedRow::new(Line::from(spans), row.row_break));
                }
                targets.insert(
                    target_index,
                    CopyTarget {
                        kind: CopyTargetKind::Blockquote,
                        content,
                    },
                );
                push_block(&mut rows, quoted);
            }
            Event::Start(Tag::Table(_alignments)) => {
                *index += 1;
                let mut header = Vec::new();
                let mut body = Vec::new();
                if *index < events.len() && matches!(&events[*index], Event::Start(Tag::TableHead))
                {
                    *index += 1;
                    if *index < events.len()
                        && matches!(&events[*index], Event::Start(Tag::TableRow))
                    {
                        header = collect_row(events, index, width);
                    } else {
                        header = collect_cells(events, index, width);
                    }
                    if *index < events.len()
                        && matches!(&events[*index], Event::End(TagEnd::TableHead))
                    {
                        *index += 1;
                    }
                }
                while *index < events.len()
                    && matches!(&events[*index], Event::Start(Tag::TableRow))
                {
                    body.push(collect_row(events, index, width));
                }
                if *index < events.len() && matches!(&events[*index], Event::End(TagEnd::Table)) {
                    *index += 1;
                }
                let block = table::render_table(&header, &body, width);
                push_block(&mut rows, block);
            }
            Event::Start(Tag::HtmlBlock) => {
                *index += 1;
                let mut text = String::new();
                while *index < events.len() {
                    match &events[*index] {
                        Event::End(pulldown_cmark::TagEnd::HtmlBlock) => {
                            *index += 1;
                            break;
                        }
                        Event::Text(part) => text.push_str(part),
                        _ => {}
                    }
                    *index += 1;
                }
                let mut block = Vec::new();
                for line in text.split('\n') {
                    if line.is_empty() {
                        continue;
                    }
                    block.extend(rows_from_spans(&[Span::raw(line.to_string())], width));
                }
                push_block(&mut rows, block);
            }
            Event::Text(_)
            | Event::Code(_)
            | Event::InlineHtml(_)
            | Event::SoftBreak
            | Event::HardBreak
            | Event::TaskListMarker(_) => {
                let inline = inline::collect_inline(events, index, Style::default(), width);
                push_block(&mut rows, wrap_inline(inline, width));
            }
            Event::End(_) => break,
            Event::Start(_) => skip_block(events, index),
            _ => *index += 1,
        }
    }
    rows
}

/// Collects one `TableRow` into its rendered cells.
fn collect_row(
    events: &[Event<'static>],
    index: &mut usize,
    width: usize,
) -> Vec<Vec<Span<'static>>> {
    *index += 1;
    let cells = collect_cells(events, index, width);
    if *index < events.len() && matches!(&events[*index], Event::End(TagEnd::TableRow)) {
        *index += 1;
    }
    cells
}

fn collect_cells(
    events: &[Event<'static>],
    index: &mut usize,
    width: usize,
) -> Vec<Vec<Span<'static>>> {
    let mut cells = Vec::new();
    while *index < events.len() {
        if !matches!(&events[*index], Event::Start(Tag::TableCell)) {
            break;
        }
        *index += 1;
        let inline = inline::collect_inline(events, index, Style::default(), width);
        *index += 1;
        cells.push(inline::flatten(inline));
    }
    cells
}

/// The number of top-level items in the list starting after `Start(List)`.
fn item_count(events: &[Event<'static>], start: usize) -> usize {
    let mut depth = 1_usize;
    let mut count = 0_usize;
    let mut index = start;
    while index < events.len() {
        match &events[index] {
            Event::Start(Tag::List(_)) => depth += 1,
            Event::End(TagEnd::List(_)) => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            Event::Start(Tag::Item) if depth == 1 => count += 1,
            _ => {}
        }
        index += 1;
    }
    count.max(1)
}

/// Skips an unhandled block, leaving `index` after its matching `End`.
fn skip_block(events: &[Event<'static>], index: &mut usize) {
    let mut depth = 0_usize;
    while *index < events.len() {
        match &events[*index] {
            Event::Start(_) => depth += 1,
            Event::End(_) => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    *index += 1;
                    return;
                }
            }
            _ => {}
        }
        *index += 1;
    }
}

/// Wraps one inline event run into rows; a new logical line starts `RowBreak::Hard`.
fn wrap_inline(inline: InlineLines, width: usize) -> Vec<RenderedRow> {
    let mut rows = Vec::new();
    for logical in inline.lines {
        for (line, row_break) in wrap_spans_with_breaks(&logical, width) {
            rows.push(RenderedRow::new(line, row_break));
        }
    }
    if rows.is_empty() {
        rows.push(blank_row());
    }
    rows
}

fn rows_from_spans(spans: &[Span<'static>], width: usize) -> Vec<RenderedRow> {
    let inline = InlineLines {
        lines: vec![spans.to_vec()],
    };
    wrap_inline(inline, width)
}

/// Appends a block, inserting at most one blank row before it.
fn push_block(rows: &mut Vec<RenderedRow>, mut block: Vec<RenderedRow>) {
    ensure_blank(rows);
    rows.append(&mut block);
}

fn ensure_blank(rows: &mut Vec<RenderedRow>) {
    if rows.last().is_some_and(|row| row.line.width() > 0) {
        rows.push(blank_row());
    }
}

fn blank_row() -> RenderedRow {
    RenderedRow::new(Line::default(), RowBreak::Hard)
}
