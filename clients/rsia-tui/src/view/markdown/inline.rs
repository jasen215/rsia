//! Inline events to styled spans.

use pulldown_cmark::{Event, Tag};
use ratatui::style::{Modifier, Style};
use ratatui::text::Span;
use unicode_width::UnicodeWidthStr;

use crate::view::surface::truncate_display;

/// The logical lines collected from one inline event run.
pub(crate) struct InlineLines {
    pub(crate) lines: Vec<Vec<Span<'static>>>,
}

impl InlineLines {
    fn new() -> Self {
        Self {
            lines: vec![Vec::new()],
        }
    }

    fn push(&mut self, span: Span<'static>) {
        if let Some(line) = self.lines.last_mut() {
            line.push(span);
        }
    }

    fn hard_break(&mut self) {
        self.lines.push(Vec::new());
    }

    fn append(&mut self, mut other: InlineLines) {
        if let Some(line) = self.lines.last_mut() {
            let first = other.lines.remove(0);
            line.extend(first);
        }
        self.lines.extend(other.lines);
    }
}

/// Collects inline events until the enclosing block's `End` (not consumed).
pub(crate) fn collect_inline(
    events: &[Event<'static>],
    index: &mut usize,
    style: Style,
    width: usize,
) -> InlineLines {
    let mut out = InlineLines::new();
    while *index < events.len() {
        match &events[*index] {
            Event::End(_) => break,
            Event::Start(tag) => {
                if is_block_start(tag) {
                    break;
                }
                match tag {
                    Tag::Emphasis => out.append(collect_styled(
                        events,
                        index,
                        style,
                        Modifier::ITALIC,
                        width,
                    )),
                    Tag::Strong => {
                        out.append(collect_styled(events, index, style, Modifier::BOLD, width))
                    }
                    Tag::Strikethrough => out.append(collect_styled(
                        events,
                        index,
                        style,
                        Modifier::CROSSED_OUT,
                        width,
                    )),
                    Tag::Link { dest_url, .. } => {
                        *index += 1;
                        let inner = collect_inline(events, index, style, width);
                        *index += 1;
                        let label = flatten_text(&inner);
                        let destination = dest_url.to_string();
                        if label == destination || destination.is_empty() {
                            out.push(Span::styled(label, style));
                        } else {
                            let budget = width.saturating_sub(label.width() + 3);
                            out.push(Span::styled(label, style));
                            if budget == 0 {
                                continue;
                            }
                            out.push(Span::raw(" "));
                            let destination = truncate_display(
                                &destination,
                                u16::try_from(budget).unwrap_or(u16::MAX),
                            );
                            out.push(Span::styled(
                                format!("({destination})"),
                                Style::default().add_modifier(Modifier::DIM),
                            ));
                        }
                    }
                    Tag::Image { .. } => {
                        *index += 1;
                        let inner = collect_inline(events, index, style, width);
                        *index += 1;
                        let alt = flatten_text(&inner);
                        let text = if alt.is_empty() {
                            "[image]".to_string()
                        } else {
                            format!("[image: {alt}]")
                        };
                        out.push(Span::styled(text, style));
                    }
                    _ => *index += 1,
                }
            }
            Event::Text(text) => {
                out.push(Span::styled(text.to_string(), style));
                *index += 1;
            }
            Event::Code(code) => {
                out.push(Span::styled(code.to_string(), style));
                *index += 1;
            }
            Event::InlineHtml(html) => {
                out.push(Span::styled(html.to_string(), style));
                *index += 1;
            }
            Event::SoftBreak => {
                out.push(Span::raw(" "));
                *index += 1;
            }
            Event::HardBreak => {
                out.hard_break();
                *index += 1;
            }
            Event::TaskListMarker(done) => {
                out.push(Span::styled(
                    if *done { "[x] " } else { "[ ] " }.to_string(),
                    style,
                ));
                *index += 1;
            }
            _ => *index += 1,
        }
    }
    out
}

fn collect_styled(
    events: &[Event<'static>],
    index: &mut usize,
    style: Style,
    modifier: Modifier,
    width: usize,
) -> InlineLines {
    *index += 1;
    let inner = collect_inline(events, index, style.add_modifier(modifier), width);
    *index += 1;
    inner
}

/// Flattens logical lines into one span list, joining hard breaks with a space.
pub(crate) fn flatten(lines: InlineLines) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    for (index, line) in lines.lines.into_iter().enumerate() {
        if index > 0 {
            spans.push(Span::raw(" "));
        }
        spans.extend(line);
    }
    spans
}

fn flatten_text(lines: &InlineLines) -> String {
    let mut text = String::new();
    for (index, line) in lines.lines.iter().enumerate() {
        if index > 0 {
            text.push(' ');
        }
        for span in line {
            text.push_str(&span.content);
        }
    }
    text
}

fn is_block_start(tag: &Tag<'_>) -> bool {
    matches!(
        tag,
        Tag::Paragraph
            | Tag::Heading { .. }
            | Tag::BlockQuote(_)
            | Tag::CodeBlock(_)
            | Tag::HtmlBlock
            | Tag::List(_)
            | Tag::Item
            | Tag::Table(_)
            | Tag::TableHead
            | Tag::TableRow
            | Tag::TableCell
            | Tag::FootnoteDefinition(_)
            | Tag::DefinitionList
            | Tag::DefinitionListTitle
            | Tag::DefinitionListDefinition
    )
}
