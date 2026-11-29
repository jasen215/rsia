//! Table collection, column-width allocation, and rendering (spec 60.12 §3.5.1).

use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use unicode_width::UnicodeWidthStr;

use super::RenderedRow;
use crate::view::surface::{RowBreak, next_cluster_end, wrap_line_with_breaks, wrap_spans};

/// The three allocation branches; `None` means the table cannot fit.
pub(crate) fn column_widths(
    header: &[Vec<Span<'static>>],
    body: &[Vec<Vec<Span<'static>>>],
    avail: usize,
) -> Option<Vec<usize>> {
    let columns = header.len();
    if columns == 0 {
        return Some(Vec::new());
    }
    let mut floor = vec![1_usize; columns];
    let mut natural = vec![0_usize; columns];
    let mut minw = vec![0_usize; columns];
    for (index, floor) in floor.iter_mut().enumerate() {
        for cell in
            std::iter::once(&header[index]).chain(body.iter().filter_map(|row| row.get(index)))
        {
            *floor = (*floor).max(max_cluster(cell));
            natural[index] = natural[index].max(cell_width(cell));
            minw[index] = minw[index].max(longest_word(cell));
        }
    }
    for index in 0..columns {
        let floor_width = floor[index].max(1);
        natural[index] = natural[index].max(floor_width).min(avail);
        let high = 12.max(floor_width);
        minw[index] = minw[index].clamp(floor_width, high).min(natural[index]);
    }
    if floor.iter().sum::<usize>() > avail {
        return None;
    }
    if natural.iter().sum::<usize>() <= avail {
        return Some(natural);
    }
    let (mut widths, deficit) = if minw.iter().sum::<usize>() <= avail {
        let deficit = natural
            .iter()
            .zip(&minw)
            .map(|(natural, min)| natural.saturating_sub(*min))
            .collect::<Vec<_>>();
        (minw.clone(), deficit)
    } else {
        let deficit = natural
            .iter()
            .zip(&floor)
            .map(|(natural, floor)| natural.saturating_sub(*floor))
            .collect::<Vec<_>>();
        (floor.clone(), deficit)
    };
    let total_deficit = deficit.iter().sum::<usize>();
    let extra = avail.saturating_sub(widths.iter().sum::<usize>());
    if total_deficit > 0 {
        let mut distributed = 0;
        for index in 0..columns {
            let share = extra
                .checked_mul(deficit[index])
                .and_then(|value| value.checked_div(total_deficit))
                .unwrap_or(0);
            widths[index] += share;
            distributed += share;
        }
        let mut remainder = extra - distributed;
        let mut order = (0..columns).collect::<Vec<_>>();
        order.sort_by(|left, right| {
            deficit[*right]
                .cmp(&deficit[*left])
                .then_with(|| left.cmp(right))
        });
        let mut position = 0;
        while remainder > 0 {
            widths[order[position % columns]] += 1;
            remainder -= 1;
            position += 1;
        }
    }
    Some(widths)
}

/// Renders a table, or its plain `| a | b |` fallback when columns cannot fit.
pub(crate) fn render_table(
    header: &[Vec<Span<'static>>],
    body: &[Vec<Vec<Span<'static>>>],
    width: usize,
) -> Vec<RenderedRow> {
    let columns = header.len();
    if columns == 0 {
        return Vec::new();
    }
    let borders = 3 * columns + 1;
    let avail = width.saturating_sub(borders);
    let Some(widths) = column_widths(header, body, avail) else {
        return fallback(header, body, width);
    };
    let dim = Style::default().add_modifier(Modifier::DIM);
    let mut rows = Vec::new();
    rows.push(horizontal_rule(
        &widths, "\u{250c}", "\u{252c}", "\u{2510}", dim,
    ));
    push_source_row(&mut rows, header, &widths, true, dim);
    rows.push(horizontal_rule(
        &widths, "\u{251c}", "\u{253c}", "\u{2524}", dim,
    ));
    for (index, row) in body.iter().enumerate() {
        if index > 0 {
            rows.push(horizontal_rule(
                &widths, "\u{251c}", "\u{253c}", "\u{2524}", dim,
            ));
        }
        push_source_row(&mut rows, row, &widths, false, dim);
    }
    rows.push(horizontal_rule(
        &widths, "\u{2514}", "\u{2534}", "\u{2518}", dim,
    ));
    rows
}

fn horizontal_rule(
    widths: &[usize],
    left: &str,
    middle: &str,
    right: &str,
    dim: Style,
) -> RenderedRow {
    let mut spans = vec![Span::styled(left.to_string(), dim)];
    for (index, column_width) in widths.iter().enumerate() {
        if index > 0 {
            spans.push(Span::styled(middle.to_string(), dim));
        }
        spans.push(Span::styled("\u{2500}".repeat(column_width + 2), dim));
    }
    spans.push(Span::styled(right.to_string(), dim));
    RenderedRow::new(Line::from(spans), RowBreak::Hard)
}

fn push_source_row(
    rows: &mut Vec<RenderedRow>,
    cells: &[Vec<Span<'static>>],
    widths: &[usize],
    header: bool,
    dim: Style,
) {
    let wrapped = widths
        .iter()
        .enumerate()
        .map(|(index, width)| {
            let empty = Vec::new();
            let cell = cells.get(index).unwrap_or(&empty);
            wrap_spans(cell, *width)
        })
        .collect::<Vec<_>>();
    let height = wrapped.iter().map(Vec::len).max().unwrap_or(1).max(1);
    for line_index in 0..height {
        let mut spans = Vec::new();
        for (index, lines) in wrapped.iter().enumerate() {
            spans.push(Span::styled("\u{2502} ", dim));
            let mut line_spans = lines
                .get(line_index)
                .map(|line| line.spans.clone())
                .unwrap_or_default();
            if header {
                for span in &mut line_spans {
                    span.style = span.style.add_modifier(Modifier::BOLD);
                }
            }
            let used = line_spans
                .iter()
                .map(|span| span.content.width())
                .sum::<usize>();
            spans.extend(line_spans);
            if used < widths[index] {
                spans.push(Span::raw(" ".repeat(widths[index] - used)));
            }
            spans.push(Span::raw(" "));
        }
        spans.push(Span::styled("\u{2502}", dim));
        // A table cell wraps without consuming a separator space, so every
        // continuation row concatenates directly.
        let row_break = if line_index == 0 {
            RowBreak::Hard
        } else {
            RowBreak::SoftConcat
        };
        rows.push(RenderedRow::new(Line::from(spans), row_break));
    }
}

fn fallback(
    header: &[Vec<Span<'static>>],
    body: &[Vec<Vec<Span<'static>>>],
    width: usize,
) -> Vec<RenderedRow> {
    let mut rows = Vec::new();
    for source in std::iter::once(header).chain(body.iter().map(Vec::as_slice)) {
        let text = source
            .iter()
            .map(|cell| {
                cell.iter()
                    .map(|span| span.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join(" | ");
        let line = format!("| {text} |");
        for (chunk, row_break) in wrap_line_with_breaks(&line, width) {
            rows.push(RenderedRow::new(Line::from(chunk), row_break));
        }
    }
    rows
}

fn cell_width(cell: &[Span<'static>]) -> usize {
    cell.iter().map(|span| span.content.width()).sum()
}

fn max_cluster(cell: &[Span<'static>]) -> usize {
    let mut widest = 1;
    for span in cell {
        let text = span.content.as_ref();
        let mut start = 0;
        while start < text.len() {
            let end = next_cluster_end(text, start);
            if end <= start {
                break;
            }
            widest = widest.max(text[start..end].width());
            start = end;
        }
    }
    widest
}

fn longest_word(cell: &[Span<'static>]) -> usize {
    cell.iter()
        .flat_map(|span| span.content.split_whitespace())
        .map(UnicodeWidthStr::width)
        .max()
        .unwrap_or(0)
}
