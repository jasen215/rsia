//! The shared user-message and prompt surface (spec 60.3).
//!
//! A user-message surface row always measures exactly `width` cells and carries
//! the theme's surface background and foreground on every span, so a terminal
//! cell diff cannot leave an unpainted gap inside the bar. The editor is the
//! native-style exception: it uses the terminal's own background between two
//! full-width rules, and the foreground is never overridden.

use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::theme::theme;

/// The horizontal padding on each side of the user-message surface.
pub(crate) const SURFACE_PAD: usize = 2;

/// The editor surface's left padding: one column before the prompt (spec 60.11).
const EDITOR_PAD_LEFT: usize = 1;

/// The editor surface's right padding.
const EDITOR_PAD_RIGHT: usize = 2;

/// The gap between the prompt and the draft text.
const PROMPT_GAP: usize = 1;

/// The columns the composer prompt occupies (`> ` or `! `).
///
/// The row layout, the text width, and the hardware-cursor column all read
/// this one constant, so a prompt of another width cannot silently shift the
/// caret (spec 60.23 AC-7).
const EDITOR_PROMPT_WIDTH: usize = 2;

fn surface_style() -> Style {
    let palette = theme();
    Style::default()
        .bg(palette.surface_bg)
        .fg(palette.surface_fg)
}

/// A full-width empty surface row.
pub(crate) fn blank_row(width: usize) -> Line<'static> {
    Line::from(vec![Span::styled(" ".repeat(width), surface_style())])
}

/// A full-width surface row with `text` after the left padding.
pub(crate) fn text_row(text: &str, width: usize) -> Line<'static> {
    let left = SURFACE_PAD.min(width);
    let right = SURFACE_PAD.min(width - left);
    let inner = width - left - right;
    let mut spans = Vec::with_capacity(3);
    if left > 0 {
        spans.push(Span::styled(" ".repeat(left), surface_style()));
    }
    let text = fit(text, inner);
    let used = left + text.width();
    if !text.is_empty() {
        spans.push(Span::styled(text, surface_style()));
    }
    if used < width {
        spans.push(Span::styled(" ".repeat(width - used), surface_style()));
    }
    Line::from(spans)
}

/// One visual row of the editor after wrapping.
struct EditorRow {
    /// The visible text of this row, without the prompt.
    text: String,
    /// The global character index where this row starts in the draft.
    char_start: usize,
    /// The global character index one past this row's last visible character.
    char_end: usize,
}

/// Renders every editor row at `width`, filling up to `height` rows.
///
/// The box opens with one full-width rule, then the wrapped draft rows with
/// their prompt, then one full-width rule before the status bar.
///
/// `cursor` is a character offset into `draft`; it is clamped to the draft end.
/// The visible window follows the cursor row so the hardware caret stays
/// visible when the draft is taller than the editor (spec 60.23).
pub(crate) fn editor_lines(
    draft: &str,
    cursor: usize,
    selection: Option<(usize, usize)>,
    width: usize,
    height: usize,
    prompt: &'static str,
    placeholder: Option<&'static str>,
) -> Vec<Line<'static>> {
    if height == 0 {
        return Vec::new();
    }
    let content_rows = height.saturating_sub(2).max(1);
    let (rows, cursor_row, _) = editor_layout(draft, cursor, width);
    let top = cursor_row.saturating_sub(content_rows.saturating_sub(1));
    let mut lines: Vec<Line<'static>> = vec![editor_rule_row(width)];
    lines.extend(
        rows.iter()
            .enumerate()
            .skip(top)
            .take(content_rows)
            .map(|(index, row)| {
                let row_prompt = if index == 0 { prompt } else { "  " };
                prompt_line(
                    row_prompt,
                    &row.text,
                    width,
                    row_selection_columns(row, selection),
                    if index == 0 { placeholder } else { None },
                )
            }),
    );
    while lines.len() < height.saturating_sub(1) {
        lines.push(editor_blank_row(width));
    }
    lines.push(editor_rule_row(width));
    lines.truncate(height);
    lines
}

/// The row's selected display columns, or `None` when the row has no selection.
fn row_selection_columns(
    row: &EditorRow,
    selection: Option<(usize, usize)>,
) -> Option<std::ops::Range<usize>> {
    let (start, end) = selection?;
    let start = start.max(row.char_start);
    let end = end.min(row.char_end);
    if start >= end {
        return None;
    }
    let start = cursor_column_in_text(&row.text, start - row.char_start);
    let end = cursor_column_in_text(&row.text, end - row.char_start);
    (start < end).then_some(start..end)
}

/// The rule style shared by the editor box and the modal.
fn rule_style() -> Style {
    Style::default()
        .fg(theme().muted)
        .add_modifier(Modifier::DIM)
}

/// A full-width horizontal rule in [`rule_style`].
pub(crate) fn rule_row(width: usize) -> Line<'static> {
    Line::from(Span::styled("─".repeat(width), rule_style()))
}

/// A full-width horizontal rule around the editor.
fn editor_rule_row(width: usize) -> Line<'static> {
    rule_row(width)
}

/// A full-width blank row on the terminal's own background.
fn editor_blank_row(width: usize) -> Line<'static> {
    Line::from(Span::styled(" ".repeat(width), Style::default()))
}

/// The editor's `(left pad, prompt, gap, inner)` columns at `width`.
///
/// `prompt_width` is the rendered prompt's width (`"> "` or `"  "`). The
/// helper clamps every segment so a narrow surface never underflows.
fn editor_columns(width: usize, prompt_width: usize) -> (usize, usize, usize, usize) {
    let left = EDITOR_PAD_LEFT.min(width);
    let right = EDITOR_PAD_RIGHT.min(width - left);
    let prompt = prompt_width.min(width - left - right);
    let gap = PROMPT_GAP.min(width - left - right - prompt);
    let inner = width - left - right - prompt - gap;
    (left, prompt, gap, inner)
}

/// The visible text width of the editor content area at `width`.
pub(crate) fn editor_text_width(width: usize) -> usize {
    editor_columns(width, EDITOR_PROMPT_WIDTH).3
}

/// The number of visual rows the draft occupies at `width`.
///
/// Layout uses this to grow the editor by wrapped rows rather than only by
/// explicit newlines.
pub(crate) fn editor_row_count(draft: &str, width: usize) -> usize {
    editor_rows(draft, editor_text_width(width)).len()
}

/// Every visual row of the draft.
fn editor_rows(draft: &str, width: usize) -> Vec<EditorRow> {
    let mut rows = Vec::new();
    let mut line_start = 0;
    for (index, line) in draft.split('\n').enumerate() {
        if index > 0 {
            line_start += 1;
        }
        rows.extend(
            wrap_editor_line(line, width)
                .into_iter()
                .map(|(text, start, end)| EditorRow {
                    text,
                    char_start: line_start + start,
                    char_end: line_start + end,
                }),
        );
        line_start += line.chars().count();
    }
    rows
}

/// The visual rows of one hard line, with character offsets into it.
///
/// Each row is filled to the display width before the next row starts. Spaces
/// are ordinary characters here, so a wrap never backs up to a word boundary.
/// A cluster wider than the row becomes `…`.
fn wrap_editor_line(line: &str, width: usize) -> Vec<(String, usize, usize)> {
    let width = width.max(1);
    if line.is_empty() {
        return vec![(String::new(), 0, 0)];
    }
    let clusters = editor_clusters(line);
    hard_wrap_editor_line(&clusters, width, line.chars().count())
}

/// One grapheme cluster of a draft line.
#[derive(Clone, Copy)]
struct EditorCluster<'a> {
    text: &'a str,
    width: usize,
    char_start: usize,
}

fn editor_clusters(line: &str) -> Vec<EditorCluster<'_>> {
    let mut clusters = Vec::new();
    let mut byte = 0;
    let mut char_start = 0;
    while byte < line.len() {
        let end = next_cluster_end(line, byte);
        if end <= byte {
            break;
        }
        let text = &line[byte..end];
        let char_count = text.chars().count();
        clusters.push(EditorCluster {
            text,
            width: text.width(),
            char_start,
        });
        char_start += char_count;
        byte = end;
    }
    clusters
}

/// Fills each visual row to `width` without dropping any character.
fn hard_wrap_editor_line(
    clusters: &[EditorCluster<'_>],
    width: usize,
    total_chars: usize,
) -> Vec<(String, usize, usize)> {
    let mut rows = Vec::new();
    let mut text = String::new();
    let mut start = 0;
    let mut used = 0usize;
    for cluster in clusters {
        if used > 0 && used.saturating_add(cluster.width) > width {
            rows.push((std::mem::take(&mut text), start, cluster.char_start));
            start = cluster.char_start;
            used = 0;
        }
        if cluster.width > width {
            text.push('…');
            used += 1;
        } else {
            text.push_str(cluster.text);
            used += cluster.width;
        }
    }
    rows.push((text, start, total_chars));
    rows
}

/// The visual rows plus the cursor's `(row, column)` in display columns.
fn editor_layout(draft: &str, cursor: usize, width: usize) -> (Vec<EditorRow>, usize, usize) {
    let rows = editor_rows(draft, editor_text_width(width));
    let cursor = cursor.min(draft.chars().count());
    let cursor_row = rows
        .iter()
        .rposition(|row| row.char_start <= cursor)
        .unwrap_or(0);
    let row = &rows[cursor_row];
    let offset = cursor.min(row.char_end).saturating_sub(row.char_start);
    let cursor_column = cursor_column_in_text(&row.text, offset);
    (rows, cursor_row, cursor_column)
}

/// The character range of the visual row that owns `cursor`.
///
/// A soft-wrap seam belongs to the preceding row: the start is the previous
/// row's start and the end is the following row's end. That makes repeated
/// Cmd+Left/Cmd+Backspace walk back one visual row at a time instead of
/// sticking on the seam.
pub(crate) fn editor_line_bounds(draft: &str, cursor: usize, width: usize) -> (usize, usize) {
    let (rows, cursor_row, _) = editor_layout(draft, cursor, width);
    let mut index = cursor_row;
    if cursor == rows[index].char_start
        && index > 0
        && rows[index - 1].char_end == rows[index].char_start
    {
        index -= 1;
    }
    let start = rows[index].char_start;
    let mut end = rows[index].char_end;
    if cursor == end && index + 1 < rows.len() && rows[index + 1].char_start == end {
        end = rows[index + 1].char_end;
    }
    (start, end)
}

/// The draft character index under an editor-local cell.
///
/// `row` 0 and the last row are the two rules and return `None`. The visible
/// window is the same one `editor_lines` draws, so a scrolled composer maps
/// the row the user sees.
pub(crate) fn editor_offset_at(
    draft: &str,
    cursor: usize,
    width: usize,
    height: usize,
    column: usize,
    row: usize,
) -> Option<usize> {
    if height < 3 || row == 0 || row >= height - 1 {
        return None;
    }
    let content_rows = height - 2;
    let (rows, cursor_row, _) = editor_layout(draft, cursor, width);
    let top = cursor_row.saturating_sub(content_rows - 1);
    let target = top + (row - 1);
    if target >= rows.len() {
        return Some(draft.chars().count());
    }
    let (left, prompt, gap, inner) = editor_columns(width, EDITOR_PROMPT_WIDTH);
    let content_start = left + prompt + gap;
    let row = &rows[target];
    if column < content_start {
        return Some(row.char_start);
    }
    let display = (column - content_start).min(inner);
    Some(row.char_start + char_offset_in_text(&row.text, display))
}

/// The cursor's visual row and the total visual row count at `width`.
pub(crate) fn editor_vertical_position(draft: &str, cursor: usize, width: usize) -> (usize, usize) {
    let (rows, cursor_row, _) = editor_layout(draft, cursor, width);
    (cursor_row, rows.len())
}

/// The character offset one visual row away, keeping the display column.
///
/// The target column is the cursor's current display column, clamped to the
/// target row's text. A move past the first or last visual row returns `None`.
pub(crate) fn editor_vertical_offset(
    draft: &str,
    cursor: usize,
    width: usize,
    delta: isize,
) -> Option<usize> {
    let (rows, cursor_row, cursor_column) = editor_layout(draft, cursor, width);
    let target = cursor_row.checked_add_signed(delta)?;
    let row = rows.get(target)?;
    let offset = char_offset_in_text(&row.text, cursor_column);
    Some(row.char_start + offset)
}

/// The character count before `display` columns of `text`.
///
/// A position inside a multi-character grapheme cluster snaps to the cluster
/// start. A position at or past the row width returns the whole row.
fn char_offset_in_text(text: &str, display: usize) -> usize {
    let mut byte = 0usize;
    let mut chars = 0usize;
    let mut used = 0usize;
    while byte < text.len() {
        let end = next_cluster_end(text, byte);
        if end <= byte {
            break;
        }
        let cluster = &text[byte..end];
        let width = cluster.width();
        if display < used.saturating_add(width) {
            return chars;
        }
        used = used.saturating_add(width);
        chars += cluster.chars().count();
        byte = end;
    }
    chars
}

/// The display column where the cursor sits inside `text`.
///
/// Cursor positions are character offsets, but cells are display columns. A
/// position inside a multi-character grapheme cluster snaps to the cluster's
/// lead cell, so the hardware cursor and the reversed block stay together.
fn cursor_column_in_text(text: &str, offset: usize) -> usize {
    let mut byte = 0usize;
    let mut chars = 0usize;
    let mut column = 0usize;
    while byte < text.len() {
        let end = next_cluster_end(text, byte);
        if end <= byte {
            break;
        }
        let cluster = &text[byte..end];
        let char_count = cluster.chars().count();
        if offset < chars.saturating_add(char_count) {
            break;
        }
        chars += char_count;
        column += cluster.width();
        byte = end;
    }
    column
}

/// The editor-relative `(column, row)` of the hardware cursor.
///
/// The position matches the reversed block drawn by [`editor_lines`], including
/// display-width wrapping, vertical scrolling, and wide-character widths
/// (spec 60.9).
pub(crate) fn cursor_cell(
    draft: &str,
    cursor: usize,
    width: usize,
    height: usize,
) -> Option<(u16, u16)> {
    if width == 0 || height < 3 {
        return None;
    }
    let content_rows = height.saturating_sub(2).max(1);
    let (_, cursor_row, cursor_column) = editor_layout(draft, cursor, width);
    let top = cursor_row.saturating_sub(content_rows.saturating_sub(1));
    if cursor_row < top || cursor_row >= top.saturating_add(content_rows) {
        return None;
    }
    let (left, prompt_width, gap, inner) = editor_columns(width, EDITOR_PROMPT_WIDTH);
    let column = left + prompt_width + gap + cursor_column.min(inner);
    let column = column.min(width - 1);
    let row = cursor_row
        .saturating_sub(top)
        .saturating_add(1)
        .min(height - 1);

    Some((
        u16::try_from(column).unwrap_or(u16::MAX),
        u16::try_from(row).unwrap_or(u16::MAX),
    ))
}

/// One visual editor row: padding, prompt, then the draft text with the
/// selection reversed.
///
/// The caret is the terminal cursor, so this function never draws a cursor
/// cell (spec 60.23).
fn prompt_line(
    prompt: &str,
    text: &str,
    width: usize,
    selection: Option<std::ops::Range<usize>>,
    placeholder: Option<&str>,
) -> Line<'static> {
    let (left, prompt_width, gap, inner) = editor_columns(width, prompt.width());

    let mut spans = Vec::new();
    if left > 0 {
        spans.push(Span::styled(" ".repeat(left), Style::default()));
    }
    if prompt_width > 0 {
        spans.push(Span::styled(fit(prompt, prompt_width), Style::default()));
    }
    if gap > 0 {
        spans.push(Span::styled(" ".repeat(gap), Style::default()));
    }

    if text.is_empty()
        && let Some(placeholder) = placeholder
    {
        let used = left + prompt_width + gap;
        // The hardware caret owns the first content cell. Keep it blank so the
        // placeholder's first glyph is never hidden under a block cursor
        // (spec 60.23 §3.4).
        let caret = usize::from(used < width);
        if caret == 1 {
            spans.push(Span::styled(" ", Style::default()));
        }
        let room = width.saturating_sub(used + caret);
        let text = fit(placeholder, room);
        let text_width = text.width();
        if !text.is_empty() {
            spans.push(Span::styled(
                text,
                Style::default().add_modifier(Modifier::DIM),
            ));
        }
        let used = used + caret + text_width;
        if used < width {
            spans.push(Span::styled(" ".repeat(width - used), Style::default()));
        }
        return Line::from(spans);
    }

    let mut run = String::new();
    let mut run_reversed = false;
    let mut used = 0usize;
    let mut byte = 0;
    while byte < text.len() {
        let end = next_cluster_end(text, byte);
        if end <= byte {
            break;
        }
        let cluster = &text[byte..end];
        byte = end;
        if cluster == "\0" {
            continue;
        }
        let char_width = cluster.width();
        if used.saturating_add(char_width) > inner {
            break;
        }
        let selected = selection
            .as_ref()
            .is_some_and(|range| range.contains(&used));
        if !run.is_empty() && selected != run_reversed {
            spans.push(span(&run, run_reversed));
            run.clear();
        }
        run_reversed = selected;
        run.push_str(cluster);
        used += char_width;
    }
    if !run.is_empty() {
        spans.push(span(&run, run_reversed));
    }
    let used_total = left + prompt_width + gap + used;
    if used_total < width {
        spans.push(Span::styled(
            " ".repeat(width - used_total),
            Style::default(),
        ));
    }
    Line::from(spans)
}

fn span(text: &str, reversed: bool) -> Span<'static> {
    let style = if reversed {
        Style::default().add_modifier(ratatui::style::Modifier::REVERSED)
    } else {
        Style::default()
    };
    Span::styled(text.to_string(), style)
}

/// One row of an inset transcript line: the drawable line, its unpadded
/// content text, and the break that starts it.
pub(crate) struct InsetRow {
    pub line: Line<'static>,
    pub text: String,
    pub row_break: RowBreak,
}

/// Insets a transcript line into the message column and reports whether each row is a
/// visual continuation of the input row (spec 60.12 §4.1 rule 4).
///
/// `text` is the row's unpadded content text; a split keeps it on the first
/// chunk and derives each later chunk from that chunk's spans. The first chunk
/// keeps `row_break`; later chunks are [`RowBreak::SoftConcat`] because they
/// were hard-split here.
pub(crate) fn inset_frame(
    line: Line<'static>,
    text: String,
    width: usize,
    row_break: RowBreak,
) -> Vec<InsetRow> {
    let left = SURFACE_PAD.min(width);
    let right = SURFACE_PAD.min(width - left);
    // At least one content column, so a narrow frame never splits into
    // zero-width chunks that would emit a row wider than `width`.
    let inner = (width - left - right).max(1);
    split_spans(line, inner)
        .into_iter()
        .enumerate()
        .map(|(index, chunk)| {
            let chunk_text = if index == 0 && !text.is_empty() {
                text.clone()
            } else {
                chunk
                    .spans
                    .iter()
                    .map(|span| span.content.as_ref())
                    .collect()
            };
            let mut spans = Vec::with_capacity(chunk.spans.len() + 2);
            if left > 0 {
                spans.push(Span::raw(" ".repeat(left)));
            }
            let used = chunk.width().min(inner);
            spans.extend(chunk.spans);
            let used_total = left + used;
            if used_total < width {
                spans.push(Span::raw(" ".repeat(width - used_total)));
            }
            InsetRow {
                line: Line::from(spans),
                text: chunk_text,
                row_break: if index == 0 {
                    row_break
                } else {
                    RowBreak::SoftConcat
                },
            }
        })
        .collect()
}

/// Splits one styled line at `max` display columns, keeping each span's style.
fn split_spans(line: Line<'static>, max: usize) -> Vec<Line<'static>> {
    if line.width() <= max {
        return vec![line];
    }
    let mut out = Vec::new();
    let mut current: Vec<Span<'static>> = Vec::new();
    let mut used = 0;
    for span in line.spans {
        let mut buffer = String::new();
        for ch in span.content.chars() {
            let char_width = ch.width().unwrap_or(0);
            if used > 0 && used + char_width > max {
                if !buffer.is_empty() {
                    current.push(Span::styled(std::mem::take(&mut buffer), span.style));
                }
                out.push(Line::from(std::mem::take(&mut current)));
                used = 0;
            }
            buffer.push(ch);
            used += char_width;
        }
        if !buffer.is_empty() {
            current.push(Span::styled(buffer, span.style));
        }
    }
    out.push(Line::from(current));
    out
}

/// Takes the prefix of `text` that fits in `max` display columns.
pub(crate) fn fit(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    for ch in text.chars() {
        let width = ch.width().unwrap_or(0);
        if used + width > max {
            break;
        }
        out.push(ch);
        used += width;
    }
    out
}

/// Removes terminal control sequences and normalizes the text before parsing.
///
/// It strips CSI and OSC (including OSC 52), removes bidirectional controls,
/// replaces other control characters with a space, normalizes line endings,
/// and expands tabs to the next four-column stop (spec 60.12 §3.3).
pub(crate) fn clean_text(text: &str) -> String {
    let mut cleaned = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if character == '\u{1b}' {
            match characters.peek().copied() {
                Some('[') => {
                    characters.next();
                    for character in characters.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&character) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    characters.next();
                    while let Some(character) = characters.next() {
                        if character == '\u{7}' {
                            break;
                        }
                        if character == '\u{1b}' && characters.peek() == Some(&'\\') {
                            characters.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    characters.next();
                }
                None => {}
            }
            continue;
        }
        if is_bidi_control(character) {
            continue;
        }
        if character == '\r' {
            if characters.peek() == Some(&'\n') {
                characters.next();
            }
            cleaned.push('\n');
            continue;
        }
        if character == '\n' {
            cleaned.push('\n');
            continue;
        }
        if character == '\t' {
            let column = cleaned.rsplit('\n').next().unwrap_or("").width();
            let next_stop = (column / 4 + 1) * 4;
            cleaned.extend(std::iter::repeat_n(' ', next_stop - column));
            continue;
        }
        if character.is_control() {
            cleaned.push(' ');
        } else {
            cleaned.push(character);
        }
    }
    cleaned
}

/// The single-line form of [`clean_text`], with newlines folded to spaces.
pub(crate) fn clean_single_line(text: &str) -> String {
    clean_text(text).replace('\n', " ")
}

const fn is_bidi_control(character: char) -> bool {
    matches!(
        character,
        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// One grapheme cluster and the style it carries.
#[derive(Clone, Copy)]
struct Cluster<'a> {
    text: &'a str,
    width: usize,
    style: Style,
    space: bool,
}

fn clusters<'a>(spans: &'a [Span<'static>]) -> Vec<Cluster<'a>> {
    let mut out = Vec::new();
    for span in spans {
        let mut start = 0;
        while start < span.content.len() {
            let end = next_cluster_end(&span.content, start);
            if end <= start {
                break;
            }
            let text = &span.content[start..end];
            out.push(Cluster {
                width: text.width(),
                space: text == " ",
                text,
                style: span.style,
            });
            start = end;
        }
    }
    out
}

fn clusters_to_line(clusters: &[Cluster<'_>]) -> Line<'static> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut current = String::new();
    let mut style = None;
    for cluster in clusters {
        if let Some(current_style) = style
            && current_style != cluster.style
        {
            spans.push(Span::styled(std::mem::take(&mut current), current_style));
        }
        style = Some(cluster.style);
        current.push_str(cluster.text);
    }
    if let Some(style) = style {
        spans.push(Span::styled(current, style));
    }
    Line::from(spans)
}

/// Word-aware wrapping that keeps each character's style.
///
/// It breaks at the last space that fits and hard-breaks a word longer than
/// `width` at a grapheme-cluster boundary. A cluster wider than `width` is
/// replaced by `…`, so no row exceeds `width` and no cluster is cut in half.
/// Explicit newlines are handled by the caller.
pub(crate) fn wrap_spans(spans: &[Span<'static>], width: usize) -> Vec<Line<'static>> {
    wrap_spans_with_breaks(spans, width)
        .into_iter()
        .map(|(line, _)| line)
        .collect()
}

/// Why a row started where it did, so copy can rejoin a wrapped row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowBreak {
    /// The row is not a wrapped continuation (a logical line or block row).
    Hard,
    /// The previous row ended at a space that the wrap consumed.
    SoftSpace,
    /// The previous row ended mid-word, so the rows concatenate directly.
    SoftConcat,
}

/// [`wrap_spans`], reporting each row with the break that starts it.
///
/// The first emitted row is [`RowBreak::Hard`]; a word break consumes the space
/// and reports [`RowBreak::SoftSpace`]; a hard split and the over-wide `…`
/// replacement report [`RowBreak::SoftConcat`].
pub(crate) fn wrap_spans_with_breaks(
    spans: &[Span<'static>],
    width: usize,
) -> Vec<(Line<'static>, RowBreak)> {
    let width = width.max(1);
    let clusters = clusters(spans);
    if clusters.is_empty() {
        return vec![(Line::default(), RowBreak::Hard)];
    }
    let mut out = Vec::new();
    let mut pending = RowBreak::Hard;
    let mut start = 0;
    while start < clusters.len() {
        while start > 0 && clusters[start].space {
            start += 1;
            // The space fell exactly on the boundary: the wrap consumed it.
            pending = RowBreak::SoftSpace;
        }
        if start >= clusters.len() {
            break;
        }
        let mut used = 0;
        let mut end = start;
        let mut last_space = None;
        while end < clusters.len() {
            let cluster_width = clusters[end].width;
            if used + cluster_width > width {
                break;
            }
            used += cluster_width;
            if clusters[end].space {
                last_space = Some(end);
            }
            end += 1;
        }
        if end == start {
            out.push((Line::from(Span::raw("\u{2026}")), pending));
            start += 1;
            pending = RowBreak::SoftConcat;
            continue;
        }
        if end == clusters.len() {
            out.push((clusters_to_line(&clusters[start..end]), pending));
            break;
        }
        if let Some(space) = last_space {
            let mut trimmed_end = space;
            while trimmed_end > start && clusters[trimmed_end - 1].space {
                trimmed_end -= 1;
            }
            out.push((clusters_to_line(&clusters[start..trimmed_end]), pending));
            start = space + 1;
            pending = RowBreak::SoftSpace;
        } else {
            out.push((clusters_to_line(&clusters[start..end]), pending));
            start = end;
            pending = RowBreak::SoftConcat;
        }
    }
    if out.is_empty() {
        out.push((Line::default(), RowBreak::Hard));
    }
    out
}

/// Truncates `text` to `width` display columns, ending in `…`.
///
/// The prefix is measured as a whole so combining marks and ZWJ sequences stay
/// with their base character. A width of zero returns an empty string.
#[must_use]
pub fn truncate_display(text: &str, width: u16) -> String {
    let width = usize::from(width);
    if width == 0 {
        return String::new();
    }
    if text.width() <= width {
        return text.to_string();
    }

    let cap = width - 1;
    let mut end = 0;
    let mut start = 0;
    let mut columns = 0;
    while start < text.len() {
        let boundary = next_cluster_end(text, start);
        if boundary <= start {
            break;
        }
        let cluster = text[start..boundary].width();
        if columns + cluster > cap {
            break;
        }
        columns += cluster;
        end = boundary;
        start = boundary;
    }
    let mut truncated = text[..end].to_string();
    truncated.push('…');
    truncated
}

/// The plain-text form of [`wrap_spans_with_breaks`], reporting the break that
/// starts each row.
pub(crate) fn wrap_line_with_breaks(line: &str, width: usize) -> Vec<(String, RowBreak)> {
    wrap_spans_with_breaks(&[Span::raw(line.to_string())], width)
        .into_iter()
        .map(|(line, row_break)| {
            let text = line
                .spans
                .iter()
                .map(|span| span.content.as_ref())
                .collect();
            (text, row_break)
        })
        .collect()
}

/// The end of the grapheme cluster starting at `start`.
///
/// This covers combining marks, variation selectors, emoji modifiers, tags,
/// regional-indicator flag pairs, and ZWJ sequences. It intentionally does not
/// introduce a Unicode segmentation dependency.
pub(crate) fn next_cluster_end(text: &str, start: usize) -> usize {
    let mut characters = text[start..].char_indices();
    let Some((_, first)) = characters.next() else {
        return start;
    };
    let mut end = start + first.len_utf8();

    if is_regional_indicator(first) {
        if let Some((offset, second)) = characters.next()
            && is_regional_indicator(second)
        {
            end = start + offset + second.len_utf8();
        }
        return end;
    }

    let mut after_joiner = first == '\u{200d}';
    for (offset, character) in characters {
        let extends =
            character.width() == Some(0) || is_emoji_modifier(character) || is_tag(character);
        if !extends && !after_joiner {
            break;
        }
        after_joiner = character == '\u{200d}';
        end = start + offset + character.len_utf8();
    }
    end
}

const fn is_regional_indicator(character: char) -> bool {
    matches!(character, '\u{1f1e6}'..='\u{1f1ff}')
}

const fn is_emoji_modifier(character: char) -> bool {
    matches!(character, '\u{1f3fb}'..='\u{1f3ff}')
}

const fn is_tag(character: char) -> bool {
    matches!(character, '\u{e0020}'..='\u{e007f}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_text_removes_ansi_osc_and_bidi_controls() {
        let input = "\u{1b}[31mred\u{1b}[0m \u{1b}]52;c;payload\u{7} \u{202e}evil\u{202c}";
        let cleaned = clean_text(input);
        assert!(!cleaned.contains('\u{1b}'));
        assert!(!cleaned.contains('\u{7}'));
        assert!(!cleaned.contains('\u{202e}'));
        assert!(cleaned.contains("red"));
        assert!(cleaned.contains("evil"));
    }

    #[test]
    fn clean_text_normalizes_line_endings_and_expands_tabs() {
        assert_eq!(clean_text("a\r\nb\rc"), "a\nb\nc");
        assert_eq!(clean_text("\tx"), "    x");
        assert_eq!(clean_text("ab\tx"), "ab  x");
        assert_eq!(clean_text("abcd\tx"), "abcd    x");
        assert_eq!(clean_text("a\u{1}x"), "a x");
    }

    #[test]
    fn wrap_spans_keeps_style_across_a_word_boundary() {
        let bold = Style::default().add_modifier(Modifier::BOLD);
        let lines = wrap_spans(&[Span::styled("hello world", bold)], 5);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].to_string(), "hello");
        assert_eq!(lines[1].to_string(), "world");
        for span in lines.iter().flat_map(|line| &line.spans) {
            assert!(span.style.add_modifier.contains(Modifier::BOLD));
        }
    }

    #[test]
    fn wrap_spans_hard_splits_at_cluster_boundaries() {
        let lines = wrap_spans(&[Span::raw("abcdef")], 3);
        assert_eq!(
            lines.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["abc", "def"]
        );
        let flag = "\u{1f1e8}\u{1f1f3}"; // one flag cluster, width 2
        let lines = wrap_spans(&[Span::raw(format!("{flag}{flag}"))], 3);
        assert_eq!(lines[0].to_string(), flag);
    }

    #[test]
    fn wrap_spans_never_emits_a_cluster_wider_than_the_row() {
        let lines = wrap_spans(&[Span::raw("\u{4e2d}")], 1);
        assert_eq!(lines[0].to_string(), "\u{2026}");
        assert!(lines.iter().all(|line| line.width() <= 1));
    }

    #[test]
    fn wrap_spans_reports_a_soft_space_at_a_word_break() {
        let rows = wrap_spans_with_breaks(&[Span::raw("hello world")], 5);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].1, RowBreak::Hard);
        assert_eq!(rows[1].1, RowBreak::SoftSpace);
    }

    #[test]
    fn wrap_spans_reports_a_soft_concat_inside_a_long_word() {
        let rows = wrap_spans_with_breaks(&[Span::raw("abcdef")], 3);
        assert_eq!(rows[0].1, RowBreak::Hard);
        assert_eq!(rows[1].1, RowBreak::SoftConcat);
    }

    #[test]
    fn inset_frame_marks_split_continuations() {
        let rows = inset_frame(
            Line::from("x".repeat(20)),
            String::new(),
            12,
            RowBreak::Hard,
        );
        assert!(rows.len() > 1);
        assert_eq!(rows[0].row_break, RowBreak::Hard);
        assert!(
            rows[1..]
                .iter()
                .all(|row| row.row_break == RowBreak::SoftConcat)
        );
        assert!(rows.iter().all(|row| row.line.width() == 12));
    }

    #[test]
    fn line_bounds_follow_hard_newlines() {
        assert_eq!(editor_line_bounds("one\ntwo", 7, 40), (4, 7));
        assert_eq!(editor_line_bounds("one\ntwo", 4, 40), (4, 7));
        assert_eq!(editor_line_bounds("one\ntwo", 3, 40), (0, 3));
    }

    #[test]
    fn line_bounds_treat_a_soft_wrap_seam_as_the_previous_row() {
        // width 10 gives four content columns: abcd | efgh | ij
        assert_eq!(editor_line_bounds("abcdefghij", 2, 10), (0, 4));
        assert_eq!(editor_line_bounds("abcdefghij", 4, 10), (0, 8));
        assert_eq!(editor_line_bounds("abcdefghij", 6, 10), (4, 8));
        assert_eq!(editor_line_bounds("abcdefghij", 10, 10), (8, 10));
    }

    #[test]
    fn click_offsets_map_the_first_visible_row() {
        // width 10: content starts at column 4 and is four columns wide.
        assert_eq!(editor_offset_at("abcdefghij", 0, 10, 4, 4, 1), Some(0));
        assert_eq!(editor_offset_at("abcdefghij", 0, 10, 4, 6, 1), Some(2));
        assert_eq!(editor_offset_at("abcdefghij", 0, 10, 4, 9, 1), Some(4));
        assert_eq!(editor_offset_at("abcdefghij", 0, 10, 4, 2, 1), Some(0));
    }

    #[test]
    fn click_offsets_use_the_scrolled_window() {
        // Height 5 shows three content rows; the cursor at the end scrolls to
        // l3 | l4 | l5.
        let draft = "l0\nl1\nl2\nl3\nl4\nl5";
        let height = 5;
        assert_eq!(editor_offset_at(draft, 17, 40, height, 4, 1), Some(9));
        assert_eq!(editor_offset_at(draft, 17, 40, height, 4, 2), Some(12));
    }

    #[test]
    fn click_offsets_snap_to_grapheme_clusters() {
        // width 10: content starts at column 4. "a" is one cell, "宽" is two.
        assert_eq!(editor_offset_at("a宽b", 3, 10, 3, 5, 1), Some(1));
        assert_eq!(editor_offset_at("a宽b", 3, 10, 3, 6, 1), Some(1));
        assert_eq!(editor_offset_at("a宽b", 3, 10, 3, 7, 1), Some(2));
    }

    #[test]
    fn click_offsets_ignore_the_rule_rows_and_degenerate_layouts() {
        assert_eq!(editor_offset_at("abc", 3, 10, 3, 4, 0), None);
        assert_eq!(editor_offset_at("abc", 3, 10, 3, 4, 2), None);
        assert_eq!(editor_offset_at("abc", 0, 0, 3, 0, 1), Some(0));
        assert_eq!(editor_offset_at("abc", 3, 10, 2, 4, 1), None);
    }

    #[test]
    fn vertical_offsets_follow_soft_wrapped_rows() {
        assert_eq!(editor_vertical_offset("abcdefghij", 1, 10, 1), Some(5));
        assert_eq!(editor_vertical_offset("abcdefghij", 5, 10, -1), Some(1));
        assert_eq!(editor_vertical_offset("abcdefghij", 9, 10, 1), None);
        assert_eq!(editor_vertical_offset("abcdefghij", 1, 10, -1), None);
    }

    #[test]
    fn vertical_offsets_clamp_to_a_shorter_row() {
        assert_eq!(editor_vertical_offset("abcd\na", 3, 10, 1), Some(6));
        assert_eq!(editor_vertical_offset("abcd\na", 6, 10, -1), Some(1));
    }

    #[test]
    fn vertical_position_reports_first_and_last_rows() {
        assert_eq!(editor_vertical_position("abcdefghij", 1, 10), (0, 3));
        assert_eq!(editor_vertical_position("abcdefghij", 5, 10), (1, 3));
        assert_eq!(editor_vertical_position("abcdefghij", 9, 10), (2, 3));
    }
}
