//! Telegram HTML rendering and 4096-unit splitting (spec 110.1 §3.6).
//!
//! A rendered part is a [`CardEnvelope`] whose `html` is the Telegram HTML
//! body. Splitting measures the *visible* text in UTF-16 units, so markup and
//! entities never consume the platform budget. Fences and tables stay whole
//! across a cut: a fence closes and reopens, a table repeats its header.

use unicode_width::UnicodeWidthStr;

use super::api::CardEnvelope;
use crate::render::{Fence, closes_fence, fence_line, floor_char_boundary, is_table_delimiter};
use crate::{OutboundPart, PartFormat};

/// The largest visible message Telegram accepts, in UTF-16 units.
pub const TELEGRAM_MAX_UNITS: usize = 4096;

/// Render `markdown` as one or more card parts.
#[must_use]
pub fn telegram_parts(markdown: &str) -> Vec<OutboundPart> {
    let mut pieces = Vec::new();
    for block in blocks(markdown) {
        let html = render_block(&block);
        if html.trim().is_empty() {
            continue;
        }
        if visible_units(&html) <= TELEGRAM_MAX_UNITS {
            pieces.push(html);
        } else {
            pieces.extend(split_block(&block));
        }
    }

    let mut chunks: Vec<String> = Vec::new();
    let mut current = String::new();
    for piece in pieces {
        if piece.trim().is_empty() {
            continue;
        }
        if !current.is_empty()
            && visible_units(&current) + 2 + visible_units(&piece) > TELEGRAM_MAX_UNITS
        {
            chunks.push(std::mem::take(&mut current));
        }
        if current.is_empty() {
            current = piece;
        } else {
            current.push_str("\n\n");
            current.push_str(&piece);
        }
    }
    if !current.is_empty() {
        chunks.push(current);
    }

    let mut parts = Vec::with_capacity(chunks.len());
    for html in chunks {
        // One visible pass serves both the emptiness check and the plain
        // fallback the outbox may send instead of the HTML body.
        let plain = visible_text(&html);
        if plain.trim().is_empty() {
            continue;
        }
        let envelope = CardEnvelope {
            v: 1,
            html,
            kb: Vec::new(),
        };
        parts.push(OutboundPart {
            part_no: u32::try_from(parts.len() + 1)
                .expect("part index fits u32: the parts vector cannot exceed memory"),
            plain_text: plain,
            text: envelope.encode(),
            format: PartFormat::Card,
        });
    }
    parts
}

/// Render one whole Markdown string as Telegram HTML, without splitting.
#[must_use]
pub fn telegram_html(markdown: &str) -> String {
    blocks(markdown)
        .iter()
        .map(|block| render_block(block))
        .filter(|html| !html.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// The visible text of one HTML body.
///
/// Tags are stripped first, then the four HTML entities are decoded once.
/// Every other character is kept exactly as written.
#[must_use]
pub fn visible_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while !rest.is_empty() {
        if rest.starts_with('<') {
            match rest.find('>') {
                Some(end) => rest = &rest[end + 1..],
                None => break,
            }
            continue;
        }
        if let Some(tail) = rest.strip_prefix("&amp;") {
            out.push('&');
            rest = tail;
            continue;
        }
        if let Some(tail) = rest.strip_prefix("&lt;") {
            out.push('<');
            rest = tail;
            continue;
        }
        if let Some(tail) = rest.strip_prefix("&gt;") {
            out.push('>');
            rest = tail;
            continue;
        }
        if let Some(tail) = rest.strip_prefix("&quot;") {
            out.push('"');
            rest = tail;
            continue;
        }
        let character = rest.chars().next().expect("rest is not empty");
        out.push(character);
        rest = &rest[character.len_utf8()..];
    }
    out
}

/// The visible message size in UTF-16 units.
///
/// Counts in one pass over `html` with the same tag and entity skipping as
/// [`visible_text`], so no visible copy is built just to be measured.
#[must_use]
pub fn visible_units(html: &str) -> usize {
    let mut units = 0usize;
    let mut rest = html;
    while !rest.is_empty() {
        if rest.starts_with('<') {
            match rest.find('>') {
                Some(end) => rest = &rest[end + 1..],
                None => break,
            }
            continue;
        }
        let mut entity = false;
        for value in ["&amp;", "&lt;", "&gt;", "&quot;"] {
            if let Some(tail) = rest.strip_prefix(value) {
                units += 1;
                rest = tail;
                entity = true;
                break;
            }
        }
        if entity {
            continue;
        }
        let character = rest.chars().next().expect("rest is not empty");
        units += character.len_utf16();
        rest = &rest[character.len_utf8()..];
    }
    units
}

/// Escape text for an HTML element body.
#[must_use]
pub fn escape_html(text: &str) -> String {
    escape(text, false)
}

/// Escape one HTML body, optionally escaping quotes for an attribute.
fn escape(text: &str, attribute: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attribute => out.push_str("&quot;"),
            _ => out.push(character),
        }
    }
    out
}

/// Split `markdown` into blank-line-separated blocks, keeping fences whole.
fn blocks(markdown: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    let mut fence: Option<Fence> = None;
    for line in markdown.split('\n') {
        if let Some(open) = fence.take() {
            current.push(line);
            if closes_fence(line, &open.marker) {
                blocks.push(current.join("\n"));
                current.clear();
            } else {
                fence = Some(open);
            }
            continue;
        }
        if let Some(open) = fence_line(line) {
            if !current.is_empty() {
                blocks.push(current.join("\n"));
                current.clear();
            }
            current.push(line);
            fence = Some(open);
            continue;
        }
        if line.trim().is_empty() {
            if !current.is_empty() {
                blocks.push(current.join("\n"));
                current.clear();
            }
        } else {
            current.push(line);
        }
    }
    if !current.is_empty() {
        blocks.push(current.join("\n"));
    }
    blocks
}

/// Render one block: a fence, a table, a quote group, or ordinary lines.
fn render_block(block: &str) -> String {
    let lines: Vec<&str> = block.split('\n').collect();
    let Some(first) = lines.first() else {
        return String::new();
    };
    if let Some(fence) = fence_line(first) {
        let content = fence_content(&lines, &fence);
        return render_fence(&fence, &content);
    }

    let mut out: Vec<String> = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        if let Some(table) = table_at(&lines, index) {
            out.push(table.render());
            index += table.consumed;
            continue;
        }
        if lines[index].trim_start().starts_with('>') {
            let mut quoted = Vec::new();
            while index < lines.len() && lines[index].trim_start().starts_with('>') {
                quoted.push(inline(quote_body(lines[index])));
                index += 1;
            }
            out.push(format!("<blockquote>{}</blockquote>", quoted.join("\n")));
            continue;
        }
        match heading_body(lines[index]) {
            Some(body) => out.push(format!("<b>{}</b>", inline(body))),
            None => out.push(inline(lines[index])),
        }
        index += 1;
    }
    out.join("\n")
}

/// Render lines as one block, for a split candidate.
fn render_lines(lines: &[&str]) -> String {
    render_block(&lines.join("\n"))
}

/// The code lines inside one fence block.
fn fence_content<'a>(lines: &[&'a str], fence: &Fence) -> Vec<&'a str> {
    let mut content = Vec::new();
    for line in &lines[1..] {
        if closes_fence(line, &fence.marker) {
            break;
        }
        content.push(*line);
    }
    content
}

/// Render one fence from its content lines.
fn render_fence(fence: &Fence, content: &[&str]) -> String {
    let language = fence
        .info
        .split_whitespace()
        .next()
        .filter(|language| !language.is_empty());
    let open = match language {
        Some(language) => format!("<pre><code class=\"language-{}\">", escape(language, true)),
        None => "<pre><code>".to_string(),
    };
    let body = content
        .iter()
        .map(|line| escape_html(line))
        .collect::<Vec<_>>()
        .join("\n");
    format!("{open}{body}</code></pre>")
}

/// The body of one blockquote line, without its `>` marker.
fn quote_body(line: &str) -> &str {
    let trimmed = line.trim_start();
    let Some(rest) = trimmed.strip_prefix('>') else {
        return trimmed;
    };
    rest.strip_prefix(' ').unwrap_or(rest)
}

/// The inline body of one heading line, when the line is a heading.
fn heading_body(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let hashes = trimmed.len() - trimmed.trim_start_matches('#').len();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let rest = &trimmed[hashes..];
    if rest.is_empty() {
        return Some(rest);
    }
    rest.strip_prefix(' ')
}

/// Render one line of inline Markdown as HTML.
fn inline(text: &str) -> String {
    let mut out = String::new();
    inline_into(text, &mut out);
    out
}

/// Append the inline rendering of `text` to `out`.
fn inline_into(text: &str, out: &mut String) {
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(inner) = rest.strip_prefix("**")
            && let Some(end) = inner.find("**").filter(|end| *end > 0)
        {
            out.push_str("<b>");
            inline_into(&inner[..end], out);
            out.push_str("</b>");
            rest = &inner[end + 2..];
            continue;
        }
        if let Some(inner) = rest.strip_prefix("__")
            && let Some(end) = inner.find("__").filter(|end| *end > 0)
        {
            out.push_str("<b>");
            inline_into(&inner[..end], out);
            out.push_str("</b>");
            rest = &inner[end + 2..];
            continue;
        }
        if let Some(inner) = rest.strip_prefix("~~")
            && let Some(end) = inner.find("~~")
        {
            out.push_str("<s>");
            inline_into(&inner[..end], out);
            out.push_str("</s>");
            rest = &inner[end + 2..];
            continue;
        }
        if let Some(inner) = rest.strip_prefix("||")
            && let Some(end) = inner.find("||")
        {
            out.push_str("<tg-spoiler>");
            inline_into(&inner[..end], out);
            out.push_str("</tg-spoiler>");
            rest = &inner[end + 2..];
            continue;
        }
        if let Some(inner) = rest.strip_prefix('`')
            && let Some(end) = inner.find('`')
        {
            out.push_str("<code>");
            out.push_str(&escape_html(&inner[..end]));
            out.push_str("</code>");
            rest = &inner[end + 1..];
            continue;
        }
        if rest.starts_with('[')
            && let Some((label, url, next)) = parse_link(rest)
        {
            out.push_str("<a href=\"");
            out.push_str(&escape(url, true));
            out.push_str("\">");
            inline_into(label, out);
            out.push_str("</a>");
            rest = &rest[next..];
            continue;
        }
        let mut emphasized = false;
        for (marker, tag) in [("*", "i"), ("_", "i")] {
            if let Some(inner) = rest.strip_prefix(marker)
                && !inner.starts_with(marker)
                && let Some(end) = inner.find(marker)
            {
                out.push('<');
                out.push_str(tag);
                out.push('>');
                inline_into(&inner[..end], out);
                out.push_str("</");
                out.push_str(tag);
                out.push('>');
                rest = &inner[end + 1..];
                emphasized = true;
                break;
            }
        }
        if emphasized {
            continue;
        }
        rest = consumed_plain(rest, out).expect("the loop guard keeps `rest` non-empty");
    }
}

/// Copy the next literal character, escaping it, and return the remainder.
fn consumed_plain<'a>(rest: &'a str, out: &mut String) -> Option<&'a str> {
    let character = rest.chars().next()?;
    match character {
        '&' => out.push_str("&amp;"),
        '<' => out.push_str("&lt;"),
        '>' => out.push_str("&gt;"),
        _ => out.push(character),
    }
    Some(&rest[character.len_utf8()..])
}

/// Parse `[text](url)` at the start of `rest`; return label, url, and length.
fn parse_link(rest: &str) -> Option<(&str, &str, usize)> {
    let inner = rest.strip_prefix('[')?;
    let close = inner.find(']')?;
    let label = &inner[..close];
    let after = inner[close + 1..].strip_prefix('(')?;
    let mut depth = 1_usize;
    let mut end = None;
    for (index, character) in after.char_indices() {
        match character {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(index);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = end?;
    let url = &after[..end];
    Some((label, url, 1 + close + 1 + 1 + end + 1))
}

/// One GFM table with its display width per column.
struct Table {
    header: Vec<String>,
    rows: Vec<Vec<String>>,
    widths: Vec<usize>,
    consumed: usize,
}

impl Table {
    /// One padded body row.
    fn row_line(&self, row: &[String]) -> String {
        row_line(row, &self.widths)
    }

    /// Render the whole table, or the given rows under its header.
    ///
    /// A header-only render (no rows) uses the header's own widths: it is
    /// emitted on its own before an oversized row, so it must not inherit
    /// that row's width.
    fn render_rows(&self, rows: &[Vec<String>]) -> String {
        format!("<pre>{}</pre>", escape_html(&self.grid(rows)))
    }

    /// The header and rows as one unescaped grid.
    fn grid(&self, rows: &[Vec<String>]) -> String {
        let widths: Vec<usize> = if rows.is_empty() {
            self.header
                .iter()
                .map(|cell| UnicodeWidthStr::width(cell.as_str()))
                .collect()
        } else {
            self.widths.clone()
        };
        let mut body = vec![row_line(&self.header, &widths), dash_line(&widths)];
        body.extend(rows.iter().map(|row| row_line(row, &widths)));
        body.join("\n")
    }

    /// The header and delimiter alone, unescaped, at the header's own widths.
    fn header_grid(&self) -> String {
        self.grid(&[])
    }

    /// Render the complete table.
    fn render(&self) -> String {
        self.render_rows(&self.rows)
    }
}

/// The dash line under a table header.
fn dash_line(widths: &[usize]) -> String {
    widths
        .iter()
        .map(|width| "-".repeat(*width))
        .collect::<Vec<_>>()
        .join("  ")
        .trim_end()
        .to_string()
}

/// Build the table that starts at `index`, when there is one.
fn table_at(lines: &[&str], index: usize) -> Option<Table> {
    let header_line = lines.get(index)?;
    let delimiter = lines.get(index + 1)?;
    if !header_line.contains('|') || !is_table_delimiter(delimiter) {
        return None;
    }
    let mut raw_rows: Vec<Vec<String>> = Vec::new();
    let mut cursor = index + 2;
    while let Some(line) = lines.get(cursor) {
        if line.trim().is_empty() || !line.contains('|') {
            break;
        }
        raw_rows.push(
            split_cells(line)
                .iter()
                .map(|cell| cell_plain(cell))
                .collect(),
        );
        cursor += 1;
    }
    if raw_rows.is_empty() {
        return None;
    }
    let header: Vec<String> = split_cells(header_line)
        .iter()
        .map(|cell| cell_plain(cell))
        .collect();
    let columns = header.len();
    let rows: Vec<Vec<String>> = raw_rows
        .into_iter()
        .map(|mut row| {
            row.resize(columns, String::new());
            row.truncate(columns);
            row
        })
        .collect();
    let widths = (0..columns)
        .map(|column| {
            std::iter::once(&header[column])
                .chain(rows.iter().map(|row| &row[column]))
                .map(|cell| UnicodeWidthStr::width(cell.as_str()))
                .max()
                .unwrap_or(0)
        })
        .collect();
    Some(Table {
        header,
        rows,
        widths,
        consumed: cursor - index,
    })
}

/// The first table anywhere in `lines`, with its starting line index.
fn table_in(lines: &[&str]) -> Option<(usize, Table)> {
    (0..lines.len()).find_map(|index| table_at(lines, index).map(|table| (index, table)))
}

/// Split one table row on unescaped pipes, trimming each cell.
fn split_cells(line: &str) -> Vec<String> {
    let mut cells = Vec::new();
    let mut cell = String::new();
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        if character == '\\' && characters.peek() == Some(&'|') {
            characters.next();
            cell.push('|');
        } else if character == '|' {
            cells.push(cell.trim().to_string());
            cell.clear();
        } else {
            cell.push(character);
        }
    }
    cells.push(cell.trim().to_string());
    if line.trim_start().starts_with('|') {
        cells.remove(0);
    }
    if line.trim_end().ends_with('|') {
        cells.pop();
    }
    cells
}

/// Pad cells to the column widths, join with two spaces, and trim the end.
fn row_line(cells: &[String], widths: &[usize]) -> String {
    cells
        .iter()
        .zip(widths)
        .map(|(cell, width)| {
            let padding = width.saturating_sub(UnicodeWidthStr::width(cell.as_str()));
            format!("{cell}{}", " ".repeat(padding))
        })
        .collect::<Vec<_>>()
        .join("  ")
        .trim_end()
        .to_string()
}

/// The plain cell text: inline markdown rendered, then made visible.
fn cell_plain(cell: &str) -> String {
    visible_text(&inline(cell))
}

/// Split an over-limit block into complete HTML pieces.
fn split_block(block: &str) -> Vec<String> {
    let lines: Vec<&str> = block.split('\n').collect();
    if let Some(fence) = lines.first().and_then(|line| fence_line(line)) {
        let content = fence_content(&lines, &fence);
        return split_fence(&fence, &content);
    }
    if let Some((index, table)) = table_in(&lines) {
        let mut pieces = Vec::new();
        if index > 0 {
            pieces.extend(split_lines(&lines[..index]));
        }
        pieces.extend(split_table(&table));
        let rest = index + table.consumed;
        if rest < lines.len() {
            pieces.extend(split_lines(&lines[rest..]));
        }
        return pieces;
    }
    split_lines(&lines)
}

/// Split a fence by content lines, closing and reopening it at every cut.
fn split_fence(fence: &Fence, content: &[&str]) -> Vec<String> {
    let mut pieces = Vec::new();
    let mut start = 0;
    let mut end = 0;
    while end < content.len() {
        end += 1;
        if visible_units(&render_fence(fence, &content[start..end])) <= TELEGRAM_MAX_UNITS {
            continue;
        }
        end -= 1;
        if end > start {
            pieces.push(render_fence(fence, &content[start..end]));
            start = end;
        } else {
            let line = content[start];
            let chunks = split_fit(line, |candidate| {
                visible_units(&render_fence(fence, &[candidate])) <= TELEGRAM_MAX_UNITS
            });
            for chunk in chunks {
                pieces.push(render_fence(fence, &[chunk.as_str()]));
            }
            start += 1;
            end = start;
        }
    }
    if start < content.len() {
        pieces.push(render_fence(fence, &content[start..]));
    }
    pieces
}

/// Split a table by rows, repeating the header; an oversized row stands alone.
fn split_table(table: &Table) -> Vec<String> {
    let mut pieces = Vec::new();
    let mut start = 0;
    let mut end = 0;
    while end < table.rows.len() {
        end += 1;
        if visible_units(&table.render_rows(&table.rows[start..end])) <= TELEGRAM_MAX_UNITS {
            continue;
        }
        end -= 1;
        if end > start {
            pieces.push(table.render_rows(&table.rows[start..end]));
            start = end;
        } else {
            if start == 0 {
                let header = table.render_rows(&[]);
                if visible_units(&header) <= TELEGRAM_MAX_UNITS {
                    pieces.push(header);
                } else {
                    let chunks = split_fit(&table.header_grid(), |candidate| {
                        visible_units(&format!("<pre>{}</pre>", escape_html(candidate)))
                            <= TELEGRAM_MAX_UNITS
                    });
                    for chunk in chunks {
                        pieces.push(format!("<pre>{}</pre>", escape_html(&chunk)));
                    }
                }
            }
            let line = table.row_line(&table.rows[start]);
            let chunks = split_fit(&line, |candidate| {
                visible_units(&format!("<pre>{}</pre>", escape_html(candidate)))
                    <= TELEGRAM_MAX_UNITS
            });
            for chunk in chunks {
                pieces.push(format!("<pre>{}</pre>", escape_html(&chunk)));
            }
            start += 1;
            end = start;
        }
    }
    if start < table.rows.len() {
        pieces.push(table.render_rows(&table.rows[start..]));
    }
    pieces
}

/// Split ordinary lines greedily, then cut a single long line by code point.
fn split_lines(lines: &[&str]) -> Vec<String> {
    let mut pieces = Vec::new();
    let mut start = 0;
    let mut end = 0;
    while end < lines.len() {
        end += 1;
        if visible_units(&render_lines(&lines[start..end])) <= TELEGRAM_MAX_UNITS {
            continue;
        }
        end -= 1;
        if end > start {
            pieces.push(render_lines(&lines[start..end]));
            start = end;
        } else {
            let line = lines[start];
            let chunks = split_fit(line, |candidate| {
                visible_units(&telegram_html(candidate)) <= TELEGRAM_MAX_UNITS
            });
            for chunk in chunks {
                pieces.push(telegram_html(&chunk));
            }
            start += 1;
            end = start;
        }
    }
    if start < lines.len() {
        pieces.push(render_lines(&lines[start..]));
    }
    pieces
}

/// Cut `text` into the longest prefixes whose rendering fits.
fn split_fit<F>(text: &str, fits: F) -> Vec<String>
where
    F: Fn(&str) -> bool,
{
    let mut pieces = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        if fits(rest) {
            pieces.push(rest.to_string());
            break;
        }
        let mut low = 0;
        let mut high = rest.len();
        while high - low > 1 {
            let mid = floor_char_boundary(rest, low + (high - low) / 2);
            if mid == low {
                break;
            }
            if fits(&rest[..mid]) {
                low = mid;
            } else {
                high = mid;
            }
        }
        if low == 0 {
            low = rest
                .char_indices()
                .nth(1)
                .map_or(rest.len(), |(index, _)| index);
        }
        pieces.push(rest[..low].to_string());
        rest = &rest[low..];
    }
    pieces
}
