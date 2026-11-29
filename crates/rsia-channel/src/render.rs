//! Pure rendering and splitting of outbound parts (spec 110 §3.4, 110.3, 110.4).
//!
//! A reply is split so that each rendered part stays within the platform's
//! byte limit. The walk is pure: no clock, no I/O, no network, so the same
//! input always produces byte-identical output. Splits prefer a paragraph
//! boundary, then a line boundary, then the last whole UTF-8 code point that
//! fits; a code point is never cut.
//!
//! There is no part-count cap: a reply is always delivered in full, and one
//! walk yields both the platform form (`text`) and its plain-text fallback
//! (`plain_text`).
//!
//! A chunk cut inside a fenced code block ends with a closing marker and the
//! next chunk starts with the same marker and info string. The synthetic bytes
//! count against the card limit, and a reply that fits is never rewritten.

use crate::feishu::card::{card_json, card_len};
use crate::types::{OutboundPart, PartFormat};

/// The largest serialized card, in bytes, that one platform message accepts.
pub const CARD_MAX_BYTES: usize = 28_672;

/// Render `markdown` as one or more card parts, with no part-count cap.
///
/// A paragraph or line separator at a split point is consumed, so the text on
/// either side begins and ends with content rather than a blank line. A cut
/// inside a fence is the exception: its separator stays with the code, and the
/// part closes and reopens the fence. Each part carries the plain-text form of
/// its own chunk, so a card rejection does not need a second split.
#[must_use]
pub fn card_parts(markdown: &str) -> Vec<OutboundPart> {
    split(markdown, Form::Card)
        .into_iter()
        .enumerate()
        .map(|(index, chunk)| OutboundPart {
            part_no: u32::try_from(index + 1)
                .expect("part index fits u32: the parts vector cannot exceed memory"),
            text: card_json(&chunk),
            plain_text: strip_markdown(&chunk),
            format: PartFormat::Card,
        })
        .collect()
}

/// Render `text` as one or more plain-text parts, with no part-count cap.
///
/// Markdown syntax is stripped first because this path is only used when the
/// platform has no card renderer. Split points consume their separator, as in
/// [`card_parts`].
#[must_use]
pub fn plain_parts(text: &str) -> Vec<OutboundPart> {
    let stripped = strip_markdown(text);
    split(&stripped, Form::Plain)
        .into_iter()
        .enumerate()
        .map(|(index, chunk)| OutboundPart {
            part_no: u32::try_from(index + 1)
                .expect("part index fits u32: the parts vector cannot exceed memory"),
            text: chunk.clone(),
            plain_text: chunk,
            format: PartFormat::Plain,
        })
        .collect()
}

/// Remove the markdown syntax that carries no meaning in plain text.
///
/// Backtick and tilde fence lines are dropped and fenced code is kept
/// byte-literal. Outside fences, leading `#` markers, `**`/`__` emphasis,
/// backticks, and link syntax are removed, keeping the link text.
pub fn strip_markdown(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut open: Option<Fence> = None;
    for (index, line) in text.split('\n').enumerate() {
        if index > 0 {
            out.push('\n');
        }
        let (next, role) = fence_step(open, line);
        open = next;
        match role {
            LineRole::Marker => {}
            LineRole::Code => out.push_str(line),
            LineRole::Text => strip_inline(strip_heading(line), &mut out),
        }
    }
    out
}

/// Which rendering form one walk measures.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Card,
    Plain,
}

impl Form {
    /// Whether a rendered chunk fits one platform message.
    fn fits(self, chunk: &str) -> bool {
        if self == Form::Card && count_tables(chunk) > MAX_TABLES_PER_CARD {
            return false;
        }
        self.measure(chunk) <= CARD_MAX_BYTES
    }

    /// The rendered byte size of one assembled chunk.
    fn measure(self, chunk: &str) -> usize {
        match self {
            Form::Card => card_len(chunk),
            Form::Plain => chunk.len(),
        }
    }
}

/// The most complete GFM tables one card may carry (spec 110.4 §3.1 rule 3).
const MAX_TABLES_PER_CARD: usize = 5;

/// The longest fence marker run treated as a fence. Real fences are three or
/// four characters; an unbounded run would make the synthetic close marker
/// alone larger than a card, so a one-code-point chunk could never fit.
const MAX_FENCE_MARKER: usize = 32;

/// The longest info string treated as a fence. The reopen prefix repeats the
/// info string, so an unbounded one has the same oversized-card failure.
const MAX_FENCE_INFO: usize = 128;

/// The most leading spaces a fence marker line may carry.
const MAX_FENCE_INDENT: usize = 3;

/// A fenced code block, as opened by one line.
#[derive(Clone)]
pub(crate) struct Fence {
    pub(crate) marker: String,
    pub(crate) info: String,
}

impl Fence {
    /// The opening line that reopens this fence in the next chunk.
    pub(crate) fn reopen(&self) -> String {
        format!("{}{}\n", self.marker, self.info)
    }
}

/// Parse a line that opens a fence.
pub(crate) fn fence_line(line: &str) -> Option<Fence> {
    let trimmed = line.trim_start();
    if line.len() - trimmed.len() > MAX_FENCE_INDENT {
        return None;
    }
    let character = trimmed.chars().next()?;
    if character != '`' && character != '~' {
        return None;
    }
    let marker_len = trimmed.len() - trimmed.trim_start_matches(character).len();
    if !(3..=MAX_FENCE_MARKER).contains(&marker_len) {
        return None;
    }
    let info = trimmed[marker_len..].trim();
    if info.len() > MAX_FENCE_INFO || (character == '`' && info.contains('`')) {
        return None;
    }
    Some(Fence {
        marker: trimmed[..marker_len].to_owned(),
        info: info.to_owned(),
    })
}

/// Whether `line` closes a fence opened with `marker`.
pub(crate) fn closes_fence(line: &str, marker: &str) -> bool {
    let trimmed = line.trim_start();
    if line.len() - trimmed.len() > MAX_FENCE_INDENT {
        return false;
    }
    let Some(character) = marker.chars().next() else {
        return false;
    };
    let run = trimmed.len() - trimmed.trim_start_matches(character).len();
    run >= marker.len() && trimmed[run..].trim().is_empty()
}

/// What one line is, from the fence scanner's point of view.
enum LineRole {
    /// An opening or closing fence line; it carries no content.
    Marker,
    /// Code content inside a fence; it is literal.
    Code,
    /// Ordinary Markdown outside every fence.
    Text,
}

/// Feed one line to the fence state.
///
/// Returns the state after the line and the line's role.
fn fence_step(mut open: Option<Fence>, line: &str) -> (Option<Fence>, LineRole) {
    match open.take() {
        None => match fence_line(line) {
            Some(fence) => (Some(fence), LineRole::Marker),
            None => (None, LineRole::Text),
        },
        Some(fence) => {
            if closes_fence(line, &fence.marker) {
                (None, LineRole::Marker)
            } else {
                (Some(fence), LineRole::Code)
            }
        }
    }
}

/// The fence left open at the end of `text`, starting from `carry`.
fn fence_open_from(text: &str, mut open: Option<Fence>) -> Option<Fence> {
    for line in text.split('\n') {
        open = fence_step(open, line).0;
    }
    open
}

/// A chunk behind its reopen prefix, with no synthetic close.
fn assemble(carry: Option<&Fence>, raw: &str, form: Form) -> String {
    if form == Form::Plain {
        return raw.to_owned();
    }
    match carry {
        Some(fence) => format!("{}{raw}", fence.reopen()),
        None => raw.to_owned(),
    }
}

/// A chunk at a cut: reopen prefix, raw slice, and a closing marker when the
/// slice ends inside a fence. Also returns the fence left open after the cut.
fn cut_chunk(carry: Option<&Fence>, raw: &str, form: Form) -> (String, Option<Fence>) {
    let mut out = assemble(carry, raw, form);
    if form != Form::Card {
        return (out, None);
    }
    let Some(fence) = fence_open_from(raw, carry.cloned()) else {
        return (out, None);
    };
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&fence.marker);
    out.push('\n');
    (out, Some(fence))
}

/// Lines outside fenced code blocks.
fn visible_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut open: Option<Fence> = None;
    for line in text.split('\n') {
        let (next, role) = fence_step(open, line);
        open = next;
        if matches!(role, LineRole::Text) {
            lines.push(line);
        }
    }
    lines
}

/// The number of complete GFM tables: header, delimiter, at least one row.
fn count_tables(text: &str) -> usize {
    let lines = visible_lines(text);
    let mut count = 0;
    let mut index = 0;
    while index + 1 < lines.len() {
        if is_table_header(lines[index], lines[index + 1]) {
            let mut end = index + 2;
            while end < lines.len() && is_table_row(lines[end]) {
                end += 1;
            }
            if end > index + 2 {
                count += 1;
            }
            index = end;
        } else {
            index += 1;
        }
    }
    count
}

fn is_table_header(header: &str, delimiter: &str) -> bool {
    header.contains('|') && is_table_delimiter(delimiter)
}

pub(crate) fn is_table_delimiter(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.contains('|')
        && trimmed.contains('-')
        && trimmed.chars().all(|c| matches!(c, '|' | '-' | ':' | ' '))
}

fn is_table_row(line: &str) -> bool {
    let trimmed = line.trim();
    !trimmed.is_empty() && trimmed.contains('|')
}

/// Split `text` into chunks that each fit one platform message.
fn split(text: &str, form: Form) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut rest = text;
    let mut carry: Option<Fence> = None;
    loop {
        let tail = assemble(carry.as_ref(), rest, form);
        if form.fits(&tail) {
            chunks.push(tail);
            return chunks;
        }
        let cut = fitting_len(carry.as_ref(), rest, form);
        debug_assert!(cut > 0, "a non-empty remainder always yields a cut");
        let (snap_end, snap_skip) = preferred_cut(rest, cut);
        let mut end = snap_end;
        let mut skip = snap_skip;
        let mut rendered = cut_chunk(carry.as_ref(), &rest[..end], form);
        if !form.fits(&rendered.0) {
            end = cut;
            skip = 0;
            rendered = cut_chunk(carry.as_ref(), &rest[..end], form);
        }
        let (chunk, open_after) = rendered;
        // A blank line inside a code block is content, not a separator: keep
        // it in the next chunk so the code loses no byte.
        let consume = if open_after.is_some() { 0 } else { skip };
        chunks.push(chunk);
        carry = open_after;
        rest = &rest[end + consume..];
        if rest.is_empty() {
            return chunks;
        }
    }
}

/// The byte length of the longest prefix of `text` that fits one message,
/// measured with the markers its cut would add.
///
/// The caller guarantees that the whole of `text` does not fit.
fn fitting_len(carry: Option<&Fence>, text: &str, form: Form) -> usize {
    let mut low = 0usize;
    let mut high = text.len();
    while high - low > 1 {
        let mid = floor_char_boundary(text, low + (high - low) / 2);
        if mid == low {
            break;
        }
        let (candidate, _) = cut_chunk(carry, &text[..mid], form);
        if form.fits(&candidate) {
            low = mid;
        } else {
            high = mid;
        }
    }
    if low == 0 {
        // At least one code point always fits: the bounded reopen prefix,
        // close marker, and card wrapper are far smaller than the limit.
        // Taking one code point keeps the walk progressing.
        text.char_indices()
            .nth(1)
            .map_or(text.len(), |(next, _)| next)
    } else {
        low
    }
}

/// Split `text[..cut]` at its last paragraph, then line, boundary.
///
/// Returns the byte index to cut at and how many separator bytes to drop.
/// A boundary that keeps less than half of the fitting window is ignored: it
/// would trade a full part for a sliver (a one-line code block's only newline
/// is its opening fence line).
fn preferred_cut(text: &str, cut: usize) -> (usize, usize) {
    let window = &text[..cut];
    let floor = cut / 2;
    if let Some(position) = window.rfind("\n\n")
        && position > 0
        && position >= floor
    {
        return (position, 2);
    }
    if let Some(position) = window.rfind('\n')
        && position > 0
        && position >= floor
    {
        return (position, 1);
    }
    (cut, 0)
}

/// The largest char boundary at or below `index`.
pub(crate) fn floor_char_boundary(text: &str, index: usize) -> usize {
    let mut index = index.min(text.len());
    if text.is_char_boundary(index) {
        return index;
    }
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// Remove one leading heading marker pair, keeping the heading text.
fn strip_heading(line: &str) -> &str {
    let trimmed = line.trim_start();
    let Some(rest) = trimmed.strip_prefix('#') else {
        return line;
    };
    let rest = rest.trim_start_matches('#');
    rest.strip_prefix(' ').unwrap_or(rest)
}

/// Append `line` to `out` with inline markdown syntax removed.
fn strip_inline(line: &str, out: &mut String) {
    let bytes = line.as_bytes();
    let mut index = 0;
    while index < line.len() {
        if bytes[index] == b'['
            && let Some((inner, next)) = parse_link(line, index)
        {
            strip_inline(inner, out);
            index = next;
            continue;
        }
        let rest = &line[index..];
        if rest.starts_with("**") || rest.starts_with("__") {
            index += 2;
            continue;
        }
        if rest.starts_with('`') {
            index += 1;
            continue;
        }
        let character = rest.chars().next().expect("index is a char boundary");
        out.push(character);
        index += character.len_utf8();
    }
}

/// Parse `[text](url)` starting at `start`; return `text` and the byte after `)`.
fn parse_link(line: &str, start: usize) -> Option<(&str, usize)> {
    let rest = &line[start + 1..];
    let close = rest.find(']')?;
    let text = &rest[..close];
    let after = rest[close + 1..].strip_prefix('(')?;
    let end = after.find(')')?;
    let next = start + 1 + close + 1 + 1 + end + 1;
    Some((text, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fence_lines_follow_the_marker_and_close_only_on_a_bare_run() {
        let fence = fence_line("  ```rust").expect("an opening fence");
        assert_eq!(fence.marker, "```");
        assert_eq!(fence.info, "rust");
        assert!(closes_fence("```", &fence.marker));
        assert!(
            !closes_fence("```rust", &fence.marker),
            "a closing fence carries no info"
        );
        assert!(
            !closes_fence("``", &fence.marker),
            "a shorter run does not close"
        );
    }

    #[test]
    fn fence_state_carries_across_lines() {
        let open = fence_open_from("```rust\nfn main() {}\n", None).expect("still open");
        assert_eq!(open.info, "rust");
        assert!(fence_open_from("}\n```\n", Some(open)).is_none());
    }

    #[test]
    fn a_table_inside_a_fence_is_not_a_table() {
        let text = "| a | b |\n|---|---|\n| 1 | 2 |\n\n```\n| c | d |\n|---|---|\n| 3 | 4 |\n```\n";
        assert_eq!(count_tables(text), 1);
    }

    #[test]
    fn a_table_needs_a_delimiter_and_a_row() {
        assert_eq!(count_tables("| a | b |\n| 1 | 2 |\n"), 0, "no delimiter");
        assert_eq!(count_tables("| a | b |\n|---|---|\n"), 0, "no row");
        assert_eq!(count_tables("| a | b |\n|---|---|\n| 1 | 2 |\n"), 1);
    }
}
