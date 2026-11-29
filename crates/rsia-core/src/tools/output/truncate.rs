//! Truncation: line selection, byte selection, snapping, and first-line state.
//!
//! Selection happens on the *redacted* text, so a secret never survives a cut
//! at half its length. Line selection runs first and produces one or two
//! disjoint windows; byte selection then trims each window independently. A
//! non-line head cut snaps forward to a line boundary; a line-read head cut
//! instead backs up to the last newline and keeps the prefix when no newline
//! exists. A tail cut snaps backward, and a cut that lands inside a replacement
//! segment moves to the segment edge so a mask or sentinel is never split.

use std::ops::Range;

use rsia_extension::tool::output::{CaptureEdge, LINE_SNAP_BYTES, OutputLimits, Retention};

use super::redact::Segment;

/// The redacted-text ranges kept, and how they were cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Truncation {
    /// Leading body range in redacted-text offsets.
    pub(crate) head: Range<usize>,
    /// Trailing body range for `HeadTail`; `None` for `Head` and `Tail`.
    pub(crate) tail: Option<Range<usize>>,
    /// Whether the byte budget removed body bytes.
    pub(crate) bytes_truncated: bool,
    /// Whether the line ceiling removed body lines.
    pub(crate) lines_truncated: bool,
    /// Whether the first kept body line starts mid-line or was cut short.
    pub(crate) first_line_partial: bool,
}

/// Resolve the retention the captured window can actually honour.
///
/// A head window only has a beginning, so asking for its end degrades to
/// `Head`. A tail window only has an end, so every request degrades to `Tail`.
/// A whole capture permits all three.
pub(crate) fn effective_retention(edge: CaptureEdge, requested: Retention) -> Retention {
    match edge {
        CaptureEdge::Whole => requested,
        CaptureEdge::Head => Retention::Head,
        CaptureEdge::Tail => Retention::Tail,
    }
}

/// Select the retained part of `text`.
///
/// `limits` already carries the effective retention for the captured edge.
pub(crate) fn truncate(text: &str, limits: &OutputLimits, segments: &[Segment]) -> Truncation {
    match limits.retention {
        Retention::Head => select_head(text, limits, segments),
        Retention::Tail => select_tail(text, limits, segments),
        Retention::HeadTail { head_ratio_bp } => {
            // A one-line ceiling cannot split between two ends.
            if limits.max_lines.is_some_and(|lines| lines < 2) {
                select_head(text, limits, segments)
            } else {
                select_head_tail(text, limits, head_ratio_bp, segments)
            }
        }
    }
}

/// Line boundaries of the redacted text.
struct LineIndex {
    /// Byte offset where each line starts, in order.
    starts: Vec<usize>,
    /// Number of lines, counting a final unterminated line.
    total: usize,
}

impl LineIndex {
    fn new(text: &str) -> Self {
        let mut starts = vec![0];
        for (i, byte) in text.bytes().enumerate() {
            if byte == b'\n' {
                starts.push(i + 1);
            }
        }
        let total = if text.is_empty() {
            0
        } else if text.ends_with('\n') {
            starts.len() - 1
        } else {
            starts.len()
        };
        Self { starts, total }
    }

    /// End offset of the first `count` lines (clamped to the text length).
    fn line_end(&self, count: usize, text_len: usize) -> usize {
        self.starts.get(count).copied().unwrap_or(text_len)
    }

    /// Start offset of the line at `index`.
    fn line_start(&self, index: usize) -> usize {
        self.starts[index]
    }
}

fn select_head(text: &str, limits: &OutputLimits, segments: &[Segment]) -> Truncation {
    let index = LineIndex::new(text);
    let (window, lines_truncated) = match limits.max_lines {
        Some(max) if index.total > max => (0..index.line_end(max, text.len()), true),
        _ => (0..text.len(), false),
    };
    let (head, bytes_truncated) = cut_head(
        text,
        window,
        limits.max_bytes,
        segments,
        limits.lines.is_some(),
    );
    let first_line_partial = first_line_partial(text, &head, None, bytes_truncated);
    Truncation {
        head,
        tail: None,
        bytes_truncated,
        lines_truncated,
        first_line_partial,
    }
}

fn select_tail(text: &str, limits: &OutputLimits, segments: &[Segment]) -> Truncation {
    let index = LineIndex::new(text);
    let (window, lines_truncated) = match limits.max_lines {
        Some(max) if index.total > max => (index.line_start(index.total - max)..text.len(), true),
        _ => (0..text.len(), false),
    };
    let (tail, bytes_truncated) = cut_tail(text, window, limits.max_bytes, segments);
    let first_line_partial = first_line_partial(text, &(0..0), Some(&tail), bytes_truncated);
    Truncation {
        head: 0..0,
        tail: Some(tail),
        bytes_truncated,
        lines_truncated,
        first_line_partial,
    }
}

fn select_head_tail(
    text: &str,
    limits: &OutputLimits,
    head_ratio_bp: u16,
    segments: &[Segment],
) -> Truncation {
    let index = LineIndex::new(text);
    let ratio = head_ratio_bp as usize;
    let (head_window, tail_window, lines_truncated) = match limits.max_lines {
        Some(max) if index.total > max => {
            let head_n = (max * ratio / 10_000).clamp(1, max - 1);
            let tail_n = max - head_n;
            (
                0..index.line_end(head_n, text.len()),
                index.line_start(index.total - tail_n)..text.len(),
                true,
            )
        }
        _ => (0..text.len(), 0..text.len(), false),
    };

    let head_budget = limits.max_bytes * ratio / 10_000;
    let tail_budget = limits.max_bytes - head_budget;
    let (head, head_cut) = cut_head(text, head_window, head_budget, segments, false);
    let (tail, tail_cut) = cut_tail(text, tail_window, tail_budget, segments);

    let (tail, bytes_truncated) = if head.end > tail.start {
        // The two windows met. Keep only the head and leave the marker in
        // place, unless the head already covers the whole text.
        (None, head_cut)
    } else {
        (Some(tail), head_cut || tail_cut)
    };

    let first_line_partial = first_line_partial(text, &head, tail.as_ref(), bytes_truncated);
    Truncation {
        head,
        tail,
        bytes_truncated,
        lines_truncated,
        first_line_partial,
    }
}

/// Trim `window` to at most `budget` bytes from its start.
///
/// When `complete_lines` is set, the cut backs up to the last newline in the
/// kept prefix so a line read never ends mid-line; a first line longer than
/// the budget has no newline to back up to and keeps its prefix.
fn cut_head(
    text: &str,
    window: Range<usize>,
    budget: usize,
    segments: &[Segment],
    complete_lines: bool,
) -> (Range<usize>, bool) {
    if window.end - window.start <= budget {
        return (window, false);
    }
    let pre_snap = window.start + budget;
    let mut cut = floor_boundary(text, pre_snap);
    if complete_lines {
        let head_bytes = &text.as_bytes()[window.start..cut];
        if let Some(offset) = head_bytes.iter().rposition(|&byte| byte == b'\n') {
            cut = window.start + offset + 1;
        }
    } else {
        let limit = (cut + LINE_SNAP_BYTES).min(pre_snap);
        if let Some(offset) = text.as_bytes()[cut..limit]
            .iter()
            .position(|&byte| byte == b'\n')
        {
            cut = cut + offset + 1;
        }
    }
    cut = snap_head_past_replacement(cut, segments);
    let cut = cut.clamp(window.start, window.end);
    (window.start..cut, true)
}

/// Trim `window` to at most `budget` bytes from its end.
fn cut_tail(
    text: &str,
    window: Range<usize>,
    budget: usize,
    segments: &[Segment],
) -> (Range<usize>, bool) {
    if window.end - window.start <= budget {
        return (window, false);
    }
    let pre_snap = window.end - budget;
    let mut cut = ceil_boundary(text, pre_snap);
    let lower = pre_snap
        .max(cut.saturating_sub(LINE_SNAP_BYTES))
        .max(window.start);
    if let Some(offset) = text.as_bytes()[lower..cut]
        .iter()
        .rposition(|&byte| byte == b'\n')
    {
        cut = lower + offset + 1;
    }
    cut = snap_tail_past_replacement(cut, segments);
    let cut = cut.clamp(window.start, window.end);
    (cut..window.end, true)
}

/// Whether the first kept body line is incomplete.
///
/// It is incomplete when the body starts mid-line, or when the body holds no
/// newline at all and the byte budget cut it short.
fn first_line_partial(
    text: &str,
    head: &Range<usize>,
    tail: Option<&Range<usize>>,
    bytes_truncated: bool,
) -> bool {
    let body_len = head.end - head.start + tail.map_or(0, |t| t.end - t.start);
    if body_len == 0 {
        return false;
    }
    let body_start = if head.start < head.end {
        head.start
    } else {
        tail.map_or(head.start, |t| t.start)
    };
    let starts_mid_line = body_start > 0 && text.as_bytes()[body_start - 1] != b'\n';
    let mut has_newline = text[head.clone()].contains('\n');
    if let Some(tail) = tail {
        has_newline = has_newline || text[tail.clone()].contains('\n');
    }
    starts_mid_line || (bytes_truncated && !has_newline)
}

fn floor_boundary(text: &str, mut index: usize) -> usize {
    while !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn ceil_boundary(text: &str, mut index: usize) -> usize {
    while index < text.len() && !text.is_char_boundary(index) {
        index += 1;
    }
    index
}

fn snap_head_past_replacement(mut cut: usize, segments: &[Segment]) -> usize {
    for segment in segments {
        if segment.replacement && segment.out.start < cut && cut < segment.out.end {
            cut = segment.out.start;
        }
    }
    cut
}

fn snap_tail_past_replacement(mut cut: usize, segments: &[Segment]) -> usize {
    for segment in segments {
        if segment.replacement && segment.out.start < cut && cut < segment.out.end {
            cut = segment.out.end;
        }
    }
    cut
}
