//! Head/tail truncation with UTF-8 and line limits (spec 35 §3).
//!
//! `truncate_to_tokens` keeps a head (70%) and a tail (30%) of the selected
//! byte budget, inserts a marker recording how many bytes were removed, and
//! appends a guidance line. The result is always a valid UTF-8 string and
//! never exceeds `max_tokens` or the 2000-line kept cap.
//!
//! Tool results do not use this path: their one truncation happens when the
//! result is written, in `rsia_core::tools::output` (p46).

use crate::context::estimate::{estimate_tokens, tokens_from_counts};

/// The guidance appended to every truncated result.
pub const TRUNCATION_GUIDANCE: &str = "[context truncated: narrow the request (offset/limit or a more specific query) to see the omitted part]";

/// The marker text; `N` is the number of removed bytes, written as `…[truncated N bytes]…`.
const MARKER_PREFIX: &str = "…[truncated ";
const MARKER_SUFFIX: &str = " bytes]…";

/// The worst-case marker, reserving 20 decimal digits for the removed byte count.
const MARKER_WORST_CASE: &str = "…[truncated 00000000000000000000 bytes]…";

/// The share of the selected byte budget kept from the head (70%).
const HEAD_SHARE: usize = 70;
/// The share of the selected byte budget kept from the tail (30%).
const TAIL_SHARE: usize = 30;

/// The maximum number of kept lines (1400 head + 600 tail).
const HEAD_LINE_CAP: usize = 1_400;
const TAIL_LINE_CAP: usize = 600;

/// A truncated (or unchanged) text, plus the byte length of its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TruncatedText {
    /// The kept head, marker, guidance, and tail.
    pub text: String,
    /// The byte length of the original input.
    pub bytes_original: usize,
    /// Whether any content was removed.
    pub truncated: bool,
}

/// Truncates `text` to at most `max_tokens` estimated tokens, keeping a head
/// and tail around a marker, never splitting a UTF-8 code point and never
/// keeping more than 2000 lines.
#[must_use]
pub fn truncate_to_tokens(text: &str, max_tokens: usize) -> TruncatedText {
    truncate_impl(text, max_tokens)
}

#[must_use]
fn truncate_impl(text: &str, max_tokens: usize) -> TruncatedText {
    if text.is_empty() {
        return TruncatedText {
            text: String::new(),
            bytes_original: 0,
            truncated: false,
        };
    }

    // Input already within both limits is returned untouched.
    if estimate_tokens(text) <= max_tokens && count_lines(text) <= HEAD_LINE_CAP + TAIL_LINE_CAP {
        return TruncatedText {
            text: text.to_owned(),
            bytes_original: text.len(),
            truncated: false,
        };
    }

    // Three newlines are emitted (head, marker, guidance), so reserve three.
    let reservation = estimate_tokens(MARKER_WORST_CASE)
        + 3 * estimate_tokens("\n")
        + estimate_tokens(TRUNCATION_GUIDANCE);

    // The budget cannot even hold the marker and guidance (limit 0 case).
    if reservation >= max_tokens {
        return TruncatedText {
            text: format!("{}\n{}", marker(text.len()), TRUNCATION_GUIDANCE),
            bytes_original: text.len(),
            truncated: true,
        };
    }

    // Split the remaining budget 70/30 into a head budget and a tail budget,
    // then keep the largest prefix within the head budget and the largest
    // suffix within the tail budget. This keeps the true head and true tail
    // (never the middle) and guarantees the two estimates sum to <= remaining.
    let remaining = max_tokens - reservation;
    let head_budget = remaining * HEAD_SHARE / 100;
    let tail_budget = remaining * TAIL_SHARE / 100;
    let mut head_end = largest_prefix_within_tokens(text, head_budget);
    let mut tail_start = largest_suffix_within(text, tail_budget);

    // Prefer cutting at line boundaries: head ends after a newline, tail
    // begins after a newline. Both adjustments only shrink the kept bytes.
    if let Some(newline) = text[..head_end].rfind('\n') {
        head_end = newline + 1;
    }
    if let Some(offset) = text[tail_start..].find('\n') {
        tail_start += offset + 1;
    }

    // Apply the line cap only when the total exceeds 2000 lines.
    let total_lines = count_lines(text);
    if total_lines > HEAD_LINE_CAP + TAIL_LINE_CAP {
        head_end = head_end.min(nth_newline_end(text, HEAD_LINE_CAP));
        tail_start = tail_start.max(nth_newline_end(text, total_lines - TAIL_LINE_CAP));
    }

    // The cuts must never overlap.
    if head_end > tail_start {
        head_end = tail_start;
    }

    let head = &text[..head_end];
    let tail = &text[tail_start..];
    let removed = text.len() - head.len() - tail.len();

    let mut out = String::with_capacity(head.len() + tail.len() + 64);
    out.push_str(head);
    out.push('\n');
    out.push_str(&marker(removed));
    out.push('\n');
    out.push_str(TRUNCATION_GUIDANCE);
    out.push('\n');
    out.push_str(tail);

    TruncatedText {
        text: out,
        bytes_original: text.len(),
        truncated: true,
    }
}

/// Builds the `…[truncated N bytes]…` marker for `removed` bytes.
#[must_use]
fn marker(removed: usize) -> String {
    format!("{MARKER_PREFIX}{removed}{MARKER_SUFFIX}")
}

/// Returns the byte length of the largest prefix of `text` whose token
/// estimate does not exceed `budget`. Estimate is non-decreasing, so the
/// first overflow stops the scan.
#[must_use]
pub(crate) fn largest_prefix_within_tokens(text: &str, budget: usize) -> usize {
    let mut ascii = 0usize;
    let mut non_ascii = 0usize;
    let mut last = 0usize;
    for (idx, c) in text.char_indices() {
        if c.is_ascii() {
            ascii += 1;
        } else {
            non_ascii += 1;
        }
        if tokens_from_counts(ascii, non_ascii) <= budget {
            last = idx + c.len_utf8();
        } else {
            break;
        }
    }
    last
}

/// Returns the byte offset of the largest suffix of `text` whose token
/// estimate does not exceed `budget`. It scans backward from the end; estimate
/// is non-decreasing as the suffix grows, so the first overflow stops the scan.
/// The result is always a char boundary.
#[must_use]
fn largest_suffix_within(text: &str, budget: usize) -> usize {
    let mut ascii = 0usize;
    let mut non_ascii = 0usize;
    let mut start = text.len();
    for (idx, c) in text.char_indices().rev() {
        if c.is_ascii() {
            ascii += 1;
        } else {
            non_ascii += 1;
        }
        if tokens_from_counts(ascii, non_ascii) <= budget {
            start = idx;
        } else {
            break;
        }
    }
    start
}

/// Counts the number of lines: the number of newlines plus one.
#[must_use]
fn count_lines(text: &str) -> usize {
    text.bytes().filter(|&b| b == b'\n').count() + 1
}

/// Returns the byte offset just after the `n`-th newline (1-indexed), or
/// `text.len()` when fewer than `n` newlines exist.
#[must_use]
fn nth_newline_end(text: &str, n: usize) -> usize {
    let mut seen = 0usize;
    for (idx, c) in text.char_indices() {
        if c == '\n' {
            seen += 1;
            if seen == n {
                return idx + 1;
            }
        }
    }
    text.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_ascii_keeps_head_tail_and_marker() {
        let text = "a".repeat(64 * 1024);
        let out = truncate_to_tokens(&text, 4_000);
        assert!(out.truncated);
        assert_eq!(out.bytes_original, 64 * 1024);
        assert!(
            estimate_tokens(&out.text) <= 4_000,
            "{}",
            estimate_tokens(&out.text)
        );
        assert!(out.text.contains("…[truncated "));
        assert!(out.text.contains(" bytes]…"));
        assert!(out.text.contains(TRUNCATION_GUIDANCE));
        assert!(out.text.starts_with("aaaa"));
        assert!(out.text.ends_with("aaaa"));
    }

    #[test]
    fn multibyte_text_is_cut_on_char_boundaries() {
        let text = "中".repeat(10_000);
        let out = truncate_to_tokens(&text, 1_000);
        assert!(out.truncated);
        assert!(estimate_tokens(&out.text) <= 1_000);
        assert!(out.text.contains('中'));
    }

    #[test]
    fn a_single_long_line_still_truncates() {
        let text = serde_json::json!({ "a": "x".repeat(20_000) }).to_string();
        let out = truncate_to_tokens(&text, 1_000);
        assert!(out.truncated);
        assert!(estimate_tokens(&out.text) <= 1_000);
    }

    #[test]
    fn more_than_two_thousand_lines_is_capped() {
        let text = (0..3_000)
            .map(|i| format!("line {i}\n"))
            .collect::<String>();
        let out = truncate_to_tokens(&text, 1_000_000);
        assert!(out.truncated);
        assert!(out.text.contains("line 0\n"));
        assert!(out.text.contains("line 2999"));
        assert!(out.text.lines().count() <= 2_004);
    }

    #[test]
    fn text_within_both_limits_is_untouched() {
        let out = truncate_to_tokens("short", 10);
        assert!(!out.truncated);
        assert_eq!(out.text, "short");
        assert_eq!(out.bytes_original, 5);
    }

    #[test]
    fn empty_input_stays_empty() {
        let out = truncate_to_tokens("", 100);
        assert!(!out.truncated);
        assert_eq!(out.text, "");
        assert_eq!(out.bytes_original, 0);
    }

    #[test]
    fn limit_zero_returns_only_marker_and_guidance() {
        let text = "a".repeat(1_000);
        let out = truncate_to_tokens(&text, 0);
        assert!(out.truncated);
        assert_eq!(out.bytes_original, 1_000);
        assert!(out.text.contains(TRUNCATION_GUIDANCE));
        assert!(out.text.contains("…[truncated 1000 bytes]…"));
        assert!(!out.text.contains("aaaa"));
    }

    #[test]
    fn mixed_density_stays_within_budget() {
        // ASCII head + dense CJK tail: a byte-based 70/30 split over-runs the
        // token budget, so the head and tail must each be budgeted separately.
        let text = format!("{}{}", "a".repeat(40_000), "中".repeat(4_000));
        let out = truncate_to_tokens(&text, 1_039);
        assert!(out.truncated);
        let est = estimate_tokens(&out.text);
        assert!(est <= 1_039, "estimate {est}");
        assert!(out.text.starts_with("aaaa"));
        assert!(out.text.ends_with('中'));
    }

    #[test]
    fn reservation_accounts_for_three_newlines() {
        // A small budget exercises the marker/guidance/newline reservation
        // while the head and tail still share the remainder.
        let text = "x".repeat(4_000);
        let out = truncate_to_tokens(&text, 60);
        assert!(out.truncated);
        let est = estimate_tokens(&out.text);
        assert!(est <= 60, "estimate {est}");
    }

    #[test]
    fn two_thousand_newline_input_is_not_unchanged() {
        // 2000 newline-terminated lines must be treated as over the line cap,
        // never returned unchanged by a mismatched line-count in the fast path.
        let text = "x\n".repeat(2_000);
        let out = truncate_to_tokens(&text, 1_000_000);
        assert!(out.truncated);
        assert!(out.text.contains(TRUNCATION_GUIDANCE));
    }
}
