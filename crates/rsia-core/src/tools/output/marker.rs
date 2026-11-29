//! Omission and selection markers.
//!
//! Both markers are fixed ASCII strings. The omission marker reports the raw
//! byte account: how many observed bytes were dropped, out of how many the
//! producer saw. When the total is only a lower bound, it says so instead of
//! inventing a precise omission count.

use rsia_extension::tool::output::SelectionFacts;

/// The omission marker, with its leading and trailing newline.
///
/// `exact` selects the precise form. When `bytes_seen` is a lower bound, only
/// `total` is meaningful, so the marker reports that the output continues
/// beyond it.
pub(crate) fn truncation_marker(omitted: usize, total: usize, exact: bool) -> String {
    if exact {
        format!(
            "\n... [truncated {omitted} bytes of {total} total; \
             narrow the request or read a range] ...\n"
        )
    } else {
        format!(
            "\n... [truncated: output continues beyond {total} captured bytes; \
             narrow the request or read a range] ...\n"
        )
    }
}

/// The selection header for a line-range read, including its trailing newline.
pub(crate) fn selection_header(selection: &SelectionFacts) -> String {
    selection_header_range(
        selection.start_line,
        selection.end_line,
        selection.total_lines,
    )
}

/// The omission marker for a line read that names the next page's first line.
///
/// Falls back to [`truncation_marker`] when no continuation line exists.
pub(crate) fn truncation_marker_with_next(
    omitted: usize,
    total: usize,
    exact: bool,
    next: Option<u32>,
) -> String {
    match (exact, next) {
        (true, Some(next)) => format!(
            "\n... [truncated {omitted} bytes of {total} total; next start_line={next}] ...\n"
        ),
        (false, Some(next)) => format!(
            "\n... [truncated: output continues beyond {total} captured bytes; \
             next start_line={next}] ...\n"
        ),
        _ => truncation_marker(omitted, total, exact),
    }
}

/// The omission marker for a first line longer than the whole body budget.
///
/// `next` names the line a continuation read resumes from when one exists.
pub(crate) fn long_line_marker(line: u32, max_bytes: usize, next: Option<u32>) -> String {
    match next {
        Some(next) => format!(
            "\n... [line {line} alone exceeds the {max_bytes}-byte body budget; \
             use shell_exec for the rest; start_line={next} skips it] ...\n"
        ),
        None => format!(
            "\n... [line {line} alone exceeds the {max_bytes}-byte body budget; \
             use shell_exec for the rest] ...\n"
        ),
    }
}

/// The selection header for the line range actually kept, with its newline.
pub(crate) fn selection_header_range(start: u32, end: u32, total: u32) -> String {
    format!("[lines {start}-{end} of {total}]\n")
}

/// The footer naming the next page's first line, with leading newline.
pub(crate) fn next_page_footer(next: u32) -> String {
    format!("\n[next start_line={next}]\n")
}
