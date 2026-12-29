//! Turning raw tool output into the bounded text a model sees.
//!
//! The pipeline is deliberate and ordered: validate the inputs, drop an
//! incomplete UTF-8 prefix from a tail cut, decode the raw bytes lossily,
//! redact the whole captured window, truncate the redacted text, then remove
//! control and format characters from the final text. Redacting before
//! truncating is what keeps a secret that straddles a cut point from leaking
//! either half.
//!
//! This module owns the contract plumbing ([`process`],
//! [`process_with_window`], [`effective_max_bytes`]) and re-exports the
//! redaction primitive for callers that need it directly: [`redact`],
//! [`RedactedText`], and [`default_policy`].

mod decode;
mod marker;
mod redact;
mod sanitize;
mod truncate;

pub use redact::{RedactedText, default_policy, redact};
pub use sanitize::sanitize_terminal_text;

use std::ops::Range;

use rsia_extension::tool::output::{
    CaptureEdge, CaptureFacts, DEFAULT_MAX_BYTES, DEFAULT_MAX_LINES, DigestScope, OutputLimits,
    ProcessError, ProcessedOutput, RedactionPolicy, Retention, SelectionFacts, ToolOutputMeta,
    TruncatedBy,
};

use decode::decode;

pub(crate) use decode::trim_partial_utf8_prefix;

/// Run the full output pipeline.
///
/// Validation precedence is limits, then capture, then policy, so a caller sees
/// deterministic errors when several inputs are wrong at once.
pub fn process(
    raw: &[u8],
    capture: &CaptureFacts,
    limits: &OutputLimits,
    policy: &RedactionPolicy,
) -> Result<ProcessedOutput, ProcessError> {
    pipeline(raw, capture, limits, policy, Window::Skip).map(|(output, _)| output)
}

/// Run the full output pipeline and, when the model-visible result was
/// truncated without a capture-side cut, return the sanitized full redacted
/// text as the spill window (spec 52.3 §3.3).
///
/// The window is the same redacted text the visible result comes from, with
/// the stream headers and no truncation marker. `process` never builds it.
pub fn process_with_window(
    raw: &[u8],
    capture: &CaptureFacts,
    limits: &OutputLimits,
    policy: &RedactionPolicy,
) -> Result<(ProcessedOutput, Option<String>), ProcessError> {
    pipeline(raw, capture, limits, policy, Window::Build)
}

/// Whether the shared pipeline builds the spill window.
#[derive(Clone, Copy)]
enum Window {
    Build,
    Skip,
}

/// The shared pipeline body. `window` gates building the spill window so
/// `process` never sanitizes or copies the full redacted text.
fn pipeline(
    raw: &[u8],
    capture: &CaptureFacts,
    limits: &OutputLimits,
    policy: &RedactionPolicy,
    window: Window,
) -> Result<(ProcessedOutput, Option<String>), ProcessError> {
    validate_limits(limits)?;
    validate_capture(raw, capture, limits)?;
    redact::validate_policy(policy)?;

    if raw.is_empty() {
        return Ok((empty_output(capture, policy), None));
    }

    let trimmed = if capture.capture_truncated {
        let trimmed = trim_partial_utf8_prefix(raw);
        raw.len() - trimmed.len()
    } else {
        0
    };
    let decoded = decode(&raw[trimmed..]);
    let redacted = redact::redact(&decoded.text, policy)?;
    let effective = OutputLimits {
        retention: truncate::effective_retention(capture.edge, limits.retention),
        ..limits.clone()
    };
    let truncation = truncate::truncate(&redacted.text, &effective, &redacted.segments);

    let head_body = &redacted.text[truncation.head.clone()];
    let tail_body = truncation
        .tail
        .as_ref()
        .map_or("", |tail| &redacted.text[tail.clone()]);
    let bytes_kept = head_body.len() + tail_body.len();

    let head_decoded = redacted.decoded_span(truncation.head.clone());
    let mut bytes_kept_raw = decoded.raw_len_for(head_decoded.clone());
    if let Some(tail) = &truncation.tail {
        bytes_kept_raw += decoded.raw_len_for(redacted.decoded_span(tail.clone()));
    }

    let bytes_omitted = capture
        .bytes_seen
        .saturating_sub(bytes_kept_raw)
        .saturating_add(trimmed);
    let truncated = bytes_omitted > 0 || capture.capture_truncated;
    let truncated_by = truncated.then(|| {
        let mut reasons = Vec::new();
        if capture.capture_truncated {
            reasons.push(TruncatedBy::Capture);
        }
        if truncation.bytes_truncated {
            reasons.push(TruncatedBy::Bytes);
        }
        if truncation.lines_truncated {
            reasons.push(TruncatedBy::Lines);
        }
        match reasons.as_slice() {
            [] => TruncatedBy::Bytes,
            [only] => *only,
            _ => TruncatedBy::Multiple,
        }
    });

    let (lines_kept, first_line_partial, next_start_line) = match limits.lines {
        Some(paging) => {
            // True only at the real end of the file: the capture never cut the
            // stream, the kept head reaches the end of the decoded text, and the
            // request reaches the last line.
            let at_file_end = !capture.capture_truncated
                && head_decoded.end == decoded.text.len()
                && capture
                    .selection
                    .is_none_or(|s| s.end_line >= s.total_lines);
            let lines_kept = complete_file_lines(&decoded.text, head_decoded.clone(), at_file_end);
            let first_line_partial = {
                let segment = &decoded.text[head_decoded.clone()];
                !segment.is_empty() && !segment.contains('\n') && truncation.bytes_truncated
            };
            let start_line = capture.selection.map_or(1, |s| s.start_line);
            let next_start_line = next_line_after_page(
                truncated,
                lines_kept,
                first_line_partial,
                start_line,
                capture.selection,
                paging.total_lines,
            );
            (lines_kept, first_line_partial, next_start_line)
        }
        None => (0, truncation.first_line_partial, None),
    };

    let (header, omission, footer) = match limits.lines {
        Some(_) => line_read_markers(
            capture,
            limits,
            truncated,
            bytes_omitted,
            lines_kept,
            first_line_partial,
            next_start_line,
        ),
        None => {
            let header = capture
                .selection
                .as_ref()
                .map_or_else(String::new, marker::selection_header);
            let omission = if truncated {
                marker::truncation_marker(
                    bytes_omitted,
                    capture.bytes_seen,
                    capture.bytes_seen_exact,
                )
            } else {
                String::new()
            };
            (header, omission, String::new())
        }
    };
    let mut text = String::with_capacity(header.len() + omission.len() + footer.len() + bytes_kept);
    text.push_str(&header);
    text.push_str(head_body);
    text.push_str(&omission);
    text.push_str(&footer);
    text.push_str(tail_body);
    // Sanitization runs after truncation so a cut never turns an escape
    // sequence into visible bracket text, and no offset arithmetic has to
    // survive a second text transformation.
    let text = sanitize::sanitize_terminal_text(&text);
    let bytes_returned = text.len();
    // Sanitization can drop a control byte from the marker or the kept body.
    // Report the marker at its assembled width, clamped to what survived, and
    // derive the kept width from the returned text. The invariant
    // `bytes_returned == bytes_kept + bytes_marker` stays exact.
    let bytes_marker = (header.len() + omission.len() + footer.len()).min(bytes_returned);
    let bytes_kept = bytes_returned - bytes_marker;

    let meta = ToolOutputMeta {
        bytes_seen: capture.bytes_seen,
        bytes_seen_exact: capture.bytes_seen_exact,
        bytes_kept_raw,
        bytes_omitted,
        bytes_kept,
        bytes_returned,
        bytes_marker,
        truncated,
        truncated_by,
        lossy: decoded.lossy,
        capture_truncated: capture.capture_truncated,
        capture_edge: capture.edge,
        selection: capture.selection,
        first_line_partial,
        redactions: redacted.hits,
        policy_version: policy.version.clone(),
        lines_kept,
        next_start_line,
    };
    let window = (matches!(window, Window::Build) && truncated && !capture.capture_truncated)
        .then(|| sanitize::sanitize_terminal_text(&redacted.text));
    Ok((ProcessedOutput { text, meta }, window))
}

/// The header, omission marker, and next-page footer for a line read.
///
/// The header names the range actually kept; the omission marker names the
/// next page or explains an over-long line; the footer appears only when a
/// full default page ends before the file does.
fn line_read_markers(
    capture: &CaptureFacts,
    limits: &OutputLimits,
    truncated: bool,
    bytes_omitted: usize,
    lines_kept: u32,
    first_line_partial: bool,
    next_start_line: Option<u32>,
) -> (String, String, String) {
    let selection = capture.selection;
    let header = match selection {
        Some(selection) if lines_kept > 0 => {
            let end = if truncated {
                selection
                    .start_line
                    .saturating_add(lines_kept)
                    .saturating_sub(1)
            } else {
                selection.end_line
            };
            marker::selection_header_range(selection.start_line, end, selection.total_lines)
        }
        _ => String::new(),
    };
    let omission = if truncated {
        if first_line_partial && lines_kept == 0 {
            let line = selection.map_or(1, |selection| selection.start_line);
            marker::long_line_marker(line, limits.max_bytes, next_start_line)
        } else {
            marker::truncation_marker_with_next(
                bytes_omitted,
                capture.bytes_seen,
                capture.bytes_seen_exact,
                next_start_line,
            )
        }
    } else {
        String::new()
    };
    let footer = match selection {
        Some(selection) if page_cap_applies(selection, truncated) => {
            marker::next_page_footer(selection.end_line + 1)
        }
        _ => String::new(),
    };
    (header, omission, footer)
}

/// Whether a complete page stopped at the default line cap with more to read.
fn page_cap_applies(selection: SelectionFacts, truncated: bool) -> bool {
    !truncated
        && selection.end_line < selection.total_lines
        && selection
            .end_line
            .checked_sub(selection.start_line)
            .and_then(|span| span.checked_add(1))
            .is_some_and(|span| usize::try_from(span) == Ok(DEFAULT_MAX_LINES))
}

/// Count the complete file lines a decoded span represents.
///
/// An empty span keeps no line. A span ending at a newline keeps its line
/// breaks; a span that reaches the true end of the file without a trailing
/// newline keeps its final unterminated line; any other trailing partial line
/// is dropped because the page cannot replay it as a whole line.
fn complete_file_lines(decoded: &str, span: Range<usize>, at_file_end: bool) -> u32 {
    if span.start >= span.end {
        return 0;
    }
    let segment = &decoded[span];
    let lf = u32::try_from(segment.bytes().filter(|&b| b == b'\n').count()).unwrap_or(u32::MAX);
    if segment.ends_with('\n') {
        lf
    } else if at_file_end {
        lf.saturating_add(1)
    } else {
        lf
    }
}

/// The first file line a continuation read should start from.
///
/// A truncated page resumes after the lines it kept; when it kept none, it
/// resumes after the over-long line it had to skip. A page that was not
/// truncated resumes after its selection when the file continues.
fn next_line_after_page(
    truncated: bool,
    lines_kept: u32,
    first_line_partial: bool,
    start_line: u32,
    selection: Option<SelectionFacts>,
    total_lines: u32,
) -> Option<u32> {
    if truncated {
        if lines_kept == 0 {
            return first_line_partial
                .then(|| start_line.saturating_add(1))
                .filter(|next| *next <= total_lines);
        }
        let next = start_line.saturating_add(lines_kept);
        return (next <= total_lines).then_some(next);
    }
    let selection = selection?;
    (selection.end_line < selection.total_lines).then(|| selection.end_line + 1)
}

/// Resolve a tool spec's byte budget against the caller's budget.
///
/// A spec value of `0` means "use the default"; otherwise the smaller of the
/// spec and the budget wins.
pub fn effective_max_bytes(spec_max_output_bytes: usize, budget_bytes: usize) -> usize {
    if spec_max_output_bytes == 0 {
        DEFAULT_MAX_BYTES
    } else {
        spec_max_output_bytes.min(budget_bytes)
    }
}

/// A truly empty capture is empty regardless of the budget.
fn empty_output(capture: &CaptureFacts, policy: &RedactionPolicy) -> ProcessedOutput {
    ProcessedOutput {
        text: String::new(),
        meta: ToolOutputMeta {
            bytes_seen: 0,
            bytes_seen_exact: capture.bytes_seen_exact,
            bytes_kept_raw: 0,
            bytes_omitted: 0,
            bytes_kept: 0,
            bytes_returned: 0,
            bytes_marker: 0,
            truncated: false,
            truncated_by: None,
            lossy: false,
            capture_truncated: capture.capture_truncated,
            capture_edge: capture.edge,
            selection: capture.selection,
            first_line_partial: false,
            redactions: Vec::new(),
            policy_version: policy.version.clone(),
            lines_kept: 0,
            next_start_line: None,
        },
    }
}

fn validate_limits(limits: &OutputLimits) -> Result<(), ProcessError> {
    if limits.max_bytes > limits.max_capture_bytes {
        return Err(ProcessError::LimitInvalid);
    }
    if limits.max_lines == Some(0) {
        return Err(ProcessError::LimitInvalid);
    }
    if limits.lines.is_some() && limits.retention != Retention::Head {
        return Err(ProcessError::LimitInvalid);
    }
    if let Retention::HeadTail { head_ratio_bp } = limits.retention
        && !(1000..=9000).contains(&head_ratio_bp)
    {
        return Err(ProcessError::LimitInvalid);
    }
    Ok(())
}

fn validate_capture(
    raw: &[u8],
    capture: &CaptureFacts,
    limits: &OutputLimits,
) -> Result<(), ProcessError> {
    let raw_len = raw.len();
    if raw_len > limits.max_capture_bytes {
        return Err(ProcessError::CaptureInconsistent);
    }
    if capture.bytes_seen < raw_len {
        return Err(ProcessError::CaptureInconsistent);
    }
    match capture.edge {
        CaptureEdge::Whole => {
            if capture.bytes_seen != raw_len
                || !capture.bytes_seen_exact
                || capture.capture_truncated
            {
                return Err(ProcessError::CaptureInconsistent);
            }
        }
        CaptureEdge::Head | CaptureEdge::Tail => {
            if !capture.capture_truncated && capture.bytes_seen != raw_len {
                return Err(ProcessError::CaptureInconsistent);
            }
        }
    }
    if !is_lowercase_sha256(&capture.digest) {
        return Err(ProcessError::CaptureInconsistent);
    }
    if !capture.bytes_seen_exact && !capture.digest_partial {
        return Err(ProcessError::CaptureInconsistent);
    }
    if capture.digest_scope == DigestScope::WholeFile
        && (capture.selection.is_none() || capture.digest_partial)
    {
        return Err(ProcessError::CaptureInconsistent);
    }
    if let (Some(paging), Some(selection)) = (limits.lines, capture.selection)
        && paging.total_lines != selection.total_lines
    {
        return Err(ProcessError::LimitInvalid);
    }
    Ok(())
}

fn is_lowercase_sha256(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
