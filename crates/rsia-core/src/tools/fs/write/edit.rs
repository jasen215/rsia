//! BOM- and line-ending-aware exact replacement for `fs.edit` (spec 50 §3.4).
//!
//! This module is pure: it takes the file's current bytes and the caller's
//! `old` / `new` strings and returns the rebuilt bytes. It never touches the
//! filesystem.

use serde_json::json;

use crate::tools::fs::error::FsError;
use crate::tools::fs::types::{MAX_EDIT_FILE_BYTES, MAX_WRITE_BYTES};

use super::hash::hash_bytes;

/// The bytes of one edit and the hash the caller should record afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditOutcome {
    /// The complete new file content, including any preserved BOM.
    pub bytes: Vec<u8>,
    /// The lowercase hex SHA-256 of [`Self::bytes`].
    pub new_hash: String,
    /// How many non-overlapping occurrences of `old` were replaced.
    pub matches: usize,
}

/// The UTF-8 byte-order mark that is preserved but never matched.
const BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// The line ending style observed in the file body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineEnding {
    /// Every newline is CRLF.
    Crlf,
    /// Every newline is a bare LF, or the body has no newline at all.
    Lf,
    /// Both CRLF and bare LF appear; `old` must match the file exactly.
    Mixed,
}

/// Replaces `old` with `new` in `input`, preserving a leading BOM and keeping
/// the file's line ending style.
///
/// A match is exact in bytes. When `old` uses the other uniform line ending
/// style than the file, it is converted once and retried, so an editor's
/// `\n` copy matches a CRLF file. `new` is always converted to the file style
/// before it is inserted.
///
/// # Errors
///
/// Returns [`FsError::InvalidParams`] when `old` is empty or equal to `new`,
/// when `input` is not valid UTF-8, when the edit does not match (`old` absent,
/// missing, or ambiguous without `replace_all`), or when `new` or the result
/// exceeds its byte ceiling.
pub fn apply_edit(
    input: &[u8],
    old: &str,
    new: &str,
    replace_all: bool,
) -> Result<EditOutcome, FsError> {
    if old.is_empty() {
        return Err(FsError::invalid_params("old", "must not be empty"));
    }
    if old == new {
        return Err(FsError::invalid_params("old", "must differ from new"));
    }
    if new.len() > MAX_WRITE_BYTES {
        return Err(FsError::invalid_params_with_details(
            "new",
            "exceeds the write ceiling",
            json!({ "max_bytes": MAX_WRITE_BYTES }),
        ));
    }

    let text = std::str::from_utf8(input)
        .map_err(|_| FsError::invalid_params("path", "file is not valid UTF-8"))?;
    let (bom, body) = split_bom(text);
    let style = detect_style(body);

    let mut needle = old.to_owned();
    let mut matches = find_matches(body, &needle, replace_all);
    if matches.count == 0 && style != LineEnding::Mixed {
        let converted = convert_eol(old, style);
        if converted != needle {
            needle = converted;
            matches = find_matches(body, &needle, replace_all);
        }
    }

    if matches.count == 0 || (!replace_all && matches.count != 1) {
        return Err(match_failure(old, body, &needle, matches.count));
    }

    let replacement = convert_eol(new, style);
    let replaced = if replace_all { matches.count } else { 1 };
    let result_len = replaced_len(bom.len(), body.len(), needle.len(), &replacement, replaced);
    if result_len > MAX_EDIT_FILE_BYTES {
        return Err(FsError::invalid_params_with_details(
            "new",
            "edit result exceeds the edit ceiling",
            json!({ "max_bytes": MAX_EDIT_FILE_BYTES }),
        ));
    }

    let edited = splice(
        body,
        &matches.positions[..replaced],
        needle.len(),
        &replacement,
        result_len - bom.len(),
    );
    let mut bytes = Vec::with_capacity(result_len);
    bytes.extend_from_slice(bom);
    bytes.extend_from_slice(edited.as_bytes());

    let new_hash = hash_bytes(&bytes);
    Ok(EditOutcome {
        bytes,
        new_hash,
        matches: matches.count,
    })
}

/// Splits a leading UTF-8 BOM off the valid UTF-8 `text`.
fn split_bom(text: &str) -> (&[u8], &str) {
    match text.strip_prefix('\u{feff}') {
        Some(rest) => (BOM, rest),
        None => (&[], text),
    }
}

/// Classifies the body by the line endings it actually contains.
fn detect_style(body: &str) -> LineEnding {
    let crlf = body.matches("\r\n").count();
    let newlines = body.bytes().filter(|&byte| byte == b'\n').count();
    let bare_lf = newlines - crlf;
    match (crlf > 0, bare_lf > 0) {
        (true, false) => LineEnding::Crlf,
        (true, true) => LineEnding::Mixed,
        (false, _) => LineEnding::Lf,
    }
}

/// Converts every newline in `text` to the file's uniform style.
///
/// A mixed file has no uniform style, so its inserted text is kept verbatim.
fn convert_eol(text: &str, style: LineEnding) -> String {
    match style {
        LineEnding::Lf => text.replace("\r\n", "\n"),
        LineEnding::Crlf => text.replace("\r\n", "\n").replace('\n', "\r\n"),
        LineEnding::Mixed => text.to_owned(),
    }
}

/// The non-overlapping match offsets plus the exact match count.
///
/// Only the first offset is retained when every offset is not needed, so a
/// very common needle cannot allocate one `usize` per occurrence.
struct Matches {
    positions: Vec<usize>,
    count: usize,
}

fn find_matches(haystack: &str, needle: &str, collect_all: bool) -> Matches {
    let mut positions = Vec::new();
    let mut count = 0;
    if needle.is_empty() {
        return Matches { positions, count };
    }
    for (offset, _) in haystack.match_indices(needle) {
        count += 1;
        if collect_all || positions.is_empty() {
            positions.push(offset);
        }
    }
    Matches { positions, count }
}

/// Builds the failure for an absent or ambiguous match.
///
/// The details carry the match count, a line hint, and a digest of `old`'s
/// first 64 bytes; they never echo the body.
fn match_failure(old: &str, body: &str, needle: &str, matches: usize) -> FsError {
    let line = if matches == 0 {
        nearest_line(body, first_line(needle))
    } else {
        line_at(body, first_position(body, needle))
    };
    let message = if matches == 0 {
        "old text was not found in the file"
    } else {
        "old text matches more than once; set replace_all or make it unique"
    };
    let prefix_end = old.len().min(64);
    FsError::invalid_params_with_details(
        "old",
        message,
        json!({
            "match_count": matches,
            "line": line,
            "old_prefix_sha256": hash_bytes(&old.as_bytes()[..prefix_end]),
        }),
    )
}

/// The first match offset, used only for the diagnostics of a known match.
fn first_position(body: &str, needle: &str) -> usize {
    body.find(needle).unwrap_or(0)
}

/// The 1-based line containing `position`.
fn line_at(body: &str, position: usize) -> u32 {
    let position = position.min(body.len());
    let newlines = body.as_bytes()[..position]
        .iter()
        .filter(|&&byte| byte == b'\n')
        .count();
    u32::try_from(newlines + 1).unwrap_or(u32::MAX)
}

/// Picks the earlier line sharing the longest common prefix with `target`.
///
/// With no shared prefix at all, line 1 is the hint.
fn nearest_line(body: &str, target: &str) -> u32 {
    let mut best_line = 1;
    let mut best_prefix = 0;
    for (index, line) in body.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let prefix = target
            .chars()
            .zip(line.chars())
            .take_while(|(left, right)| left == right)
            .count();
        if prefix > best_prefix {
            best_prefix = prefix;
            best_line = u32::try_from(index + 1).unwrap_or(u32::MAX);
        }
    }
    best_line
}

/// The first line of `text`, without a trailing CR.
fn first_line(text: &str) -> &str {
    let line = text.split('\n').next().unwrap_or("");
    line.strip_suffix('\r').unwrap_or(line)
}

/// The result length before anything is allocated.
fn replaced_len(
    bom_len: usize,
    body_len: usize,
    needle_len: usize,
    replacement: &str,
    replaced: usize,
) -> usize {
    let removed = needle_len.saturating_mul(replaced);
    let added = replacement.len().saturating_mul(replaced);
    bom_len
        .saturating_add(body_len.saturating_sub(removed))
        .saturating_add(added)
}

/// Copies `body`, replacing each of `positions` with `replacement`.
fn splice(
    body: &str,
    positions: &[usize],
    needle_len: usize,
    replacement: &str,
    capacity: usize,
) -> String {
    let mut output = String::with_capacity(capacity);
    let mut copied = 0;
    for &position in positions {
        output.push_str(&body[copied..position]);
        output.push_str(replacement);
        copied = position + needle_len;
    }
    output.push_str(&body[copied..]);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn style_detection_covers_uniform_mixed_and_empty_bodies() {
        assert_eq!(detect_style("a\r\nb\r\n"), LineEnding::Crlf);
        assert_eq!(detect_style("a\nb\n"), LineEnding::Lf);
        assert_eq!(detect_style("a\r\nb\n"), LineEnding::Mixed);
        assert_eq!(detect_style("ab"), LineEnding::Lf);
        assert_eq!(detect_style(""), LineEnding::Lf);
    }

    #[test]
    fn crlf_conversion_normalizes_first() {
        assert_eq!(convert_eol("a\r\nb\nc", LineEnding::Crlf), "a\r\nb\r\nc");
        assert_eq!(convert_eol("a\r\nb\nc", LineEnding::Lf), "a\nb\nc");
    }

    #[test]
    fn nearest_line_prefers_the_earliest_tie_and_falls_back_to_one() {
        assert_eq!(nearest_line("alpha\nbeta\ngamma\n", "betz"), 2);
        assert_eq!(nearest_line("aa\nab\n", "ac"), 1);
        assert_eq!(nearest_line("zzz\n", "abc"), 1);
    }
}
