//! Coverage merging for `file_reads` (spec 49 §3 and §5).

use super::types::{CoverageInput, ReadCoverage, ReadRecord};

/// The only coverage encoding version this build writes.
const COVERAGE_VERSION: u32 = 1;

/// Merges one read's facts into the stored coverage for the same file.
///
/// The previous ranges and flags carry over only when the hashes match: a new
/// content hash starts from an empty, unredacted, lossless coverage. A binary
/// read records no ranges and never becomes complete.
///
/// Flags are cleared only when this read qualifies, covers the whole file, and
/// itself reports no redaction or loss. A partial read never revokes a
/// previous hit even when older ranges already cover the file.
#[must_use]
pub fn merge_coverage(previous: Option<&ReadRecord>, input: &CoverageInput<'_>) -> ReadCoverage {
    if input.binary {
        return ReadCoverage {
            version: COVERAGE_VERSION,
            ranges: Vec::new(),
            total_lines: input.total_lines,
            file_bytes: input.file_bytes,
            complete: false,
            redacted: false,
            lossy: false,
        };
    }

    let (mut ranges, mut redacted, mut lossy) = match previous {
        Some(previous) if previous.content_hash == input.content_hash => (
            previous.coverage.ranges.clone(),
            previous.coverage.redacted,
            previous.coverage.lossy,
        ),
        Some(_) | None => (Vec::new(), false, false),
    };

    if input.contributes
        && let Some(contribution) = input.contribution
    {
        ranges.push(contribution);
    }
    let ranges = merge_ranges(ranges);

    if input.redacted {
        redacted = true;
    }
    if input.lossy {
        lossy = true;
    }

    let complete = is_complete(&ranges, input.total_lines);
    if input.qualifying && input.whole && !input.redacted && !input.lossy && complete {
        redacted = false;
        lossy = false;
    }

    ReadCoverage {
        version: COVERAGE_VERSION,
        ranges,
        total_lines: input.total_lines,
        file_bytes: input.file_bytes,
        complete,
        redacted,
        lossy,
    }
}

/// Sorts 1-based closed ranges and merges overlapping or adjacent ones.
fn merge_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if start <= last.1.saturating_add(1) => {
                if end > last.1 {
                    last.1 = end;
                }
            }
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// Whether the merged ranges cover `[1, total_lines]` with no gap.
fn is_complete(ranges: &[(u32, u32)], total_lines: u32) -> bool {
    if total_lines == 0 {
        return ranges.is_empty();
    }
    matches!(ranges, [(start, end)] if *start == 1 && *end >= total_lines)
}
