//! The instruction-file sub-budget (spec 35 §3, rule 12).
//!
//! `plan_instructions` applies the per-file 32 KiB byte cap and, when more
//! than one file is present, the per-file half cap (`half_cap_tokens`), then
//! accumulates kept bodies into one `AgentInstructions` segment until the
//! cumulative [`system_segment_cost`] exceeds `cap_tokens`, at which point the
//! overflowing file and every later file are dropped whole.

use rsia_extension::{InstructionFile, SegmentKind};

use crate::context::budget::truncate::largest_prefix_within_tokens;
use crate::context::estimate::{char_counts, estimate_tokens, tokens_from_counts};
use crate::context::records::{TruncationReason, TruncationRecord};

/// The per-file byte cap, applied on a UTF-8 code point boundary (rule 12).
const FILE_BYTE_CAP: usize = 32 * 1024;

/// The planned instruction segment: `content` (empty means "no segment") and
/// the records for every capped or dropped file.
pub(crate) struct ContentPlan {
    pub content: String,
    pub records: Vec<TruncationRecord>,
}

/// Plans the `AgentInstructions` segment from `files` in chain order.
///
/// Kept files are joined with `"\n\n"`; the cumulative cost includes that
/// separator. Files are never reordered or backfilled: the first file that
/// does not fit drops itself and every later file.
pub(crate) fn plan_instructions(
    files: &[InstructionFile],
    cap_tokens: usize,
    half_cap_tokens: usize,
) -> ContentPlan {
    let multiple = files.len() > 1;
    let mut content = String::new();
    // Running counts over `content`, so the cumulative check never
    // re-scans or clones the accumulated chain.
    let mut content_ascii = 0usize;
    let mut content_non_ascii = 0usize;
    let mut records = Vec::new();

    for (index, file) in files.iter().enumerate() {
        // Apply the per-file 32 KiB byte cap first.
        let mut body = file.content.as_str();
        let mut bytes_original = None;
        if body.len() > FILE_BYTE_CAP {
            body = &body[..utf8_boundary(body, FILE_BYTE_CAP)];
            bytes_original = Some(file.content.len() as u64);
        }
        // With more than one file, also cap to the longest prefix within the
        // half cap so no single file can starve the chain.
        if multiple {
            let prefix = largest_prefix_within_tokens(body, half_cap_tokens);
            if prefix < body.len() {
                body = &body[..prefix];
                if bytes_original.is_none() {
                    bytes_original = Some(file.content.len() as u64);
                }
            }
        }

        // Check the cumulative segment cost incrementally: the separator when
        // content already exists, then the body. `system_segment_cost` is
        // estimate("\n\n") + estimate(content), so this is the same number.
        let (body_ascii, body_non_ascii) = char_counts(body);
        let separator_chars = if content.is_empty() { 0 } else { 2 };
        let candidate_ascii = content_ascii + separator_chars + body_ascii;
        let candidate_non_ascii = content_non_ascii + body_non_ascii;
        let candidate_cost =
            estimate_tokens("\n\n") + tokens_from_counts(candidate_ascii, candidate_non_ascii);

        if candidate_cost > cap_tokens {
            for dropped in &files[index..] {
                records.push(TruncationRecord {
                    kind: SegmentKind::AgentInstructions,
                    source: dropped.path.clone(),
                    reason: TruncationReason::ChannelBudget,
                    dropped: 1,
                    kept_seqs: None,
                    bytes_original: None,
                });
            }
            break;
        }

        if let Some(original) = bytes_original {
            records.push(TruncationRecord {
                kind: SegmentKind::AgentInstructions,
                source: file.path.clone(),
                reason: TruncationReason::InstructionFileBudget,
                dropped: 1,
                kept_seqs: None,
                bytes_original: Some(original),
            });
        }
        if content.is_empty() {
            content.push_str(body);
        } else {
            content.push_str("\n\n");
            content.push_str(body);
        }
        content_ascii = candidate_ascii;
        content_non_ascii = candidate_non_ascii;
    }

    ContentPlan { content, records }
}

/// Returns the largest byte offset at or before `max_bytes` that sits on a
/// UTF-8 code point boundary.
fn utf8_boundary(text: &str, max_bytes: usize) -> usize {
    let mut boundary = max_bytes.min(text.len());
    while boundary > 0 && !text.is_char_boundary(boundary) {
        boundary -= 1;
    }
    boundary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::cost::system_segment_cost;
    use crate::context::estimate::estimate_tokens;
    use rsia_extension::{InstructionFile, InstructionScope};

    fn file(path: &str, content: String) -> InstructionFile {
        InstructionFile {
            path: path.into(),
            logical_path: path.trim_start_matches('/').to_string(),
            content,
            scope: InstructionScope::Chain,
        }
    }

    fn filler(n: usize, byte: char) -> String {
        byte.to_string().repeat(4 * n)
    }

    #[test]
    fn a_root_file_cannot_starve_the_project_chain() {
        let files = [
            file("/root/AGENTS.md", filler(12_000, 'r')),
            file("/root/sub/AGENTS.md", filler(3_000, 'p')),
        ];
        let plan = plan_instructions(&files, 8_000, 4_000);
        assert!(system_segment_cost(&plan.content) <= 8_000);
        assert!(plan.content.contains(&filler(3_000, 'p')));
        assert_eq!(plan.content.matches('p').count(), 12_000);
        assert_eq!(plan.content.matches('r').count(), 16_000); // half cap = 4000 tokens
        assert!(
            plan.records
                .iter()
                .any(|r| r.source == "/root/AGENTS.md" && r.bytes_original == Some(48_000))
        );
    }

    #[test]
    fn a_single_file_may_use_the_whole_segment() {
        let files = [file("/root/AGENTS.md", filler(7_999, 's'))];
        let plan = plan_instructions(&files, 8_000, 4_000);
        assert!(!plan.records.iter().any(|r| r.bytes_original.is_some()));
        assert_eq!(system_segment_cost(&plan.content), 8_000); // 1 for "\n\n" + 7999
    }

    #[test]
    fn the_first_file_that_does_not_fit_drops_itself_and_the_rest() {
        let files = [
            file("a", filler(3_000, 'a')),
            file("b", filler(4_000, 'b')),
            file("c", filler(3_000, 'c')),
        ];
        let plan = plan_instructions(&files, 8_000, 8_000);
        assert!(plan.content.contains(&filler(3_000, 'a')));
        assert!(plan.content.contains(&filler(4_000, 'b')));
        assert!(!plan.content.contains('c'));
        let dropped: Vec<_> = plan.records.iter().map(|r| r.source.as_str()).collect();
        assert_eq!(dropped, ["c"]);
    }

    #[test]
    fn a_file_over_32_kib_keeps_only_the_prefix_and_reports_the_original() {
        let files = [file("big", "x".repeat(40_000))];
        let plan = plan_instructions(&files, 100_000, 100_000);
        assert!(plan.content.len() <= 32 * 1024);
        assert!(
            plan.records
                .iter()
                .any(|r| r.source == "big" && r.bytes_original == Some(40_000))
        );
    }

    #[test]
    fn the_cut_is_utf8_safe() {
        let files = [file("zh", "中".repeat(20_000))];
        let plan = plan_instructions(&files, 1_000, 1_000);
        assert!(estimate_tokens(&plan.content) <= 1_000);
    }
}
