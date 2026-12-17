//! The skill-catalog sub-budget (spec 35 §3, rule 13).
//!
//! `plan_catalog` keeps the longest name-sorted prefix of catalog entries that
//! fits within `cap_tokens`, prefixing the intro line only when at least one
//! entry survives. Entries are dropped whole from the tail; a catalog is never
//! half-rendered.

use rsia_extension::{SegmentKind, SkillEntry};

use crate::context::estimate::{char_counts, estimate_tokens, tokens_from_counts};
use crate::context::records::{TruncationReason, TruncationRecord};
use crate::context::render::SKILL_CATALOG_INTRO;

/// The planned catalog segment: `content` is `None` when no entry fits.
pub(crate) struct CatalogPlan {
    pub content: Option<String>,
    pub records: Vec<TruncationRecord>,
}

/// Plans the `SkillCatalog` segment from name-sorted `entries`.
pub(crate) fn plan_catalog(entries: &[SkillEntry], cap_tokens: usize) -> CatalogPlan {
    if entries.is_empty() {
        return CatalogPlan {
            content: None,
            records: Vec::new(),
        };
    }

    let mut text = String::new();
    let mut ascii = 0usize;
    let mut non_ascii = 0usize;
    let mut records = Vec::new();
    let mut any_kept = false;

    for (index, entry) in entries.iter().enumerate() {
        let line = format!("- {}: {}", entry.name, entry.description);
        // The separator is one newline after an existing line, or the intro
        // plus one newline before the first entry.
        let (separator_ascii, separator_non_ascii) = if any_kept {
            (1, 0)
        } else {
            let (intro_ascii, intro_non_ascii) = char_counts(SKILL_CATALOG_INTRO);
            (intro_ascii + 1, intro_non_ascii)
        };
        let (line_ascii, line_non_ascii) = char_counts(&line);
        let candidate_ascii = ascii + separator_ascii + line_ascii;
        let candidate_non_ascii = non_ascii + separator_non_ascii + line_non_ascii;
        let candidate_cost =
            estimate_tokens("\n\n") + tokens_from_counts(candidate_ascii, candidate_non_ascii);

        if candidate_cost > cap_tokens {
            if !any_kept {
                // Even the intro plus the first entry does not fit: no segment.
                records.push(catalog_record(&entry.name));
                return CatalogPlan {
                    content: None,
                    records,
                };
            }
            // The overflowing entry and every later entry drop whole.
            for dropped in &entries[index..] {
                records.push(catalog_record(&dropped.name));
            }
            break;
        }

        if any_kept {
            text.push('\n');
        } else {
            text.push_str(SKILL_CATALOG_INTRO);
            text.push('\n');
        }
        text.push_str(&line);
        ascii = candidate_ascii;
        non_ascii = candidate_non_ascii;
        any_kept = true;
    }

    CatalogPlan {
        content: Some(text),
        records,
    }
}

/// Builds a `SkillCatalog` truncation record for one dropped entry.
fn catalog_record(source: &str) -> TruncationRecord {
    TruncationRecord {
        kind: SegmentKind::SkillCatalog,
        source: source.to_owned(),
        reason: TruncationReason::CatalogBudget,
        dropped: 1,
        kept_seqs: None,
        bytes_original: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::cost::system_segment_cost;
    use crate::context::render::SKILL_CATALOG_INTRO;
    use rsia_extension::{SkillEntry, SkillScope, SkillSource};

    fn entry(name: &str, desc: String) -> SkillEntry {
        SkillEntry {
            name: name.into(),
            description: desc,
            scope: SkillScope::Global,
            source: SkillSource::Global,
            body: String::new(),
            canonical_dir: None,
        }
    }

    #[test]
    fn entries_drop_from_the_tail_and_never_half() {
        let entries: Vec<_> = (0..40)
            .map(|i| entry(&format!("s{i:02}"), "d".repeat(200)))
            .collect();
        let plan = plan_catalog(&entries, 2_000);
        let text = plan.content.expect("some entries fit");
        assert!(system_segment_cost(&text) <= 2_000);
        assert!(text.starts_with(SKILL_CATALOG_INTRO));
        for line in text.lines().skip(1) {
            assert!(line.starts_with("- s") && line.contains(": "), "{line}");
        }
        assert!(!plan.records.is_empty());
    }

    #[test]
    fn no_entry_fitting_yields_no_segment_and_no_intro() {
        let entries = [entry("huge", "d".repeat(20_000))];
        let plan = plan_catalog(&entries, 2_000);
        assert!(plan.content.is_none());
        assert_eq!(plan.records.len(), 1);
    }

    #[test]
    fn an_empty_catalog_produces_nothing() {
        assert!(plan_catalog(&[], 2_000).content.is_none());
    }
}
