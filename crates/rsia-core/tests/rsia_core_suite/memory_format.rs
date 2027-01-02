#![allow(dead_code, unused_imports)]
//! The workspace memory line grammar and snapshot parsing (spec 34.2 §3.3).

use rsia_core::context::estimate_tokens;
use rsia_core::memory::{
    MAX_ENTRIES, MAX_ENTRY_CHARS, MAX_MEMORY_TOKENS, normalize_entry, parse_snapshot,
    section_overhead,
};

#[test]
fn the_contract_constants_are_the_spec_values() {
    assert_eq!(MAX_ENTRY_CHARS, 240);
    assert_eq!(MAX_ENTRIES, 64);
    assert_eq!(MAX_MEMORY_TOKENS, 1_800);
}

#[test]
fn every_non_empty_line_is_a_fact_line() {
    // v0.2 has no lower-layer store, so a line that looks like an index entry
    // is kept verbatim as a fact (spec 34.2 §3.3 rule 3).
    let snap = parse_snapshot("- [a fact](memory:01JCE7Y8Z6QK4M2N8V3T5B9X00)\n- [b](notes.md)\n");
    assert_eq!(
        snap.entries,
        [
            "- [a fact](memory:01JCE7Y8Z6QK4M2N8V3T5B9X00)",
            "- [b](notes.md)"
        ]
    );
}

#[test]
fn parse_trims_drops_blank_lines_and_normalizes_to_nfc() {
    let text = "  alpha  \r\n\r\ne\u{301}clair\n- [a](memory:01JCE7Y8Z6QK4M2N8V3T5B9X00)\n";
    let snap = parse_snapshot(text);
    assert_eq!(
        snap.entries,
        [
            "alpha",
            "éclair",
            "- [a](memory:01JCE7Y8Z6QK4M2N8V3T5B9X00)"
        ]
    );
}

#[test]
fn a_utf8_bom_is_stripped_from_the_first_line() {
    let snap = parse_snapshot("\u{feff}alpha\nbeta\n");
    assert_eq!(snap.entries, ["alpha", "beta"]);
}

#[test]
fn an_empty_file_is_an_empty_snapshot() {
    assert!(parse_snapshot("").is_empty());
    assert!(parse_snapshot("\n \r\n\n").is_empty());
}

#[test]
fn the_section_overhead_covers_the_render_prefix() {
    // The shared snapshot intro and message overhead are charged once for the
    // channel, so a section's marginal cost is its separator plus its
    // `# Workspace memory` heading; never a hand-copied constant.
    let heading = estimate_tokens("# Workspace memory\n\n");
    assert_eq!(section_overhead(), estimate_tokens("\n\n") + heading);
    assert!(section_overhead() < 64, "a small fixed prefix");
}

#[test]
fn normalize_is_trim_plus_nfc() {
    assert_eq!(normalize_entry("  e\u{301}clair\t"), "éclair");
}
