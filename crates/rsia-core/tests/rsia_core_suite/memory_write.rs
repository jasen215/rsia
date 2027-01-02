#![allow(dead_code, unused_imports)]
//! The `memory.write` contract (spec 128 §3.2).

use serde_json::json;

use rsia_core::memory::{
    MAX_ENTRIES, MemoryRejectReason, MemoryRejected, MemoryWriteArgs, apply_memory_write,
    memory_slice, memory_write_output, memory_write_spec, section_overhead, snapshot_tokens,
};
use rsia_extension::Capability;

fn args(action: &str, content: Option<&str>, old: Option<&str>) -> MemoryWriteArgs {
    let mut value = json!({ "action": action });
    if let Some(content) = content {
        value["content"] = json!(content);
    }
    if let Some(old) = old {
        value["old"] = json!(old);
    }
    serde_json::from_value(value).expect("the test arguments are valid")
}

fn reason(rejected: &MemoryRejected) -> MemoryRejectReason {
    rejected.reason
}

fn entries(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn add_appends_and_reports_usage() {
    let current = entries(&["alpha"]);
    let plan = apply_memory_write(&current, &args("add", Some("beta"), None), 100)
        .expect("the add is accepted");
    assert!(plan.changed);
    assert_eq!(plan.entries, entries(&["alpha", "beta"]));

    let output = memory_write_output(plan, 100);
    assert_eq!(output.entry_count, 2);
    assert_eq!(output.tokens_used, snapshot_tokens(&output.entries));
    assert_eq!(output.tokens_limit, 100);
}

#[test]
fn add_of_existing_content_is_a_no_op() {
    let current = entries(&["alpha"]);
    let plan = apply_memory_write(&current, &args("add", Some("  alpha  "), None), 100)
        .expect("the duplicate is accepted");
    assert!(!plan.changed);
    assert_eq!(plan.entries, current);
}

#[test]
fn add_requires_content_and_rejects_old() {
    let current = entries(&["alpha"]);
    let missing =
        apply_memory_write(&current, &args("add", None, None), 100).expect_err("add needs content");
    assert_eq!(reason(&missing), MemoryRejectReason::InvalidContent);
    assert_eq!(missing.field.as_deref(), Some("content"));

    let with_old = apply_memory_write(&current, &args("add", Some("beta"), Some("alpha")), 100)
        .expect_err("add must not carry old");
    assert_eq!(reason(&with_old), MemoryRejectReason::InvalidContent);
    assert_eq!(with_old.field.as_deref(), Some("old"));
}

#[test]
fn remove_and_replace_require_old() {
    let current = entries(&["alpha"]);
    let remove = apply_memory_write(&current, &args("remove", None, None), 100)
        .expect_err("remove needs old");
    assert_eq!(reason(&remove), MemoryRejectReason::InvalidContent);
    assert_eq!(remove.field.as_deref(), Some("old"));

    let replace = apply_memory_write(&current, &args("replace", Some("beta"), None), 100)
        .expect_err("replace needs old");
    assert_eq!(reason(&replace), MemoryRejectReason::InvalidContent);
    assert_eq!(replace.field.as_deref(), Some("old"));
}

#[test]
fn content_validation() {
    let current = entries(&["alpha"]);
    for content in ["   ", "a\nb", "a\u{7}b", &"x".repeat(241)] {
        let rejected = apply_memory_write(&current, &args("add", Some(content), None), 100)
            .expect_err("invalid content");
        assert_eq!(reason(&rejected), MemoryRejectReason::InvalidContent);
        assert_eq!(rejected.field.as_deref(), Some("content"));
    }
    let accepted = apply_memory_write(&[], &args("add", Some(&"x".repeat(240)), None), 100)
        .expect("240 scalars are accepted");
    assert_eq!(accepted.entries[0].chars().count(), 240);
}

#[test]
fn old_validation() {
    let current = entries(&["alpha"]);
    for old in ["  ", "a\tb"] {
        let rejected = apply_memory_write(&current, &args("remove", None, Some(old)), 100)
            .expect_err("invalid old");
        assert_eq!(reason(&rejected), MemoryRejectReason::InvalidContent);
        assert_eq!(rejected.field.as_deref(), Some("old"));
    }
}

#[test]
fn old_must_match_exactly_one_entry() {
    let current = entries(&["alpha", "beta", "alpine"]);
    let none = apply_memory_write(&current, &args("remove", None, Some("nope")), 100)
        .expect_err("no match");
    assert_eq!(reason(&none), MemoryRejectReason::NoMatch);

    let many = apply_memory_write(&current, &args("remove", None, Some("al")), 100)
        .expect_err("ambiguous match");
    assert_eq!(reason(&many), MemoryRejectReason::AmbiguousMatch);
    assert_eq!(many.candidates, vec![0, 2]);
}

#[test]
fn remove_deletes_the_matched_line() {
    let current = entries(&["alpha", "beta"]);
    let plan = apply_memory_write(&current, &args("remove", None, Some("alpha")), 100)
        .expect("the remove is accepted");
    assert!(plan.changed);
    assert_eq!(plan.entries, entries(&["beta"]));
}

#[test]
fn replace_rewrites_the_matched_line() {
    let current = entries(&["alpha", "beta"]);
    let plan = apply_memory_write(
        &current,
        &args("replace", Some("gamma"), Some("alpha")),
        100,
    )
    .expect("the replace is accepted");
    assert!(plan.changed);
    assert_eq!(plan.entries, entries(&["gamma", "beta"]));
}

#[test]
fn index_like_syntax_is_an_ordinary_fact() {
    // v0.2 has no index layer, so the old reserved form is a fact line like
    // any other (spec 34.2 §3.3 rule 3).
    let current = entries(&["alpha"]);
    let fact = format!("- [a](memory:{})", rsia_protocol::MemoryId::new());
    let plan = apply_memory_write(&current, &args("add", Some(&fact), None), 1_000)
        .expect("index-like syntax is an ordinary fact");
    assert_eq!(plan.entries, entries(&["alpha", &fact]));
}

#[test]
fn entry_count_is_capped() {
    let current: Vec<String> = (0..MAX_ENTRIES)
        .map(|index| format!("entry {index}"))
        .collect();
    let rejected = apply_memory_write(&current, &args("add", Some("one more"), None), 1_000)
        .expect_err("the count is capped");
    assert_eq!(reason(&rejected), MemoryRejectReason::TooManyEntries);
}

#[test]
fn tokens_limit_is_enforced_and_reported() {
    let limit = memory_slice(1_800);
    assert!(limit < 1_800, "the section overhead is deducted");

    let twenty_nine: Vec<String> = (0..29).map(|_| "a".repeat(240)).collect();
    let used = snapshot_tokens(&twenty_nine);
    assert!(used <= limit, "29 entries fit the effective limit");

    let newest = "z".repeat(240);
    let thirty = snapshot_tokens(&[twenty_nine.clone(), vec![newest.clone()]].concat());
    let rejected = apply_memory_write(&twenty_nine, &args("add", Some(&newest), None), limit)
        .expect_err("the 30th entry exceeds the limit");
    assert_eq!(reason(&rejected), MemoryRejectReason::OverBudget);
    assert_eq!(rejected.tokens_used, Some(thirty));
    assert_eq!(rejected.tokens_limit, Some(limit));

    let wide = apply_memory_write(&twenty_nine, &args("add", Some(&newest), None), thirty)
        .expect("the same plan fits a wider limit");
    assert_eq!(wide.entries.len(), 30);
}

#[test]
fn cjk_counts_one_token_per_char() {
    let limit = memory_slice(1_800);
    let seven: Vec<String> = (0..7).map(|_| "中".repeat(240)).collect();
    let used = snapshot_tokens(&seven);
    assert!(used <= limit, "seven CJK entries fit: {used} <= {limit}");
    let eighth = "文".repeat(240);
    let eight = snapshot_tokens(&[seven.clone(), vec![eighth.clone()]].concat());
    let rejected = apply_memory_write(&seven, &args("add", Some(&eighth), None), limit)
        .expect_err("the eighth CJK entry exceeds the limit");
    assert_eq!(reason(&rejected), MemoryRejectReason::OverBudget);
    assert_eq!(rejected.tokens_used, Some(eight));
    assert!(eight > limit, "{eight} > {limit}");
}

#[test]
fn a_zero_remaining_budget_rejects_every_write() {
    assert_eq!(memory_slice(section_overhead()), 0);
    let rejected =
        apply_memory_write(&[], &args("add", Some("alpha"), None), 0).expect_err("nothing fits");
    assert_eq!(reason(&rejected), MemoryRejectReason::OverBudget);
    assert_eq!(rejected.tokens_limit, Some(0));
}

#[test]
fn the_spec_is_registered_as_a_parent_only_builtin() {
    let spec = memory_write_spec();
    assert_eq!(spec.id.as_str(), "memory.write");
    assert_eq!(spec.name, "memory_write");
    assert_eq!(spec.source, rsia_extension::ToolSource::Builtin);
    assert_eq!(spec.capabilities, vec![Capability::MemoryWrite]);
    assert_eq!(spec.max_output_bytes, 32_768);
    assert_eq!(spec.schema["required"], json!(["action"]));
    assert_eq!(spec.schema["additionalProperties"], json!(false));
    assert_eq!(
        spec.schema["properties"]["action"]["enum"],
        json!(["add", "remove", "replace"])
    );
    assert!(spec.description.contains("single-line"));
    assert!(spec.description.contains("untrusted"));
}
