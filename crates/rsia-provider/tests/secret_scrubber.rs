#![allow(dead_code, unused_imports)]
//! Exact-value scrubbing precedes the ruleset (spec 33 §4).

use rsia_extension::SecretValue;
use rsia_provider::secret::SecretScrubber;

#[test]
fn an_exact_value_is_scrubbed_before_the_ruleset() {
    let scrubber = SecretScrubber::new();
    scrubber.register(&SecretValue::new("sk-live-123"));
    let out = scrubber.scrub("error: upstream echoed sk-live-123 and sk-live-123 again");
    assert!(!out.contains("sk-live-123"), "{out}");
    assert_eq!(out.matches("[REDACTED:secret]").count(), 2, "{out}");
}

#[test]
fn the_ruleset_still_runs_after_exact_scrubbing() {
    let scrubber = SecretScrubber::new();
    scrubber.register(&SecretValue::new("not-in-this-line"));
    let out = scrubber.scrub("Authorization: Bearer **-****************");
    assert!(!out.contains("sk-abcdefghijklmnop"), "{out}");
    assert!(out.contains("[[redacted:"), "{out}");
}

#[test]
fn unregistered_text_and_empty_values_are_unchanged() {
    let scrubber = SecretScrubber::new();
    scrubber.register(&SecretValue::new(""));
    assert_eq!(scrubber.scrub("plain text"), "plain text");
}
