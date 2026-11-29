//! Approval summary sanitization (spec 45 rule 10).

use serde_json::Value;

use super::types::SUMMARY_MAX_BYTES;

/// The substrings, matched case-insensitively, whose presence in a JSON key
/// marks the value as secret-bearing and redactable.
const SENSITIVE_KEY_FRAGMENTS: &[&str] = &["token", "secret", "key", "password", "authorization"];

/// Whether `key` names a secret-bearing value.
fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_lowercase();
    SENSITIVE_KEY_FRAGMENTS
        .iter()
        .any(|fragment| lower.contains(fragment))
}

/// Collects every scalar string leaf under `value` into `out`.
fn collect_string_leaves(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            if !s.is_empty() {
                out.push(s.clone());
            }
        }
        Value::Object(map) => {
            for nested in map.values() {
                collect_string_leaves(nested, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_string_leaves(item, out);
            }
        }
        _ => {}
    }
}

/// Recursively walks `value`, collecting string leaves reachable under any key
/// whose name is sensitive.
fn collect_sensitive_values(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                if is_sensitive_key(key) {
                    collect_string_leaves(nested, out);
                } else {
                    collect_sensitive_values(nested, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_sensitive_values(item, out);
            }
        }
        _ => {}
    }
}

/// Truncates `s` to at most `max_bytes` bytes on a UTF-8 boundary.
fn truncate_to_utf8_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Produces an approver-safe summary (spec 45 rule 10).
///
/// Collects the values under any key containing a sensitive fragment, replaces
/// every occurrence in `summary` with `[redacted]`, strips control characters,
/// then truncates to `SUMMARY_MAX_BYTES` on a UTF-8 boundary.
pub fn sanitize_summary(summary: &str, args: &Value) -> String {
    let mut sensitive = Vec::new();
    collect_sensitive_values(args, &mut sensitive);
    // Deduplicate first, then redact longer secrets before shorter ones so a
    // value that embeds another is fully removed.
    sensitive.sort_unstable();
    sensitive.dedup();
    sensitive.sort_by_key(|secret| std::cmp::Reverse(secret.len()));

    let mut redacted = summary.to_string();
    for secret in &sensitive {
        redacted = redacted.replace(secret.as_str(), "[redacted]");
    }

    let cleaned: String = redacted.chars().filter(|c| !c.is_control()).collect();
    truncate_to_utf8_boundary(&cleaned, SUMMARY_MAX_BYTES).to_string()
}
