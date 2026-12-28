//! Approval summary sanitization (spec 45 rule 10).

use serde_json::Value;

use super::types::SUMMARY_MAX_BYTES;
use crate::tools::fs::{FS_EDIT_ID, FS_LIST_ID, FS_READ_ID, FS_WRITE_ID};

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

/// The byte ceiling for the model's per-call note on an fs approval card (spec 301.1 §3.2).
pub const FS_REASON_MAX_BYTES: usize = 256;

/// The fixed prefix marking the model's unverified note (spec 301.1 §3.2).
const FS_REASON_PREFIX: &str = " Model note: ";

/// Appends the model's trimmed, capped note for the four fs tools.
///
/// Any other tool, a missing, null, non-string, blank, or whitespace-only
/// reason returns `summary` unchanged. Truncation uses a UTF-8 boundary with
/// no ellipsis; control characters are removed by [`sanitize_summary`].
#[must_use]
pub fn with_fs_model_note(tool_id: &str, summary: &str, args: &Value) -> String {
    if !matches!(tool_id, FS_READ_ID | FS_LIST_ID | FS_WRITE_ID | FS_EDIT_ID) {
        return summary.to_string();
    }
    let Some(reason) = args.get("reason").and_then(Value::as_str) else {
        return summary.to_string();
    };
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return summary.to_string();
    }
    let capped = truncate_to_utf8_boundary(trimmed, FS_REASON_MAX_BYTES);
    format!("{summary}{FS_REASON_PREFIX}{capped}")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{FS_REASON_MAX_BYTES, sanitize_summary, with_fs_model_note};

    const BASE: &str = "read access outside the workspace";

    #[test]
    fn an_fs_reason_is_trimmed_and_appended_behind_the_fixed_prefix() {
        let note = with_fs_model_note(
            "fs.read",
            BASE,
            &json!({"reason": "  Need the deployment note.  "}),
        );
        assert_eq!(
            note,
            format!("{BASE} Model note: Need the deployment note.")
        );
        for id in ["fs.list", "fs.write", "fs.edit"] {
            assert_eq!(
                with_fs_model_note(id, BASE, &json!({"reason": "why"})),
                format!("{BASE} Model note: why"),
                "{id}"
            );
        }
    }

    #[test]
    fn a_reason_over_256_bytes_is_truncated_on_a_utf8_boundary_without_ellipsis() {
        let long = "a".repeat(300);
        let note = with_fs_model_note("fs.read", BASE, &json!({"reason": long}));
        let suffix = note
            .strip_prefix(&format!("{BASE} Model note: "))
            .expect("the fixed prefix");
        assert_eq!(suffix.len(), FS_REASON_MAX_BYTES);
        assert!(suffix.is_ascii());

        let multibyte = "你".repeat(200);
        let note = with_fs_model_note("fs.read", BASE, &json!({"reason": multibyte}));
        let suffix = note
            .strip_prefix(&format!("{BASE} Model note: "))
            .expect("the fixed prefix");
        assert_eq!(
            suffix,
            "你".repeat(85),
            "85 three-byte chars fill 255 bytes"
        );
        assert!(suffix.len() <= FS_REASON_MAX_BYTES);
        assert!(!note.contains('…'));
    }

    #[test]
    fn missing_null_blank_and_non_string_reasons_leave_the_summary_unchanged() {
        for args in [
            json!({}),
            json!({"reason": null}),
            json!({"reason": ""}),
            json!({"reason": "   \t\n  "}),
            json!({"reason": 7}),
        ] {
            assert_eq!(with_fs_model_note("fs.read", BASE, &args), BASE, "{args}");
        }
    }

    #[test]
    fn with_fs_model_note_followed_by_sanitize_summary_strips_control_characters_and_caps_at_4096()
    {
        let args = json!({"reason": "line\nnext\u{7}"});
        let summary = sanitize_summary(&with_fs_model_note("fs.read", "base", &args), &args);
        assert!(!summary.contains('\n'), "{summary}");
        assert!(!summary.contains('\u{7}'), "{summary}");
        assert!(summary.contains(" Model note: line"), "{summary}");
        assert!(summary.contains("next"), "{summary}");

        let long_base = "x".repeat(4096);
        let args = json!({"reason": "why"});
        let summary = sanitize_summary(&with_fs_model_note("fs.read", &long_base, &args), &args);
        assert!(summary.len() <= 4096, "{}", summary.len());
    }

    #[test]
    fn a_non_fs_tool_reason_is_never_appended() {
        assert_eq!(
            with_fs_model_note("shell.exec", "base", &json!({"reason": "why"})),
            "base"
        );
        assert_eq!(
            with_fs_model_note("mcp__x", "base", &json!({"reason": "why"})),
            "base"
        );
    }

    #[test]
    fn the_prefix_is_one_leading_space_and_the_byte_constant_is_256() {
        assert_eq!(FS_REASON_MAX_BYTES, 256);
        assert_eq!(
            with_fs_model_note("fs.write", "base", &json!({"reason": "why"})),
            "base Model note: why"
        );
    }
}
