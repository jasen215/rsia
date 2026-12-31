//! Approval summary construction and sanitization (spec 45 rule 10, 301.1,
//! 305.1 §3.2).

use std::path::Path;

use rsia_protocol::{ApprovalAction, ApprovalDisplayView};
use serde_json::Value;

use super::display::sanitize;
use super::types::SUMMARY_MAX_BYTES;
use crate::tools::fs::{FS_EDIT_ID, FS_LIST_ID, FS_READ_ID, FS_WRITE_ID};
use crate::tools::permission_request::PERMISSION_REQUEST_ID;
use crate::tools::shell::SHELL_EXEC_ID;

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

/// Whether `value` is the `keys` array of a `shell.session` write whose every
/// entry is a whitelisted key name. Those names are public constants the
/// approval card must show (spec 52.5 §3 rule 8), so they are not secrets;
/// any other value under a sensitive-looking field stays redactable.
fn is_whitelisted_key_names(field: &str, value: &Value) -> bool {
    if field != "keys" {
        return false;
    }
    let Value::Array(items) = value else {
        return false;
    };
    !items.is_empty()
        && items.iter().all(|item| {
            item.as_str()
                .is_some_and(crate::tools::shell::session::key_name_is_whitelisted)
        })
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
                    if !is_whitelisted_key_names(key, nested) {
                        collect_string_leaves(nested, out);
                    }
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

/// Appends the model's trimmed, capped note for the fs tools and
/// `permission.request` (spec 301.1 §3.2, spec 305 §3.2.8).
///
/// Any other tool, a missing, null, non-string, blank, or whitespace-only
/// reason returns `summary` unchanged. Truncation uses a UTF-8 boundary with
/// no ellipsis; control characters are removed by [`sanitize_summary`].
#[must_use]
pub fn with_model_note(tool_id: &str, summary: &str, args: &Value) -> String {
    if !matches!(
        tool_id,
        FS_READ_ID | FS_LIST_ID | FS_WRITE_ID | FS_EDIT_ID | PERMISSION_REQUEST_ID
    ) {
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

/// Prefixes the fixed key block of a `shell.exec` approval that declares an
/// `escalate` root (spec 305.1 §3.2).
///
/// The TUI renders the summary as one clipped line, so the block goes ahead of
/// the reason summary instead of after it. The keys are `cwd`, `root`,
/// `access`, and `cmd` in that order: a `Confirm` card already shows the
/// command in its display row and gains the declared `cwd`, root and access,
/// while an external-path card shows the path and gains the command. `root=`
/// is the first `targets` entry (the gate passes the escalated canonical
/// roots). Each value goes through `display::sanitize` (redacted, controls
/// folded, capped at 512 bytes); a missing or blank value omits its key. Any
/// other tool, or a call without an `escalate` object, returns `summary`
/// unchanged.
#[must_use]
pub fn with_shell_escalation_detail(
    tool_id: &str,
    summary: &str,
    args: &Value,
    cwd: &str,
    targets: &[String],
    display: Option<&ApprovalDisplayView>,
) -> String {
    if tool_id != SHELL_EXEC_ID {
        return summary.to_string();
    }
    let Some(escalate) = args.get("escalate").and_then(Value::as_object) else {
        return summary.to_string();
    };
    let mut keys: Vec<String> = Vec::new();
    if let Some(value) = sanitize(&declared_cwd(args, cwd)) {
        keys.push(format!("cwd={value}"));
    }
    if let Some(value) = targets.first().and_then(|root| sanitize(root)) {
        keys.push(format!("root={value}"));
    }
    if let Some(value) = escalate
        .get("access")
        .and_then(Value::as_str)
        .and_then(sanitize)
    {
        keys.push(format!("access={value}"));
    }
    let command_shown = matches!(
        display,
        Some(display) if display.action == ApprovalAction::RunCommand
    );
    if !command_shown
        && let Some(value) = shell_command_text(args).and_then(|command| sanitize(&command))
    {
        keys.push(format!("cmd={value}"));
    }
    if keys.is_empty() {
        return summary.to_string();
    }
    let block = keys.join(" ");
    if summary.is_empty() {
        block
    } else {
        format!("{block} {summary}")
    }
}

/// `args.cwd` resolved against the turn cwd without touching the filesystem
/// (spec 305.1 §3.2): an absolute value stands as declared, and a missing or
/// non-string value falls back to the turn cwd.
fn declared_cwd(args: &Value, cwd: &str) -> String {
    let Some(declared) = args.get("cwd").and_then(Value::as_str) else {
        return cwd.to_owned();
    };
    let path = Path::new(declared);
    if path.is_absolute() {
        declared.to_owned()
    } else {
        Path::new(cwd).join(path).to_string_lossy().into_owned()
    }
}

/// The command text behind `cmd=`: the raw `command`, or the quoted `argv`
/// (spec 305.1 §3.2, the shape of `Launch::display_command`).
///
/// The approval repeat key reuses this text as the `shell_exec` identity
/// (spec 335 §3 C1), so a change to the quoting changes both.
pub(crate) fn shell_command_text(args: &Value) -> Option<String> {
    if let Some(command) = args.get("command").and_then(Value::as_str) {
        return Some(command.to_owned());
    }
    let argv = args.get("argv")?.as_array()?;
    let mut words = Vec::with_capacity(argv.len());
    for word in argv {
        words.push(rsia_protocol::shell_quote::quote_word(word.as_str()?));
    }
    Some(words.join(" "))
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{ApprovalAction, ApprovalDisplayView};
    use serde_json::json;

    use super::{
        FS_REASON_MAX_BYTES, sanitize_summary, with_model_note, with_shell_escalation_detail,
    };
    use crate::tools::policy::DISPLAY_MAX_BYTES;
    use crate::tools::shell::SHELL_EXEC_ID;

    const BASE: &str = "read access outside the workspace";
    const CONFIRM_BASE: &str = "shell command level=confirm ruleset=rsia.shell.risk.v4 rule_ids=shell.risk.destructive fingerprint=abc";

    fn read_display(target: &str) -> ApprovalDisplayView {
        ApprovalDisplayView {
            action: ApprovalAction::ReadFile,
            target: target.to_owned(),
        }
    }

    fn run_display(command: &str) -> ApprovalDisplayView {
        ApprovalDisplayView {
            action: ApprovalAction::RunCommand,
            target: command.to_owned(),
        }
    }

    fn detail(
        summary: &str,
        args: &serde_json::Value,
        cwd: &str,
        targets: &[&str],
        display: Option<&ApprovalDisplayView>,
    ) -> String {
        let targets: Vec<String> = targets.iter().map(|target| (*target).to_owned()).collect();
        with_shell_escalation_detail(SHELL_EXEC_ID, summary, args, cwd, &targets, display)
    }

    #[test]
    fn an_fs_reason_is_trimmed_and_appended_behind_the_fixed_prefix() {
        let note = with_model_note(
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
                with_model_note(id, BASE, &json!({"reason": "why"})),
                format!("{BASE} Model note: why"),
                "{id}"
            );
        }
    }

    #[test]
    fn a_reason_over_256_bytes_is_truncated_on_a_utf8_boundary_without_ellipsis() {
        let long = "a".repeat(300);
        let note = with_model_note("fs.read", BASE, &json!({"reason": long}));
        let suffix = note
            .strip_prefix(&format!("{BASE} Model note: "))
            .expect("the fixed prefix");
        assert_eq!(suffix.len(), FS_REASON_MAX_BYTES);
        assert!(suffix.is_ascii());

        let multibyte = "你".repeat(200);
        let note = with_model_note("fs.read", BASE, &json!({"reason": multibyte}));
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
            assert_eq!(with_model_note("fs.read", BASE, &args), BASE, "{args}");
        }
    }

    #[test]
    fn with_model_note_followed_by_sanitize_summary_strips_control_characters_and_caps_at_4096() {
        let args = json!({"reason": "line\nnext\u{7}"});
        let summary = sanitize_summary(&with_model_note("fs.read", "base", &args), &args);
        assert!(!summary.contains('\n'), "{summary}");
        assert!(!summary.contains('\u{7}'), "{summary}");
        assert!(summary.contains(" Model note: line"), "{summary}");
        assert!(summary.contains("next"), "{summary}");

        let long_base = "x".repeat(4096);
        let args = json!({"reason": "why"});
        let summary = sanitize_summary(&with_model_note("fs.read", &long_base, &args), &args);
        assert!(summary.len() <= 4096, "{}", summary.len());
    }

    #[test]
    fn whitelisted_shell_key_names_survive_sanitizing() {
        let args = json!({"action": "write", "keys": ["up", "ctrl-c"], "text": "x"});
        let summary = "shell session write session=ps-1 text=x keys=up,ctrl-c paste=false";
        assert_eq!(sanitize_summary(summary, &args), summary);
        // One value outside the whitelist brings the scrub back for the field.
        let args = json!({"action": "write", "keys": ["up", "hunter2"]});
        let summary = sanitize_summary("keys=up,hunter2", &args);
        assert!(!summary.contains("hunter2"), "{summary}");
        // Only the exact `keys` field is exempt; another sensitive key with
        // the same values is still scrubbed.
        let args = json!({"token": ["up"]});
        assert_eq!(sanitize_summary("token=up", &args), "token=[redacted]");
    }

    #[test]
    fn a_non_fs_tool_reason_is_never_appended() {
        assert_eq!(
            with_model_note("shell.exec", "base", &json!({"reason": "why"})),
            "base"
        );
        assert_eq!(
            with_model_note("mcp__x", "base", &json!({"reason": "why"})),
            "base"
        );
    }

    #[test]
    fn s_01_permission_request_reason_uses_the_same_prefix_and_cap() {
        assert_eq!(
            with_model_note(
                "permission.request",
                BASE,
                &json!({"reason": "  Need both repos.  "})
            ),
            format!("{BASE} Model note: Need both repos.")
        );
        for args in [
            json!({}),
            json!({"reason": null}),
            json!({"reason": ""}),
            json!({"reason": "   "}),
            json!({"reason": 7}),
        ] {
            assert_eq!(
                with_model_note("permission.request", BASE, &args),
                BASE,
                "{args}"
            );
        }
        let long = with_model_note(
            "permission.request",
            BASE,
            &json!({"reason": "a".repeat(300)}),
        );
        let suffix = long
            .strip_prefix(&format!("{BASE} Model note: "))
            .expect("the fixed prefix");
        assert_eq!(suffix.len(), FS_REASON_MAX_BYTES);
    }

    #[test]
    fn s_02_permission_request_summary_is_sanitized_and_capped_after_the_note() {
        let args = json!({"reason": "line\nnext\u{7}"});
        let summary = sanitize_summary(
            &with_model_note("permission.request", "2 path(s): read /a; read /b", &args),
            &args,
        );
        assert!(!summary.contains('\n'), "{summary}");
        assert!(summary.contains(" Model note: line"), "{summary}");
        let long_base = "x".repeat(4096);
        let args = json!({"reason": "why"});
        let summary = sanitize_summary(
            &with_model_note("permission.request", &long_base, &args),
            &args,
        );
        assert!(summary.len() <= 4096);
    }

    #[test]
    fn the_prefix_is_one_leading_space_and_the_byte_constant_is_256() {
        assert_eq!(FS_REASON_MAX_BYTES, 256);
        assert_eq!(
            with_model_note("fs.write", "base", &json!({"reason": "why"})),
            "base Model note: why"
        );
    }

    #[test]
    fn e01_a_confirm_card_prefixes_cwd_root_and_access_without_cmd() {
        let args = json!({
            "command": "rm -rf src",
            "escalate": {"root": "/ext", "access": "read"}
        });
        let display = run_display("rm -rf src");
        let result = detail(CONFIRM_BASE, &args, "/work", &["/ext"], Some(&display));
        assert_eq!(
            result,
            format!("cwd=/work root=/ext access=read {CONFIRM_BASE}")
        );
        assert!(!result.contains("cmd="), "{result}");
    }

    #[test]
    fn e02_an_external_path_card_adds_the_command_behind_the_shared_keys() {
        let args = json!({
            "argv": ["python3", "-c", "print(1)"],
            "escalate": {"root": "/ext", "access": "read"}
        });
        let external = read_display("/ext");
        assert_eq!(
            detail(BASE, &args, "/work", &["/ext"], Some(&external)),
            format!("cwd=/work root=/ext access=read cmd=python3 -c 'print(1)' {BASE}")
        );
        assert_eq!(
            detail(BASE, &args, "/work", &["/ext"], None),
            format!("cwd=/work root=/ext access=read cmd=python3 -c 'print(1)' {BASE}")
        );
        let confirm = detail(
            CONFIRM_BASE,
            &args,
            "/work",
            &["/ext"],
            Some(&run_display("python3 -c 'print(1)'")),
        );
        assert_eq!(
            confirm,
            format!("cwd=/work root=/ext access=read {CONFIRM_BASE}")
        );
    }

    #[test]
    fn e03_cwd_resolves_args_cwd_against_the_session_cwd_lexically() {
        let base = json!({"command": "true", "escalate": {"root": "/ext", "access": "read"}});
        let display = read_display("/ext");
        let cases = [
            (json!("sub"), "cwd=/work/sub "),
            (json!("/other"), "cwd=/other "),
            (json!("../outside"), "cwd=/work/../outside "),
            (json!(7), "cwd=/work "),
            (serde_json::Value::Null, "cwd=/work "),
        ];
        for (declared, prefix) in cases {
            let mut args = base.clone();
            args["cwd"] = declared.clone();
            let result = detail(BASE, &args, "/work", &["/ext"], Some(&display));
            assert!(result.starts_with(prefix), "{declared}: {result}");
        }
        let missing = detail(BASE, &base, "/work", &["/ext"], Some(&display));
        assert!(missing.starts_with("cwd=/work "), "{missing}");

        let mut args = base.clone();
        args["cwd"] = json!("/does/not/exist/../x");
        let result = detail(BASE, &args, "/work", &["/ext"], Some(&display));
        assert!(result.starts_with("cwd=/does/not/exist/../x "), "{result}");
    }

    #[test]
    fn e04_the_command_comes_from_command_or_quoted_argv() {
        let display = read_display("/ext");
        let cases = [
            (
                json!({"command": "cat \"/ext/a b\"", "escalate": {"root": "/ext", "access": "read"}}),
                "cmd=cat \"/ext/a b\"",
                false,
            ),
            (
                json!({"argv": ["cat", "/ext/a b"], "escalate": {"root": "/ext", "access": "read"}}),
                "cmd=cat '/ext/a b'",
                false,
            ),
            (
                json!({"argv": ["true"], "escalate": {"root": "/ext", "access": "read"}}),
                "cmd=true",
                false,
            ),
            (
                json!({"command": "echo a\necho b", "escalate": {"root": "/ext", "access": "read"}}),
                "cmd=echo a echo b",
                false,
            ),
            (
                json!({
                    "command": "echo command",
                    "argv": ["echo", "argv"],
                    "escalate": {"root": "/ext", "access": "read"}
                }),
                "cmd=echo command",
                true,
            ),
        ];
        for (args, expected, hides_argv) in cases {
            let result = detail(BASE, &args, "/work", &["/ext"], Some(&display));
            assert!(result.contains(expected), "{args}: {result}");
            if hides_argv {
                assert!(!result.contains("argv"), "{args}: {result}");
            }
        }
    }

    #[test]
    fn e05_missing_values_omit_their_keys() {
        let display = read_display("/ext");
        for args in [
            json!({"command": "true"}),
            json!({"command": "true", "escalate": null}),
            json!({"command": "true", "escalate": ["x"]}),
        ] {
            assert_eq!(
                detail(BASE, &args, "/work", &["/ext"], Some(&display)),
                BASE,
                "{args}"
            );
        }
        let cases = [
            (
                json!({"command": "true", "escalate": {}}),
                "/work",
                vec!["/ext"],
                format!("cwd=/work root=/ext cmd=true {BASE}"),
            ),
            (
                json!({"command": "true", "escalate": {"access": 7}}),
                "/work",
                vec!["/ext"],
                format!("cwd=/work root=/ext cmd=true {BASE}"),
            ),
            (
                json!({"command": "true", "escalate": {"access": "read"}}),
                "/work",
                vec![],
                format!("cwd=/work access=read cmd=true {BASE}"),
            ),
            (
                json!({"command": "true", "escalate": {"access": "read"}}),
                "",
                vec!["/ext"],
                format!("root=/ext access=read cmd=true {BASE}"),
            ),
            (
                json!({"escalate": {"root": "/ext", "access": "read"}}),
                "/work",
                vec!["/ext"],
                format!("cwd=/work root=/ext access=read {BASE}"),
            ),
            (
                json!({"argv": ["cat", 7], "escalate": {"root": "/ext", "access": "read"}}),
                "/work",
                vec!["/ext"],
                format!("cwd=/work root=/ext access=read {BASE}"),
            ),
        ];
        for (args, cwd, targets, expected) in cases {
            let result = detail(BASE, &args, cwd, &targets, Some(&display));
            assert_eq!(result, expected, "{args}");
        }
    }

    #[test]
    fn e06_other_tools_and_no_escalation_leave_the_summary_unchanged() {
        let args = json!({"command": "true", "escalate": {"root": "/ext", "access": "read"}});
        let display = read_display("/ext");
        let targets = vec!["/ext".to_owned()];
        for tool in ["fs.read", "permission.request", "mcp__x"] {
            assert_eq!(
                with_shell_escalation_detail(tool, BASE, &args, "/work", &targets, Some(&display)),
                BASE,
                "{tool}"
            );
        }
        let plain = json!({"command": "true"});
        for display in [None, Some(run_display("true")), Some(read_display("/ext"))] {
            assert_eq!(
                with_shell_escalation_detail(
                    SHELL_EXEC_ID,
                    BASE,
                    &plain,
                    "/work",
                    &targets,
                    display.as_ref()
                ),
                BASE
            );
        }
    }

    #[test]
    fn e07_each_value_is_sanitized_and_capped_before_it_is_prefixed() {
        let args = json!({
            "command": "a".repeat(600),
            "escalate": {"root": "/ext", "access": "read"}
        });
        let display = read_display("/ext");
        let result = detail(BASE, &args, "/work", &["/ext"], Some(&display));
        let prefix = "cwd=/work root=/ext access=read cmd=";
        assert!(result.starts_with(prefix), "{result}");
        let value = result
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(&format!(" {BASE}")))
            .expect("the capped command between the prefix and the base");
        assert_eq!(value.len(), DISPLAY_MAX_BYTES, "{value}");
        assert!(value.ends_with('…'), "{value}");

        let args = json!({
            "command": "true",
            "escalate": {"root": "/ext", "access": "read"}
        });
        let with_control = detail(BASE, &args, "/work", &["/ext\u{7}"], Some(&display));
        assert!(
            with_control.starts_with("cwd=/work root=/ext access=read cmd=true "),
            "{with_control}"
        );
        let newline_cwd = detail(BASE, &args, "/w\nx", &["/ext"], Some(&display));
        assert!(
            newline_cwd.starts_with("cwd=/w x root=/ext access=read cmd=true "),
            "{newline_cwd}"
        );
        for result in [&with_control, &newline_cwd] {
            assert!(!result.contains('\n'), "{result}");
            assert!(!result.contains('\u{7}'), "{result}");
        }
    }
}
