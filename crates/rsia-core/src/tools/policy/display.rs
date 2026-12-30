//! Approval display derivation (spec 45.4 §3).
//!
//! The display is derived once, at the gate, from facts already frozen before
//! the prompt: the tool id, the hook's `command_display`, and the classified
//! paths. It never reads tool arguments, so a missing source simply omits the
//! display instead of expanding parameters speculatively.

use rsia_extension::ToolSpec;
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_protocol::{ApprovalAction, ApprovalDisplayView};

use crate::permissions::{ClassifiedPath, PathAccess, PermissionMatcher};
use crate::tools::fs::{FS_EDIT_ID, FS_LIST_ID, FS_READ_ID, FS_WRITE_ID};
use crate::tools::output::{default_policy, redact};
use crate::tools::permission_request::PERMISSION_REQUEST_ID;
use crate::tools::shell::SHELL_EXEC_ID;

use super::{Access, ApprovalContext, ApprovalNeed};

/// The byte ceiling for a display target (spec 45.4 §3).
pub const DISPLAY_MAX_BYTES: usize = 512;

/// The single character appended when a target is truncated.
const ELLIPSIS: char = '…';

/// Builds the display view for an approval, or `None` when the frozen facts do
/// not name a usable target (spec 45.4 §3).
#[must_use]
pub fn build_display(
    spec: &ToolSpec,
    verdict: &ApprovalContext,
    paths: &[ClassifiedPath],
) -> Option<ApprovalDisplayView> {
    let (action, raw): (ApprovalAction, String) = match spec.id.as_str() {
        FS_READ_ID | FS_LIST_ID => (
            ApprovalAction::ReadFile,
            path_with(paths, Access::Read)?.to_owned(),
        ),
        FS_WRITE_ID | FS_EDIT_ID => (
            ApprovalAction::WriteFile,
            path_with(paths, Access::Write)?.to_owned(),
        ),
        SHELL_EXEC_ID => {
            let (action, target) = escalation_display(verdict, paths).unwrap_or((
                ApprovalAction::RunCommand,
                verdict.command_display.as_deref()?,
            ));
            (action, target.to_owned())
        }
        PERMISSION_REQUEST_ID => permission_request_display(verdict)?,
        _ => (ApprovalAction::CallTool, spec.id.as_str().to_owned()),
    };
    let target = sanitize(&raw)?;
    Some(ApprovalDisplayView { action, target })
}

/// The card for a `permission.request` (spec 305 §3.2.8).
///
/// The action is a write when any entry asks for write, otherwise a read. The
/// single entry shows its stored root; several entries show a count and the
/// first root, never the whole list (that lives in `suggestions` and
/// `summary`).
fn permission_request_display(verdict: &ApprovalContext) -> Option<(ApprovalAction, String)> {
    let suggestions = &verdict.meta.suggestions;
    let first = suggestions.first()?;
    let write = suggestions.iter().any(|suggestion| {
        matches!(
            &suggestion.matcher,
            PermissionMatcher::Path {
                access: PathAccess::Write,
                ..
            }
        )
    });
    let PermissionMatcher::Path {
        path: first_path, ..
    } = &first.matcher
    else {
        return None;
    };
    let action = if write {
        ApprovalAction::WriteFile
    } else {
        ApprovalAction::ReadFile
    };
    let first = first_path.display();
    let target = if suggestions.len() == 1 {
        first.to_string()
    } else {
        format!("{} paths (first: {first})", suggestions.len())
    };
    Some((action, target))
}

/// The card for a model-declared escalation root (spec 45.7 §3.1).
///
/// A declared root is shown as the file action it asks for only when the hook
/// itself needs no approval: the root is then the whole reason for the prompt.
/// A `Confirm` verdict keeps `run_command`, because the command, not the root,
/// is what the approver is judging.
fn escalation_display<'a>(
    verdict: &ApprovalContext,
    paths: &'a [ClassifiedPath],
) -> Option<(ApprovalAction, &'a str)> {
    if verdict.need != ApprovalNeed::NotRequired {
        return None;
    }
    let path = paths.iter().find(|path| path.check.escalated)?;
    Some((
        match path.check.access {
            Access::Read => ApprovalAction::ReadFile,
            Access::Write => ApprovalAction::WriteFile,
        },
        path.canonical.to_str()?,
    ))
}

/// The canonical text of the first path checked for `access`.
fn path_with(paths: &[ClassifiedPath], access: Access) -> Option<&str> {
    paths
        .iter()
        .find(|path| path.check.access == access)
        .and_then(|path| path.canonical.to_str())
}

/// Redacts once, folds control characters, and caps the target.
///
/// Order matters: the single redaction pass sees the raw text, so a secret
/// split by a newline or an escape is still replaced before the characters
/// that split it are normalised away.
pub(crate) fn sanitize(raw: &str) -> Option<String> {
    let policy = default_policy(SourceKind::Terminal, RedactionMode::Sentinel);
    let redacted = redact(raw, &policy).ok()?.text;
    let folded: String = redacted
        .chars()
        .filter_map(|c| match c {
            '\n' | '\r' | '\t' => Some(' '),
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect();
    let trimmed = folded.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(truncate(trimmed))
}

/// Caps `text` at [`DISPLAY_MAX_BYTES`] on a UTF-8 boundary with `…`.
pub(crate) fn truncate(text: &str) -> String {
    if text.len() <= DISPLAY_MAX_BYTES {
        return text.to_owned();
    }
    let mut budget = DISPLAY_MAX_BYTES - ELLIPSIS.len_utf8();
    while !text.is_char_boundary(budget) {
        budget -= 1;
    }
    let mut capped = text[..budget].to_owned();
    capped.push(ELLIPSIS);
    capped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_caps_at_512_bytes_on_a_utf8_boundary_with_ellipsis() {
        let exact = "a".repeat(DISPLAY_MAX_BYTES);
        assert_eq!(truncate(&exact), exact);

        let long = "b".repeat(DISPLAY_MAX_BYTES + 7);
        let capped = truncate(&long);
        assert_eq!(capped.len(), DISPLAY_MAX_BYTES);
        assert_eq!(
            capped,
            format!("{}…", "b".repeat(DISPLAY_MAX_BYTES - ELLIPSIS.len_utf8()))
        );

        let prefix = "a".repeat(DISPLAY_MAX_BYTES - ELLIPSIS.len_utf8() - 1);
        let straddling = format!("{prefix}é{}", "b".repeat(20));
        let capped = truncate(&straddling);
        assert_eq!(capped, format!("{prefix}…"));
        assert!(capped.len() <= DISPLAY_MAX_BYTES);
    }

    #[test]
    fn sanitize_folds_line_breaks_and_tabs_and_drops_other_controls() {
        assert_eq!(sanitize("a\nb\rc\td"), Some("a b c d".to_string()));
        assert_eq!(sanitize("\u{7}keep\u{1}"), Some("keep".to_string()));
        assert_eq!(sanitize("  two  spaces  "), Some("two  spaces".to_string()));
    }

    #[test]
    fn sanitize_treats_blank_and_control_only_text_as_none() {
        assert_eq!(sanitize(""), None);
        assert_eq!(sanitize(" \t\n"), None);
        assert_eq!(sanitize("\u{1}\u{2}"), None);
    }

    #[test]
    fn sanitize_redacts_a_secret_before_truncating() {
        let secret = "sk-abcdefghijklmnopqrstuvwxyz";
        let sanitized = sanitize(&format!("do not use {secret} here")).expect("text survives");
        assert!(!sanitized.contains(secret), "secret leaked: {sanitized}");
        assert!(!sanitized.contains("\n"));
        assert!(sanitized.len() <= DISPLAY_MAX_BYTES);

        let long = sanitize(&"x".repeat(DISPLAY_MAX_BYTES + 40)).expect("text survives");
        assert_eq!(long.len(), DISPLAY_MAX_BYTES);
        assert!(long.ends_with(ELLIPSIS));
    }
}
