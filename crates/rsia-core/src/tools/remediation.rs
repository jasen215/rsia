//! The static next step attached to a tool failure (spec 211, 301).

use rsia_protocol::ErrorCode;

/// A path refused for a hardline reason: no rule, session grant, or operator
/// decision can authorize it (spec 301 §3.1).
pub(crate) const HARDLINE_REMEDIATION: &str =
    "This path is never authorizable. Do not retry, and do not ask the user for access.";

/// A write into a read-only workspace root (spec 301 §3.1).
pub(crate) const READ_ONLY_ROOT_REMEDIATION: &str = "This workspace root is read-only, and no path \
rule can widen it. Ask the user to make the root writable, or write inside a writable root.";

/// A boundary refusal that a path rule can resolve (spec 301 §3.1).
pub(crate) const NEEDS_RULE_REMEDIATION: &str = "Ask the user to add a path rule: rsia permissions \
add --allow-path <dir> (add --write for writes).";

/// A path that could not be resolved inside the roots the tool can use; also
/// the default sentence for `ErrorCode::PathEscaped` (spec 301 §3.1).
pub(crate) const UNRESOLVABLE_REMEDIATION: &str = "The path could not be resolved inside the \
roots this tool can use. If the path looks correct, report it to the user instead of retrying.";

/// The next step the model can take after this failure code.
///
/// Static by construction: the text never interpolates the failure message,
/// a detail value, a path, or a command.
pub(crate) fn remediation_for(code: ErrorCode) -> Option<&'static str> {
    match code {
        ErrorCode::Forbidden => {
            Some("Ask the user to grant the missing capability or adjust the permission preset.")
        }
        ErrorCode::ApprovalDenied => {
            Some("Ask the user to approve this call, or change the approval settings.")
        }
        ErrorCode::SandboxUnavailable => Some(
            "Do not retry this tool. Tell the user the sandbox is unavailable and to run `rsia doctor`.",
        ),
        ErrorCode::SandboxViolation => {
            Some("Stop this action. Tell the user the sandbox blocked it.")
        }
        ErrorCode::PathEscaped => Some(UNRESOLVABLE_REMEDIATION),
        ErrorCode::FileNotRead => Some("Read the file first, then write it."),
        ErrorCode::StaleRead => Some("Read the file again before writing."),
        ErrorCode::CommandBlocked => {
            Some("Use an allowed command, or ask the user to change the shell policy.")
        }
        ErrorCode::ToolTimeout => Some("Retry with a smaller input or a longer timeout."),
        ErrorCode::BudgetExceeded => Some(
            "Stop expanding the task; summarize progress and ask the user whether to continue.",
        ),
        ErrorCode::EstopActive => Some("Stop. Tell the user the emergency stop is active."),
        ErrorCode::InvalidParams => Some("Fix the arguments to match the tool schema, then retry."),
        ErrorCode::NotFound_ => Some("Check that the referenced tool, id, or path exists."),
        ErrorCode::Conflict_ => Some("Re-read the current state, then retry."),
        ErrorCode::WorkspaceBusy => {
            Some("Wait for the other turn to finish, or ask the user to retry.")
        }
        ErrorCode::StorageFull => {
            Some("Stop writing. Tell the user the disk is full and to free space.")
        }
        ErrorCode::IndexRebuilding => Some("Retry shortly; the index is rebuilding."),
        ErrorCode::TodoRejected => Some("Fix the todo list and retry."),
        ErrorCode::CronInvalidRule => Some("Fix the cron rule and retry."),
        ErrorCode::CronTimeout => Some("Retry later, or reduce what the job does in one run."),
        ErrorCode::ToolFailed => {
            Some("Retry once; if it fails again, report the error to the user.")
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        HARDLINE_REMEDIATION, NEEDS_RULE_REMEDIATION, READ_ONLY_ROOT_REMEDIATION,
        UNRESOLVABLE_REMEDIATION, remediation_for,
    };
    use rsia_protocol::ErrorCode;

    const MAPPED: &[ErrorCode] = &[
        ErrorCode::Forbidden,
        ErrorCode::NotFound_,
        ErrorCode::Conflict_,
        ErrorCode::BudgetExceeded,
        ErrorCode::EstopActive,
        ErrorCode::ApprovalDenied,
        ErrorCode::SandboxUnavailable,
        ErrorCode::SandboxViolation,
        ErrorCode::CommandBlocked,
        ErrorCode::FileNotRead,
        ErrorCode::StaleRead,
        ErrorCode::WorkspaceBusy,
        ErrorCode::PathEscaped,
        ErrorCode::ToolTimeout,
        ErrorCode::ToolFailed,
        ErrorCode::StorageFull,
        ErrorCode::TodoRejected,
        ErrorCode::InvalidParams,
        ErrorCode::IndexRebuilding,
        ErrorCode::CronInvalidRule,
        ErrorCode::CronTimeout,
    ];

    #[test]
    fn every_catalog_code_is_classified_by_the_table() {
        let mapped: BTreeSet<ErrorCode> = ErrorCode::ALL
            .iter()
            .copied()
            .filter(|code| remediation_for(*code).is_some())
            .collect();
        let expected: BTreeSet<ErrorCode> = MAPPED.iter().copied().collect();
        assert_eq!(mapped, expected);
    }

    #[test]
    fn every_mapped_text_is_non_empty_ascii_and_unique() {
        let mut seen = BTreeSet::new();
        for code in MAPPED {
            let text = remediation_for(*code).expect("mapped code");
            assert!(!text.is_empty(), "{code}");
            assert!(text.is_ascii(), "{code}: {text}");
            assert!(seen.insert(text), "duplicate text for {code}: {text}");
        }
    }

    #[test]
    fn path_escaped_default_sentence_is_the_unresolvable_text() {
        assert_eq!(
            remediation_for(ErrorCode::PathEscaped),
            Some(UNRESOLVABLE_REMEDIATION)
        );
        assert_eq!(
            UNRESOLVABLE_REMEDIATION,
            "The path could not be resolved inside the roots this tool can use. If the path looks correct, report it to the user instead of retrying."
        );
    }

    #[test]
    fn the_override_sentences_are_non_empty_ascii_and_pairwise_distinct() {
        let sentences = [
            UNRESOLVABLE_REMEDIATION,
            HARDLINE_REMEDIATION,
            READ_ONLY_ROOT_REMEDIATION,
            NEEDS_RULE_REMEDIATION,
        ];
        for text in sentences {
            assert!(!text.is_empty());
            assert!(text.is_ascii(), "{text}");
        }
        let unique: BTreeSet<&str> = sentences.into_iter().collect();
        assert_eq!(unique.len(), 4);
        assert_eq!(
            HARDLINE_REMEDIATION,
            "This path is never authorizable. Do not retry, and do not ask the user for access."
        );
        assert_eq!(
            READ_ONLY_ROOT_REMEDIATION,
            "This workspace root is read-only, and no path rule can widen it. Ask the user to make the root writable, or write inside a writable root."
        );
        assert_eq!(
            NEEDS_RULE_REMEDIATION,
            "Ask the user to add a path rule: rsia permissions add --allow-path <dir> (add --write for writes)."
        );
    }

    #[test]
    fn needs_rule_names_only_the_allow_path_cli_shape() {
        assert!(NEEDS_RULE_REMEDIATION.contains("rsia permissions add --allow-path <dir>"));
        assert!(NEEDS_RULE_REMEDIATION.contains("--write"));
        assert!(!NEEDS_RULE_REMEDIATION.contains("--read"));
        for text in [
            UNRESOLVABLE_REMEDIATION,
            HARDLINE_REMEDIATION,
            READ_ONLY_ROOT_REMEDIATION,
            NEEDS_RULE_REMEDIATION,
        ] {
            assert!(!text.contains("shell"), "{text}");
        }
    }

    #[test]
    fn remediation_is_independent_of_the_class_retry_policy() {
        // `retryable()` is the client's retry policy, not the model's next
        // action. These two codes intentionally diverge from it.
        assert!(ErrorCode::StorageFull.retryable());
        assert_eq!(
            remediation_for(ErrorCode::StorageFull),
            Some("Stop writing. Tell the user the disk is full and to free space.")
        );
        assert!(!ErrorCode::ToolFailed.retryable());
        assert_eq!(
            remediation_for(ErrorCode::ToolFailed),
            Some("Retry once; if it fails again, report the error to the user.")
        );
    }
}
