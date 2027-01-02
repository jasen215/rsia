//! The static next step attached to a tool failure (spec 211, 301, 52.12).

use rsia_protocol::ErrorCode;

/// A path or command refused for a hardline reason: no rule, session grant,
/// or operator decision can authorize it (spec 301 §3.1, spec 52.12 §2.1
/// sentence F).
pub(crate) const HARDLINE_REMEDIATION: &str = "This is never authorizable: no approval can \
unlock it, and the user must handle it outside the agent. Do not retry, and do not reach the \
same result with a different command.";

/// A write into a read-only workspace root (spec 301 §3.1).
pub(crate) const READ_ONLY_ROOT_REMEDIATION: &str = "This workspace root is read-only, and no path \
rule can widen it. Ask the user to make the root writable, or write inside a writable root.";

/// A boundary refusal that a path rule can resolve (spec 301 §3.1, spec 52.12
/// §2.1 sentence B).
pub(crate) const NEEDS_RULE_REMEDIATION: &str =
    "Ask the user to authorize this path, then retry this exact call once.";

/// A refusal that cannot be widened for this call: the sandbox is unbounded,
/// the network allowlist refused the host, or the escalate request was refused
/// (spec 52.12 §2.1 sentence C).
pub(crate) const CANNOT_WIDEN_REMEDIATION: &str = "This cannot be widened for this call. Use a \
narrower command inside what is allowed, or stop and tell the user what you need and why.";

/// A path that could not be resolved inside the roots the tool can use; also
/// the default sentence for `ErrorCode::PathEscaped` (spec 301 §3.1).
pub(crate) const UNRESOLVABLE_REMEDIATION: &str = "The path could not be resolved inside the \
roots this tool can use. If the path looks correct, report it to the user instead of retrying.";

/// The next step for a process session that needs a wider boundary: the
/// `error.remediation` of `session_posture_narrowed` and the denied-block
/// `next` of a finished session read or wait (spec 52.14 §3 rules 1 and 3,
/// D8; sentence J).
pub(crate) const SESSION_ESCALATE_REMEDIATION: &str = "To widen the sandbox, close this \
session and resend the command with shell.exec and escalate; the retry asks the user for \
approval.";

/// A policy file changed against the accepted baseline: the operator confirms
/// the new baseline or restores the file (spec 325 §3.2).
pub(crate) const POLICY_CHANGED_REMEDIATION: &str = "Ask the operator to run rsia permissions confirm to accept the changed policy files, or restore them, then retry.";

/// The policy baseline could not be checked (spec 325 §3.2).
pub(crate) const POLICY_UNAVAILABLE_REMEDIATION: &str =
    "Report the policy check failure to the operator; do not retry.";

/// The next step after a sticky shell boundary could not be read
/// (spec 52.6 §3 rule 2): the shell was terminated, and the next call starts
/// from a clean one.
pub(crate) const STICKY_SHELL_UNCERTAIN_REMEDIATION: &str =
    "Retry once; the next call starts from a clean sticky shell.";

/// The next step the model can take after this failure code.
///
/// Static by construction: the text never interpolates the failure message,
/// a detail value, a path, or a command.
pub(crate) fn remediation_for(code: ErrorCode) -> Option<&'static str> {
    match code {
        ErrorCode::Forbidden => {
            Some("Ask the user to grant the missing capability or adjust the permission preset.")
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
        ErrorCode::SessionPostureNarrowed => Some(SESSION_ESCALATE_REMEDIATION),
        ErrorCode::StickyShellUncertain => Some(STICKY_SHELL_UNCERTAIN_REMEDIATION),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        CANNOT_WIDEN_REMEDIATION, HARDLINE_REMEDIATION, NEEDS_RULE_REMEDIATION,
        READ_ONLY_ROOT_REMEDIATION, SESSION_ESCALATE_REMEDIATION, UNRESOLVABLE_REMEDIATION,
        remediation_for,
    };
    use rsia_protocol::ErrorCode;

    const MAPPED: &[ErrorCode] = &[
        ErrorCode::Forbidden,
        ErrorCode::NotFound_,
        ErrorCode::Conflict_,
        ErrorCode::BudgetExceeded,
        ErrorCode::EstopActive,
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
        ErrorCode::SessionPostureNarrowed,
        ErrorCode::StickyShellUncertain,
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
            CANNOT_WIDEN_REMEDIATION,
        ];
        for text in sentences {
            assert!(!text.is_empty());
            assert!(text.is_ascii(), "{text}");
        }
        let unique: BTreeSet<&str> = sentences.into_iter().collect();
        assert_eq!(unique.len(), 5);
        assert_eq!(
            HARDLINE_REMEDIATION,
            "This is never authorizable: no approval can unlock it, and the user must handle it outside the agent. Do not retry, and do not reach the same result with a different command."
        );
        assert_eq!(
            READ_ONLY_ROOT_REMEDIATION,
            "This workspace root is read-only, and no path rule can widen it. Ask the user to make the root writable, or write inside a writable root."
        );
        assert_eq!(
            NEEDS_RULE_REMEDIATION,
            "Ask the user to authorize this path, then retry this exact call once."
        );
        assert_eq!(
            CANNOT_WIDEN_REMEDIATION,
            "This cannot be widened for this call. Use a narrower command inside what is allowed, or stop and tell the user what you need and why."
        );
        assert_eq!(
            UNRESOLVABLE_REMEDIATION,
            "The path could not be resolved inside the roots this tool can use. If the path looks correct, report it to the user instead of retrying."
        );
    }

    #[test]
    fn no_override_sentence_names_a_setting_lever() {
        const SETTING_LEVERS: [&str; 4] = [
            "rsia permissions add",
            "approval settings",
            "shell policy",
            "permission.request",
        ];
        for text in [
            UNRESOLVABLE_REMEDIATION,
            HARDLINE_REMEDIATION,
            READ_ONLY_ROOT_REMEDIATION,
            NEEDS_RULE_REMEDIATION,
            CANNOT_WIDEN_REMEDIATION,
        ] {
            assert!(!text.contains("shell"), "{text}");
            for lever in SETTING_LEVERS {
                assert!(!text.contains(lever), "{lever} leaked into {text}");
            }
        }
    }

    #[test]
    fn no_override_sentence_teaches_a_retry_or_a_widening_route() {
        for text in [
            UNRESOLVABLE_REMEDIATION,
            READ_ONLY_ROOT_REMEDIATION,
            HARDLINE_REMEDIATION,
            CANNOT_WIDEN_REMEDIATION,
        ] {
            for forbidden in [
                "escalate",
                "permission.request",
                "resend this exact command",
                "retry this exact call",
            ] {
                assert!(!text.contains(forbidden), "{forbidden} leaked into {text}");
            }
        }
    }

    #[test]
    fn hardline_remediation_is_the_neutral_never_authorizable_sentence() {
        for anchor in [
            "no approval can unlock",
            "outside the agent",
            "different command",
        ] {
            assert!(HARDLINE_REMEDIATION.contains(anchor), "{anchor}");
        }
        for forbidden in [
            "escalate",
            "permission.request",
            "resend this exact command",
            "retry this exact call",
        ] {
            assert!(!HARDLINE_REMEDIATION.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn needs_rule_remediation_asks_for_path_authorization_without_cli_shape() {
        assert_eq!(
            NEEDS_RULE_REMEDIATION
                .matches("retry this exact call")
                .count(),
            1
        );
        for forbidden in [
            "rsia permissions add",
            "--allow-path",
            "escalate",
            "permission.request",
            "resend this exact command",
        ] {
            assert!(!NEEDS_RULE_REMEDIATION.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn session_escalate_remediation_names_close_resend_with_escalate_and_approval() {
        assert_eq!(
            remediation_for(ErrorCode::SessionPostureNarrowed),
            Some(SESSION_ESCALATE_REMEDIATION)
        );
        assert_eq!(
            SESSION_ESCALATE_REMEDIATION,
            "To widen the sandbox, close this session and resend the command with shell.exec and escalate; the retry asks the user for approval."
        );
        for anchor in [
            "close this session",
            "shell.exec and escalate",
            "the retry asks the user for approval",
        ] {
            assert!(SESSION_ESCALATE_REMEDIATION.contains(anchor), "{anchor}");
        }
    }

    #[test]
    fn cannot_widen_remediation_is_the_narrower_command_sentence() {
        for anchor in ["cannot be widened", "narrower command"] {
            assert!(CANNOT_WIDEN_REMEDIATION.contains(anchor), "{anchor}");
        }
        for forbidden in [
            "escalate",
            "permission.request",
            "resend this exact command",
            "retry this exact call",
        ] {
            assert!(!CANNOT_WIDEN_REMEDIATION.contains(forbidden), "{forbidden}");
        }
        assert!(CANNOT_WIDEN_REMEDIATION.split_whitespace().count() <= 40);
    }

    #[test]
    fn approval_denied_has_no_default_remediation() {
        assert_eq!(remediation_for(ErrorCode::ApprovalDenied), None);
        assert_eq!(
            remediation_for(ErrorCode::Forbidden),
            Some("Ask the user to grant the missing capability or adjust the permission preset.")
        );
        assert_eq!(
            remediation_for(ErrorCode::CommandBlocked),
            Some("Use an allowed command, or ask the user to change the shell policy.")
        );
        assert_eq!(
            remediation_for(ErrorCode::InvalidParams),
            Some("Fix the arguments to match the tool schema, then retry.")
        );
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
