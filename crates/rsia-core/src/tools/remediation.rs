//! The static next step attached to a tool failure (spec 211).

use rsia_protocol::ErrorCode;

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
        ErrorCode::PathEscaped => Some("Use a path inside the workspace roots."),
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

    use super::remediation_for;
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
