//! Model-visible text of `shell.session` results (spec 52.1 D6).
//!
//! The text is plain: fixed status lines and the processed output window.
//! No JSON envelope reaches the model, and callers never parse this string.

use crate::process::lifecycle::GroupKill;
use crate::tools::shell::render::{EXIT_CODE_PREFIX, NO_OUTPUT_PLACEHOLDER};

use super::types::{
    OutputSlice, SessionHandle, SessionOutcome, SessionStatus, SessionSummary, TerminationReason,
};

/// The fixed prefix of the running status line (spec 52.1 §3 rule 7).
pub const SESSION_RUNNING_LINE_PREFIX: &str = "Session ";
/// The fixed rest of the running status line (spec 52.1 §3 rule 7).
pub const SESSION_RUNNING_LINE_REST: &str =
    " is running. Do not poll it, and do not start another command for the same result.";
/// The fixed infix of the terminated status line.
pub const TERMINATED_LINE_INFIX: &str = " was terminated: ";
/// The fixed prefix of the wait status line.
pub const WAIT_RETURNED_PREFIX: &str = "Wait returned: ";
/// The fixed infix between the stop token and the waited duration.
pub const WAIT_AFTER_INFIX: &str = " after ";
/// The fixed prefix of the process group line.
pub const PROCESS_GROUP_PREFIX: &str = "Process group: ";
/// The fixed residency text shared by the resident status line and a `list`
/// row (spec 52.7 §3 rules 1 and 9).
pub const RESIDENT_UNTIL_SUFFIX: &str = " resident until ";
/// The fixed prefix of the list header line.
pub const SESSIONS_HEADER_PREFIX: &str = "Sessions: ";
/// The fixed suffix of the list header line.
pub const SESSIONS_HEADER_SUFFIX: &str = " active";
/// The fixed prefix of the `handoff` result line (spec 52.9 §3 rule 9).
pub const SESSION_HANDOFF_LINE_PREFIX: &str = "Handed off session ";
/// The fixed rest of the `handoff` result line (spec 52.9 §3 rule 9).
pub const SESSION_HANDOFF_LINE_REST: &str = " to your parent agent. Your parent now owns it and will receive its completion; you can no longer use it. Mention the handoff in your final answer.";

/// Renders the model-visible text of one `shell.session` result (spec 52.1 D6,
/// spec 52.14 §3 rule 3).
///
/// `denial` is the one-line denied block of a finished `read` or `wait`
/// (spec 52.14 D9); it is appended after the output body and the status lines.
#[must_use]
pub fn render_session_outcome(outcome: &SessionOutcome, denial: Option<&str>) -> String {
    let mut blocks: Vec<String> = Vec::new();
    match outcome {
        SessionOutcome::Read { handle, slice } => {
            blocks.push(output_body(slice));
            push_handle_status(&mut blocks, handle);
        }
        SessionOutcome::Write {
            handle,
            written_bytes,
        } => {
            blocks.push(format!("Wrote {written_bytes} bytes."));
            push_handle_status(&mut blocks, handle);
        }
        SessionOutcome::Wait {
            handle,
            slice,
            waited_ms,
            stop,
        } => {
            blocks.push(output_body(slice));
            blocks.push(format!(
                "{WAIT_RETURNED_PREFIX}{}{WAIT_AFTER_INFIX}{waited_ms} ms",
                stop.as_str()
            ));
            push_handle_status(&mut blocks, handle);
        }
        SessionOutcome::Kill { handle, group_kill } => {
            push_handle_status(&mut blocks, handle);
            push_group_kill(&mut blocks, *group_kill);
        }
        SessionOutcome::Close {
            session_id,
            group_kill,
        } => {
            blocks.push(format!("Session {session_id} closed."));
            push_group_kill(&mut blocks, *group_kill);
        }
        SessionOutcome::Reside {
            handle,
            expires_at_ms,
        } => {
            blocks.push(resident_line(&handle.id, *expires_at_ms));
            push_handle_status(&mut blocks, handle);
        }
        SessionOutcome::List {
            sessions,
            active,
            limit,
        } => {
            blocks.push(format!(
                "{SESSIONS_HEADER_PREFIX}{active}/{limit}{SESSIONS_HEADER_SUFFIX}"
            ));
            for summary in sessions {
                blocks.push(list_row(summary));
            }
        }
        SessionOutcome::Handoff { session_id } => {
            blocks.push(format!(
                "{SESSION_HANDOFF_LINE_PREFIX}{session_id}{SESSION_HANDOFF_LINE_REST}"
            ));
        }
    }
    if let Some(denial) = denial {
        blocks.push(denial.to_owned());
    }
    if blocks.is_empty() {
        return NO_OUTPUT_PLACEHOLDER.to_owned();
    }
    blocks.join("\n")
}

/// The fixed resident status line for `id` (spec 52.7 §3 rule 1).
#[must_use]
pub fn resident_line(id: &str, expires_at_ms: u64) -> String {
    format!("{SESSION_RUNNING_LINE_PREFIX}{id} is{RESIDENT_UNTIL_SUFFIX}{expires_at_ms}.")
}

/// The fixed running status line for `id` (spec 52.1 §3 rule 7).
#[must_use]
pub fn running_line(id: &str) -> String {
    format!("{SESSION_RUNNING_LINE_PREFIX}{id}{SESSION_RUNNING_LINE_REST}")
}

/// The output body of a read or wait result.
fn output_body(slice: &OutputSlice) -> String {
    if slice.output.is_empty() {
        NO_OUTPUT_PLACEHOLDER.to_owned()
    } else {
        slice.output.clone()
    }
}

/// Appends the handle's fixed status line when its status has one.
fn push_handle_status(blocks: &mut Vec<String>, handle: &SessionHandle) {
    match &handle.status {
        SessionStatus::Running => blocks.push(running_line(&handle.id)),
        SessionStatus::Exited { exit_code } if *exit_code != 0 => {
            blocks.push(format!("{EXIT_CODE_PREFIX}{exit_code}"));
        }
        SessionStatus::Exited { .. } => {}
        SessionStatus::Terminated { reason } => blocks.push(terminated_line(&handle.id, *reason)),
    }
}

/// The fixed terminated status line for `id` and `reason`.
fn terminated_line(id: &str, reason: TerminationReason) -> String {
    format!(
        "{SESSION_RUNNING_LINE_PREFIX}{id}{TERMINATED_LINE_INFIX}{}.",
        reason.as_str()
    )
}

/// Appends the process group line when a termination was attempted.
fn push_group_kill(blocks: &mut Vec<String>, group_kill: Option<GroupKill>) {
    if let Some(group_kill) = group_kill {
        blocks.push(format!("{PROCESS_GROUP_PREFIX}{}", group_kill.as_str()));
    }
}

/// One row of the `list` output.
fn list_row(summary: &SessionSummary) -> String {
    let base = format!(
        "{} {} {}",
        summary.id,
        status_token(&summary.status),
        summary.command_summary
    );
    match (summary.resident, summary.expires_at_ms) {
        (true, Some(expires_at_ms)) => {
            format!("{base}{RESIDENT_UNTIL_SUFFIX}{expires_at_ms}")
        }
        _ => base,
    }
}

/// The status token a `list` row shows (shared with the completion notice,
/// spec 52.7 §3 rule 3).
pub(crate) fn status_token(status: &SessionStatus) -> String {
    match status {
        SessionStatus::Running => "running".to_owned(),
        SessionStatus::Exited { exit_code } => format!("exited:{exit_code}"),
        SessionStatus::Terminated { reason } => format!("terminated:{}", reason.as_str()),
    }
}
