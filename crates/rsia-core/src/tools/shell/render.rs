//! The model-visible text of one executed shell call (spec 46.2 §4).

use super::capture::{STDERR_HEADER, STDOUT_HEADER};
use super::session::SessionStatus;
use super::session::render::running_line;
use super::tool::ShellOutcome;

/// The placeholder shown when the command produced no output (spec 46.2 §4).
pub const NO_OUTPUT_PLACEHOLDER: &str = "(no output)";
/// The fixed status line for a command stopped by its deadline (spec 46.2 §4).
pub const TIMED_OUT_STATUS_LINE: &str = "Command timed out and was terminated.";
/// The fixed prefix of the non-zero exit status line (spec 46.2 §4).
pub const EXIT_CODE_PREFIX: &str = "Exit code: ";
/// The fixed prefix of the proxy denial host list line (spec 46.2 §4).
pub const DENIED_HOSTS_PREFIX: &str = "Denied hosts: ";

/// Renders the model-visible text of one executed call (spec 46.2 §4,
/// spec 52.11 §3 rule 5).
///
/// The text is the processed output, then the `(no output)` placeholder when
/// the command produced nothing, then the 52.11 guidance when supplied, then
/// the fixed status lines in one order: denied block, timeout, non-zero exit,
/// spill (52.3 slot), session (52.1 slot). Structured fields never appear;
/// callers do not parse this string.
#[must_use]
pub fn render_model_visible(outcome: &ShellOutcome, guidance: Option<&'static str>) -> String {
    let mut blocks: Vec<String> = Vec::new();
    if let Some(guidance) = guidance {
        blocks.push(guidance.to_owned());
    }
    if let Some(denial) = &outcome.denial {
        blocks.push(denial.clone());
    }
    if !outcome.denied_hosts.is_empty() {
        let mut line = String::from(DENIED_HOSTS_PREFIX);
        line.push_str(&outcome.denied_hosts.join(", "));
        blocks.push(line);
    }
    if outcome.timed_out {
        blocks.push(TIMED_OUT_STATUS_LINE.to_owned());
    }
    // A handed-off session is still running: `exit_code = -1` is the
    // "no exit yet" sentinel (spec 52.1 §3 rule 14), not a status line.
    let running_session = outcome
        .session
        .as_ref()
        .is_some_and(|handle| matches!(handle.status, SessionStatus::Running));
    if outcome.exit_code != 0 && !running_session {
        let mut line = String::from(EXIT_CODE_PREFIX);
        line.push_str(&outcome.exit_code.to_string());
        blocks.push(line);
    }
    // The 52.3 spill line and then the 52.1 session handoff line join here,
    // after the exit code line, in that order (spec 46.2 §4).
    if let Some(spill) = &outcome.output_spill {
        blocks.push(super::spill::status_line(&spill.path));
    }
    if running_session && let Some(handle) = &outcome.session {
        blocks.push(running_line(&handle.id));
    }

    let has_output = !has_no_command_output(&outcome.output);
    let mut text = String::new();
    if has_output {
        text.push_str(&outcome.output);
    } else {
        text.push_str(NO_OUTPUT_PLACEHOLDER);
    }
    if !blocks.is_empty() {
        if !has_output || !outcome.output.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&blocks.join("\n"));
    }
    text
}

/// Whether the processed text carries no command bytes (spec 46.2 §4).
///
/// The merged capture always frames the two streams with their headers, so an
/// empty command yields the framing alone; the model still sees no output.
fn has_no_command_output(text: &str) -> bool {
    text.is_empty() || text == format!("{STDOUT_HEADER}{STDERR_HEADER}")
}
