//! Cron shell command validation, output rendering, and archive layout
//! (spec 130.1 §4.2).
//!
//! Every renderer works on bytes: a command may print invalid UTF-8, and the
//! archive must keep what the process wrote. Only the delivered text goes
//! through a lossy conversion, and only the delivered text is truncated.

use rsia_protocol::CronShellOutputFormat;

pub use super::SHELL_ARCHIVE_MAX_BYTES;

/// The smallest accepted command, after trimming.
pub const SHELL_MIN_COMMAND_BYTES: usize = 1;
/// The largest accepted command, in bytes.
pub const SHELL_MAX_COMMAND_BYTES: usize = 8_192;
/// The smallest accepted per-job timeout.
pub const SHELL_MIN_TIMEOUT_SECONDS: u32 = 30;
/// The largest accepted per-job timeout.
pub const SHELL_MAX_TIMEOUT_SECONDS: u32 = 3_600;
/// The timeout a payload uses when it names none.
pub const SHELL_DEFAULT_TIMEOUT_SECONDS: u32 = 300;
/// The delivery cap a deployment uses when it configures none.
pub const SHELL_DEFAULT_MAX_OUTPUT_BYTES: usize = 65_536;
/// The archive header and truncation marker the delivery appends.
pub const DELIVERY_TRUNCATED_MARKER: &str = "\n[truncated]";

/// Validate a shell command: non-blank and at most 8192 bytes.
///
/// The returned slice is the trimmed command, which is what the executor
/// passes to `sh -c`.
///
/// # Errors
///
/// Returns the field name and reason when the command is empty or too long.
pub fn validate_command(command: &str) -> Result<&str, (&'static str, String)> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err(("shell_command", "the command must not be empty".to_owned()));
    }
    if trimmed.len() > SHELL_MAX_COMMAND_BYTES {
        return Err((
            "shell_command",
            format!("the command must be at most {SHELL_MAX_COMMAND_BYTES} bytes"),
        ));
    }
    Ok(trimmed)
}

/// Validate a per-job timeout.
///
/// # Errors
///
/// Returns the field name and reason outside `30..=3600`.
pub fn validate_timeout_seconds(seconds: u32) -> Result<(), (&'static str, String)> {
    if !(SHELL_MIN_TIMEOUT_SECONDS..=SHELL_MAX_TIMEOUT_SECONDS).contains(&seconds) {
        return Err((
            "timeout_seconds",
            format!(
                "timeout_seconds must be between {SHELL_MIN_TIMEOUT_SECONDS} and \
                 {SHELL_MAX_TIMEOUT_SECONDS}, got {seconds}"
            ),
        ));
    }
    Ok(())
}

/// Render the wrapped form: `status`, then the two labelled streams.
#[must_use]
pub fn render_wrapped(status: i32, stdout: &[u8], stderr: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(stdout.len() + stderr.len() + 64);
    out.extend_from_slice(b"status=");
    out.extend_from_slice(status.to_string().as_bytes());
    out.extend_from_slice(b"\nstdout:\n");
    out.extend_from_slice(trim_stream(stdout));
    out.extend_from_slice(b"\nstderr:\n");
    out.extend_from_slice(trim_stream(stderr));
    out
}

/// Render the raw form: a zero exit prints stdout alone; anything else wraps.
#[must_use]
pub fn render_raw(status: i32, stdout: &[u8], stderr: &[u8]) -> Vec<u8> {
    if status == 0 {
        stdout.to_vec()
    } else {
        render_wrapped(status, stdout, stderr)
    }
}

/// Render a failure that never reached the process.
///
/// A raw job gets the bare code; a wrapped job gets the same code as the
/// stderr of a `status=-1` frame, so both formats stay machine-readable.
#[must_use]
pub fn render_failure(code: &str, format: CronShellOutputFormat) -> Vec<u8> {
    match format {
        CronShellOutputFormat::Raw => code.as_bytes().to_vec(),
        CronShellOutputFormat::Wrapped => render_wrapped(-1, b"", code.as_bytes()),
    }
}

/// The backend facts an archive header records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellArchiveFacts {
    /// The backend name.
    pub backend: &'static str,
    /// The isolation label.
    pub isolation: &'static str,
    /// Whether a process started.
    pub started: bool,
    /// The termination observation.
    pub group_kill: &'static str,
}

/// Render the full archive: the wrapped layout plus the header facts.
#[must_use]
pub fn render_archive(
    status: i32,
    timed_out: bool,
    truncated: bool,
    facts: ShellArchiveFacts,
    stdout: &[u8],
    stderr: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(stdout.len() + stderr.len() + 192);
    out.extend_from_slice(b"status=");
    out.extend_from_slice(status.to_string().as_bytes());
    out.extend_from_slice(b"\ntimed_out=");
    out.extend_from_slice(if timed_out { b"true" } else { b"false" });
    out.extend_from_slice(b"\ntruncated=");
    out.extend_from_slice(if truncated { b"true" } else { b"false" });
    out.extend_from_slice(b"\nbackend=");
    out.extend_from_slice(facts.backend.as_bytes());
    out.extend_from_slice(b"\nisolation=");
    out.extend_from_slice(facts.isolation.as_bytes());
    out.extend_from_slice(b"\nstarted=");
    out.extend_from_slice(if facts.started { b"true" } else { b"false" });
    out.extend_from_slice(b"\ngroup_kill=");
    out.extend_from_slice(facts.group_kill.as_bytes());
    out.extend_from_slice(b"\nstdout:\n");
    out.extend_from_slice(trim_stream(stdout));
    out.extend_from_slice(b"\nstderr:\n");
    out.extend_from_slice(trim_stream(stderr));
    out
}

/// Whether both streams are exactly empty, so the delivery is `skipped`.
#[must_use]
pub fn is_silent(stdout: &[u8], stderr: &[u8]) -> bool {
    stdout.is_empty() && stderr.is_empty()
}

/// Truncate delivered text to `max` bytes, keeping the marker inside the cap.
///
/// Returns whether anything was cut. A cap at or below the marker length is
/// still enforced, but the marker is omitted because it would not fit.
pub fn truncate_for_delivery(text: &mut Vec<u8>, max: usize) -> bool {
    if text.len() <= max {
        return false;
    }
    if max > DELIVERY_TRUNCATED_MARKER.len() {
        text.truncate(max - DELIVERY_TRUNCATED_MARKER.len());
        text.extend_from_slice(DELIVERY_TRUNCATED_MARKER.as_bytes());
    } else {
        text.truncate(max);
    }
    true
}

/// Drop every trailing `\n` and `\r`; interior and leading bytes stay.
fn trim_stream(stream: &[u8]) -> &[u8] {
    let mut end = stream.len();
    while end > 0 && matches!(stream[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &stream[..end]
}

/// The lossy text a delivery sends for a byte string.
#[must_use]
pub fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_output_has_the_fixed_layout_and_trims_trailing_newlines() {
        assert_eq!(
            render_wrapped(0, b"ok\n", b""),
            b"status=0\nstdout:\nok\nstderr:\n"
        );
        assert_eq!(
            render_wrapped(3, b"out\r\n", b"err\n"),
            b"status=3\nstdout:\nout\nstderr:\nerr"
        );
    }

    #[test]
    fn raw_output_is_stdout_only_on_a_zero_exit() {
        assert_eq!(render_raw(0, b"ok\n", b"warn"), b"ok\n");
        assert_eq!(
            render_raw(2, b"out", b"err"),
            render_wrapped(2, b"out", b"err")
        );
    }

    #[test]
    fn a_failure_string_is_pure_in_raw_and_wrapped_in_wrapped() {
        assert_eq!(
            render_failure("sandbox_denied", CronShellOutputFormat::Raw),
            b"sandbox_denied"
        );
        assert_eq!(
            render_failure("sandbox_denied", CronShellOutputFormat::Wrapped),
            b"status=-1\nstdout:\n\nstderr:\nsandbox_denied"
        );
    }

    #[test]
    fn the_archive_layout_is_fixed() {
        assert_eq!(
            render_archive(
                0,
                false,
                false,
                ShellArchiveFacts {
                    backend: "host",
                    isolation: "none",
                    started: true,
                    group_kill: "ok",
                },
                b"ok\n",
                b""
            ),
            b"status=0\ntimed_out=false\ntruncated=false\nbackend=host\nisolation=none\nstarted=true\ngroup_kill=ok\nstdout:\nok\nstderr:\n"
        );
    }

    #[test]
    fn truncation_keeps_the_marker_inside_the_cap() {
        let mut text = b"0123456789abcdefghijklmnopqrst".to_vec();
        assert!(truncate_for_delivery(&mut text, 20));
        assert_eq!(text, b"01234567\n[truncated]");
        let mut tiny = b"0123456789".to_vec();
        assert!(truncate_for_delivery(&mut tiny, 8));
        assert_eq!(tiny, b"01234567");
        let mut exact = b"01234567".to_vec();
        assert!(!truncate_for_delivery(&mut exact, 8));
        assert_eq!(exact, b"01234567");
    }

    #[test]
    fn silence_is_a_zero_exit_with_two_empty_streams() {
        assert!(is_silent(b"", b""));
        assert!(!is_silent(b"\n", b""));
    }

    #[test]
    fn command_and_timeout_bounds_are_exact() {
        assert!(validate_command("").is_err());
        assert!(validate_command("   ").is_err());
        assert!(validate_command(&"a".repeat(8_192)).is_ok());
        assert!(validate_command(&"a".repeat(8_193)).is_err());
        assert!(validate_command("  echo ok  ").unwrap() == "echo ok");
        assert!(validate_timeout_seconds(29).is_err());
        assert!(validate_timeout_seconds(30).is_ok());
        assert!(validate_timeout_seconds(3_600).is_ok());
        assert!(validate_timeout_seconds(3_601).is_err());
    }
}
