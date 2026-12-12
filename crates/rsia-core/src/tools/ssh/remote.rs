//! Fixed remote `/bin/sh` command construction and the internal status marker
//! (spec 263 §3.2).
//!
//! OpenSSH hands one string to the remote login shell. This module is the only
//! place that constructs that string: every argv element and the optional cwd
//! are POSIX single-quoted, the command is launched with `exec`, and the
//! remote status is reported on stderr with a one-shot marker.

use std::sync::atomic::{AtomicU64, Ordering};

use rsia_protocol::ToolCallId;
use sha2::{Digest, Sha256};

use crate::host_ssh::posix_quote;
use crate::host_ssh::result::HostRequestError;

/// The remote status marker kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteStatus {
    /// A unique, parseable marker line carried this remote exit code.
    Complete(i32),
    /// No marker line was found.
    Missing,
    /// More than one marker, a malformed status, or a partial line.
    Invalid,
}

/// One parsed stderr buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRemote {
    /// The marker outcome.
    pub status: RemoteStatus,
    /// stderr with the marker line removed.
    pub stderr: Vec<u8>,
}

/// One remote command and its marker prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteCommand {
    /// The exact string handed to OpenSSH as the remote command.
    pub text: String,
    /// The marker prefix; the full line is `<marker>=<status>`.
    pub marker: String,
}

static MARKER_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A one-shot marker nonce for one call.
///
/// The nonce is stable for tests given the same call id only through the
/// sequence counter: two calls always differ. It is not a secret, but it is
/// never echoed to the model or written to an audit line.
#[must_use]
pub fn marker_nonce(tool_call_id: Option<&ToolCallId>) -> String {
    let sequence = MARKER_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let call = tool_call_id.map_or_else(|| "-".to_owned(), ToString::to_string);
    let mut buffer = Vec::new();
    push_str(&mut buffer, "rsia.ssh.exec.marker/v1");
    push_str(&mut buffer, &call);
    push_str(&mut buffer, &std::process::id().to_string());
    push_str(&mut buffer, &sequence.to_string());
    let digest = Sha256::digest(&buffer);
    crate::surface::hex_lower(&digest)[..32].to_owned()
}

/// Build the fixed remote `/bin/sh` prefix for one request.
///
/// # Errors
///
/// Returns `invalid_request` when the argv is empty or an argument or cwd
/// cannot be represented in the fixed command.
pub fn build_remote_command(
    argv: &[String],
    cwd: Option<&str>,
    nonce: &str,
) -> Result<RemoteCommand, HostRequestError> {
    if argv.is_empty() {
        return Err(HostRequestError::new("command", "must not be empty"));
    }
    let marker = format!("__rsia263_{nonce}__status");
    let mut text = String::new();
    if let Some(cwd) = cwd {
        if cwd.is_empty() {
            return Err(HostRequestError::new("cwd", "must not be empty"));
        }
        let cwd = if cwd.starts_with('-') {
            format!("./{cwd}")
        } else {
            cwd.to_owned()
        };
        let quoted = posix_quote(&cwd)
            .ok_or_else(|| HostRequestError::new("cwd", "cannot be represented"))?;
        text.push_str("if ! cd ");
        text.push_str(&quoted);
        text.push_str("; then printf '\\n%s=%s\\n' '");
        text.push_str(&marker);
        text.push_str("' 125 >&2; exit 125; fi\n");
    }
    text.push_str("( exec");
    for arg in argv {
        let quoted = posix_quote(arg)
            .ok_or_else(|| HostRequestError::new("command", "cannot be represented"))?;
        text.push(' ');
        text.push_str(&quoted);
    }
    text.push_str(" )\n");
    text.push_str("__rsia263_status=$?\n");
    text.push_str("printf '\\n%s=%s\\n' '");
    text.push_str(&marker);
    text.push_str("' \"$__rsia263_status\" >&2\n");
    text.push_str("exit \"$__rsia263_status\"\n");
    Ok(RemoteCommand { text, marker })
}

/// Parse and remove the marker line from a raw stderr buffer.
#[must_use]
pub fn parse_remote_status(stderr: &[u8], marker: &str) -> ParsedRemote {
    let prefix = format!("{marker}=");
    let prefix = prefix.as_bytes();
    let occurrences = stderr
        .windows(prefix.len())
        .filter(|window| *window == prefix)
        .count();
    if occurrences == 0 {
        return ParsedRemote {
            status: RemoteStatus::Missing,
            stderr: stderr.to_vec(),
        };
    }
    if occurrences > 1 {
        return ParsedRemote {
            status: RemoteStatus::Invalid,
            stderr: stderr.to_vec(),
        };
    }

    let mut end = stderr.len();
    if end > 0 && stderr[end - 1] == b'\n' {
        end -= 1;
    }
    if end > 0 && stderr[end - 1] == b'\r' {
        end -= 1;
    }
    let line_start = stderr[..end]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |index| index + 1);
    let line = &stderr[line_start..end];
    let Some(rest) = line.strip_prefix(prefix) else {
        return ParsedRemote {
            status: RemoteStatus::Invalid,
            stderr: stderr.to_vec(),
        };
    };
    let Ok(rest) = std::str::from_utf8(rest) else {
        return ParsedRemote {
            status: RemoteStatus::Invalid,
            stderr: stderr.to_vec(),
        };
    };
    if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
        return ParsedRemote {
            status: RemoteStatus::Invalid,
            stderr: stderr.to_vec(),
        };
    }
    let Ok(status) = rest.parse::<i32>() else {
        return ParsedRemote {
            status: RemoteStatus::Invalid,
            stderr: stderr.to_vec(),
        };
    };

    let remove_start = if line_start > 0 && stderr[line_start - 1] == b'\n' {
        line_start - 1
    } else {
        line_start
    };
    ParsedRemote {
        status: RemoteStatus::Complete(status),
        stderr: stderr[..remove_start].to_vec(),
    }
}

fn push_str(buffer: &mut Vec<u8>, text: &str) {
    buffer.extend_from_slice(&(text.len() as u64).to_le_bytes());
    buffer.extend_from_slice(text.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::{RemoteStatus, build_remote_command, marker_nonce, parse_remote_status};
    use rsia_protocol::ToolCallId;

    fn remote(argv: &[&str], cwd: Option<&str>) -> super::RemoteCommand {
        let argv: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
        build_remote_command(&argv, cwd, "abc123").expect("the command is representable")
    }

    #[test]
    fn an_argument_with_shell_metacharacters_stays_one_word() {
        let command = remote(&["printf", "%s", "a b; $(id) `id` | > < &"], None);
        assert!(
            command.text.contains("'a b; $(id) `id` | > < &'"),
            "{}",
            command.text
        );
    }

    #[test]
    fn a_cwd_with_a_semicolon_cannot_break_out_of_cd() {
        let command = remote(&["true"], Some("x; id"));
        assert!(command.text.contains("cd 'x; id';"), "{}", command.text);
        assert!(!command.text.contains("cd x;"), "{}", command.text);
    }

    #[test]
    fn a_relative_cwd_starting_with_dash_is_prefixed() {
        let command = remote(&["true"], Some("-rf"));
        assert!(command.text.contains("cd ./-rf"), "{}", command.text);
    }

    #[test]
    fn the_command_uses_exec_inside_a_subshell() {
        let command = remote(&["uname", "-a"], None);
        assert!(
            command.text.contains("( exec uname -a )"),
            "{}",
            command.text
        );
        assert!(
            command.text.contains("__rsia263_status=$?"),
            "{}",
            command.text
        );
        assert!(command.text.ends_with("exit \"$__rsia263_status\"\n"));
    }

    #[test]
    fn the_marker_is_emitted_on_stderr_and_removed() {
        let command = remote(&["true"], None);
        let raw = format!("warning\n\n{}=0\n", command.marker);
        let parsed = parse_remote_status(raw.as_bytes(), &command.marker);
        assert_eq!(parsed.status, RemoteStatus::Complete(0));
        assert_eq!(parsed.stderr, b"warning\n");
    }

    #[test]
    fn a_remote_exit_255_is_not_a_transport_failure() {
        let command = remote(&["sh", "-c", "exit 255"], None);
        let raw = format!("{}=255\n", command.marker);
        assert_eq!(
            parse_remote_status(raw.as_bytes(), &command.marker).status,
            RemoteStatus::Complete(255)
        );
    }

    #[test]
    fn a_missing_marker_is_missing() {
        let parsed = parse_remote_status(b"no marker here\n", "__rsia263_abc123__status");
        assert_eq!(parsed.status, RemoteStatus::Missing);
        assert_eq!(parsed.stderr, b"no marker here\n");
    }

    #[test]
    fn a_duplicate_marker_is_invalid() {
        let raw = b"a=0\nb=1\n";
        let parsed = parse_remote_status(raw, "a");
        assert_eq!(parsed.status, RemoteStatus::Invalid);
    }

    #[test]
    fn a_malformed_status_is_invalid() {
        let parsed = parse_remote_status(b"a=x\n", "a");
        assert_eq!(parsed.status, RemoteStatus::Invalid);
        let parsed = parse_remote_status(b"a=999999999999999999999\n", "a");
        assert_eq!(parsed.status, RemoteStatus::Invalid);
    }

    #[test]
    fn a_partial_marker_is_invalid() {
        let parsed = parse_remote_status(b"a=0", "a");
        assert_eq!(parsed.status, RemoteStatus::Complete(0));
        let parsed = parse_remote_status(b"a=", "a");
        assert_eq!(parsed.status, RemoteStatus::Invalid);
    }

    #[test]
    fn marker_prefixed_text_that_is_not_the_last_line_is_invalid() {
        let parsed = parse_remote_status(b"a=0\nmore\n", "a");
        assert_eq!(parsed.status, RemoteStatus::Invalid);
    }

    #[test]
    fn nonces_differ_and_are_lowercase_hex() {
        let id = ToolCallId::new();
        let first = marker_nonce(Some(&id));
        let second = marker_nonce(Some(&id));
        assert_ne!(first, second);
        assert_eq!(first.len(), 32);
        assert!(
            first
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        );
    }

    #[test]
    fn an_empty_argv_is_refused() {
        assert!(build_remote_command(&[], None, "abc").is_err());
    }
}
