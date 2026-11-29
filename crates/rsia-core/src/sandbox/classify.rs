//! Failure classification for a sandboxed command (spec 53 §4.4).
//!
//! A launcher's non-zero exit means one of three things, and callers must
//! distinguish them: the launcher itself failed, the sandbox denied the
//! payload, or the payload failed normally. The tables are per backend and
//! fixed, so a new backend must ship its dialect and negative cases together.
//!
//! Runner-fault markers are checked first. That ordering is what makes
//! `bwrap: Creating new namespace failed: Operation not permitted` a runner
//! fault rather than a denial: the denial marker is present, but the launcher
//! never ran the payload.

use super::SandboxBackend;

/// The fixed Bubblewrap dialect.
const BWRAP_RUNNER_FAULT: &[&str] = &[
    "bwrap:",
    "Creating new namespace failed",
    "Failed to unshare",
    "No permissions to creating new namespace",
    "setting up uid map",
];

/// The fixed Seatbelt dialect.
const SEATBELT_RUNNER_FAULT: &[&str] = &[
    "sandbox-exec:",
    "invalid profile",
    "unknown operation",
    "unbound variable",
];

/// The denial markers both backends share.
const DENIAL: &[&str] = &[
    "Operation not permitted",
    "Permission denied",
    "Permission denied (os error 13)",
];

/// The Seatbelt marker for a payload program it could not execute.
///
/// `sandbox-exec` prints `sandbox-exec: execvp() of '<program>' failed: ...`
/// and exits `71` when the payload's own program is missing. That is the
/// payload failing to start, not the launcher failing, so it must not be
/// classified as a runner fault.
const SEATBELT_PAYLOAD_EXEC: &str = "execvp() of '";

/// What a non-zero exit means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classified {
    /// The launcher failed before running the payload.
    RunnerFault {
        /// The marker that identified the fault.
        marker: String,
    },
    /// The payload's program could not be executed at all.
    Spawn {
        /// The program the launcher named.
        detail: String,
    },
    /// The sandbox refused an operation the payload attempted.
    Denied,
    /// The payload failed on its own terms.
    Ordinary,
}

/// Classify one command result by backend, exit status, and stderr bytes.
#[must_use]
pub fn classify(backend: SandboxBackend, status: i32, stderr: &[u8]) -> Classified {
    if status == 0 {
        return Classified::Ordinary;
    }
    let text = String::from_utf8_lossy(stderr);
    if backend == SandboxBackend::Seatbelt
        && let Some(program) = seatbelt_payload_program(&text)
    {
        return Classified::Spawn { detail: program };
    }
    let runner_table: &[&str] = match backend {
        SandboxBackend::Bubblewrap => BWRAP_RUNNER_FAULT,
        SandboxBackend::Seatbelt => SEATBELT_RUNNER_FAULT,
        _ => &[],
    };
    if let Some(marker) = first_marker(&text, runner_table) {
        return Classified::RunnerFault { marker };
    }
    if first_marker(&text, DENIAL).is_some() {
        return Classified::Denied;
    }
    Classified::Ordinary
}

/// The program name from a Seatbelt `execvp() of '...' failed` line.
fn seatbelt_payload_program(text: &str) -> Option<String> {
    let start = text.find(SEATBELT_PAYLOAD_EXEC)? + SEATBELT_PAYLOAD_EXEC.len();
    let rest = &text[start..];
    let end = rest.find('\'')?;
    (!rest[..end].is_empty()).then(|| rest[..end].to_owned())
}

/// The first table marker contained in `text`, if any.
fn first_marker(text: &str, table: &[&str]) -> Option<String> {
    table
        .iter()
        .find(|marker| text.contains(**marker))
        .map(|marker| (*marker).to_owned())
}

#[cfg(test)]
mod tests {
    use super::{Classified, classify};
    use crate::sandbox::SandboxBackend;

    #[test]
    fn a_zero_exit_is_ordinary_regardless_of_stderr() {
        assert_eq!(
            classify(SandboxBackend::Bubblewrap, 0, b"bwrap: warning\n"),
            Classified::Ordinary
        );
    }

    #[test]
    fn the_runner_fault_carries_the_marker_that_matched() {
        let classified = classify(
            SandboxBackend::Bubblewrap,
            1,
            b"bwrap: Creating new namespace failed: Operation not permitted\n",
        );
        assert_eq!(
            classified,
            Classified::RunnerFault {
                marker: "bwrap:".to_owned()
            }
        );
    }

    #[test]
    fn a_backend_without_a_dialect_only_reports_denials_or_ordinary() {
        assert_eq!(
            classify(SandboxBackend::None, 1, b"Permission denied\n"),
            Classified::Denied
        );
        assert_eq!(
            classify(SandboxBackend::Docker, 1, b"docker: no daemon\n"),
            Classified::Ordinary
        );
    }

    #[test]
    fn non_utf8_stderr_does_not_panic_and_is_ordinary() {
        assert_eq!(
            classify(SandboxBackend::Bubblewrap, 3, &[0xff, 0xfe]),
            Classified::Ordinary
        );
    }
}
