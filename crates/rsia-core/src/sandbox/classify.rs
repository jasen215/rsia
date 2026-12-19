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

use std::collections::BTreeSet;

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

// Diagnostic candidates only: callers must confirm denial, and these suffixes
// never participate in `classify()` or change the `DENIAL` contract.
const DENIED_PATH_SUFFIXES: &[&str] = &[
    ": operation not permitted",
    ": permission denied",
    ": read-only file system",
];

/// Extract a single unverified absolute path from denial stderr diagnostics.
/// This stateless parser does not classify denial or validate the filesystem path.
#[must_use]
pub(crate) fn denied_path_hint(stderr: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stderr);
    let mut candidates = BTreeSet::new();
    for line in text.lines() {
        let line = line.trim_end();
        let Some(prefix) = DENIED_PATH_SUFFIXES
            .iter()
            .find_map(|marker| strip_ascii_suffix(line, marker))
        else {
            continue;
        };
        if prefix.trim() == "/" {
            continue;
        }
        // Programs may precede the path. Colons within the candidate are kept.
        let candidate = if prefix.trim_start().starts_with(['/', '\'', '"']) {
            prefix.trim()
        } else {
            prefix
                .split_once(':')
                .map_or(prefix, |(_, path)| path)
                .trim()
        };
        let Some(candidate) = unquote_exact(candidate).map(str::trim) else {
            continue;
        };
        if candidate.starts_with('/')
            && !candidate
                .chars()
                .any(|character| character.is_control() || matches!(character, '\'' | '"'))
        {
            candidates.insert(candidate);
        }
    }
    if candidates.len() != 1 {
        return None;
    }
    candidates.first().map(|path| (*path).to_owned())
}

fn strip_ascii_suffix<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    let prefix = line.get(..line.len().checked_sub(marker.len())?)?;
    let suffix = line.get(prefix.len()..)?;
    suffix.eq_ignore_ascii_case(marker).then_some(prefix)
}

fn unquote_exact(candidate: &str) -> Option<&str> {
    let quote = candidate.as_bytes().first().copied()?;
    if quote != b'\'' && quote != b'"' {
        return Some(candidate);
    }
    candidate
        .strip_prefix(char::from(quote))?
        .strip_suffix(char::from(quote))
}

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
    use super::{Classified, classify, denied_path_hint};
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

    #[test]
    fn single_absolute_candidate_matches_every_fixed_marker() {
        for text in [
            "/secret: permission denied\n",
            "/secret: operation not permitted\n",
            "/secret: read-only file system\n",
        ] {
            assert_eq!(
                denied_path_hint(text.as_bytes()),
                Some("/secret".to_owned())
            );
        }
    }

    #[test]
    fn marker_matching_is_ascii_case_insensitive() {
        for text in [
            "/secret: PERMISSION DENIED",
            "/secret: OpErAtIoN nOt PeRmItTeD",
            "/secret: ReAd-OnLy FiLe SyStEm",
        ] {
            assert_eq!(
                denied_path_hint(text.as_bytes()),
                Some("/secret".to_owned())
            );
        }
    }

    #[test]
    fn surrounding_whitespace_and_paired_quotes_are_removed() {
        for text in [
            " \t'/secret with spaces' \t: permission denied\r\n",
            " \t\"/secret with spaces\" \t: permission denied\r\n",
        ] {
            assert_eq!(
                denied_path_hint(text.as_bytes()),
                Some("/secret with spaces".to_owned())
            );
        }
    }

    #[test]
    fn path_whitespace_and_case_are_preserved() {
        assert_eq!(
            denied_path_hint(b" /Mixed Path/secret : READ-ONLY FILE SYSTEM "),
            Some("/Mixed Path/secret".to_owned())
        );
    }

    #[test]
    fn common_program_prefixes_and_path_colons_do_not_become_hint_fields() {
        assert_eq!(
            denied_path_hint(b"cat: /secret: Permission denied\n"),
            Some("/secret".to_owned())
        );
        assert_eq!(
            denied_path_hint(b"tool: /mount/a: b: Operation not permitted\n"),
            Some("/mount/a: b".to_owned())
        );
    }

    #[test]
    fn launcher_prefix_is_not_an_authorization_exception() {
        assert_eq!(
            denied_path_hint(b"bwrap: /secret: Permission denied\n"),
            Some("/secret".to_owned())
        );
    }

    #[test]
    fn unmatched_or_empty_prefixes_have_no_hint() {
        for text in [
            "/secret: access denied\n",
            "cat: Permission denied\n",
            " / : permission denied",
            "'' : permission denied",
            "bwrap: Creating new namespace failed: Operation not permitted",
        ] {
            assert_eq!(denied_path_hint(text.as_bytes()), None);
        }
    }

    #[test]
    fn relative_or_unbalanced_quoted_paths_are_rejected() {
        for text in [
            "relative: permission denied\n",
            "./relative: operation not permitted\n",
            "~/relative: read-only file system\n",
            "'/secret : permission denied\n",
            "'/secret\" : permission denied\n",
            "''/secret' : permission denied",
            "'\"/secret\"' : permission denied",
            "'''' : permission denied",
            "/secret'\" : permission denied",
            "/secret' : permission denied",
            "/secret\" : permission denied",
            "cat: /secret'\" : permission denied",
            "cat: /secret' : permission denied",
            "cat: /secret\" : permission denied",
            "'/sec\"ret': permission denied",
            "\"/sec'ret\": permission denied",
        ] {
            assert_eq!(denied_path_hint(text.as_bytes()), None);
        }
    }

    #[test]
    fn duplicate_candidates_are_one_hint() {
        assert_eq!(
            denied_path_hint(b"/secret: permission denied\n/secret: OPERATION NOT PERMITTED\n"),
            Some("/secret".to_owned())
        );
    }

    #[test]
    fn multiple_paths_and_path_variants_are_ambiguous() {
        for text in [
            "/a: permission denied\n/b: permission denied\n",
            "/a: permission denied\n/./a: operation not permitted\n",
        ] {
            assert_eq!(denied_path_hint(text.as_bytes()), None);
        }
    }

    #[test]
    fn control_characters_do_not_inject_hint_lines() {
        for text in [
            "/secret\ninjected: permission denied\n",
            "/secret\x1b[31m: permission denied\n",
            "/secret\u{0000}: permission denied\n",
        ] {
            assert_eq!(denied_path_hint(text.as_bytes()), None);
        }
    }

    #[test]
    fn non_utf8_stderr_is_lossily_decoded_without_panicking() {
        assert_eq!(
            denied_path_hint(&[
                b'/', 0xff, b':', b' ', b'p', b'e', b'r', b'm', b'i', b's', b's', b'i', b'o', b'n',
                b' ', b'd', b'e', b'n', b'i', b'e', b'd'
            ]),
            Some("/\u{fffd}".to_owned())
        );
    }
}
