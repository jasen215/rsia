//! The single-line wrapper and its stdout delimiter (spec 52.6 §3 rules 1, 2,
//! 12).
//!
//! One command is written to the resident shell as one physical line:
//!
//! ```text
//! printf '%s\n' <start>; eval <quoted command> </dev/null; __rsia_sticky_rc=$?; printf '%s%s %s\n' <end> "$__rsia_sticky_rc" "$PWD"
//! ```
//!
//! The start and end markers carry a per-command random nonce, so command
//! output cannot forge the terminator. Only stdout carries the markers; stderr
//! is captured on its own stream. The end marker is followed by the exit code,
//! one space, and the shell's `$PWD` on the same line.

use std::path::PathBuf;

use crate::tools::shell::error::ShellError;

/// The start-marker prefix: `__RSIA_STICKY_START_<nonce>__`.
const START_PREFIX: &str = "__RSIA_STICKY_START_";
/// The start-marker suffix.
const START_SUFFIX: &str = "__";
/// The end-marker prefix: `__RSIA_STICKY_END_<nonce>:`.
const END_PREFIX: &str = "__RSIA_STICKY_END_";
/// The end-marker suffix.
const END_SUFFIX: &str = ":";
/// The shell variable that carries the command's exit status.
const RC_VARIABLE: &str = "__rsia_sticky_rc";
/// The longest end-marker suffix accepted before the boundary is judged
/// malformed (an integer, a space, and a cwd; no newline in between).
const MAX_SUFFIX_BYTES: usize = 8 * 1024;
/// The nonce length in random bytes (32 hexadecimal characters).
const NONCE_BYTES: usize = 16;

/// The settled reading of one command's stdout boundary (spec 52.6 §3 rule 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Delimited {
    /// Both markers and a well-formed suffix were read.
    Complete {
        /// The command's exit status.
        exit_code: i32,
        /// The shell's logical `$PWD` as printed by the end marker.
        cwd: PathBuf,
    },
    /// No end marker arrived yet: the command is still running, or the shell
    /// exited before it printed one.
    Incomplete,
    /// The boundary is broken: an end marker without a start marker, a
    /// start marker after the end marker, or a suffix that is not an integer,
    /// a space, and a non-empty cwd.
    Ambiguous,
}

/// Generates one per-command nonce: 16 random bytes as 32 hexadecimal
/// characters.
///
/// # Errors
///
/// Returns [`ShellError::Internal`] when the operating system random source
/// fails; a sticky shell never runs a command with a guessable marker.
pub(crate) fn new_nonce() -> Result<String, ShellError> {
    let mut bytes = [0_u8; NONCE_BYTES];
    getrandom::fill(&mut bytes).map_err(|_| ShellError::Internal {
        detail: "sticky shell nonce generation failed".to_owned(),
    })?;
    Ok(crate::surface::hex_lower(&bytes))
}

/// The characters of the marker pair one command is delimited by.
///
/// One source for the wrapper and the delimiter, so the printed marker and the
/// scanned marker cannot drift apart.
fn markers(nonce: &str) -> (String, String) {
    (
        format!("{START_PREFIX}{nonce}{START_SUFFIX}"),
        format!("{END_PREFIX}{nonce}{END_SUFFIX}"),
    )
}

/// Builds the one physical wrapper line for `command` under `nonce`.
///
/// `eval` takes no `--`: dash reads `--` as the command name and exits 127.
/// Without it, a command whose first character is `-` fails with
/// `eval: invalid option` and exit status 2, the same class of failure.
#[must_use]
pub(crate) fn wrap_command(nonce: &str, command: &str) -> String {
    let (start, end) = markers(nonce);
    format!(
        "printf '%s\\n' {start}; eval {} </dev/null; {RC_VARIABLE}=$?; \
         printf '%s%s %s\\n' {end} \"${RC_VARIABLE}\" \"$PWD\"",
        quote_command(command)
    )
}

/// Quotes `command` as one single-quoted shell word per line, joining lines
/// with `$'\n'` so the wrapper stays one physical line.
///
/// A single-quoted word is literal in bash and POSIX sh; `$'\n'` is the bash
/// ANSI-C quoting form, matching the reference wrapper, so a multiline command
/// needs the bash shell (the `/bin/sh` fallback reads `$'\n'` literally).
fn quote_command(command: &str) -> String {
    command
        .split('\n')
        .map(single_quote)
        .collect::<Vec<_>>()
        .join("$'\\n'")
}

/// Wraps one line in single quotes, escaping embedded single quotes through
/// the shared escape rule.
fn single_quote(piece: &str) -> String {
    format!("'{}'", crate::sandbox::credential::quote_single(piece))
}

/// Reads one command's stdout boundary (spec 52.6 §3 rule 2).
///
/// A pure convenience over [`Delimiter`] for a whole stdout buffer.
#[cfg(test)]
#[must_use]
pub(crate) fn parse_delimited(output: &[u8], nonce: &str) -> Delimited {
    let mut delimiter = Delimiter::new(nonce);
    let mut body = Vec::new();
    let mut emit = |chunk: &[u8]| body.extend_from_slice(chunk);
    if let Some(delimited) = delimiter.push(output, &mut emit) {
        return delimited;
    }
    delimiter.settle()
}

/// The streaming stdout delimiter of one command (spec 52.6 §3 rules 2 and 12).
///
/// Bytes before the start marker are residue from an earlier background
/// writer and are dropped. Bytes between the markers are the command's stdout
/// body and are passed to the emitter. Once the end marker and its suffix are
/// complete, the delimiter settles and ignores everything after: the capture
/// window of this call is closed.
pub(crate) struct Delimiter {
    start: Vec<u8>,
    end: Vec<u8>,
    phase: Phase,
    pending: Vec<u8>,
    /// Whether the newline the start marker's `printf` prints is still to be
    /// dropped. A chunk boundary can split the marker from its newline, so the
    /// body phase strips it whenever it arrives.
    strip_newline: bool,
}

/// Where the delimiter is in the stdout stream.
enum Phase {
    /// No start marker read yet.
    BeforeStart,
    /// Inside the command's stdout body.
    Body,
    /// The end marker was read; collecting the suffix up to its newline.
    Suffix,
    /// Settled; later bytes belong to no call.
    Done(Delimited),
}

impl Delimiter {
    /// Arms a delimiter for the markers of `nonce`.
    #[must_use]
    pub(crate) fn new(nonce: &str) -> Self {
        Self {
            start: markers(nonce).0.into_bytes(),
            end: markers(nonce).1.into_bytes(),
            phase: Phase::BeforeStart,
            pending: Vec::new(),
            strip_newline: false,
        }
    }

    /// Consumes one stdout chunk, emitting body bytes to `emit`, and returns
    /// the settled verdict as soon as it is known.
    pub(crate) fn push(&mut self, bytes: &[u8], emit: &mut dyn FnMut(&[u8])) -> Option<Delimited> {
        if let Phase::Done(delimited) = &self.phase {
            return Some(delimited.clone());
        }
        self.pending.extend_from_slice(bytes);
        loop {
            match &self.phase {
                Phase::Done(delimited) => return Some(delimited.clone()),
                Phase::BeforeStart => {
                    let start = find(&self.pending, &self.start);
                    let end = find(&self.pending, &self.end);
                    match (start, end) {
                        (None, Some(_)) => return self.settle_ambiguous(),
                        (Some(at), Some(e)) if e < at => return self.settle_ambiguous(),
                        (Some(at), _) => {
                            self.pending.drain(..at + self.start.len());
                            self.strip_newline = true;
                            self.phase = Phase::Body;
                        }
                        (None, None) => {
                            let keep = self.start.len().max(self.end.len()) - 1;
                            let drop = self.pending.len().saturating_sub(keep);
                            self.pending.drain(..drop);
                            return None;
                        }
                    }
                }
                Phase::Body => {
                    if self.strip_newline {
                        let first = *self.pending.first()?;
                        if first == b'\n' {
                            self.pending.drain(..1);
                        }
                        self.strip_newline = false;
                    }
                    if let Some(at) = find(&self.pending, &self.end) {
                        emit(&self.pending[..at]);
                        self.pending.drain(..at + self.end.len());
                        self.phase = Phase::Suffix;
                    } else {
                        let keep = self.end.len() - 1;
                        let drop = self.pending.len().saturating_sub(keep);
                        emit(&self.pending[..drop]);
                        self.pending.drain(..drop);
                        return None;
                    }
                }
                Phase::Suffix => {
                    if let Some(newline) = self.pending.iter().position(|byte| *byte == b'\n') {
                        let suffix: Vec<u8> = self.pending.drain(..newline).collect();
                        self.pending.drain(..1);
                        let delimited = parse_suffix(&suffix);
                        self.phase = Phase::Done(delimited.clone());
                        return Some(delimited);
                    }
                    if self.pending.len() > MAX_SUFFIX_BYTES {
                        return self.settle_ambiguous();
                    }
                    return None;
                }
            }
        }
    }

    /// Closes the window when the call ended without a settled verdict (shell
    /// exit or timeout): body bytes still held back as a possible marker
    /// prefix are emitted, and the verdict is [`Delimited::Incomplete`].
    pub(crate) fn finish(&mut self, emit: &mut dyn FnMut(&[u8])) -> Delimited {
        match &self.phase {
            Phase::Done(delimited) => delimited.clone(),
            Phase::Body => {
                emit(&self.pending);
                self.pending.clear();
                self.phase = Phase::Done(Delimited::Incomplete);
                Delimited::Incomplete
            }
            Phase::BeforeStart => {
                self.pending.clear();
                self.phase = Phase::Done(Delimited::Incomplete);
                Delimited::Incomplete
            }
            Phase::Suffix => {
                self.pending.clear();
                self.phase = Phase::Done(Delimited::Ambiguous);
                Delimited::Ambiguous
            }
        }
    }

    /// The verdict so far, without emitting anything.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn settle(&self) -> Delimited {
        match &self.phase {
            Phase::Done(delimited) => delimited.clone(),
            Phase::Suffix => Delimited::Ambiguous,
            Phase::BeforeStart | Phase::Body => Delimited::Incomplete,
        }
    }

    /// Marks the boundary broken and settles on [`Delimited::Ambiguous`].
    fn settle_ambiguous(&mut self) -> Option<Delimited> {
        self.pending.clear();
        self.phase = Phase::Done(Delimited::Ambiguous);
        Some(Delimited::Ambiguous)
    }
}

/// The first occurrence of `needle` in `haystack`.
///
/// The scan skips to the next candidate first byte instead of comparing every
/// window: the delimiter runs over every captured chunk, and a large body must
/// not cost a window comparison per byte.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut at = 0;
    while at + needle.len() <= haystack.len() {
        let offset = haystack[at..].iter().position(|byte| *byte == first)?;
        let index = at + offset;
        if index + needle.len() > haystack.len() {
            return None;
        }
        if haystack[index..index + needle.len()] == *needle {
            return Some(index);
        }
        at = index + 1;
    }
    None
}

/// Reads the end-marker suffix: an integer, one space, and a non-empty cwd.
fn parse_suffix(suffix: &[u8]) -> Delimited {
    let suffix = suffix.strip_suffix(b"\r").unwrap_or(suffix);
    let Some(space) = suffix.iter().position(|byte| *byte == b' ') else {
        return Delimited::Ambiguous;
    };
    let (code, cwd) = (&suffix[..space], &suffix[space + 1..]);
    if cwd.is_empty() {
        return Delimited::Ambiguous;
    }
    let Ok(code) = std::str::from_utf8(code) else {
        return Delimited::Ambiguous;
    };
    let Ok(exit_code) = code.parse::<i32>() else {
        return Delimited::Ambiguous;
    };
    let Ok(cwd) = std::str::from_utf8(cwd) else {
        return Delimited::Ambiguous;
    };
    Delimited::Complete {
        exit_code,
        cwd: PathBuf::from(cwd),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Delimited, Delimiter, MAX_SUFFIX_BYTES, new_nonce, parse_delimited, wrap_command};

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    fn markers(nonce: &str) -> (String, String) {
        (
            format!("__RSIA_STICKY_START_{nonce}__\n"),
            format!("__RSIA_STICKY_END_{nonce}:"),
        )
    }

    fn complete_output(nonce: &str, body: &str, rc: i32, cwd: &str) -> Vec<u8> {
        let (start, end) = markers(nonce);
        format!("{start}{body}{end}{rc} {cwd}\n").into_bytes()
    }

    #[test]
    fn w01_the_wrapper_is_one_physical_line_with_eval_and_the_pwd_suffix() {
        let line = wrap_command(NONCE, "echo hi");
        assert!(!line.contains('\n'), "{line}");
        let start = format!("__RSIA_STICKY_START_{NONCE}__");
        let end = format!("__RSIA_STICKY_END_{NONCE}:");
        assert!(line.contains(&format!("printf '%s\\n' {start};")), "{line}");
        assert!(line.contains("eval 'echo hi' </dev/null;"), "{line}");
        assert!(line.contains("__rsia_sticky_rc=$?;"), "{line}");
        assert!(
            line.contains(&format!(
                "printf '%s%s %s\\n' {end} \"$__rsia_sticky_rc\" \"$PWD\""
            )),
            "{line}"
        );
        assert!(!line.contains("eval --"), "{line}");
    }

    #[test]
    fn w01_a_multiline_command_stays_one_physical_line() {
        let line = wrap_command(NONCE, "echo one\necho two");
        assert!(!line.contains('\n'), "{line}");
        assert!(line.contains("'echo one'$'\\n''echo two'"), "{line}");
    }

    #[test]
    fn w02_only_the_current_nonce_matches() {
        let output = complete_output("other", "hi\n", 0, "/ws");
        assert_eq!(parse_delimited(&output, NONCE), Delimited::Incomplete);
        let output = complete_output(NONCE, "hi\n", 0, "/ws");
        assert!(matches!(
            parse_delimited(&output, NONCE),
            Delimited::Complete { .. }
        ));
    }

    #[test]
    fn w03_complete_carries_the_exit_code_and_cwd() {
        assert_eq!(
            parse_delimited(&complete_output(NONCE, "hi\n", 42, "/ws/sub"), NONCE),
            Delimited::Complete {
                exit_code: 42,
                cwd: PathBuf::from("/ws/sub"),
            }
        );
        assert_eq!(
            parse_delimited(&complete_output(NONCE, "", 130, "/"), NONCE),
            Delimited::Complete {
                exit_code: 130,
                cwd: PathBuf::from("/"),
            }
        );
    }

    #[test]
    fn w04_ambiguous_covers_broken_boundaries() {
        let (start, end) = markers(NONCE);
        let cases: Vec<Vec<u8>> = vec![
            // A suffix that is not an integer and a cwd.
            format!("{start}hi\n{end}oops\n").into_bytes(),
            // A missing cwd.
            format!("{start}hi\n{end}0 \n").into_bytes(),
            // A missing exit code.
            format!("{start}hi\n{end} /ws\n").into_bytes(),
            // An echoed wrapper line: the suffix is the literal variable name.
            format!("{start}hi\n{end} \"$__rsia_sticky_rc\" \"$PWD\"\n").into_bytes(),
            // An end marker without a start marker.
            format!("hi\n{end}0 /ws\n").into_bytes(),
            // A start marker after the end marker.
            format!("{end}0 /ws\n{start}hi\n").into_bytes(),
        ];
        for output in cases {
            assert_eq!(
                parse_delimited(&output, NONCE),
                Delimited::Ambiguous,
                "{}",
                String::from_utf8_lossy(&output)
            );
        }
    }

    #[test]
    fn w04_a_later_end_marker_is_not_rechecked() {
        let (start, end) = markers(NONCE);
        // The end marker closes the capture window: a second one in later bytes
        // belongs to no call (spec 52.6 §3 rule 2).
        let output = format!("{start}hi\n{end}0 /ws\n{end}1 /other\n").into_bytes();
        assert_eq!(
            parse_delimited(&output, NONCE),
            Delimited::Complete {
                exit_code: 0,
                cwd: PathBuf::from("/ws"),
            }
        );
    }

    #[test]
    fn w05_incomplete_without_an_end_marker() {
        let (start, _end) = markers(NONCE);
        assert_eq!(
            parse_delimited(format!("{start}partial").as_bytes(), NONCE),
            Delimited::Incomplete
        );
        assert_eq!(parse_delimited(b"", NONCE), Delimited::Incomplete);
    }

    #[test]
    fn w06_the_body_between_the_markers_is_the_command_output() {
        let (start, end) = markers(NONCE);
        let output = format!("{start}line one\nline two\n{end}0 /ws\n").into_bytes();
        let mut delimiter = Delimiter::new(NONCE);
        let mut body = Vec::new();
        let mut emit = |chunk: &[u8]| body.extend_from_slice(chunk);
        let delimited = delimiter.push(&output, &mut emit);
        assert!(matches!(delimited, Some(Delimited::Complete { .. })));
        assert_eq!(body, b"line one\nline two\n");
    }

    #[test]
    fn w06_a_marker_split_across_chunks_is_still_found() {
        let output = complete_output(NONCE, "hello\n", 7, "/ws/sub");
        let mut delimiter = Delimiter::new(NONCE);
        let mut body = Vec::new();
        let mut delimited = None;
        for byte in &output {
            let mut emit = |chunk: &[u8]| body.extend_from_slice(chunk);
            if let Some(settled) = delimiter.push(std::slice::from_ref(byte), &mut emit) {
                delimited = Some(settled);
                break;
            }
        }
        assert_eq!(
            delimited,
            Some(Delimited::Complete {
                exit_code: 7,
                cwd: PathBuf::from("/ws/sub"),
            })
        );
        assert_eq!(body, b"hello\n");
    }

    #[test]
    fn w06_bytes_after_the_end_marker_are_not_body() {
        let (start, end) = markers(NONCE);
        let output = format!("{start}hi\n{end}0 /ws\nlate bytes\n").into_bytes();
        let mut delimiter = Delimiter::new(NONCE);
        let mut body = Vec::new();
        let mut emit = |chunk: &[u8]| body.extend_from_slice(chunk);
        assert!(matches!(
            delimiter.push(&output, &mut emit),
            Some(Delimited::Complete { .. })
        ));
        // Later pushes belong to no call.
        assert!(matches!(
            delimiter.push(b"more\n", &mut emit),
            Some(Delimited::Complete { .. })
        ));
        assert_eq!(body, b"hi\n");
    }

    #[test]
    fn w06_residue_before_the_start_marker_is_dropped() {
        let (start, end) = markers(NONCE);
        let output = format!("background noise\n{start}hi\n{end}0 /ws\n").into_bytes();
        let mut delimiter = Delimiter::new(NONCE);
        let mut body = Vec::new();
        let mut emit = |chunk: &[u8]| body.extend_from_slice(chunk);
        assert!(matches!(
            delimiter.push(&output, &mut emit),
            Some(Delimited::Complete { .. })
        ));
        assert_eq!(body, b"hi\n");
    }

    #[test]
    fn w07_nonces_are_unique_and_thirty_two_hex_characters() {
        let first = new_nonce().expect("nonce");
        let second = new_nonce().expect("nonce");
        assert_ne!(first, second);
        for nonce in [&first, &second] {
            assert_eq!(nonce.len(), 32);
            assert!(nonce.chars().all(|ch| ch.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn w08_single_quotes_dollars_and_backslashes_round_trip() {
        let command = "printf '%s\\n' \"$HOME\" `echo hi` \\n";
        let line = wrap_command(NONCE, command);
        // The quoted word is between `eval ` and ` </dev/null`.
        let quoted = line
            .split("eval ")
            .nth(1)
            .and_then(|rest| rest.split(" </dev/null;").next())
            .expect("a quoted command");
        assert!(quoted.starts_with('\''), "{quoted}");
        assert!(quoted.ends_with('\''), "{quoted}");
        assert!(!line.contains('\n'), "{line}");
        // Round trip through the same single-quote rule the wrapper uses.
        let unquoted = quoted.replace("'\\''", "'");
        assert_eq!(&unquoted[1..unquoted.len() - 1], command);
    }

    #[test]
    fn w09_an_exiting_shell_never_prints_the_end_marker() {
        let (start, _end) = markers(NONCE);
        assert_eq!(
            parse_delimited(format!("{start}bye\n").as_bytes(), NONCE),
            Delimited::Incomplete
        );
    }

    #[test]
    fn w11_the_markers_never_go_to_stderr() {
        let line = wrap_command(NONCE, "echo hi");
        assert!(!line.contains(">&2"), "{line}");
    }

    #[test]
    fn finish_flushes_a_held_back_body_tail_when_no_marker_arrived() {
        let (start, end) = markers(NONCE);
        let partial = format!("{start}hello{prefix}", prefix = &end[..3]);
        let mut delimiter = Delimiter::new(NONCE);
        let mut body = Vec::new();
        {
            let mut emit = |chunk: &[u8]| body.extend_from_slice(chunk);
            assert!(delimiter.push(partial.as_bytes(), &mut emit).is_none());
        }
        assert_eq!(body, b"");
        {
            let mut emit = |chunk: &[u8]| body.extend_from_slice(chunk);
            assert_eq!(delimiter.finish(&mut emit), Delimited::Incomplete);
        }
        assert_eq!(
            body,
            format!("hello{}", &end[..3]).as_bytes(),
            "the held-back tail is command output"
        );
    }

    #[test]
    fn an_unterminated_suffix_is_ambiguous_and_a_huge_one_settles_ambiguous() {
        let (start, end) = markers(NONCE);
        let mut delimiter = Delimiter::new(NONCE);
        let mut body = Vec::new();
        let mut emit = |chunk: &[u8]| body.extend_from_slice(chunk);
        let partial = format!("{start}hi\n{end}0 /ws");
        assert!(delimiter.push(partial.as_bytes(), &mut emit).is_none());
        assert_eq!(delimiter.settle(), Delimited::Ambiguous);

        let huge = format!("{start}hi\n{end}0 /{}", "x".repeat(MAX_SUFFIX_BYTES + 1));
        let mut delimiter = Delimiter::new(NONCE);
        assert_eq!(
            delimiter.push(huge.as_bytes(), &mut emit),
            Some(Delimited::Ambiguous)
        );
    }
}
