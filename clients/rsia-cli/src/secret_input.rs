//! Reading one secret from standard input without echoing it (spec 33 §4).
//!
//! The value is read once, capped at the store's limit, and never printed or
//! logged. On a Unix terminal echo is disabled for exactly the read and the
//! original terminal settings are restored on success and on error.

use std::fmt;
use std::io::{self, BufRead, Read};

use rsia_provider::secret::MAX_SECRET_BYTES;

/// Why a secret input was rejected or could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    /// The input was empty after the trailing newline was removed.
    Empty,
    /// The input exceeded [`MAX_SECRET_BYTES`].
    TooLarge,
    /// Standard input could not be read.
    Io,
}

impl fmt::Display for InputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "the secret must not be empty",
            Self::TooLarge => "the secret is too large",
            Self::Io => "could not read the secret from standard input",
        })
    }
}

impl std::error::Error for InputError {}

/// Validates one line of secret input.
///
/// Removes at most one trailing `\n` or `\r\n`, rejects an empty value, and
/// rejects a value longer than [`MAX_SECRET_BYTES`]. The returned slice is the
/// value without its line terminator.
///
/// # Errors
///
/// [`InputError::Empty`] or [`InputError::TooLarge`].
pub fn validate_secret_input(raw: &str) -> Result<&str, InputError> {
    let value = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw);
    if value.is_empty() {
        return Err(InputError::Empty);
    }
    if value.len() > MAX_SECRET_BYTES {
        return Err(InputError::TooLarge);
    }
    Ok(value)
}

/// Validates a buffer the caller already owns, removing its line ending in
/// place instead of copying it.
///
/// This is the zero-copy form of [`validate_secret_input`]: the returned buffer
/// is the same allocation, truncated to the validated prefix. Callers that
/// captured a secret into a `String` must use this rather than
/// `validate_secret_input(..).map(str::to_owned)`, which leaves a second,
/// never-cleared copy of the secret on the heap (spec 33.1 §4.1 rule 5).
///
/// # Errors
///
/// [`InputError::Empty`] or [`InputError::TooLarge`].
pub fn take_secret_input(mut raw: String) -> Result<String, InputError> {
    let kept = validate_secret_input(&raw)?.len();
    raw.truncate(kept);
    Ok(raw)
}

/// Rejects a captured value that carries a control character.
///
/// A secret is a token, never text: a control character in one is a typo or an
/// escape sequence, and storing it verbatim would make the value unusable. The
/// error is the message suffix each capture path prefixes with its own source
/// (`--value`, `--from-env <name>`, `--api-key`, or the prompt), so the rule and
/// its wording live in exactly one place.
///
/// # Errors
///
/// The shared suffix, `value contains control characters`.
pub fn reject_control_characters(value: &str) -> Result<(), &'static str> {
    if value.chars().any(char::is_control) {
        return Err("value contains control characters");
    }
    Ok(())
}

/// Reads one secret from standard input.
///
/// When standard input is a terminal on Unix, echo is turned off for the read
/// and the previous terminal attributes are restored afterwards. Otherwise a
/// single capped line is read from the pipe or file.
///
/// # Errors
///
/// [`InputError`] for an empty, oversized, or unreadable value.
pub fn read_secret_input() -> Result<String, InputError> {
    #[cfg(unix)]
    if is_terminal() {
        return read_hidden();
    }
    take_secret_input(read_line_capped()?)
}

/// Reads at most one line, stopping after [`MAX_SECRET_BYTES`] plus the two
/// bytes needed to detect an oversized value.
fn read_line_capped() -> Result<String, InputError> {
    let limit = u64::try_from(MAX_SECRET_BYTES).unwrap_or(u64::MAX) + 2;
    let mut input = io::stdin().lock().take(limit);
    let mut raw = String::new();
    input.read_line(&mut raw).map_err(|_| InputError::Io)?;
    Ok(raw)
}

#[cfg(unix)]
fn is_terminal() -> bool {
    rustix::termios::tcgetattr(rustix::stdio::stdin()).is_ok()
}

/// Reads one line with terminal echo disabled, restoring the original
/// attributes whether the read succeeds or fails.
#[cfg(unix)]
fn read_hidden() -> Result<String, InputError> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};

    let stdin = rustix::stdio::stdin();
    let original = tcgetattr(stdin).map_err(|_| InputError::Io)?;
    let mut hidden = original.clone();
    hidden.local_modes.remove(LocalModes::ECHO);
    tcsetattr(stdin, OptionalActions::Now, &hidden).map_err(|_| InputError::Io)?;

    let read = read_line_capped();
    let restored = tcsetattr(stdin, OptionalActions::Now, &original);

    match (read, restored) {
        (Ok(value), Ok(())) => take_secret_input(value),
        (Err(error), _) => Err(error),
        (Ok(_), Err(_)) => Err(InputError::Io),
    }
}
