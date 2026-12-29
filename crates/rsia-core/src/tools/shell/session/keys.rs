//! Named key input for process sessions (spec 52.5 §3 rule 2).
//!
//! The whitelist is fixed and every byte has exactly one spelling: `tab` is
//! the only spelling of 0x09, `submit: true` the only way to send CR, and
//! `enter`, `ctrl-i`, `ctrl-j`, `ctrl-m` are rejected (spec 52.5 D30). Unknown
//! names are rejected, never sent as text (D26).

use super::ansi::SessionModes;
use super::error::SessionError;
use super::registry::WriteSurface;

/// Every accepted key name, in the order the model description lists them
/// (spec 52.5 §3 rule 2, D30).
pub const KEY_NAMES: [&str; 37] = [
    "escape",
    "tab",
    "backtab",
    "backspace",
    "delete",
    "insert",
    "pageup",
    "pagedown",
    "up",
    "down",
    "right",
    "left",
    "home",
    "end",
    "ctrl-a",
    "ctrl-b",
    "ctrl-c",
    "ctrl-d",
    "ctrl-e",
    "ctrl-f",
    "ctrl-g",
    "ctrl-h",
    "ctrl-k",
    "ctrl-l",
    "ctrl-n",
    "ctrl-o",
    "ctrl-p",
    "ctrl-q",
    "ctrl-r",
    "ctrl-s",
    "ctrl-t",
    "ctrl-u",
    "ctrl-v",
    "ctrl-w",
    "ctrl-x",
    "ctrl-y",
    "ctrl-z",
];

/// The bracketed paste start marker (spec 52.5 §3 rule 4).
pub const BRACKETED_PASTE_START: &[u8] = b"\x1b[200~";
/// The bracketed paste end marker (spec 52.5 §3 rule 4).
pub const BRACKETED_PASTE_END: &[u8] = b"\x1b[201~";
/// The write payload ceiling in bytes (spec 52.5 §3 rule 3, spec 52.1 rule 2).
pub const MAX_WRITE_PAYLOAD_BYTES: usize = 8192;

/// Whether `name` is one of the fixed key names (spec 52.5 §3 rule 2).
///
/// Derived from [`KeyName::parse`] so the list the model reads and the parser
/// can never drift apart.
#[must_use]
pub fn key_name_is_whitelisted(name: &str) -> bool {
    KeyName::parse(name).is_some()
}

/// The one submit byte a `submit: true` write appends (spec 52.1 rule 9).
#[must_use]
pub const fn submit_byte(pty: bool) -> u8 {
    if pty { b'\r' } else { b'\n' }
}

/// The whitelist as one comma-separated string for descriptions and errors.
#[must_use]
pub fn key_name_list() -> String {
    KEY_NAMES.join(", ")
}

/// One accepted key name (spec 52.5 §3 rule 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyName {
    /// ESC.
    Escape,
    /// Tab (0x09).
    Tab,
    /// Shift+Tab (`ESC[Z`).
    BackTab,
    /// DEL (0x7f).
    Backspace,
    /// Delete (`ESC[3~`).
    Delete,
    /// Insert (`ESC[2~`).
    Insert,
    /// Page up (`ESC[5~`).
    PageUp,
    /// Page down (`ESC[6~`).
    PageDown,
    /// Up arrow; CSI or SS3 with DECCKM.
    Up,
    /// Down arrow; CSI or SS3 with DECCKM.
    Down,
    /// Right arrow; CSI or SS3 with DECCKM.
    Right,
    /// Left arrow; CSI or SS3 with DECCKM.
    Left,
    /// Home; CSI or SS3 with DECCKM.
    Home,
    /// End; CSI or SS3 with DECCKM.
    End,
    /// `ctrl-<letter>` for the 23 allowed letters (spec 52.5 D30).
    Ctrl(CtrlLetter),
}

/// One allowed `ctrl-<letter>` letter, validated at construction so the byte
/// arithmetic cannot overflow (spec 52.5 §3 rule 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtrlLetter(u8);

impl CtrlLetter {
    /// The allowed letters are `a` to `z` without `i`, `j`, and `m`.
    fn new(letter: u8) -> Option<Self> {
        (letter.is_ascii_lowercase() && !matches!(letter, b'i' | b'j' | b'm'))
            .then_some(Self(letter))
    }

    /// The control byte this letter sends (`ctrl-a` is 0x01).
    #[must_use]
    pub fn byte(self) -> u8 {
        self.0 - b'a' + 1
    }

    /// The lowercase letter.
    #[must_use]
    pub fn letter(self) -> char {
        char::from(self.0)
    }
}

impl KeyName {
    /// Parses one key name; case-sensitive and whitelist-only.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "escape" => Some(Self::Escape),
            "tab" => Some(Self::Tab),
            "backtab" => Some(Self::BackTab),
            "backspace" => Some(Self::Backspace),
            "delete" => Some(Self::Delete),
            "insert" => Some(Self::Insert),
            "pageup" => Some(Self::PageUp),
            "pagedown" => Some(Self::PageDown),
            "up" => Some(Self::Up),
            "down" => Some(Self::Down),
            "right" => Some(Self::Right),
            "left" => Some(Self::Left),
            "home" => Some(Self::Home),
            "end" => Some(Self::End),
            other => {
                let letter = other.strip_prefix("ctrl-")?;
                let mut chars = letter.chars();
                let ch = chars.next()?;
                if chars.next().is_some() || !ch.is_ascii() {
                    return None;
                }
                CtrlLetter::new(ch as u8).map(Self::Ctrl)
            }
        }
    }

    /// The whitelisted spelling of this key, for summaries and audit rows.
    #[must_use]
    pub fn as_str(self) -> String {
        match self {
            Self::Escape => "escape".to_owned(),
            Self::Tab => "tab".to_owned(),
            Self::BackTab => "backtab".to_owned(),
            Self::Backspace => "backspace".to_owned(),
            Self::Delete => "delete".to_owned(),
            Self::Insert => "insert".to_owned(),
            Self::PageUp => "pageup".to_owned(),
            Self::PageDown => "pagedown".to_owned(),
            Self::Up => "up".to_owned(),
            Self::Down => "down".to_owned(),
            Self::Right => "right".to_owned(),
            Self::Left => "left".to_owned(),
            Self::Home => "home".to_owned(),
            Self::End => "end".to_owned(),
            Self::Ctrl(letter) => format!("ctrl-{}", letter.letter()),
        }
    }

    /// How many bytes this key sends. Cursor keys are three bytes in both
    /// modes, so the length never depends on `modes`.
    #[must_use]
    pub const fn encoded_len(self) -> usize {
        match self {
            Self::Escape | Self::Tab | Self::Backspace | Self::Ctrl(_) => 1,
            Self::BackTab
            | Self::Up
            | Self::Down
            | Self::Right
            | Self::Left
            | Self::Home
            | Self::End => 3,
            Self::Delete | Self::Insert | Self::PageUp | Self::PageDown => 4,
        }
    }

    /// Appends the bytes this key sends under `modes` (spec 52.5 §3 rule 2).
    pub fn push_bytes(self, out: &mut Vec<u8>, modes: SessionModes) {
        match self {
            Self::Escape => out.push(0x1b),
            Self::Tab => out.push(0x09),
            Self::BackTab => out.extend_from_slice(b"\x1b[Z"),
            Self::Backspace => out.push(0x7f),
            Self::Delete => out.extend_from_slice(b"\x1b[3~"),
            Self::Insert => out.extend_from_slice(b"\x1b[2~"),
            Self::PageUp => out.extend_from_slice(b"\x1b[5~"),
            Self::PageDown => out.extend_from_slice(b"\x1b[6~"),
            Self::Up => out.extend_from_slice(if modes.app_cursor {
                b"\x1bOA"
            } else {
                b"\x1b[A"
            }),
            Self::Down => {
                out.extend_from_slice(if modes.app_cursor {
                    b"\x1bOB"
                } else {
                    b"\x1b[B"
                });
            }
            Self::Right => {
                out.extend_from_slice(if modes.app_cursor {
                    b"\x1bOC"
                } else {
                    b"\x1b[C"
                });
            }
            Self::Left => {
                out.extend_from_slice(if modes.app_cursor {
                    b"\x1bOD"
                } else {
                    b"\x1b[D"
                });
            }
            Self::Home => {
                out.extend_from_slice(if modes.app_cursor {
                    b"\x1bOH"
                } else {
                    b"\x1b[H"
                });
            }
            Self::End => out.extend_from_slice(if modes.app_cursor {
                b"\x1bOF"
            } else {
                b"\x1b[F"
            }),
            Self::Ctrl(letter) => out.push(letter.byte()),
        }
    }
}

/// A key name that is not on the whitelist (spec 52.5 D26).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownKey {
    /// The rejected name.
    pub name: String,
}

/// Parses a key sequence in order, rejecting the first unknown name.
///
/// # Errors
///
/// Returns [`UnknownKey`] naming the first entry outside the whitelist.
pub fn parse_keys(names: &[String]) -> Result<Vec<KeyName>, UnknownKey> {
    let mut keys = Vec::with_capacity(names.len());
    for name in names {
        match KeyName::parse(name) {
            Some(key) => keys.push(key),
            None => {
                return Err(UnknownKey { name: name.clone() });
            }
        }
    }
    Ok(keys)
}

/// Encodes a key sequence in order under `modes` (spec 52.5 §3 rule 2).
#[must_use]
pub fn encode_keys(keys: &[KeyName], modes: SessionModes) -> Vec<u8> {
    let mut out = Vec::new();
    for key in keys {
        key.push_bytes(&mut out, modes);
    }
    out
}

/// Why a write payload was rejected (spec 52.5 §3 rules 3 and 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadRejection {
    /// The counted payload (text, paste markers, keys) exceeds
    /// [`MAX_WRITE_PAYLOAD_BYTES`].
    TooLarge {
        /// The counted payload size in bytes.
        bytes: usize,
    },
    /// The text contains a NUL byte.
    Nul,
    /// `paste` was requested without any text to paste.
    EmptyPaste,
}

impl PayloadRejection {
    /// The argument field the rejection is reported under: `text` when no key
    /// name was given, `keys` when one was.
    #[must_use]
    pub const fn field(self, keys_empty: bool) -> &'static str {
        if keys_empty { "text" } else { "keys" }
    }

    /// The message the model sees (spec 52.5 §3 rules 2–4).
    #[must_use]
    pub fn message(self) -> String {
        match self {
            Self::TooLarge { .. } => {
                format!("write payload exceeds {MAX_WRITE_PAYLOAD_BYTES} bytes")
            }
            Self::Nul => "must not contain NUL".to_owned(),
            Self::EmptyPaste => "paste requires non-empty text".to_owned(),
        }
    }
}

/// Checks the text, paste, and size rules and returns the counted payload
/// bytes: text bytes, the 12 paste marker bytes, and the encoded keys. The
/// submit byte is neither counted nor inspected here (spec 52.5 §3 rule 3).
///
/// # Errors
///
/// Returns [`PayloadRejection`] on empty pasted text, a NUL byte, or a counted
/// payload above [`MAX_WRITE_PAYLOAD_BYTES`].
pub fn count_payload(
    text: Option<&str>,
    keys: &[KeyName],
    paste: bool,
) -> Result<usize, PayloadRejection> {
    let text = text.unwrap_or("");
    if paste && text.is_empty() {
        return Err(PayloadRejection::EmptyPaste);
    }
    if text.as_bytes().contains(&0) {
        return Err(PayloadRejection::Nul);
    }
    let markers = if paste {
        BRACKETED_PASTE_START.len() + BRACKETED_PASTE_END.len()
    } else {
        0
    };
    let counted = text.len() + markers + keys.iter().map(|key| key.encoded_len()).sum::<usize>();
    if counted > MAX_WRITE_PAYLOAD_BYTES {
        return Err(PayloadRejection::TooLarge { bytes: counted });
    }
    Ok(counted)
}

/// Builds the exact bytes one `write` sends, in the fixed order text (or
/// paste-wrapped text) then keys then the submit byte (spec 52.5 §3 rule 1).
///
/// # Errors
///
/// Returns [`PayloadRejection`] from [`count_payload`].
pub fn write_payload(
    text: Option<&str>,
    keys: &[KeyName],
    paste: bool,
    submit: bool,
    pty: bool,
    modes: SessionModes,
) -> Result<Vec<u8>, PayloadRejection> {
    let counted = count_payload(text, keys, paste)?;
    let mut out = Vec::with_capacity(counted + usize::from(submit));
    if paste {
        out.extend_from_slice(BRACKETED_PASTE_START);
    }
    out.extend_from_slice(text.unwrap_or("").as_bytes());
    if paste {
        out.extend_from_slice(BRACKETED_PASTE_END);
    }
    for key in keys {
        key.push_bytes(&mut out, modes);
    }
    if submit {
        out.push(submit_byte(pty));
    }
    Ok(out)
}

/// Validates the session-dependent prerequisites of a key or paste write and
/// returns the exact bytes it sends (spec 52.5 §3 rules 2–6).
///
/// # Errors
///
/// Returns [`SessionError::InvalidParams`] when the session is not a pty, the
/// bracketed paste mode is off under `paste`, a key name is unknown, or the
/// payload exceeds [`MAX_WRITE_PAYLOAD_BYTES`].
pub(crate) fn encode_write_request(
    surface: WriteSurface,
    text: Option<&str>,
    keys: &[String],
    paste: bool,
    submit: bool,
) -> Result<Vec<u8>, SessionError> {
    let invalid = |field: &str, message: String| SessionError::InvalidParams {
        field: field.to_owned(),
        message,
    };
    if !surface.pty {
        let field = if keys.is_empty() { "paste" } else { "keys" };
        return Err(invalid(
            field,
            "session is not a PTY; keys and paste are only valid for PTY sessions".to_owned(),
        ));
    }
    if paste && !surface.modes.bracketed_paste {
        return Err(invalid(
            "paste",
            "bracketed paste is not enabled in this session; send the text without paste"
                .to_owned(),
        ));
    }
    let parsed = parse_keys(keys).map_err(unknown_key_invalid)?;
    write_payload(text, &parsed, paste, submit, surface.pty, surface.modes)
        .map_err(|rejection| invalid(rejection.field(keys.is_empty()), rejection.message()))
}

/// The `invalid_params` error for the first unknown key name, listing the
/// whitelist (spec 52.5 §3 rule 2).
pub(crate) fn unknown_key_invalid(unknown: UnknownKey) -> SessionError {
    SessionError::InvalidParams {
        field: "keys".to_owned(),
        message: format!(
            "unknown key name {}; allowed: {}",
            unknown.name,
            key_name_list()
        ),
    }
}
