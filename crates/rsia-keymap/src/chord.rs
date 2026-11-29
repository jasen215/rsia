//! Key names, chords, normalization, and canonical display (spec 60.2 §3.2).

use std::fmt;

/// A named key the keymap understands.
///
/// Printable input is [`KeyName::Char`]. The remaining variants exist so the
/// default table, conflict checks, and help text never depend on a terminal
/// library's key enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyName {
    Char(char),
    Enter,
    Esc,
    Tab,
    Backspace,
    Delete,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Space,
    Function(u8),
}

impl KeyName {
    /// Whether this key is a bare printable character.
    ///
    /// `Space` counts as printable: it is text in the composer and must not be
    /// claimed by a global action.
    #[must_use]
    pub const fn is_printable(self) -> bool {
        matches!(self, Self::Char(_) | Self::Space)
    }

    /// The canonical display form fixed by spec 60.2 §3.2 rule 1.
    #[must_use]
    pub fn display(self) -> String {
        match self {
            Self::Char(c) => c.to_string(),
            Self::Enter => "Enter".to_string(),
            Self::Esc => "Esc".to_string(),
            Self::Tab => "tab".to_string(),
            Self::Backspace => "backspace".to_string(),
            Self::Delete => "delete".to_string(),
            Self::Up => "up".to_string(),
            Self::Down => "down".to_string(),
            Self::Left => "left".to_string(),
            Self::Right => "right".to_string(),
            Self::Home => "home".to_string(),
            Self::End => "end".to_string(),
            Self::PageUp => "pageup".to_string(),
            Self::PageDown => "pagedown".to_string(),
            Self::Space => "space".to_string(),
            Self::Function(number) => format!("F{number}"),
        }
    }
}

/// One key plus its modifiers.
///
/// Equality is structural: [`Self::parse`] normalizes synonyms and character
/// case, so two chords that display identically always compare equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyChord {
    pub key: KeyName,
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
}

impl KeyChord {
    /// A chord with no modifiers.
    #[must_use]
    pub const fn plain(key: KeyName) -> Self {
        Self {
            key,
            ctrl: false,
            alt: false,
            shift: false,
        }
    }

    /// A chord with `Ctrl`.
    #[must_use]
    pub const fn ctrl(key: KeyName) -> Self {
        Self {
            key,
            ctrl: true,
            alt: false,
            shift: false,
        }
    }

    /// A chord with `Alt`.
    #[must_use]
    pub const fn alt(key: KeyName) -> Self {
        Self {
            key,
            ctrl: false,
            alt: true,
            shift: false,
        }
    }

    /// A chord with `Shift`.
    #[must_use]
    pub const fn shift(key: KeyName) -> Self {
        Self {
            key,
            ctrl: false,
            alt: false,
            shift: true,
        }
    }

    /// Whether a user may bind this chord to a rebindable action.
    ///
    /// Spec 28.1 §3.3 requires `ctrl` or `alt`, or a function key, so an
    /// override can never shadow the composer's printable input.
    #[must_use]
    pub const fn is_user_bindable(self) -> bool {
        self.ctrl || self.alt || matches!(self.key, KeyName::Function(_))
    }

    /// The canonical display string: `ctrl`, `alt`, `shift`, then the key.
    #[must_use]
    pub fn canonical(self) -> String {
        let mut text = String::new();
        for (active, name) in [
            (self.ctrl, "ctrl"),
            (self.alt, "alt"),
            (self.shift, "shift"),
        ] {
            if active {
                text.push_str(name);
                text.push('+');
            }
        }
        text.push_str(&self.key.display());
        text
    }

    /// Parses a chord, normalizing modifier order and case.
    ///
    /// `control` is `ctrl`; `esc` and `escape` are the same key. Modifiers may
    /// appear in any order. A second occurrence of one modifier is an error.
    pub fn parse(text: &str) -> Result<Self, ParseKeyError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(ParseKeyError::Empty);
        }
        let mut ctrl = false;
        let mut alt = false;
        let mut shift = false;
        let mut key = None;
        for token in trimmed.split('+') {
            let token = token.trim();
            if token.is_empty() {
                return Err(ParseKeyError::UnknownToken(String::new()));
            }
            let lower = token.to_ascii_lowercase();
            match lower.as_str() {
                "ctrl" | "control" => {
                    if ctrl {
                        return Err(ParseKeyError::DuplicateModifier("ctrl".to_string()));
                    }
                    ctrl = true;
                }
                "alt" | "option" => {
                    if alt {
                        return Err(ParseKeyError::DuplicateModifier("alt".to_string()));
                    }
                    alt = true;
                }
                "shift" => {
                    if shift {
                        return Err(ParseKeyError::DuplicateModifier("shift".to_string()));
                    }
                    shift = true;
                }
                _ => {
                    if key.is_some() {
                        return Err(ParseKeyError::UnknownToken(token.to_string()));
                    }
                    key = Some(parse_key(token)?);
                }
            }
        }
        let Some(key) = key else {
            return Err(ParseKeyError::Empty);
        };
        // Text notation is case-insensitive and never implies Shift: `A` parses
        // to `a`, so a hand-written table and a crossterm event agree.
        let key = match key {
            KeyName::Char(c) if c.is_ascii_uppercase() => KeyName::Char(c.to_ascii_lowercase()),
            other => other,
        };
        Ok(Self {
            key,
            ctrl,
            alt,
            shift,
        })
    }
}

impl fmt::Display for KeyChord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.canonical())
    }
}

/// Why a key chord string could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseKeyError {
    /// The input had no key token.
    Empty,
    /// The token is not a modifier or a known key.
    UnknownToken(String),
    /// A modifier appeared twice.
    DuplicateModifier(String),
}

impl fmt::Display for ParseKeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("key chord is empty"),
            Self::UnknownToken(token) => write!(formatter, "unknown key token `{token}`"),
            Self::DuplicateModifier(token) => write!(formatter, "duplicate modifier `{token}`"),
        }
    }
}

impl std::error::Error for ParseKeyError {}

fn parse_key(token: &str) -> Result<KeyName, ParseKeyError> {
    let lower = token.to_ascii_lowercase();
    let named = match lower.as_str() {
        "enter" => Some(KeyName::Enter),
        "esc" | "escape" => Some(KeyName::Esc),
        "tab" => Some(KeyName::Tab),
        "backspace" => Some(KeyName::Backspace),
        "delete" => Some(KeyName::Delete),
        "up" => Some(KeyName::Up),
        "down" => Some(KeyName::Down),
        "left" => Some(KeyName::Left),
        "right" => Some(KeyName::Right),
        "home" => Some(KeyName::Home),
        "end" => Some(KeyName::End),
        "pageup" => Some(KeyName::PageUp),
        "pagedown" | "page-down" => Some(KeyName::PageDown),
        "space" => Some(KeyName::Space),
        _ => None,
    };
    if let Some(key) = named {
        return Ok(key);
    }
    if let Some(number) = lower.strip_prefix('f')
        && let Ok(number) = number.parse::<u8>()
        && number > 0
    {
        return Ok(KeyName::Function(number));
    }
    let mut chars = token.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => Ok(KeyName::Char(c)),
        _ => Err(ParseKeyError::UnknownToken(token.to_string())),
    }
}
