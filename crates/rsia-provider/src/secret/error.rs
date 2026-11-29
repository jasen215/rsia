//! The payload-free secret failure taxonomy (spec 33 §3).

use std::fmt;

/// The six ways a secret operation can fail.
///
/// Variants carry no payload on purpose: a backend message can name the entry
/// or echo encoded content, so only the variant reaches errors, events, and
/// logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretError {
    /// The entry does not exist.
    NotFound,
    /// The backend exists but cannot serve right now (locked, timed out).
    Unavailable,
    /// The user, an ACL, or the file mode refused access.
    Denied,
    /// The entry exists but cannot be decoded.
    Corrupt,
    /// A `store:` source failed its permission or size checks.
    Insecure,
    /// Any other backend failure.
    Backend,
}

impl SecretError {
    /// The fixed human-readable reason. Never includes backend text.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::NotFound => "secret not found",
            Self::Unavailable => "secret backend unavailable",
            Self::Denied => "secret access denied",
            Self::Corrupt => "secret is corrupt",
            Self::Insecure => "secret file is insecure",
            Self::Backend => "secret backend error",
        }
    }

    /// The snake_case variant name, for structured logs and events.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Unavailable => "unavailable",
            Self::Denied => "denied",
            Self::Corrupt => "corrupt",
            Self::Insecure => "insecure",
            Self::Backend => "backend",
        }
    }
}

impl fmt::Display for SecretError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.reason())
    }
}
