//! Protocol versions and the range a server accepts.

use std::fmt;
use std::num::ParseIntError;
use std::str::FromStr;

use serde::Serialize;

/// A `protocol_version` value, written `"<major>.<minor>"` on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtocolVersion {
    /// Incompatible-change counter. A different major is rejected outright.
    pub major: u16,
    /// Compatible-addition counter. Any minor is accepted within a major.
    pub minor: u16,
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl FromStr for ProtocolVersion {
    type Err = VersionParseError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (major, minor) = input.split_once('.').ok_or(VersionParseError::Format)?;
        if major.is_empty() || minor.is_empty() {
            return Err(VersionParseError::Format);
        }
        let major = major.parse::<u16>().map_err(VersionParseError::Number)?;
        let minor = minor.parse::<u16>().map_err(VersionParseError::Number)?;
        Ok(ProtocolVersion { major, minor })
    }
}

/// Why a `protocol_version` string could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VersionParseError {
    /// The value is not `<major>.<minor>`.
    #[error("protocol_version must be \"<major>.<minor>\"")]
    Format,
    /// One side is not a `u16`.
    #[error("protocol_version component is not a valid number: {0}")]
    Number(#[source] ParseIntError),
}

/// The versions a server accepts. A different major never matches; minors are
/// open-ended unless `max_minor` is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VersionRange {
    /// The only accepted major.
    pub major: u16,
    /// Lowest accepted minor.
    pub min_minor: u16,
    /// Highest accepted minor. `None` means open-ended and serializes as `null`.
    pub max_minor: Option<u16>,
}

impl VersionRange {
    /// Whether `version` falls inside this range.
    pub fn accepts(&self, version: ProtocolVersion) -> bool {
        version.major == self.major
            && version.minor >= self.min_minor
            && self.max_minor.is_none_or(|max| version.minor <= max)
    }
}

/// The v1 protocol range: major 1, every minor.
pub const V1: VersionRange = VersionRange {
    major: 1,
    min_minor: 0,
    max_minor: None,
};

#[cfg(test)]
mod tests {
    use super::{ProtocolVersion, V1};

    #[test]
    fn parses_major_and_minor() {
        assert_eq!(
            "1.7".parse::<ProtocolVersion>().unwrap(),
            ProtocolVersion { major: 1, minor: 7 }
        );
        assert_eq!(ProtocolVersion { major: 1, minor: 0 }.to_string(), "1.0");
    }

    #[test]
    fn rejects_bad_versions() {
        for bad in [
            "", "1", "1.", ".1", "1.x", "1.0.0", "v1.0", "65536.0", "1.65536", "-1.0", " 1.0",
        ] {
            assert!(
                bad.parse::<ProtocolVersion>().is_err(),
                "{bad:?} should fail"
            );
        }
    }

    #[test]
    fn v1_accepts_same_major_and_any_minor() {
        assert!(V1.accepts(ProtocolVersion { major: 1, minor: 0 }));
        assert!(V1.accepts(ProtocolVersion { major: 1, minor: 7 }));
        assert!(!V1.accepts(ProtocolVersion { major: 2, minor: 0 }));
        assert!(!V1.accepts(ProtocolVersion { major: 0, minor: 9 }));
    }

    #[test]
    fn range_serializes_for_error_data() {
        assert_eq!(
            serde_json::to_string(&V1).unwrap(),
            r#"{"major":1,"min_minor":0,"max_minor":null}"#
        );
    }
}
