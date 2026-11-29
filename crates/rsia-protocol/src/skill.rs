//! Canonical skill names and the `skills.list` result (spec 126 §5.1, §6).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A validated canonical skill name: `^[a-z0-9]+(?:-[a-z0-9]+)*$`, 1..=64 bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SkillName(String);

/// Why a string is not a canonical skill name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkillNameError;

impl fmt::Display for SkillNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid skill name")
    }
}

impl std::error::Error for SkillNameError {}

impl SkillName {
    /// The byte cap from spec 126 §5.1.
    pub const MAX_BYTES: usize = 64;

    /// Validate `raw` and return the canonical name.
    pub fn parse(raw: &str) -> Result<Self, SkillNameError> {
        if raw.is_empty() || raw.len() > Self::MAX_BYTES {
            return Err(SkillNameError);
        }
        let mut previous_hyphen = true; // rejects a leading hyphen
        for byte in raw.bytes() {
            match byte {
                b'a'..=b'z' | b'0'..=b'9' => previous_hyphen = false,
                b'-' if !previous_hyphen => previous_hyphen = true,
                _ => return Err(SkillNameError),
            }
        }
        if previous_hyphen {
            return Err(SkillNameError); // rejects a trailing or doubled hyphen
        }
        Ok(Self(raw.to_string()))
    }

    /// The name as written on the wire and in the filesystem.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SkillName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for SkillName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SkillName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// The `skills.list` result: canonical names only, deduplicated and sorted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillsList {
    pub names: Vec<SkillName>,
}
