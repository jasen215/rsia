//! Presence of a configured secret reference, without its value (spec 33).

use serde::{Deserialize, Serialize};

/// Presence of a configured secret reference, without its value:
/// `Present` holds an entry, `Absent` has none, `Unsupported` cannot be served.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretStateView {
    Present,
    Absent,
    Unsupported,
}

impl SecretStateView {
    /// The frozen snake_case name, used on the wire, in `details`, and in text.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Absent => "absent",
            Self::Unsupported => "unsupported",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SecretStateView;

    #[test]
    fn the_state_names_are_the_frozen_snake_case_words() {
        let states = [
            (SecretStateView::Present, "present"),
            (SecretStateView::Absent, "absent"),
            (SecretStateView::Unsupported, "unsupported"),
        ];
        for (state, name) in states {
            assert_eq!(state.as_str(), name);
            assert_eq!(serde_json::to_value(state).unwrap(), name);
        }
    }
}
