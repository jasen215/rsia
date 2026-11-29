//! The name key shared with the registry (spec 26 §3.2 rule 5).

use unicode_normalization::UnicodeNormalization;

/// The lookup key for a workspace name: NFC-normalized and lowercased.
#[must_use]
pub fn name_key(name: &str) -> String {
    name.nfc().collect::<String>().to_lowercase()
}
