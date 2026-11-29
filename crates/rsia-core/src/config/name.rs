//! The one effective-name comparison key (spec 28.2 §3.1).

use unicode_normalization::UnicodeNormalization;

/// Fold an effective agent name for uniqueness comparison: NFC, lowercase.
#[must_use]
pub fn name_key(name: &str) -> String {
    name.nfc().collect::<String>().to_lowercase()
}
