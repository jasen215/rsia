//! The secret value type and its structural redaction boundary.

use std::fmt;

use zeroize::{ZeroizeOnDrop, Zeroizing};

/// One provider secret.
///
/// The type is the only way a secret travels by value. It has no `Clone`, no
/// `Display`, and no `Serialize`, and its `Debug` prints a fixed marker, so a
/// secret cannot reach a log line, an event, or a serialized payload.
///
/// The payload is a [`Zeroizing<String>`], so the buffer is erased when the
/// value drops. That covers this process's `SecretValue` buffer only; the OS
/// environment block, the keyring library's return value, the header copies
/// `reqwest`/`hyper` keep, TLS buffers, core dumps, and swap are not covered
/// (spec 33.1 §4.1 rule 4).
///
/// ```compile_fail
/// let value = rsia_extension::SecretValue::new("x");
/// let _ = value.clone();
/// ```
/// ```compile_fail
/// let value = rsia_extension::SecretValue::new("x");
/// println!("{value}");
/// ```
/// ```compile_fail
/// let value = rsia_extension::SecretValue::new("x");
/// let _ = serde_json::to_string(&value);
/// ```
pub struct SecretValue(Zeroizing<String>);

/// `Zeroizing<Z>: ZeroizeOnDrop` covers the wrapper itself only; the marker
/// does not propagate to a struct that contains it, so this line is required.
impl ZeroizeOnDrop for SecretValue {}

impl SecretValue {
    /// Wraps the secret.
    #[must_use]
    pub fn new(secret: impl Into<String>) -> Self {
        Self(Zeroizing::new(secret.into()))
    }

    /// Borrows the secret.
    ///
    /// Only a `Provider` adapter may call this, immediately before handing the
    /// secret to its transport. The value must not be logged, stored in a
    /// message, or returned to the kernel.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::SecretValue;

    /// The payload must stay a `Zeroizing<String>`: that is the mechanism the
    /// whole memory guarantee rests on (spec 33.1 §4.1). Asserting against the
    /// field is what makes this fail when the payload is reverted to `String`;
    /// a bare `ZeroizeOnDrop` bound would stay green regardless, because the
    /// marker impl on `SecretValue` is hand-written and unconditional.
    #[test]
    fn the_payload_is_a_zeroizing_buffer() {
        let value = SecretValue::new("sk-live-123");
        let payload: &Zeroizing<String> = &value.0;
        assert_eq!(payload.as_str(), "sk-live-123");
        assert_eq!(value.expose(), "sk-live-123");
    }
}
