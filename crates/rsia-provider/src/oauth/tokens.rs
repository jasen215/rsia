//! The `oat1:` OAuth token bundle.
//!
//! A provider's OAuth state is stored as one secret value: a fixed prefix
//! followed by a compact JSON object. Keeping the whole bundle in a single
//! secret means the credential store keeps one entry per provider, and a
//! partially-written refresh never leaves an access token without its renewal
//! material.

use rsia_extension::SecretValue;
use rsia_protocol::Timestamp;
use serde::{Deserialize, Serialize};

use crate::secret::MAX_SECRET_BYTES;

/// The prefix that marks a secret value as an OAuth token bundle.
pub const TOKEN_PREFIX: &str = "oat1:";

/// Refresh this long before the access token expires.
pub const REFRESH_SKEW_MS: i64 = 300_000;

/// The longest accepted token string, in bytes.
const MAX_TOKEN_BYTES: usize = 4096;

/// An access token and the material needed to renew it.
///
/// `Debug` reports only the expiry and the shape of the token fields: a token
/// bundle is credential material and must never reach a log or an error.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokens {
    /// The bearer credential sent to the provider.
    pub access_token: String,
    /// The credential used to obtain a new access token, when the server
    /// issued one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// The instant the access token stops being valid.
    pub expires_at: Timestamp,
}

impl std::fmt::Debug for OAuthTokens {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OAuthTokens")
            .field("access_token", &"[redacted]")
            .field("refresh_token_present", &self.refresh_token.is_some())
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Why a token bundle could not be encoded or decoded. Every variant is a
/// category; no token material is ever carried in the error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    /// The value is not an `oat1:` bundle or a field has an invalid shape.
    Corrupt,
    /// The encoded bundle would exceed the secret byte limit.
    TooLarge,
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Corrupt => "corrupt OAuth token bundle",
            Self::TooLarge => "OAuth token bundle is too large",
        })
    }
}

impl std::error::Error for TokenError {}

impl OAuthTokens {
    /// Encode the bundle as one `SecretValue` with the `oat1:` prefix.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::TooLarge`] when the encoded bundle would exceed
    /// [`MAX_SECRET_BYTES`], and [`TokenError::Corrupt`] when a field has an
    /// invalid shape. The validation matches [`Self::decode`], so a bundle that
    /// encodes is always one that decodes.
    pub fn encode(&self) -> Result<SecretValue, TokenError> {
        let json = serde_json::to_string(self).map_err(|_| TokenError::Corrupt)?;
        let mut raw = String::with_capacity(TOKEN_PREFIX.len() + json.len());
        raw.push_str(TOKEN_PREFIX);
        raw.push_str(&json);
        if raw.len() > MAX_SECRET_BYTES {
            return Err(TokenError::TooLarge);
        }
        self.validate()?;
        Ok(SecretValue::new(raw))
    }

    /// Decode a bundle produced by [`Self::encode`].
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::TooLarge`] when the raw value exceeds
    /// [`MAX_SECRET_BYTES`], and [`TokenError::Corrupt`] when it does not carry
    /// the prefix, is not valid JSON, or has a field with an invalid shape.
    pub fn decode(raw: &str) -> Result<Self, TokenError> {
        if raw.len() > MAX_SECRET_BYTES {
            return Err(TokenError::TooLarge);
        }
        let body = raw.strip_prefix(TOKEN_PREFIX).ok_or(TokenError::Corrupt)?;
        let tokens: Self = serde_json::from_str(body).map_err(|_| TokenError::Corrupt)?;
        tokens.validate()?;
        Ok(tokens)
    }

    /// Whether the access token is due for renewal at `now_ms` Unix
    /// milliseconds. A token is refreshed at exactly the skew boundary and
    /// once it has expired.
    pub fn needs_refresh(&self, now_ms: i64) -> bool {
        self.expires_at.as_millis().saturating_sub(now_ms) <= REFRESH_SKEW_MS
    }

    /// The first 16 hex characters of SHA-256 over the raw bundle; the refresh
    /// manager keys its refusal marker on it so a rejected bundle is not
    /// retried until the stored value changes.
    pub fn fingerprint(raw: &str) -> String {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(raw.as_bytes());
        let mut hex = String::with_capacity(16);
        for byte in digest.iter().take(8) {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }

    fn validate(&self) -> Result<(), TokenError> {
        validate_token(&self.access_token)?;
        if let Some(refresh) = &self.refresh_token {
            validate_token(refresh)?;
        }
        if self.expires_at.as_millis() < 0 {
            return Err(TokenError::Corrupt);
        }
        Ok(())
    }
}

/// Whether `raw` looks like an `oat1:` bundle.
pub fn is_token_bundle(raw: &str) -> bool {
    raw.starts_with(TOKEN_PREFIX)
}

/// One token must be non-empty, visible ASCII, and at most 4096 bytes.
fn validate_token(token: &str) -> Result<(), TokenError> {
    if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
        return Err(TokenError::Corrupt);
    }
    if !token.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        return Err(TokenError::Corrupt);
    }
    Ok(())
}
