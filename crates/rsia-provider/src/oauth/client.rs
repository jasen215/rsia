//! Token endpoint requests and the response shapes every OAuth path shares.
//!
//! An authorization-code exchange, a device poll, and a refresh all read the
//! same token document: `access_token` plus `expires_in` are required,
//! `refresh_token` is optional, and the response is an error object when the
//! request was rejected. The helpers here keep that shape in one place and
//! reduce every failure to a category, never to response bytes.

use std::time::Duration;

use rsia_core::config::ProviderOAuthConfig;
use rsia_protocol::Timestamp;

use super::login::LoginError;
use super::{OAuthClock, OAuthError, OAuthTokens, TokenResponse, TokenTransport};

/// How long a transient refresh waits before its one retry.
const REFRESH_RETRY_DELAY: Duration = Duration::from_millis(200);

/// Why a token refresh did not produce fresh tokens. Every variant is a fixed
/// category; no token, response body, or `error_description` is carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshError {
    /// The token store read returned "not found", so no bundle was read and
    /// no request was made. The store's read result decided this, not the
    /// bundle's contents; compare [`Self::Unusable`].
    Missing,
    /// The stored bundle could not be decoded.
    Corrupt,
    /// The provider has no OAuth configuration.
    Unconfigured,
    /// A network, timeout, or server-side failure; a later attempt may work.
    Transient,
    /// The authorization server rejected the refresh token.
    Permanent,
    /// Refreshed tokens could not be written back to the store.
    Persist,
    /// A stored bundle was read but carries no refresh token, so no request
    /// was made. The bundle exists; compare [`Self::Missing`], where the store
    /// held no bundle at all.
    Unusable,
}

impl RefreshError {
    /// The stable log label for this failure.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Corrupt => "corrupt",
            Self::Unconfigured => "unconfigured",
            Self::Transient => "transient",
            Self::Permanent => "permanent",
            Self::Persist => "persist",
            Self::Unusable => "unusable",
        }
    }

    /// Whether only a new login can clear this failure.
    ///
    /// A rejected refresh token ([`Self::Permanent`]), a bundle with no refresh
    /// token ([`Self::Unusable`]), and a bundle that does not decode
    /// ([`Self::Corrupt`]) leave nothing to retry, so callers name the one
    /// command that replaces the bundle. The remaining classes can succeed
    /// unchanged on a later attempt.
    #[must_use]
    pub const fn needs_login(self) -> bool {
        matches!(self, Self::Permanent | Self::Unusable | Self::Corrupt)
    }
}

/// Renew an access token with the stored refresh token.
///
/// Posts `grant_type=refresh_token` with the refresh token and client id. A
/// successful response that omits `refresh_token` keeps the stored one. A
/// transient failure (transport, timeout, 408, 429, 5xx, or the server's
/// `server_error`/`temporarily_unavailable`) is retried exactly once; every
/// other rejection is permanent and is not retried.
///
/// # Errors
///
/// Returns [`RefreshError::Unusable`] when the bundle has no refresh token,
/// before any request. The returned tokens never carry a response body.
pub async fn refresh_tokens(
    oauth: &ProviderOAuthConfig,
    tokens: &OAuthTokens,
    transport: &dyn TokenTransport,
    clock: &dyn OAuthClock,
) -> Result<OAuthTokens, RefreshError> {
    let refresh_token = tokens
        .refresh_token
        .as_deref()
        .ok_or(RefreshError::Unusable)?;
    let fields = form(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", oauth.client_id.as_str()),
    ]);
    let mut attempt = 0;
    loop {
        let outcome = match transport.post_form(&oauth.token_url, &fields).await {
            Err(_) => Err(RefreshError::Transient),
            Ok(response) if response.is_success() => parse_token_response(&response, clock)
                .map(|fresh| OAuthTokens {
                    refresh_token: fresh.refresh_token.or_else(|| tokens.refresh_token.clone()),
                    ..fresh
                })
                .map_err(|_| RefreshError::Transient),
            Ok(response) if transient_status(response.status) => Err(RefreshError::Transient),
            Ok(response) => Err(classify_rejection(&response)),
        };
        match outcome {
            Ok(refreshed) => return Ok(refreshed),
            Err(RefreshError::Transient) if attempt == 0 => {
                attempt = 1;
                tokio::time::sleep(REFRESH_RETRY_DELAY).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Revoke a token at the configured RFC 7009 endpoint.
///
/// Posts `token`, `token_type_hint=refresh_token`, and `client_id`. Returns
/// `Ok(())` without a request when the provider has no `revocation_url`; a
/// transport failure keeps its [`OAuthError`] and a non-2xx response is
/// [`OAuthError::Rejected`], both for the caller to warn on.
///
/// # Errors
///
/// Returns the transport category when the request fails and
/// [`OAuthError::Rejected`] when the server answers outside 2xx.
pub async fn revoke_token(
    oauth: &ProviderOAuthConfig,
    token: &str,
    transport: &dyn TokenTransport,
) -> Result<(), OAuthError> {
    let Some(url) = oauth.revocation_url.as_deref() else {
        return Ok(());
    };
    let fields = form(&[
        ("token", token),
        ("token_type_hint", "refresh_token"),
        ("client_id", oauth.client_id.as_str()),
    ]);
    let response = transport.post_form(url, &fields).await?;
    if response.is_success() {
        Ok(())
    } else {
        Err(OAuthError::Rejected)
    }
}

/// Whether a status is a transient server-side failure.
fn transient_status(status: u16) -> bool {
    matches!(status, 408 | 429) || (500..600).contains(&status)
}

/// Classify a rejection that is not a transient status.
///
/// The server's own `server_error` and `temporarily_unavailable` codes are
/// transient; 401/403 and every other 4xx (including one with no error code)
/// are permanent.
fn classify_rejection(response: &TokenResponse) -> RefreshError {
    if matches!(response.status, 401 | 403) {
        return RefreshError::Permanent;
    }
    match error_code(response) {
        Ok(code) if matches!(code.as_str(), "server_error" | "temporarily_unavailable") => {
            RefreshError::Transient
        }
        _ => RefreshError::Permanent,
    }
}

/// Exchange an authorization code for tokens with PKCE.
///
/// Posts `grant_type=authorization_code` with the code, redirect URI, client
/// id, and verifier. A non-2xx response is [`LoginError::Rejected`].
pub(crate) async fn exchange_code(
    oauth: &ProviderOAuthConfig,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
    transport: &dyn TokenTransport,
    clock: &dyn OAuthClock,
) -> Result<OAuthTokens, LoginError> {
    let fields = form(&[
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", oauth.client_id.as_str()),
        ("code_verifier", verifier),
    ]);
    let response = transport
        .post_form(&oauth.token_url, &fields)
        .await
        .map_err(|_| LoginError::Transport)?;
    require_success(&response)?;
    parse_token_response(&response, clock)
}

/// Reject a non-2xx token or device-authorization response.
pub(crate) fn require_success(response: &TokenResponse) -> Result<(), LoginError> {
    if response.is_success() {
        Ok(())
    } else {
        Err(LoginError::Rejected)
    }
}

/// Parse a successful token document into a bundle stamped with `clock`.
///
/// `access_token` and a non-negative `expires_in` are required;
/// `refresh_token` is optional. An unparsable body, a missing field, or an
/// `expires_at` that overflows is [`LoginError::Protocol`].
pub(crate) fn parse_token_response(
    response: &TokenResponse,
    clock: &dyn OAuthClock,
) -> Result<OAuthTokens, LoginError> {
    let body: serde_json::Value =
        serde_json::from_slice(&response.body).map_err(|_| LoginError::Protocol)?;
    let access_token = required(&body, "access_token")?;
    let refresh_token = optional_string(&body, "refresh_token")?;
    let expires_in = required_u64(&body, "expires_in")?;
    let expires_in_ms = i64::try_from(expires_in)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1000))
        .ok_or(LoginError::Protocol)?;
    let expires_at = clock
        .now_ms()
        .checked_add(expires_in_ms)
        .ok_or(LoginError::Protocol)?;
    Ok(OAuthTokens {
        access_token,
        refresh_token,
        expires_at: Timestamp::from_millis(expires_at),
    })
}

/// The authorization-server `error` code from a rejected response.
///
/// A missing or non-string `error` is [`LoginError::Protocol`]; the returned
/// code is a short opaque token, never the response body.
pub(crate) fn error_code(response: &TokenResponse) -> Result<String, LoginError> {
    let body: serde_json::Value =
        serde_json::from_slice(&response.body).map_err(|_| LoginError::Protocol)?;
    required(&body, "error")
}

/// A required non-empty string field.
pub(crate) fn required(body: &serde_json::Value, key: &str) -> Result<String, LoginError> {
    body.get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or(LoginError::Protocol)
}

/// A required non-negative integer field.
pub(crate) fn required_u64(body: &serde_json::Value, key: &str) -> Result<u64, LoginError> {
    optional_u64(body, key)?.ok_or(LoginError::Protocol)
}

/// An optional non-negative integer field, absent or `null` when the server
/// omitted it.
pub(crate) fn optional_u64(body: &serde_json::Value, key: &str) -> Result<Option<u64>, LoginError> {
    match body.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or(LoginError::Protocol),
    }
}

/// An optional non-empty string field, absent or `null` when the server
/// omitted it.
fn optional_string(body: &serde_json::Value, key: &str) -> Result<Option<String>, LoginError> {
    match body.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(value)) if !value.is_empty() => Ok(Some(value.clone())),
        Some(_) => Err(LoginError::Protocol),
    }
}

/// Build an owned form body in the order the fields were given.
pub(crate) fn form(fields: &[(&str, &str)]) -> Vec<(String, String)> {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct FixedClock(i64);

    impl OAuthClock for FixedClock {
        fn now_ms(&self) -> i64 {
            self.0
        }
    }

    fn response(value: serde_json::Value) -> TokenResponse {
        TokenResponse {
            status: 200,
            body: serde_json::to_vec(&value).expect("test JSON serializes"),
        }
    }

    fn malformed() -> TokenResponse {
        TokenResponse {
            status: 200,
            body: b"not json".to_vec(),
        }
    }

    #[test]
    fn parse_accepts_a_complete_document() {
        let tokens = parse_token_response(
            &response(json!({"access_token": "a", "refresh_token": "r", "expires_in": 60})),
            &FixedClock(1_000),
        )
        .expect("a complete document parses");
        assert_eq!(tokens.access_token, "a");
        assert_eq!(tokens.refresh_token.as_deref(), Some("r"));
        assert_eq!(tokens.expires_at.as_millis(), 61_000);
    }

    #[test]
    fn parse_rejects_an_overflowing_expiry() {
        assert_eq!(
            parse_token_response(
                &response(json!({"access_token": "a", "expires_in": u64::MAX})),
                &FixedClock(0),
            ),
            Err(LoginError::Protocol),
        );
        assert_eq!(
            parse_token_response(
                &response(json!({"access_token": "a", "expires_in": i64::MAX})),
                &FixedClock(0),
            ),
            Err(LoginError::Protocol),
        );
        assert_eq!(
            parse_token_response(
                &response(json!({"access_token": "a", "expires_in": 1})),
                &FixedClock(i64::MAX),
            ),
            Err(LoginError::Protocol),
        );
    }

    #[test]
    fn parse_rejects_an_empty_access_token() {
        assert_eq!(
            parse_token_response(
                &response(json!({"access_token": "", "expires_in": 60})),
                &FixedClock(0),
            ),
            Err(LoginError::Protocol),
        );
    }

    #[test]
    fn parse_rejects_an_empty_or_non_string_refresh_token() {
        assert_eq!(
            parse_token_response(
                &response(json!({"access_token": "a", "refresh_token": "", "expires_in": 60})),
                &FixedClock(0),
            ),
            Err(LoginError::Protocol),
        );
        assert_eq!(
            parse_token_response(
                &response(json!({"access_token": "a", "refresh_token": 1, "expires_in": 60})),
                &FixedClock(0),
            ),
            Err(LoginError::Protocol),
        );
    }

    #[test]
    fn parse_rejects_a_malformed_body() {
        assert_eq!(
            parse_token_response(&malformed(), &FixedClock(0)),
            Err(LoginError::Protocol),
        );
    }

    #[test]
    fn error_code_reads_a_string_error() {
        assert_eq!(
            error_code(&response(json!({"error": "access_denied"}))).as_deref(),
            Ok("access_denied"),
        );
    }

    #[test]
    fn error_code_rejects_a_missing_empty_or_non_string_error() {
        assert_eq!(error_code(&response(json!({}))), Err(LoginError::Protocol),);
        assert_eq!(
            error_code(&response(json!({"error": ""}))),
            Err(LoginError::Protocol),
        );
        assert_eq!(
            error_code(&response(json!({"error": 42}))),
            Err(LoginError::Protocol),
        );
        assert_eq!(error_code(&malformed()), Err(LoginError::Protocol));
    }
}
