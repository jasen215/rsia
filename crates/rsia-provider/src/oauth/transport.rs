//! The OAuth token endpoint transport.
//!
//! A token request is a form POST whose response body the caller must classify
//! itself: an OAuth server reports "invalid_grant" with a 400, so a non-2xx
//! status still carries a body worth reading. This transport therefore returns
//! every classified HTTP response as data and keeps response bytes out of
//! error messages.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use rsia_extension::SeamFuture;

use super::OAuthError;

/// The largest token response body this transport will read.
pub const MAX_OAUTH_RESPONSE_BYTES: usize = 65_536;

/// How long a token request may take in total.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// One token endpoint response, including failures the caller classifies.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenResponse {
    /// The HTTP status code.
    pub status: u16,
    /// The response body, at most [`MAX_OAUTH_RESPONSE_BYTES`]. This normally
    /// carries `access_token` and `refresh_token`, so it is never printed.
    pub body: Vec<u8>,
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TokenResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl TokenResponse {
    /// Whether the server accepted the token request.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Post a form body to a token endpoint.
pub trait TokenTransport: Send + Sync {
    /// Send `fields` as `application/x-www-form-urlencoded` to `url`.
    fn post_form<'a>(
        &'a self,
        url: &'a str,
        fields: &'a [(String, String)],
    ) -> SeamFuture<'a, Result<TokenResponse, OAuthError>>;
}

/// The real `reqwest` token transport.
pub struct ReqwestTokenTransport {
    client: reqwest::Client,
}

impl ReqwestTokenTransport {
    /// Build the client with a ten-second total timeout and no redirect
    /// following.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::Transport`] when the HTTP client cannot be built.
    pub fn new() -> Result<Self, OAuthError> {
        reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            // A 307/308 replays the form body, which carries the authorization
            // code or refresh token, so a redirect must never be followed.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map(|client| Self { client })
            .map_err(|_| OAuthError::Transport)
    }
}

impl TokenTransport for ReqwestTokenTransport {
    fn post_form<'a>(
        &'a self,
        url: &'a str,
        fields: &'a [(String, String)],
    ) -> SeamFuture<'a, Result<TokenResponse, OAuthError>> {
        Box::pin(async move {
            let body = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(
                    fields
                        .iter()
                        .map(|(key, value)| (key.as_str(), value.as_str())),
                )
                .finish();
            let response = self
                .client
                .post(url)
                .header(
                    reqwest::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .header(reqwest::header::ACCEPT, "application/json")
                .header(reqwest::header::ACCEPT_ENCODING, "identity")
                .body(body)
                .send()
                .await
                .map_err(|error| {
                    if error.is_timeout() {
                        OAuthError::Timeout
                    } else {
                        OAuthError::Transport
                    }
                })?;
            let status = response.status().as_u16();
            let mut body = Vec::new();
            let mut stream = response.bytes_stream();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|error| {
                    if error.is_timeout() {
                        OAuthError::Timeout
                    } else {
                        OAuthError::Transport
                    }
                })?;
                if body.len() + chunk.len() > MAX_OAUTH_RESPONSE_BYTES {
                    return Err(OAuthError::TooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(TokenResponse { status, body })
        })
    }
}

/// The wall clock a token lifecycle reads.
pub trait OAuthClock: Send + Sync {
    /// Unix time in milliseconds.
    fn now_ms(&self) -> i64;
}

/// The system wall clock.
pub struct SystemOAuthClock;

impl OAuthClock for SystemOAuthClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as i64)
            .unwrap_or(0)
    }
}
