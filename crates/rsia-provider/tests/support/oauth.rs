//! Shared OAuth login test doubles (spec 137).
//!
//! A login test never touches a real authorization server: the prompter records
//! the URL or user code, the transport replays a scripted sequence of token
//! responses, and the clock fixes the instant the tokens were issued.

// Each test target includes this module by path and uses a different subset of
// the doubles, so the unused-in-this-target ones are not dead code.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use rsia_extension::SeamFuture;
use rsia_provider::oauth::{LoginPrompter, OAuthClock, OAuthError, TokenResponse, TokenTransport};

/// One recorded token request: the URL and its form fields.
pub type RecordedRequest = (String, Vec<(String, String)>);

/// A clock that always reports the same instant.
pub struct FixedClock(pub i64);

impl OAuthClock for FixedClock {
    fn now_ms(&self) -> i64 {
        self.0
    }
}

/// A transport that replays queued responses and records every request.
pub struct ScriptedTokenTransport {
    responses: Mutex<VecDeque<Result<TokenResponse, OAuthError>>>,
    requests: Mutex<Vec<RecordedRequest>>,
}

impl ScriptedTokenTransport {
    /// Build a transport from the responses to replay in order.
    pub fn new(responses: Vec<Result<TokenResponse, OAuthError>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// Every request this transport received, in order.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl TokenTransport for ScriptedTokenTransport {
    fn post_form<'a>(
        &'a self,
        url: &'a str,
        fields: &'a [(String, String)],
    ) -> SeamFuture<'a, Result<TokenResponse, OAuthError>> {
        Box::pin(async move {
            self.requests
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((url.to_owned(), fields.to_vec()));
            self.responses
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()
                .unwrap_or(Err(OAuthError::Transport))
        })
    }
}

/// A successful token response body.
pub fn token_json(access: &str, refresh: Option<&str>, expires_in: u64) -> TokenResponse {
    let mut body = serde_json::json!({"access_token": access, "expires_in": expires_in});
    if let Some(refresh) = refresh {
        body["refresh_token"] = serde_json::json!(refresh);
    }
    TokenResponse {
        status: 200,
        body: serde_json::to_vec(&body).unwrap(),
    }
}

/// An authorization-server error response body.
pub fn error_json(code: &str) -> TokenResponse {
    TokenResponse {
        status: 400,
        body: serde_json::to_vec(&serde_json::json!({"error": code})).unwrap(),
    }
}

/// A successful device authorization response body.
pub fn device_json(
    device_code: &str,
    user_code: &str,
    verification_uri: &str,
    expires_in: u64,
    interval: u64,
) -> TokenResponse {
    TokenResponse {
        status: 200,
        body: serde_json::to_vec(&serde_json::json!({
            "device_code": device_code,
            "user_code": user_code,
            "verification_uri": verification_uri,
            "expires_in": expires_in,
            "interval": interval,
        }))
        .unwrap(),
    }
}

/// A prompter for negative tests: it records nothing.
pub struct NoPrompter;

impl LoginPrompter for NoPrompter {
    fn authorization_url(&self, _url: &str) {}
    fn device_code(&self, _user_code: &str, _verification_uri: &str, _expires_in: Duration) {}
}

/// A transport for negative tests: every request is a transport failure.
pub struct NoTransport;

impl TokenTransport for NoTransport {
    fn post_form<'a>(
        &'a self,
        _url: &'a str,
        _fields: &'a [(String, String)],
    ) -> SeamFuture<'a, Result<TokenResponse, OAuthError>> {
        Box::pin(async { Err(OAuthError::Transport) })
    }
}

/// A prompter that records every URL and user code it is shown.
#[derive(Default)]
pub struct RecordingPrompter {
    pub urls: Mutex<Vec<String>>,
    pub devices: Mutex<Vec<(String, String, Duration)>>,
    pub notify: tokio::sync::Notify,
}

impl RecordingPrompter {
    /// Wait until at least one authorization URL has been recorded.
    pub async fn wait_for_url(&self) -> String {
        loop {
            // Create the waiter before the check and use `notify_one` so a
            // notification between the check and the await is not lost.
            let notified = self.notify.notified();
            if let Some(url) = self
                .urls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .first()
                .cloned()
            {
                return url;
            }
            notified.await;
        }
    }
}

impl LoginPrompter for RecordingPrompter {
    fn authorization_url(&self, url: &str) {
        self.urls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(url.to_owned());
        self.notify.notify_one();
    }

    fn device_code(&self, user_code: &str, verification_uri: &str, expires_in: Duration) {
        self.devices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((
                user_code.to_owned(),
                verification_uri.to_owned(),
                expires_in,
            ));
    }
}
